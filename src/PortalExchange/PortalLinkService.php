<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Psr\Log\LoggerInterface;
use Symfony\Component\Security\Core\Exception\AccountStatusException;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Account links: "this portal person may act as me here", created by the
 * administrator while signed in to the Sylius admin (THR-PMG-017).
 *
 * The ceremony: the portal shows the signed-in person a link request — a JWT
 * it signed with the same key as its subject tokens, `typ`
 * mcp-link-request+jwt, `sub` the person, `org` the organisation, `aud` this
 * shop, a `jti`, valid at most ten minutes. The administrator opens it in the
 * admin (/admin/mcp/portal-links). The screen verifies it exactly like a
 * subject token (signature, issuer, audience, lifetime, organisation), shows
 * who is being linked, and on confirmation spends the `jti` and binds the
 * portal identity to the signed-in administrator, with a scope ceiling they
 * choose.
 *
 * There is no other way to create a link: no CLI command, no operator form,
 * no API. A portal key alone never invents a mapping, and nobody maps a person
 * to an account but the account holder. Nothing maps by e-mail or name.
 *
 * One portal identity (issuer, subject, organisation) has at most one active
 * link: linking it again, from any account, revokes the previous link and
 * every token issued through it. A link ends after LIFETIME, when revoked, or
 * when the administrator may no longer sign in.
 */
final class PortalLinkService
{
    /** Owner decision 2026-11-29 (TYPO3), the same here. */
    public const LIFETIME = '+12 months';

    /** How long a link request may be valid in total. */
    public const LINK_REQUEST_MAX_LIFETIME = 600;

    public function __construct(
        private readonly PortalExchangeConfiguration $configuration,
        private readonly PortalJwtVerifier $verifier,
        private readonly PortalReplayGuard $replayGuard,
        private readonly EntityManagerInterface $entityManager,
        private readonly AccessTokenManager $accessTokens,
        private readonly AccountStatusGuard $accountStatus = new AccountStatusGuard(),
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->configuration->isEnabled();
    }

    /**
     * What a link request would link, without linking it.
     *
     * @return array{subject: string, organisation: string, label: string, request_expires: int}
     *
     * @throws PortalTokenRefused
     */
    public function preview(string $linkRequest, int $now): array
    {
        $claims = $this->verifyLinkRequest($linkRequest, $now);
        if ($this->replayGuard->isSpent($this->configuration->issuer, PortalReplayGuard::KIND_LINK_REQUEST, (string) $claims['jti'])) {
            throw PortalTokenRefused::grant('replayed');
        }

        return [
            'subject' => (string) $claims['sub'],
            'organisation' => (string) $claims['org'],
            'label' => self::labelOf($claims),
            'request_expires' => (int) $claims['exp'],
        ];
    }

    /**
     * Link the portal identity in a link request to an administrator.
     *
     * @param list<string> $ceilingScopes
     *
     * @throws PortalTokenRefused
     */
    public function link(string $linkRequest, int $adminUserId, UserInterface $admin, array $ceilingScopes, int $now): McpPortalLink
    {
        $claims = $this->verifyLinkRequest($linkRequest, $now);
        try {
            $this->accountStatus->check($admin);
        } catch (AccountStatusException) {
            throw PortalTokenRefused::grant('user_inactive');
        }
        $ceilingScope = implode(' ', $ceilingScopes);
        if (!ExchangeScope::isKnown($ceilingScope)) {
            throw new PortalTokenRefused('invalid_scope', 'unknown_scope');
        }
        $ceiling = ExchangeScope::of($ceilingScope);
        if (!$this->replayGuard->spend($this->configuration->issuer, PortalReplayGuard::KIND_LINK_REQUEST, (string) $claims['jti'], (int) $claims['exp'], $now)) {
            throw PortalTokenRefused::grant('replayed');
        }

        $subject = (string) $claims['sub'];
        $organisation = (string) $claims['org'];
        foreach ($this->activeLinksOf($subject, $organisation, $now) as $previous) {
            $this->revokeLink($previous, $adminUserId, 'relinked', $now);
        }

        $created = self::at($now);
        $link = new McpPortalLink(
            issuer: $this->configuration->issuer,
            subject: $subject,
            organisation: $organisation,
            adminUserId: $adminUserId,
            ceilingScopes: $ceiling,
            label: self::labelOf($claims),
            linkRequestJti: (string) $claims['jti'],
            createdAt: $created,
            expiresAt: $created->modify(self::LIFETIME),
        );
        $this->entityManager->persist($link);
        $this->entityManager->flush();

        $this->logger?->info('koh_mcp_oauth.portal_link_created', [
            'link_id' => $link->getId(),
            'admin_user_id' => $adminUserId,
            'portal_subject' => $subject,
            'organisation' => $organisation,
            'ceiling_scope' => implode(' ', $ceiling),
            'expires' => $link->getExpiresAt()->format(\DATE_ATOM),
        ]);

        return $link;
    }

    /**
     * The active link of a portal identity, or null.
     */
    public function findActive(string $subject, string $organisation, int $now): ?McpPortalLink
    {
        return $this->activeLinksOf($subject, $organisation, $now)[0] ?? null;
    }

    /**
     * Whether a link still carries the tokens issued through it: it exists,
     * is neither revoked nor expired, and the exchange is still configured.
     */
    public function isActive(int $linkId, int $now): bool
    {
        if (!$this->isEnabled()) {
            return false;
        }
        $link = $this->entityManager->find(McpPortalLink::class, $linkId);

        return $link instanceof McpPortalLink
            && $link->getIssuer() === $this->configuration->issuer
            && $link->isActive(self::at($now));
    }

    public function touch(McpPortalLink $link, int $now): void
    {
        $link->touch(self::at($now));
        $this->entityManager->flush();
    }

    /**
     * Links of one administrator, newest first, active and ended.
     *
     * @return list<McpPortalLink>
     */
    public function linksOf(int $adminUserId): array
    {
        /** @var list<McpPortalLink> $links */
        $links = $this->entityManager->getRepository(McpPortalLink::class)
            ->findBy(['adminUserId' => $adminUserId], ['createdAt' => 'DESC', 'id' => 'DESC'], 500);

        return $links;
    }

    /**
     * Every link of this shop.
     *
     * @return list<McpPortalLink>
     */
    public function allLinks(): array
    {
        /** @var list<McpPortalLink> $links */
        $links = $this->entityManager->getRepository(McpPortalLink::class)
            ->findBy([], ['createdAt' => 'DESC', 'id' => 'DESC'], 500);

        return $links;
    }

    /**
     * End a link and every access token issued through it. An administrator
     * may end their own links; $asAdmin any link.
     */
    public function revoke(int $linkId, int $actorId, bool $asAdmin, int $now, string $reason = 'revoked'): bool
    {
        $link = $this->entityManager->find(McpPortalLink::class, $linkId);
        if (!$link instanceof McpPortalLink || null !== $link->getRevokedAt()) {
            return false;
        }
        if (!$asAdmin && $link->getAdminUserId() !== $actorId) {
            return false;
        }

        $this->revokeLink($link, $actorId, $reason, $now);
        $this->entityManager->flush();

        return true;
    }

    private function revokeLink(McpPortalLink $link, int $actorId, string $reason, int $now): void
    {
        $link->revoke(self::at($now), $actorId, $reason);
        $this->entityManager->flush();
        $id = $link->getId();
        if (null !== $id) {
            $this->accessTokens->revokeForPortalLink($id);
        }

        $this->logger?->info('koh_mcp_oauth.portal_link_revoked', [
            'link_id' => $id,
            'revoked_by' => $actorId,
            'reason' => $reason,
        ]);
    }

    /**
     * @return array<string, mixed>
     *
     * @throws PortalTokenRefused
     */
    private function verifyLinkRequest(string $linkRequest, int $now): array
    {
        if (!$this->isEnabled()) {
            throw new PortalTokenRefused('invalid_request', 'exchange_disabled');
        }
        $claims = $this->verifier->verify(trim($linkRequest), PortalJwtVerifier::TYPE_LINK_REQUEST, self::LINK_REQUEST_MAX_LIFETIME, $now);
        $refusal = $this->configuration->bindingRefusal($claims);
        if (null !== $refusal) {
            throw PortalTokenRefused::grant($refusal);
        }

        return $claims;
    }

    /**
     * @return list<McpPortalLink>
     */
    private function activeLinksOf(string $subject, string $organisation, int $now): array
    {
        /** @var list<McpPortalLink> $links */
        $links = $this->entityManager->createQuery(\sprintf(
            'SELECT l FROM %s l WHERE l.issuer = :issuer AND l.subject = :subject AND l.organisation = :organisation'
            .' AND l.revokedAt IS NULL AND l.expiresAt > :now ORDER BY l.createdAt DESC, l.id DESC',
            McpPortalLink::class,
        ))
            ->setParameter('issuer', $this->configuration->issuer)
            ->setParameter('subject', $subject)
            ->setParameter('organisation', $organisation)
            ->setParameter('now', self::at($now), 'datetime_immutable')
            ->getResult();

        return $links;
    }

    /**
     * A Unix time in the default time zone: datetime columns are stored
     * without a zone and read back in the default one.
     */
    public static function at(int $timestamp): \DateTimeImmutable
    {
        return (new \DateTimeImmutable('@'.$timestamp))->setTimezone(new \DateTimeZone(date_default_timezone_get()));
    }

    /**
     * @param array<string, mixed> $claims
     */
    private static function labelOf(array $claims): string
    {
        $name = $claims['name'] ?? null;
        if (!\is_string($name) || '' === trim($name)) {
            return (string) $claims['sub'];
        }
        $clean = trim(preg_replace('/[\x00-\x1F\x7F]/u', '', $name) ?? '');

        return '' === $clean ? (string) $claims['sub'] : mb_substr($clean, 0, 255);
    }
}
