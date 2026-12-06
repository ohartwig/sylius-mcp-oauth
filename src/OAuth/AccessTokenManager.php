<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth;

use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;

/**
 * Mints and validates {@see McpAccessToken}s. Raw tokens are `tbmcp_<random>`;
 * only their SHA-256 hash is stored, so lookups hash the presented token and
 * compare. The raw value is returned by {@see create()} once and never again.
 */
final class AccessTokenManager
{
    private const PREFIX = 'tbmcp_';

    /** @var EntityRepository<McpAccessToken> */
    private EntityRepository $repository;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
    ) {
        $this->repository = $entityManager->getRepository(McpAccessToken::class);
    }

    /**
     * Create a token for an admin user. Returns the RAW token (show once) and
     * the persisted entity.
     *
     * @param list<string>                                              $scopes
     * @param array{sub: string, grant: string, client_id: string}|null $act    the actor of a portal token exchange
     *
     * @return array{token: string, entity: McpAccessToken}
     */
    public function create(
        int $adminUserId,
        string $name,
        array $scopes = ['mcp'],
        ?\DateTimeImmutable $expiresAt = null,
        ?string $clientId = null,
        ?string $audience = null,
        ?string $refreshFamily = null,
        ?string $ip = null,
        ?int $portalLinkId = null,
        ?string $exchangeId = null,
        ?array $act = null,
    ): array {
        $raw = self::PREFIX . bin2hex(random_bytes(32));

        $entity = new McpAccessToken(
            tokenHash: self::hash($raw),
            adminUserId: $adminUserId,
            name: $name,
            scopes: $scopes,
            expiresAt: $expiresAt,
            clientId: $clientId,
            audience: $audience,
            refreshFamily: $refreshFamily,
            createdIp: $ip,
            portalLinkId: $portalLinkId,
            exchangeId: $exchangeId,
            act: $act,
        );

        $this->entityManager->persist($entity);
        $this->entityManager->flush();

        return ['token' => $raw, 'entity' => $entity];
    }

    /**
     * Resolve a raw bearer token to a valid, non-revoked, non-expired token
     * entity, or null. Updates last-used time and address on success.
     */
    public function findValid(string $rawToken, ?string $ip = null): ?McpAccessToken
    {
        if ($rawToken === '' || !str_starts_with($rawToken, self::PREFIX)) {
            return null;
        }

        $token = $this->repository->findOneBy(['tokenHash' => self::hash($rawToken)]);
        if (!$token instanceof McpAccessToken || !$token->isValid()) {
            return null;
        }

        $token->touch(ip: $ip);
        $this->entityManager->flush();

        return $token;
    }

    public function find(int $id): ?McpAccessToken
    {
        return $this->repository->find($id);
    }

    /** @return list<McpAccessToken> */
    public function findForAdminUser(int $adminUserId): array
    {
        /** @var list<McpAccessToken> $tokens */
        $tokens = $this->repository->findBy(['adminUserId' => $adminUserId], ['createdAt' => 'DESC']);

        return $tokens;
    }

    /**
     * Tokens for the admin overview, newest first.
     *
     * @return list<McpAccessToken>
     */
    public function findRecent(int $limit = 200): array
    {
        /** @var list<McpAccessToken> $tokens */
        $tokens = $this->repository->findBy([], ['createdAt' => 'DESC'], $limit);

        return $tokens;
    }

    public function revoke(McpAccessToken $token): void
    {
        $token->revoke();
        $this->entityManager->flush();
    }

    /**
     * Revoke by raw token (RFC 7009). No-op if unknown — the endpoint always
     * reports success either way.
     */
    public function revokeRaw(string $rawToken): void
    {
        if ($rawToken === '' || !str_starts_with($rawToken, self::PREFIX)) {
            return;
        }

        $token = $this->repository->findOneBy(['tokenHash' => self::hash($rawToken)]);
        if ($token instanceof McpAccessToken) {
            $this->revoke($token);
        }
    }

    /**
     * Revoke every token issued through a portal account link: removing the
     * link ends them at once, not when they expire.
     */
    public function revokeForPortalLink(int $portalLinkId): void
    {
        // Loaded and revoked one by one rather than with a bulk UPDATE: the
        // entities already in memory (this request authenticated with one)
        // have to say revoked as well. Only the ones that could still be used.
        /** @var list<McpAccessToken> $live */
        $live = $this->entityManager->createQuery(
            \sprintf('SELECT a FROM %s a WHERE a.portalLinkId = :link AND a.revoked = false AND (a.expiresAt IS NULL OR a.expiresAt > :now)', McpAccessToken::class),
        )->setParameter('link', $portalLinkId)->setParameter('now', new \DateTimeImmutable())->getResult();
        foreach ($live as $token) {
            $token->revoke();
        }
        $this->entityManager->flush();
    }

    private static function hash(string $rawToken): string
    {
        return hash('sha256', $rawToken);
    }
}
