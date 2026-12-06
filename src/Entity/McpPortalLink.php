<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Entity;

use Doctrine\ORM\Mapping as ORM;

/**
 * An account link: portal person `subject` of organisation `organisation`,
 * named by `issuer`, may act as this Sylius administrator through the
 * portal's MCP gateway, within `ceilingScopes`, until `expiresAt`
 * (THR-PMG-017).
 *
 * Only the administrator creates it, signed in to the admin, from a link
 * request the portal signed ({@see \Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService}).
 * One portal identity has at most one active link; linking it again revokes
 * the previous one.
 */
#[ORM\Entity]
#[ORM\Table(name: 'app_mcp_portal_link')]
#[ORM\Index(name: 'idx_mcp_portal_link_admin', columns: ['admin_user_id'])]
#[ORM\Index(name: 'idx_mcp_portal_link_subject', columns: ['subject'])]
class McpPortalLink
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    private ?int $id = null;

    #[ORM\Column(type: 'string', length: 255)]
    private string $issuer;

    #[ORM\Column(type: 'string', length: 255)]
    private string $subject;

    #[ORM\Column(type: 'string', length: 255)]
    private string $organisation;

    /** FK to sylius_admin_user.id (plain id, like McpAccessToken). */
    #[ORM\Column(name: 'admin_user_id', type: 'integer')]
    private int $adminUserId;

    /** @var list<string> */
    #[ORM\Column(name: 'ceiling_scopes', type: 'json')]
    private array $ceilingScopes;

    /** The display name the link request carried, or the subject. */
    #[ORM\Column(type: 'string', length: 255)]
    private string $label;

    #[ORM\Column(name: 'link_request_jti', type: 'string', length: 128)]
    private string $linkRequestJti;

    #[ORM\Column(name: 'created_at', type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'expires_at', type: 'datetime_immutable')]
    private \DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'revoked_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;

    /** Admin user id who ended the link. */
    #[ORM\Column(name: 'revoked_by', type: 'integer', nullable: true)]
    private ?int $revokedBy = null;

    /** revoked, relinked */
    #[ORM\Column(name: 'revoke_reason', type: 'string', length: 32, nullable: true)]
    private ?string $revokeReason = null;

    #[ORM\Column(name: 'last_used_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $lastUsedAt = null;

    /** @param list<string> $ceilingScopes */
    public function __construct(
        string $issuer,
        string $subject,
        string $organisation,
        int $adminUserId,
        array $ceilingScopes,
        string $label,
        string $linkRequestJti,
        \DateTimeImmutable $createdAt,
        \DateTimeImmutable $expiresAt,
    ) {
        $this->issuer = $issuer;
        $this->subject = $subject;
        $this->organisation = $organisation;
        $this->adminUserId = $adminUserId;
        $this->ceilingScopes = $ceilingScopes;
        $this->label = $label;
        $this->linkRequestJti = $linkRequestJti;
        $this->createdAt = $createdAt;
        $this->expiresAt = $expiresAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }

    public function getSubject(): string
    {
        return $this->subject;
    }

    public function getOrganisation(): string
    {
        return $this->organisation;
    }

    public function getAdminUserId(): int
    {
        return $this->adminUserId;
    }

    /** @return list<string> */
    public function getCeilingScopes(): array
    {
        return $this->ceilingScopes;
    }

    public function getLabel(): string
    {
        return $this->label;
    }

    public function getLinkRequestJti(): string
    {
        return $this->linkRequestJti;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getExpiresAt(): \DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getRevokedAt(): ?\DateTimeImmutable
    {
        return $this->revokedAt;
    }

    public function getRevokedBy(): ?int
    {
        return $this->revokedBy;
    }

    public function getRevokeReason(): ?string
    {
        return $this->revokeReason;
    }

    public function getLastUsedAt(): ?\DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function touch(\DateTimeImmutable $now): void
    {
        $this->lastUsedAt = $now;
    }

    public function revoke(\DateTimeImmutable $now, int $by, string $reason): void
    {
        if (null !== $this->revokedAt) {
            return;
        }
        $this->revokedAt = $now;
        $this->revokedBy = $by;
        $this->revokeReason = $reason;
    }

    public function isActive(\DateTimeImmutable $now): bool
    {
        return null === $this->revokedAt && $this->expiresAt > $now;
    }

    /** active, expired or revoked */
    public function status(\DateTimeImmutable $now): string
    {
        if (null !== $this->revokedAt) {
            return 'revoked';
        }

        return $this->expiresAt > $now ? 'active' : 'expired';
    }
}
