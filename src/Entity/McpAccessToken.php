<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Entity;

use Doctrine\ORM\Mapping as ORM;

/**
 * A long-lived MCP access token bound to a single Sylius admin user, mirroring
 * the TYPO3 `tx_mcpserver_access_tokens` model. The raw token is shown to the
 * operator exactly once (at creation); only its SHA-256 hash is persisted, so a
 * DB leak does not expose usable tokens. A request to /_mcp authenticates by
 * presenting the raw token as `Authorization: Bearer <token>`; the security
 * layer resolves it back to the owning admin user.
 */
#[ORM\Entity]
#[ORM\Table(name: 'app_mcp_access_token')]
#[ORM\Index(name: 'idx_mcp_token_admin', columns: ['admin_user_id'])]
#[ORM\Index(name: 'idx_mcp_token_family', columns: ['refresh_family'])]
#[ORM\Index(name: 'idx_mcp_token_portal_link', columns: ['portal_link_id'])]
/*
 * The unique index is declared here, under the name the migration created,
 * rather than as `unique: true` on the field. Doctrine derives a hashed
 * UNIQ_... name from that flag, so a schema check comparing the mapping
 * against a migrated database reports a RENAME INDEX for it on every run --
 * forever, with nothing actually wrong. Same uniqueness, named where it can be
 * read against the migration that wrote it.
 */
#[ORM\UniqueConstraint(name: 'UNIQ_app_mcp_token_hash', columns: ['token_hash'])]
class McpAccessToken
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    private ?int $id = null;

    /** SHA-256 hex of the raw token. */
    #[ORM\Column(name: 'token_hash', type: 'string', length: 64)]
    private string $tokenHash;

    /** FK to sylius_admin_user.id (plain id, not an ORM association — loose coupling to the Sylius model). */
    #[ORM\Column(name: 'admin_user_id', type: 'integer')]
    private int $adminUserId;

    /** Human label, e.g. the OAuth client name or a manually chosen name. */
    #[ORM\Column(type: 'string', length: 191)]
    private string $name;

    /** OAuth client_id that obtained this token (null for CLI-minted tokens). */
    #[ORM\Column(name: 'client_id', type: 'string', length: 191, nullable: true)]
    private ?string $clientId = null;

    /** @var list<string> */
    #[ORM\Column(type: 'json')]
    private array $scopes = ['mcp'];

    #[ORM\Column(name: 'created_at', type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'last_used_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $lastUsedAt = null;

    /** null = never expires. */
    #[ORM\Column(name: 'expires_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $expiresAt = null;

    #[ORM\Column(type: 'boolean')]
    private bool $revoked = false;

    /**
     * RFC 8707: the resource (the MCP endpoint URL) this token was issued
     * for. null for tokens from before audience binding and for CLI tokens.
     */
    #[ORM\Column(type: 'string', length: 512, nullable: true)]
    private ?string $audience = null;

    /** Refresh-token family this token was minted in; revoking the family revokes it. */
    #[ORM\Column(name: 'refresh_family', type: 'string', length: 64, nullable: true)]
    private ?string $refreshFamily = null;

    /** Client address at issuance (token endpoint), and at the last use on /_mcp. */
    #[ORM\Column(name: 'created_ip', type: 'string', length: 45, nullable: true)]
    private ?string $createdIp = null;

    #[ORM\Column(name: 'last_used_ip', type: 'string', length: 45, nullable: true)]
    private ?string $lastUsedIp = null;

    /**
     * Portal token exchange (RFC 8693): the account link the token was issued
     * through. Every use re-checks that the link is still active; revoking the
     * link revokes the token. null for every other token.
     */
    #[ORM\Column(name: 'portal_link_id', type: 'integer', nullable: true)]
    private ?int $portalLinkId = null;

    /** The subject token's `jti`, the same id in the portal's audit and the shop's. */
    #[ORM\Column(name: 'exchange_id', type: 'string', length: 128, nullable: true)]
    private ?string $exchangeId = null;

    /**
     * The actor of the exchange (RFC 8693 §4.1): the gateway, the portal
     * grant and the assistant client.
     *
     * @var array{sub: string, grant: string, client_id: string}|null
     */
    #[ORM\Column(type: 'json', nullable: true)]
    private ?array $act = null;

    /**
     * @param list<string>                                          $scopes
     * @param array{sub: string, grant: string, client_id: string}|null $act
     */
    public function __construct(
        string $tokenHash,
        int $adminUserId,
        string $name,
        array $scopes = ['mcp'],
        ?\DateTimeImmutable $expiresAt = null,
        ?string $clientId = null,
        ?string $audience = null,
        ?string $refreshFamily = null,
        ?string $createdIp = null,
        ?int $portalLinkId = null,
        ?string $exchangeId = null,
        ?array $act = null,
    ) {
        $this->tokenHash = $tokenHash;
        $this->adminUserId = $adminUserId;
        $this->name = $name;
        $this->scopes = $scopes;
        $this->expiresAt = $expiresAt;
        $this->clientId = $clientId;
        $this->audience = $audience;
        $this->refreshFamily = $refreshFamily;
        $this->createdIp = $createdIp;
        $this->portalLinkId = $portalLinkId;
        $this->exchangeId = $exchangeId;
        $this->act = $act;
        $this->createdAt = new \DateTimeImmutable();
    }

    public function getAudience(): ?string
    {
        return $this->audience;
    }

    public function getPortalLinkId(): ?int
    {
        return $this->portalLinkId;
    }

    public function getExchangeId(): ?string
    {
        return $this->exchangeId;
    }

    /** @return array{sub: string, grant: string, client_id: string}|null */
    public function getAct(): ?array
    {
        return $this->act;
    }

    public function isExchanged(): bool
    {
        return null !== $this->portalLinkId;
    }

    public function getRefreshFamily(): ?string
    {
        return $this->refreshFamily;
    }

    public function getCreatedIp(): ?string
    {
        return $this->createdIp;
    }

    public function getLastUsedIp(): ?string
    {
        return $this->lastUsedIp;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getTokenHash(): string
    {
        return $this->tokenHash;
    }

    public function getAdminUserId(): int
    {
        return $this->adminUserId;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getClientId(): ?string
    {
        return $this->clientId;
    }

    /** @return list<string> */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getLastUsedAt(): ?\DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function touch(?\DateTimeImmutable $now = null, ?string $ip = null): void
    {
        $this->lastUsedAt = $now ?? new \DateTimeImmutable();
        if (null !== $ip) {
            $this->lastUsedIp = $ip;
        }
    }

    public function getExpiresAt(): ?\DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function isRevoked(): bool
    {
        return $this->revoked;
    }

    public function revoke(): void
    {
        $this->revoked = true;
    }

    public function isValid(?\DateTimeImmutable $now = null): bool
    {
        if ($this->revoked) {
            return false;
        }

        if ($this->expiresAt !== null && $this->expiresAt <= ($now ?? new \DateTimeImmutable())) {
            return false;
        }

        return true;
    }
}
