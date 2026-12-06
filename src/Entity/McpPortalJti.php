<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Entity;

use Doctrine\ORM\Mapping as ORM;

/**
 * A spent `jti` of a portal token (subject token or link request).
 *
 * Mapped so the schema tooling knows the table; written and read only through
 * {@see \Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard}, which inserts
 * against the unique key with plain DBAL: a failed flush would close the
 * entity manager, a refused INSERT does not.
 */
#[ORM\Entity]
#[ORM\Table(name: 'app_mcp_portal_jti')]
#[ORM\UniqueConstraint(name: 'UNIQ_app_mcp_portal_jti', columns: ['issuer_hash', 'kind', 'jti'])]
#[ORM\Index(name: 'idx_mcp_portal_jti_expires', columns: ['expires_at'])]
class McpPortalJti
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    private ?int $id = null;

    /** SHA-256 hex of the issuer. */
    #[ORM\Column(name: 'issuer_hash', type: 'string', length: 64)]
    private string $issuerHash = '';

    /** exchange or link */
    #[ORM\Column(type: 'string', length: 16)]
    private string $kind = '';

    #[ORM\Column(type: 'string', length: 128)]
    private string $jti = '';

    /** Unix time after which the token could no longer be valid anyway. */
    #[ORM\Column(name: 'expires_at', type: 'integer')]
    private int $expiresAt = 0;

    #[ORM\Column(name: 'created_at', type: 'integer')]
    private int $createdAt = 0;

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getIssuerHash(): string
    {
        return $this->issuerHash;
    }

    public function getKind(): string
    {
        return $this->kind;
    }

    public function getJti(): string
    {
        return $this->jti;
    }

    public function getExpiresAt(): int
    {
        return $this->expiresAt;
    }

    public function getCreatedAt(): int
    {
        return $this->createdAt;
    }
}
