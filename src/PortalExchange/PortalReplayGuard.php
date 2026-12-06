<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\ParameterType;

/**
 * Single use of a portal token's `jti` (table app_mcp_portal_jti).
 *
 * Spending is an INSERT against the unique key (issuer, kind, jti), so of two
 * concurrent presentations exactly one wins, without a read-then-write window.
 * The row is kept until the token could no longer be valid anyway (its `exp`
 * plus the clock skew); expired rows go on the next spend.
 */
final class PortalReplayGuard
{
    public const TABLE = 'app_mcp_portal_jti';

    public const KIND_SUBJECT_TOKEN = 'exchange';

    public const KIND_LINK_REQUEST = 'link';

    public function __construct(
        private readonly Connection $connection,
    ) {
    }

    /**
     * Whether this is the first presentation. False means a replay.
     */
    public function spend(string $issuer, string $kind, string $jti, int $tokenExpires, int $now): bool
    {
        $this->cleanupExpired($now);
        try {
            $this->connection->insert(self::TABLE, [
                'issuer_hash' => hash('sha256', $issuer),
                'kind' => $kind,
                'jti' => $jti,
                'expires_at' => $tokenExpires + PortalJwtVerifier::CLOCK_SKEW_SECONDS,
                'created_at' => $now,
            ]);
        } catch (UniqueConstraintViolationException) {
            return false;
        }

        return true;
    }

    /**
     * Whether a `jti` has been spent, without spending it (the link preview).
     */
    public function isSpent(string $issuer, string $kind, string $jti): bool
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM '.self::TABLE.' WHERE issuer_hash = ? AND kind = ? AND jti = ?',
            [hash('sha256', $issuer), $kind, $jti],
        ) > 0;
    }

    public function cleanupExpired(int $now): void
    {
        $this->connection->executeStatement(
            'DELETE FROM '.self::TABLE.' WHERE expires_at < ?',
            [$now],
            [ParameterType::INTEGER],
        );
    }
}
