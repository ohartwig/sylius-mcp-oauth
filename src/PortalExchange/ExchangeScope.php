<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * The scopes a portal token exchange deals in: `mcp:read` and `mcp:write`
 * (THR-PMG-019).
 *
 * Never the broad `mcp` scope of the OAuth flow: what the gateway may do is
 * always spelled out. Write implies read. An empty scope means read. Any
 * other word — `mcp` included — is unknown here, and the exchange answers
 * `invalid_scope` for it.
 */
final class ExchangeScope
{
    public const READ = 'mcp:read';

    public const WRITE = 'mcp:write';

    public const ALL = [self::READ, self::WRITE];

    /** Whether every word of $scope is one the exchange grants. Empty is known: it means read. */
    public static function isKnown(string $scope): bool
    {
        return [] === array_diff(self::words($scope), self::ALL);
    }

    /**
     * The canonical scope list of a known scope string: read always, write
     * when named.
     *
     * @return list<string>
     */
    public static function of(string $scope): array
    {
        return \in_array(self::WRITE, self::words($scope), true) ? [self::READ, self::WRITE] : [self::READ];
    }

    /**
     * What every one of $scopes allows; read is in all of them.
     *
     * @param list<string> ...$scopes canonical lists from {@see self::of()}
     *
     * @return list<string>
     */
    public static function intersect(array ...$scopes): array
    {
        foreach ($scopes as $scope) {
            if (!\in_array(self::WRITE, $scope, true)) {
                return [self::READ];
            }
        }

        return [self::READ, self::WRITE];
    }

    /** @return list<string> */
    private static function words(string $scope): array
    {
        $parts = preg_split('/\s+/', trim($scope));

        return false === $parts ? [] : array_values(array_filter($parts, static fn (string $part): bool => '' !== $part));
    }
}
