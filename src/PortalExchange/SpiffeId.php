<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * The shape of a SPIFFE ID (SPIFFE-ID spec §2): `spiffe://<trust domain>/<path>`,
 * trust domain in lower case letters, digits, `.`, `-` and `_`, path segments
 * of letters, digits, `.`, `-` and `_`, no empty, `.` or `..` segment, no query,
 * fragment, port or user info.
 *
 * Only used to refuse a configured or presented value that is not one; the
 * comparison itself is exact string equality.
 */
final class SpiffeId
{
    private const PATTERN = '#^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$#D';

    public static function isValid(string $value): bool
    {
        if (\strlen($value) > 2048 || 1 !== preg_match(self::PATTERN, $value)) {
            return false;
        }
        foreach (explode('/', substr($value, \strlen('spiffe://'))) as $segment) {
            if ('.' === $segment || '..' === $segment) {
                return false;
            }
        }

        return true;
    }
}
