<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth\ClientMetadata;

/**
 * Is an IP address one the authorization server may connect to on a client's
 * behalf?
 *
 * A Client ID Metadata Document URL is chosen by whoever starts the
 * authorization, so fetching it is a server-side request to an
 * attacker-chosen host (MCP authorization 2026-07-28, "SSRF Against
 * Authorization Servers"; draft-ietf-oauth-client-id-metadata-document §6).
 * Only globally routable unicast addresses pass: no loopback, private,
 * link-local (cloud metadata at 169.254.169.254), shared (100.64/10),
 * reserved, multicast, documentation or benchmarking ranges, no unique-local
 * or link-local IPv6, and no IPv6 form that embeds an IPv4 address the IPv4
 * rules would refuse.
 */
final class PublicAddress
{
    /** Ranges PHP's FILTER_FLAG_NO_PRIV_RANGE / NO_RES_RANGE do not cover. */
    private const EXTRA_BLOCKED_V4 = [
        ['0.0.0.0', 8],
        ['100.64.0.0', 10],     // RFC 6598 shared address space (CGNAT)
        ['192.0.0.0', 24],      // RFC 6890 IETF protocol assignments
        ['192.0.2.0', 24],      // TEST-NET-1
        ['198.18.0.0', 15],     // RFC 2544 benchmarking
        ['198.51.100.0', 24],   // TEST-NET-2
        ['203.0.113.0', 24],    // TEST-NET-3
        ['224.0.0.0', 4],       // multicast
        ['240.0.0.0', 4],       // reserved, incl. broadcast
    ];

    private const EXTRA_BLOCKED_V6 = [
        ['::', 128],
        ['::1', 128],
        ['fc00::', 7],          // unique local
        ['fe80::', 10],         // link-local
        ['fec0::', 10],         // site-local (deprecated)
        ['ff00::', 8],          // multicast
        ['2001:db8::', 32],     // documentation
        ['2001::', 32],         // Teredo
        ['2002::', 16],         // 6to4
        ['64:ff9b::', 96],      // NAT64
        ['64:ff9b:1::', 48],    // local-use NAT64
        ['100::', 64],          // discard-only
    ];

    public static function isPublic(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if (false === $packed) {
            return false;
        }

        if (4 === \strlen($packed)) {
            return self::isPublicV4($ip);
        }

        // ::ffff:a.b.c.d and ::a.b.c.d carry an IPv4 address; judge that one.
        if (str_repeat("\0", 10)."\xff\xff" === substr($packed, 0, 12) || str_repeat("\0", 12) === substr($packed, 0, 12)) {
            $v4 = inet_ntop(substr($packed, 12));

            return false !== $v4 && self::isPublicV4($v4);
        }

        if (false === filter_var($ip, \FILTER_VALIDATE_IP, \FILTER_FLAG_IPV6 | \FILTER_FLAG_NO_PRIV_RANGE | \FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        foreach (self::EXTRA_BLOCKED_V6 as [$network, $bits]) {
            if (self::inRange($packed, (string) inet_pton($network), $bits)) {
                return false;
            }
        }

        return true;
    }

    private static function isPublicV4(string $ip): bool
    {
        if (false === filter_var($ip, \FILTER_VALIDATE_IP, \FILTER_FLAG_IPV4 | \FILTER_FLAG_NO_PRIV_RANGE | \FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        $packed = (string) inet_pton($ip);
        foreach (self::EXTRA_BLOCKED_V4 as [$network, $bits]) {
            if (self::inRange($packed, (string) inet_pton($network), $bits)) {
                return false;
            }
        }

        return true;
    }

    private static function inRange(string $address, string $network, int $bits): bool
    {
        if (\strlen($address) !== \strlen($network)) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        if (0 !== strncmp($address, $network, $bytes)) {
            return false;
        }

        $rest = $bits % 8;
        if (0 === $rest) {
            return true;
        }

        $mask = (0xFF << (8 - $rest)) & 0xFF;

        return (\ord($address[$bytes]) & $mask) === (\ord($network[$bytes]) & $mask);
    }
}
