<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\OAuth\ClientMetadata;

use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\PublicAddress;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The SSRF boundary of the Client ID Metadata Document fetch: only globally
 * routable unicast addresses may be connected to.
 */
#[CoversClass(PublicAddress::class)]
final class PublicAddressTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function blocked(): iterable
    {
        foreach ([
            '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1',
            '0.0.0.0', '192.0.0.8', '192.0.2.1', '198.18.0.1', '198.51.100.1', '203.0.113.1',
            '224.0.0.1', '240.0.0.1', '255.255.255.255',
            '::', '::1', 'fd00::1', 'fc00::1', 'fe80::1', 'fec0::1', 'ff02::1', '2001:db8::1',
            '2001::1', '2002:7f00:1::', '64:ff9b::7f00:1', '64:ff9b:1::1', '100::1',
            '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::127.0.0.1',
            'not-an-ip', '', '1.2.3', '999.1.1.1',
        ] as $ip) {
            yield '"'.$ip.'"' => [$ip];
        }
    }

    #[DataProvider('blocked')]
    public function testNonPublicAddressesAreRefused(string $ip): void
    {
        self::assertFalse(PublicAddress::isPublic($ip));
    }

    /** @return iterable<string, array{string}> */
    public static function public(): iterable
    {
        foreach (['8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.1', '198.20.0.1', '2606:4700::1111', '2a00:1450:4001::1', '::ffff:8.8.8.8'] as $ip) {
            yield '"'.$ip.'"' => [$ip];
        }
    }

    #[DataProvider('public')]
    public function testPublicAddressesPass(string $ip): void
    {
        self::assertTrue(PublicAddress::isPublic($ip));
    }
}
