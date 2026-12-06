<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * Which JWKs become keys (one algorithm each, from the key), and how a
 * fetched JWKS is read: https only, no redirect, a size cap, a cache, and a
 * bounded refetch for an unknown kid (THR-PMG-016).
 */
final class PortalKeySetTest extends TestCase
{
    private const URI = 'https://portal.example.org/.well-known/jwks.json';

    public function testOnlyAsymmetricSignatureKeysWithAKidSurvive(): void
    {
        $ec = PortalKeys::key('ec-1')['jwk'];
        $rsa = PortalKeys::key('rsa-1', 'RS256')['jwk'];
        $document = (string) json_encode(['keys' => [
            $ec,
            $rsa,
            ['kty' => 'oct', 'k' => 'c2VjcmV0', 'kid' => 'hmac', 'alg' => 'HS256'],
            ['kid' => 'private'] + $ec + ['d' => 'AAAA'],
            ['kid' => 'encryption', 'use' => 'enc'] + $ec,
            array_diff_key($ec, ['kid' => true]),
            ['kid' => 'ps256', 'alg' => 'PS256'] + $rsa,
            ['kid' => 'small-rsa'] + PortalKeys::key('rsa-small', 'RS256', 1024)['jwk'],
            ['kid' => 'p521', 'crv' => 'P-521'] + $ec,
            ['kid' => 'off-curve', 'x' => PortalKeys::b64(str_repeat("\x01", 32))] + $ec,
            ['kid' => 'short-x', 'x' => PortalKeys::b64(str_repeat("\x01", 31))] + $ec,
        ]]);

        $keys = PortalKeySet::parse($document);

        self::assertSame(['ec-1', 'rsa-1'], array_keys($keys));
        self::assertSame('ES256', $keys['ec-1']->algorithm);
        self::assertSame('RS256', $keys['rsa-1']->algorithm);
    }

    public function testEachEcCurveIsPinnedToItsOwnAlgorithm(): void
    {
        $p256 = PortalKeys::key('p256')['jwk'];
        $p384 = PortalKeys::key('p384', 'ES384')['jwk'];
        $keys = PortalKeySet::parse((string) json_encode(['keys' => [
            $p256,
            $p384,
            // A JWK whose alg disagrees with its curve is dropped.
            ['kid' => 'p256-claims-384', 'alg' => 'ES384'] + $p256,
            ['kid' => 'p384-claims-256', 'alg' => 'ES256'] + $p384,
            // Without alg the curve decides.
            array_diff_key(['kid' => 'p384-no-alg'] + $p384, ['alg' => true]),
        ]]));

        self::assertSame('ES256', $keys['p256']->algorithm);
        self::assertSame('ES384', $keys['p384']->algorithm);
        self::assertSame('ES384', $keys['p384-no-alg']->algorithm);
        self::assertArrayNotHasKey('p256-claims-384', $keys);
        self::assertArrayNotHasKey('p384-claims-256', $keys);
    }

    public function testAPinnedJwksWinsAndNothingIsFetched(): void
    {
        $client = new MockHttpClient(static fn () => throw new \LogicException('fetched'));
        $configuration = new PortalExchangeConfiguration(jwksUri: self::URI, pinnedJwks: PortalKeys::jwks([PortalKeys::key('pinned')]));

        self::assertNotNull((new PortalKeySet($configuration, $client))->find('pinned'));
        self::assertNull((new PortalKeySet($configuration, $client))->find('unknown'));
    }

    public function testAFetchedJwksIsUsedAndCached(): void
    {
        $requests = 0;
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            ++$requests;
            self::assertSame(0, $options['max_redirects']);

            return new MockResponse(PortalKeys::jwks([PortalKeys::key('fetched')]));
        });
        $cache = new ArrayAdapter();
        $configuration = new PortalExchangeConfiguration(jwksUri: self::URI);

        self::assertNotNull((new PortalKeySet($configuration, $client, $cache))->find('fetched'));
        self::assertNotNull((new PortalKeySet($configuration, $client, $cache))->find('fetched'), 'a second process reads the shared cache');
        self::assertSame(1, $requests);
    }

    public function testAnUnknownKidRefetchesAtMostOncePerMinute(): void
    {
        $requests = 0;
        $client = new MockHttpClient(static function () use (&$requests): MockResponse {
            ++$requests;

            return new MockResponse(PortalKeys::jwks([PortalKeys::key('fetched')]));
        });
        $now = 1_800_000_000;
        $keys = new PortalKeySet(new PortalExchangeConfiguration(jwksUri: self::URI), $client, null, static function () use (&$now): int {
            return $now;
        });

        $keys->find('fetched');
        $keys->find('made-up-1');
        $keys->find('made-up-2');
        self::assertSame(1, $requests, 'made-up kids within a minute cost no request');

        $now += 61;
        $keys->find('made-up-3');
        self::assertSame(2, $requests);
    }

    public function testARedirectAnErrorOrAnOversizedDocumentYieldsNoKeys(): void
    {
        foreach ([
            new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://evil.example/jwks']]),
            new MockResponse('nope', ['http_code' => 500]),
            new MockResponse(str_repeat(' ', 70000).PortalKeys::jwks([PortalKeys::key('fetched')])),
        ] as $response) {
            $keys = new PortalKeySet(new PortalExchangeConfiguration(jwksUri: self::URI), new MockHttpClient($response));

            self::assertNull($keys->find('fetched'));
        }
    }

    public function testAnHttpUrlIsNeverFetched(): void
    {
        $client = new MockHttpClient(static fn () => throw new \LogicException('fetched'));

        self::assertNull((new PortalKeySet(new PortalExchangeConfiguration(jwksUri: 'http://portal.example.org/jwks'), $client))->find('fetched'));
    }
}
