<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

use Psr\Cache\CacheItemPoolInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * The portal's signing keys, by `kid`.
 *
 * Only asymmetric signature keys pass: EC P-256 for ES256, EC P-384 for
 * ES384, RSA (2048 bits or more) for RS256. Each key is pinned to exactly one
 * algorithm, derived from the key itself (the curve, or RSA) and never from a
 * token header, and the verifier refuses a token whose header names another
 * one, so `none`, the HMAC family and algorithm confusion between key types
 * never reach a signature check. A key without `kid` is dropped: rotation
 * (THR-PMG-016) depends on telling the old key from the new one.
 *
 * Fetched keys are cached for CACHE_SECONDS. A token naming a `kid` the cache
 * does not know triggers one refetch, at most every REFETCH_SECONDS, so a
 * rotation at the portal is picked up within a minute and a stream of made-up
 * `kid`s does not become a stream of outbound requests.
 *
 * The fetch is https only, follows no redirect, gives up after a few seconds
 * and reads at most MAX_DOCUMENT_BYTES. The URL is the operator's
 * configuration, never anything a caller supplies.
 */
final class PortalKeySet
{
    public const SUPPORTED_ALGORITHMS = ['ES256', 'ES384', 'RS256'];

    /** The one algorithm each EC curve verifies (RFC 7518 §3.4). */
    private const EC_CURVE_ALGORITHMS = ['P-256' => 'ES256', 'P-384' => 'ES384'];

    private const CACHE_SECONDS = 600;

    private const REFETCH_SECONDS = 60;

    private const MAX_DOCUMENT_BYTES = 65536;

    private const MAX_KEYS = 20;

    private const MIN_RSA_BITS = 2048;

    /** @var array<string, array{fetched_at: int, document: string}> */
    private array $memo = [];

    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalExchangeConfiguration $configuration,
        private readonly ?HttpClientInterface $httpClient = null,
        private readonly ?CacheItemPoolInterface $cache = null,
        private readonly ?\Closure $clock = null,
    ) {
    }

    /**
     * The key for a `kid`, or null when the issuer publishes none by that id.
     */
    public function find(string $kid): ?PortalKey
    {
        if ('' === $kid) {
            return null;
        }
        $keys = $this->keys(false);
        if (!isset($keys[$kid]) && '' === $this->configuration->pinnedJwks) {
            $keys = $this->keys(true);
        }

        return $keys[$kid] ?? null;
    }

    /**
     * Parse a JWKS document into algorithm-pinned keys, dropping every key
     * that is not an asymmetric signature key of a supported kind.
     *
     * @return array<string, PortalKey>
     */
    public static function parse(string $document): array
    {
        try {
            $decoded = json_decode($document, true, 8, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }
        if (!\is_array($decoded) || !\is_array($decoded['keys'] ?? null)) {
            return [];
        }

        $keys = [];
        foreach (\array_slice($decoded['keys'], 0, self::MAX_KEYS) as $jwk) {
            if (!\is_array($jwk)) {
                continue;
            }
            $kid = $jwk['kid'] ?? null;
            if (!\is_string($kid) || '' === $kid || \strlen($kid) > 128 || isset($keys[$kid])) {
                continue;
            }
            $key = self::keyOf($jwk);
            if (null !== $key) {
                $keys[$kid] = $key;
            }
        }

        return $keys;
    }

    /**
     * @param array<mixed> $jwk
     */
    private static function keyOf(array $jwk): ?PortalKey
    {
        if (isset($jwk['d']) || isset($jwk['k'])) {
            // Private or symmetric key material has no place in a JWKS.
            return null;
        }
        if (isset($jwk['use']) && 'sig' !== $jwk['use']) {
            return null;
        }
        $declared = $jwk['alg'] ?? null;
        if (null !== $declared && !\in_array($declared, self::SUPPORTED_ALGORITHMS, true)) {
            return null;
        }

        $kty = $jwk['kty'] ?? null;
        if ('EC' === $kty) {
            $curve = $jwk['crv'] ?? null;
            $algorithm = \is_string($curve) ? (self::EC_CURVE_ALGORITHMS[$curve] ?? null) : null;
            if (null === $algorithm || (null !== $declared && $declared !== $algorithm)) {
                return null;
            }
            $x = self::base64url($jwk['x'] ?? null);
            $y = self::base64url($jwk['y'] ?? null);
            $pem = null !== $x && null !== $y ? Der::ecPublicKeyPem($curve, $x, $y) : null;

            return null !== $pem && self::isUsable($pem, \OPENSSL_KEYTYPE_EC) ? new PortalKey($algorithm, $pem) : null;
        }
        if ('RSA' === $kty) {
            if (null !== $declared && 'RS256' !== $declared) {
                return null;
            }
            $n = self::base64url($jwk['n'] ?? null);
            $e = self::base64url($jwk['e'] ?? null);
            $pem = null !== $n && null !== $e ? Der::rsaPublicKeyPem($n, $e) : null;

            return null !== $pem && self::isUsable($pem, \OPENSSL_KEYTYPE_RSA) ? new PortalKey('RS256', $pem) : null;
        }

        return null;
    }

    /** OpenSSL accepts the key (an EC point on its curve), of the expected type and size. */
    private static function isUsable(string $pem, int $type): bool
    {
        $key = openssl_pkey_get_public($pem);
        if (false === $key) {
            while (false !== openssl_error_string()) {
                // drain the error queue
            }

            return false;
        }
        $details = openssl_pkey_get_details($key);
        if (!\is_array($details) || ($details['type'] ?? null) !== $type) {
            return false;
        }

        return \OPENSSL_KEYTYPE_RSA !== $type || (int) ($details['bits'] ?? 0) >= self::MIN_RSA_BITS;
    }

    private static function base64url(mixed $value): ?string
    {
        if (!\is_string($value) || '' === $value || 1 !== preg_match('/^[A-Za-z0-9_-]+$/D', $value)) {
            return null;
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return false === $decoded ? null : $decoded;
    }

    /**
     * @return array<string, PortalKey>
     */
    private function keys(bool $refetchIfAllowed): array
    {
        if ('' !== $this->configuration->pinnedJwks) {
            return self::parse($this->configuration->pinnedJwks);
        }

        $uri = $this->configuration->jwksUri;
        $cached = $this->memo[$uri] ?? $this->readCache($uri);
        $now = $this->now();
        $stale = null === $cached || $now - $cached['fetched_at'] >= self::CACHE_SECONDS;
        $mayRefetch = $refetchIfAllowed && (null === $cached || $now - $cached['fetched_at'] >= self::REFETCH_SECONDS);

        if ($stale || $mayRefetch) {
            $document = $this->fetch($uri);
            if (null !== $document) {
                $cached = ['fetched_at' => $now, 'document' => $document];
                $this->memo[$uri] = $cached;
                $this->writeCache($uri, $cached);
            } elseif (null !== $cached && $now - $cached['fetched_at'] >= 2 * self::CACHE_SECONDS) {
                // A failed refetch keeps the last good keys until they are
                // stale twice over, rather than failing every exchange
                // because the portal's metadata blinked.
                return [];
            }
        }

        return null === $cached ? [] : self::parse($cached['document']);
    }

    private function fetch(string $uri): ?string
    {
        if (null === $this->httpClient || 'https' !== strtolower((string) parse_url($uri, \PHP_URL_SCHEME))) {
            return null;
        }
        try {
            $response = $this->httpClient->request('GET', $uri, [
                'max_redirects' => 0,
                'timeout' => 3,
                'max_duration' => 5,
                'headers' => ['Accept' => 'application/jwk-set+json, application/json'],
            ]);
            if (200 !== $response->getStatusCode()) {
                return null;
            }
            $document = '';
            foreach ($this->httpClient->stream($response) as $chunk) {
                $document .= $chunk->getContent();
                if (\strlen($document) > self::MAX_DOCUMENT_BYTES) {
                    $response->cancel();

                    return null;
                }
            }
        } catch (\Throwable) {
            return null;
        }

        return [] === self::parse($document) ? null : $document;
    }

    /**
     * @return array{fetched_at: int, document: string}|null
     */
    private function readCache(string $uri): ?array
    {
        if (null === $this->cache) {
            return null;
        }
        try {
            $entry = $this->cache->getItem($this->cacheKey($uri))->get();
        } catch (\Throwable) {
            return null;
        }
        if (!\is_array($entry) || !\is_int($entry['fetched_at'] ?? null) || !\is_string($entry['document'] ?? null)) {
            return null;
        }

        return $this->memo[$uri] = ['fetched_at' => $entry['fetched_at'], 'document' => $entry['document']];
    }

    /**
     * @param array{fetched_at: int, document: string} $entry
     */
    private function writeCache(string $uri, array $entry): void
    {
        if (null === $this->cache) {
            return;
        }
        try {
            $item = $this->cache->getItem($this->cacheKey($uri));
            $item->set($entry);
            $item->expiresAfter(2 * self::CACHE_SECONDS);
            $this->cache->save($item);
        } catch (\Throwable) {
            // The process memo still holds it.
        }
    }

    private function cacheKey(string $uri): string
    {
        return 'koh_mcp_oauth.portal_jwks.'.hash('sha256', $uri);
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
