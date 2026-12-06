<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;

/**
 * The portal's half, for tests: signing keys, their JWKS, and subject tokens
 * and link requests shaped exactly as the contract says. Signed with
 * ext-openssl and converted to the raw JWS signature form the portal sends
 * (it converts AWS KMS's DER the same way), so the verifier's DER conversion
 * is exercised for real.
 */
final class PortalKeys
{
    public const ISSUER = 'https://portal.example.org';

    public const AUDIENCE = 'https://shop.example.com';

    public const ORGANISATION = 'org-4711';

    public const TENANT = 'example-tenant';

    public const CLIENT_SPIFFE_ID = 'spiffe://platform.example/ns/portal/sa/portal-app';

    /** @var array<string, array{alg: string, private: string, jwk: array<string, string>}> */
    private static array $keys = [];

    /**
     * An EC P-256 (ES256), EC P-384 (ES384) or RSA (RS256) key, generated
     * once per process.
     *
     * @return array{alg: string, private: string, jwk: array<string, string>}
     */
    public static function key(string $kid, string $alg = 'ES256', int $rsaBits = 2048): array
    {
        $id = $kid.'/'.$alg.'/'.$rsaBits;
        if (isset(self::$keys[$id])) {
            return self::$keys[$id];
        }
        $curves = ['ES256' => ['prime256v1', 'P-256', 32], 'ES384' => ['secp384r1', 'P-384', 48]];
        $curve = $curves[$alg] ?? null;
        $resource = null !== $curve
            ? openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => $curve[0]])
            : openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $rsaBits]);
        \assert(false !== $resource);
        openssl_pkey_export($resource, $private);
        $details = openssl_pkey_get_details($resource);
        \assert(\is_array($details));
        $jwk = null !== $curve
            ? [
                'kty' => 'EC',
                'crv' => $curve[1],
                'x' => self::b64(str_pad($details['ec']['x'], $curve[2], "\0", \STR_PAD_LEFT)),
                'y' => self::b64(str_pad($details['ec']['y'], $curve[2], "\0", \STR_PAD_LEFT)),
            ]
            : ['kty' => 'RSA', 'n' => self::b64($details['rsa']['n']), 'e' => self::b64($details['rsa']['e'])];
        $jwk += ['kid' => $kid, 'use' => 'sig', 'alg' => $alg];

        return self::$keys[$id] = ['alg' => $alg, 'private' => (string) $private, 'jwk' => $jwk];
    }

    /**
     * @param list<array{alg: string, private: string, jwk: array<string, string>}> $keys
     */
    public static function jwks(array $keys): string
    {
        return (string) json_encode(['keys' => array_map(static fn (array $key): array => $key['jwk'], $keys)], \JSON_UNESCAPED_SLASHES);
    }

    public static function configuration(?string $jwks = null, string $spiffeId = self::CLIENT_SPIFFE_ID, string $organisation = self::ORGANISATION, string $tenant = ''): PortalExchangeConfiguration
    {
        return new PortalExchangeConfiguration(
            issuer: self::ISSUER,
            pinnedJwks: $jwks ?? self::jwks([self::key('portal-2026-11')]),
            audience: self::AUDIENCE,
            organisation: $organisation,
            clientSpiffeId: $spiffeId,
            tenant: $tenant,
        );
    }

    /**
     * A subject token as the gateway mints it, with $override merged over the
     * claims (null removes a claim).
     *
     * @param array<string, mixed> $override
     * @param array<string, mixed> $headerOverride
     */
    public static function subjectToken(array $override = [], ?int $now = null, string $kid = 'portal-2026-11', string $alg = 'ES256', array $headerOverride = []): string
    {
        $now ??= time();
        $claims = [
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'sub' => 'person-42',
            'org' => self::ORGANISATION,
            'scope' => 'mcp:read mcp:write',
            'act' => ['sub' => 'portal-gateway', 'grant' => 'grant-8', 'client_id' => 'assistant-client-1'],
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + 60,
        ];

        return self::sign(self::merge($claims, $override), self::key($kid, $alg), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => $kid] + $headerOverride);
    }

    /**
     * @param array<string, mixed> $override
     */
    public static function linkRequest(array $override = [], ?int $now = null, string $kid = 'portal-2026-11'): string
    {
        $now ??= time();
        $claims = [
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'sub' => 'person-42',
            'org' => self::ORGANISATION,
            'name' => 'Erika Mustermann',
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + 600,
        ];

        return self::sign(self::merge($claims, $override), self::key($kid), ['typ' => PortalJwtVerifier::TYPE_LINK_REQUEST, 'kid' => $kid]);
    }

    /**
     * A JWS with the header and the key's own algorithm, unless the header
     * names another (then signed with that one where the key allows it).
     *
     * @param array<string, mixed>                                            $claims
     * @param array{alg: string, private: string, jwk: array<string, string>} $key
     * @param array<string, mixed>                                            $header
     */
    public static function sign(array $claims, array $key, array $header): string
    {
        $header = ['alg' => $key['alg']] + $header;
        $input = self::b64((string) json_encode($header, \JSON_UNESCAPED_SLASHES)).'.'.self::b64((string) json_encode($claims, \JSON_UNESCAPED_SLASHES));
        $digest = 'ES384' === $key['alg'] ? \OPENSSL_ALGO_SHA384 : \OPENSSL_ALGO_SHA256;
        openssl_sign($input, $der, $key['private'], $digest);
        $signature = match ($key['alg']) {
            'ES256' => self::rawEcdsa((string) $der, 32),
            'ES384' => self::rawEcdsa((string) $der, 48),
            default => (string) $der,
        };

        return $input.'.'.self::b64($signature);
    }

    /**
     * An HS256 token, the classic algorithm-confusion attempt.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public static function hmac(array $claims, string $secret, array $header): string
    {
        $input = self::b64((string) json_encode(['alg' => 'HS256'] + $header)).'.'.self::b64((string) json_encode($claims));

        return $input.'.'.self::b64(hash_hmac('sha256', $input, $secret, true));
    }

    public static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    /** DER ECDSA-Sig-Value to the raw r || s of RFC 7518 §3.4. */
    private static function rawEcdsa(string $der, int $length): string
    {
        $offset = 2 + (0x81 === \ord($der[1]) ? 1 : 0);
        $parts = [];
        for ($i = 0; $i < 2; ++$i) {
            \assert("\x02" === $der[$offset]);
            $intLength = \ord($der[$offset + 1]);
            $parts[] = str_pad(ltrim(substr($der, $offset + 2, $intLength), "\0"), $length, "\0", \STR_PAD_LEFT);
            $offset += 2 + $intLength;
        }

        return $parts[0].$parts[1];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $override
     *
     * @return array<string, mixed>
     */
    private static function merge(array $claims, array $override): array
    {
        foreach ($override as $name => $value) {
            if (null === $value) {
                unset($claims[$name]);
            } else {
                $claims[$name] = $value;
            }
        }

        return $claims;
    }
}
