<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

/**
 * The client authentication at the portal's token endpoint: private_key_jwt
 * (OpenID Connect Core §9, RFC 7523 §2.2), signed with the key of the app's
 * tenant pod certificate, the certificate chain in `x5c`.
 *
 * No shared secret: the portal checks the chain against the tenant signer's
 * CA from its tenant feed and the leaf's URI SAN against the SPIFFE ID it
 * expects for this client, then the signature with the leaf's key.
 *
 * Key and chain are read from the files on every use. The kubelet rotates a
 * pod certificate in place; a copy held in memory would outlive it.
 *
 * Claims: `iss` = `sub` = client id, `aud` = the token endpoint URL, a random
 * `jti`, `iat`, and `exp` LIFETIME seconds later. The algorithm follows the
 * key: ES384 for the P-384 keys the platform's signer issues, ES256 for P-256,
 * RS256 for RSA.
 */
final class ClientAssertionSigner
{
    public const TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    public const LIFETIME = 60;

    private const MAX_FILE_BYTES = 65536;

    /** @var array<string, array{string, int, int}> curve => [alg, digest, coordinate length] */
    private const CURVES = [
        'secp384r1' => ['ES384', \OPENSSL_ALGO_SHA384, 48],
        'prime256v1' => ['ES256', \OPENSSL_ALGO_SHA256, 32],
    ];

    /**
     * @param \Closure(): string|null $jtiSource
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly ?\Closure $jtiSource = null,
    ) {
    }

    /**
     * @param array<string, string> $extraClaims further claims, for a request whose
     *                                           receiver binds more than the audience
     *                                           (a hash of the body); never one of ours
     *
     * @throws PortalSsoRefused client_key_unusable when the key or chain cannot be used
     */
    public function assertion(string $audience, int $now, array $extraClaims = []): string
    {
        $keyPem = self::read($this->configuration->clientKeyFile);
        $chainPem = self::read($this->configuration->clientCertFile);
        if (null === $keyPem || null === $chainPem) {
            throw new PortalSsoRefused('client_key_unusable');
        }
        $chain = self::chainOf($chainPem);
        $key = openssl_pkey_get_private($keyPem);
        if ([] === $chain || false === $key || !openssl_x509_check_private_key($chain[0]['pem'], $key)) {
            self::drainErrors();

            throw new PortalSsoRefused('client_key_unusable');
        }
        $details = openssl_pkey_get_details($key);
        if (!\is_array($details)) {
            throw new PortalSsoRefused('client_key_unusable');
        }
        [$algorithm, $digest, $coordinateLength] = self::algorithmOf($details);

        $header = [
            'alg' => $algorithm,
            'typ' => 'JWT',
            'x5c' => array_map(static fn (array $certificate): string => base64_encode($certificate['der']), $chain),
        ];
        $clientId = $this->configuration->clientId;
        $claims = [
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => $audience,
            'jti' => null !== $this->jtiSource ? ($this->jtiSource)() : bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + self::LIFETIME,
        ] + $extraClaims;
        $input = self::b64(self::json($header)).'.'.self::b64(self::json($claims));
        if (!openssl_sign($input, $signature, $key, $digest)) {
            self::drainErrors();

            throw new PortalSsoRefused('client_key_unusable');
        }
        $signature = (string) $signature;
        if (null !== $coordinateLength) {
            $signature = self::rawEcdsa($signature, $coordinateLength);
            if (null === $signature) {
                throw new PortalSsoRefused('client_key_unusable');
            }
        }

        return $input.'.'.self::b64($signature);
    }

    /**
     * @param array<mixed> $details
     *
     * @return array{string, int, int|null}
     */
    private static function algorithmOf(array $details): array
    {
        $type = $details['type'] ?? null;
        if (\OPENSSL_KEYTYPE_EC === $type) {
            $curve = \is_array($details['ec'] ?? null) ? ($details['ec']['curve_name'] ?? null) : null;
            if (\is_string($curve) && isset(self::CURVES[$curve])) {
                return self::CURVES[$curve];
            }
        }
        if (\OPENSSL_KEYTYPE_RSA === $type && (int) ($details['bits'] ?? 0) >= 2048) {
            return ['RS256', \OPENSSL_ALGO_SHA256, null];
        }

        throw new PortalSsoRefused('client_key_unusable');
    }

    /**
     * Every certificate of a PEM bundle, leaf first, as PEM and DER.
     *
     * @return list<array{pem: string, der: string}>
     */
    private static function chainOf(string $pem): array
    {
        if (false === preg_match_all('/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+\/=\s]+?)\s*-----END CERTIFICATE-----/', $pem, $matches)) {
            return [];
        }
        $chain = [];
        foreach ($matches[1] as $i => $body) {
            $der = base64_decode((string) preg_replace('/\s+/', '', $body), true);
            if (false === $der || '' === $der) {
                return [];
            }
            $chain[] = ['pem' => $matches[0][$i], 'der' => $der];
        }

        return \array_slice($chain, 0, 5);
    }

    private static function read(string $path): ?string
    {
        if ('' === $path || !is_file($path) || !is_readable($path)) {
            return null;
        }
        $content = @file_get_contents($path, false, null, 0, self::MAX_FILE_BYTES);

        return \is_string($content) && '' !== $content ? $content : null;
    }

    /** DER ECDSA-Sig-Value to the raw r || s of RFC 7518 §3.4. */
    private static function rawEcdsa(string $der, int $length): ?string
    {
        if (!isset($der[1]) || "\x30" !== $der[0]) {
            return null;
        }
        $offset = 0x81 === \ord($der[1]) ? 3 : 2;
        $raw = '';
        for ($i = 0; $i < 2; ++$i) {
            if (!isset($der[$offset + 1]) || "\x02" !== $der[$offset]) {
                return null;
            }
            $intLength = \ord($der[$offset + 1]);
            $integer = ltrim(substr($der, $offset + 2, $intLength), "\0");
            if (\strlen($integer) > $length) {
                return null;
            }
            $raw .= str_pad($integer, $length, "\0", \STR_PAD_LEFT);
            $offset += 2 + $intLength;
        }

        return $raw;
    }

    /**
     * @param array<string, mixed> $value
     */
    private static function json(array $value): string
    {
        return json_encode($value, \JSON_UNESCAPED_SLASHES | \JSON_THROW_ON_ERROR);
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function drainErrors(): void
    {
        while (false !== openssl_error_string()) {
            // drain the error queue, so it does not surface elsewhere
        }
    }
}
