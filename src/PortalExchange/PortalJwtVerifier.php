<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * Verifies a JWT signed by the trusted portal: the subject token of a token
 * exchange, or the link request an administrator pastes into the admin.
 *
 * In this order: size and shape, header (`alg` ES256, ES384 or RS256; `typ`
 * exactly the expected one; a `kid`; no `crit`, `jku`, `x5u` or `jwk`), the
 * key the `kid` names, that key's one algorithm, the signature, then `exp`,
 * `nbf` and `iat` with CLOCK_SKEW_SECONDS of tolerance, `iss`, `aud`, the
 * token's total lifetime (`exp - iat`) against the caller's maximum, and the
 * presence and shape of `sub`, `org` and `jti` (and of `tenant`, when
 * present).
 *
 * The signature is checked with ext-openssl directly: ES256 and ES384
 * signatures are the raw `r || s` of RFC 7518 §3.4 and are converted to DER
 * first, RS256 is PKCS #1 v1.5 with SHA-256. No JWT library is involved.
 *
 * Whether the `jti` was seen before and whether `org`/`tenant` are this
 * shop's are the caller's checks: they need the database and come after the
 * signature, so an unsigned token never touches the replay table.
 *
 * The two token kinds are told apart by `typ` (RFC 8725 §3.11), so a link
 * request cannot be presented as a subject token or the other way round.
 *
 * The portal's sign-in tokens for the admin (src/PortalSso) go through
 * {@see self::verifyPortalToken()}: an OpenID Connect id_token (`typ` "JWT",
 * the value OpenID providers set) and a back-channel logout token (`typ`
 * logout+jwt). Their audience is the SSO client id, never this shop's MCP
 * audience, and each caller names exactly one `typ`: a subject token still
 * has to carry mcp-subject+jwt, so "JWT" opens nothing on the MCP side.
 */
final class PortalJwtVerifier
{
    public const TYPE_SUBJECT_TOKEN = 'mcp-subject+jwt';

    public const TYPE_LINK_REQUEST = 'mcp-link-request+jwt';

    /** OpenID Connect id_token of the portal's admin sign-in (src/PortalSso). */
    public const TYPE_ID_TOKEN = 'JWT';

    /** OpenID Connect Back-Channel Logout 1.0 §2.4. */
    public const TYPE_LOGOUT_TOKEN = 'logout+jwt';

    public const CLOCK_SKEW_SECONDS = 30;

    public const JTI_PATTERN = '/^[A-Za-z0-9._:-]{16,128}$/D';

    public const IDENTIFIER_PATTERN = '/^[A-Za-z0-9._:@\/+=-]{1,255}$/D';

    private const MAX_TOKEN_BYTES = 8192;

    /** Algorithm => [openssl digest, raw ECDSA coordinate length or null for RSA]. */
    private const ALGORITHMS = [
        'ES256' => [\OPENSSL_ALGO_SHA256, 32],
        'ES384' => [\OPENSSL_ALGO_SHA384, 48],
        'RS256' => [\OPENSSL_ALGO_SHA256, null],
    ];

    public function __construct(
        private readonly PortalExchangeConfiguration $configuration,
        private readonly PortalKeySet $keySet,
    ) {
    }

    /**
     * @return array<string, mixed> the verified claims
     *
     * @throws PortalTokenRefused
     */
    public function verify(string $jwt, string $expectedType, int $maxLifetime, int $now): array
    {
        return $this->verifyPortalToken($jwt, $expectedType, $this->configuration->audience, $maxLifetime, $now);
    }

    /**
     * The same checks for a token addressed to another audience of this
     * installation (the SSO client id). `aud` must be exactly $audience, as a
     * string or the only entry of a list. Without $requireJti a `jti` may be
     * absent (an id_token need not carry one), without $requireOrganisation
     * an `org` may be (a logout token names the person, not the
     * organisation); present, each still has to have its shape.
     *
     * @return array<string, mixed> the verified claims
     *
     * @throws PortalTokenRefused
     */
    public function verifyPortalToken(
        string $jwt,
        string $expectedType,
        string $audience,
        int $maxLifetime,
        int $now,
        bool $requireJti = true,
        bool $requireOrganisation = true,
    ): array {
        if ('' === $jwt || \strlen($jwt) > self::MAX_TOKEN_BYTES || 2 !== substr_count($jwt, '.')) {
            throw PortalTokenRefused::grant('malformed');
        }
        [$headerSegment, $payloadSegment, $signatureSegment] = explode('.', $jwt);
        $header = self::decodeJson($headerSegment);
        if (null === $header) {
            throw PortalTokenRefused::grant('malformed');
        }

        $algorithm = $header['alg'] ?? null;
        if (!\is_string($algorithm) || !\in_array($algorithm, PortalKeySet::SUPPORTED_ALGORITHMS, true)) {
            throw PortalTokenRefused::grant('algorithm_not_allowed');
        }
        if (($header['typ'] ?? null) !== $expectedType) {
            throw PortalTokenRefused::grant('wrong_token_type');
        }
        foreach (['crit', 'jku', 'x5u', 'jwk'] as $unsupported) {
            // Extensions we do not implement, and headers that would name
            // their own keys: refused rather than ignored.
            if (\array_key_exists($unsupported, $header)) {
                throw PortalTokenRefused::grant('unsupported_header');
            }
        }
        $kid = $header['kid'] ?? null;
        if (!\is_string($kid) || '' === $kid) {
            throw PortalTokenRefused::grant('unknown_key');
        }
        $key = $this->keySet->find($kid);
        if (null === $key) {
            throw PortalTokenRefused::grant('unknown_key');
        }
        if ($key->algorithm !== $algorithm) {
            throw PortalTokenRefused::grant('algorithm_not_allowed');
        }

        $signature = self::base64url($signatureSegment);
        if (null === $signature || !self::signatureMatches($headerSegment.'.'.$payloadSegment, $signature, $key)) {
            throw PortalTokenRefused::grant('bad_signature');
        }

        $claims = self::decodeJson($payloadSegment);
        if (null === $claims) {
            throw PortalTokenRefused::grant('malformed');
        }

        $exp = $claims['exp'] ?? null;
        $iat = $claims['iat'] ?? null;
        $nbf = $claims['nbf'] ?? null;
        if (\is_int($exp) && $now - self::CLOCK_SKEW_SECONDS >= $exp) {
            throw PortalTokenRefused::grant('expired');
        }
        if ((\is_int($nbf) && $nbf > $now + self::CLOCK_SKEW_SECONDS) || (\is_int($iat) && $iat > $now + self::CLOCK_SKEW_SECONDS)) {
            throw PortalTokenRefused::grant('not_yet_valid');
        }
        if (null !== $nbf && !\is_int($nbf)) {
            throw PortalTokenRefused::grant('malformed');
        }

        if (($claims['iss'] ?? null) !== $this->configuration->issuer) {
            throw PortalTokenRefused::grant('wrong_issuer');
        }
        if (!self::audienceMatches($claims['aud'] ?? null, $audience)) {
            throw PortalTokenRefused::grant('wrong_audience');
        }

        if (!\is_int($exp) || !\is_int($iat)) {
            throw PortalTokenRefused::grant('malformed');
        }
        if ($exp - $iat > $maxLifetime || $exp <= $iat) {
            throw PortalTokenRefused::grant('lifetime_too_long');
        }
        if ($now - $iat > $maxLifetime + self::CLOCK_SKEW_SECONDS) {
            throw PortalTokenRefused::grant('not_yet_valid');
        }

        if (!self::hasShape($claims, 'sub', self::IDENTIFIER_PATTERN)) {
            throw PortalTokenRefused::grant('malformed');
        }
        if (($requireOrganisation || \array_key_exists('org', $claims)) && !self::hasShape($claims, 'org', self::IDENTIFIER_PATTERN)) {
            throw PortalTokenRefused::grant('malformed');
        }
        if (($requireJti || \array_key_exists('jti', $claims)) && !self::hasShape($claims, 'jti', self::JTI_PATTERN)) {
            throw PortalTokenRefused::grant('malformed');
        }
        // `tenant` is optional; present, it has the shape of any other identifier.
        if (\array_key_exists('tenant', $claims) && !self::hasShape($claims, 'tenant', self::IDENTIFIER_PATTERN)) {
            throw PortalTokenRefused::grant('malformed');
        }

        return $claims;
    }

    private static function signatureMatches(string $input, string $signature, PortalKey $key): bool
    {
        [$digest, $coordinateLength] = self::ALGORITHMS[$key->algorithm];
        if (null !== $coordinateLength) {
            // RFC 7518 §3.4: exactly 2 × the coordinate length, raw.
            $signature = Der::ecdsaSignature($signature, $coordinateLength);
            if (null === $signature) {
                return false;
            }
        }
        $publicKey = openssl_pkey_get_public($key->pem);
        if (false === $publicKey) {
            return false;
        }
        $result = openssl_verify($input, $signature, $publicKey, $digest);
        if (1 !== $result) {
            while (false !== openssl_error_string()) {
                // drain the error queue, so it does not surface elsewhere
            }
        }

        return 1 === $result;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private static function hasShape(array $claims, string $claim, string $pattern): bool
    {
        return \is_string($claims[$claim] ?? null) && 1 === preg_match($pattern, $claims[$claim]);
    }

    private static function audienceMatches(mixed $audience, string $expected): bool
    {
        if ('' === $expected) {
            // Nothing configured matches nothing, not an empty `aud`.
            return false;
        }
        if (\is_string($audience)) {
            return rtrim($audience, '/') === $expected;
        }

        // RFC 7519 §4.1.3 allows a list; one entry, ours, is what the portal
        // sends. A list naming other audiences as well is refused: a token
        // that several installations would accept is a token one of them can
        // replay at the others.
        return \is_array($audience) && 1 === \count($audience) && \is_string($audience[0] ?? null)
            && rtrim($audience[0], '/') === $expected;
    }

    private static function base64url(string $segment): ?string
    {
        if ('' === $segment || 1 !== preg_match('/^[A-Za-z0-9_-]+$/D', $segment)) {
            return null;
        }
        $decoded = base64_decode(strtr($segment, '-_', '+/'), true);

        return false === $decoded ? null : $decoded;
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function decodeJson(string $segment): ?array
    {
        $raw = self::base64url($segment);
        if (null === $raw) {
            return null;
        }
        try {
            $decoded = json_decode($raw, true, 8, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (!\is_array($decoded) || array_is_list($decoded) && [] !== $decoded) {
            return null;
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
