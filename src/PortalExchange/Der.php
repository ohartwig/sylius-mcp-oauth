<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * The few DER structures the portal exchange needs, so that a JWK and a JWS
 * signature can be handed to ext-openssl without a JWT library:
 *
 * - a SubjectPublicKeyInfo for an EC (P-256, P-384) or RSA public key from
 *   its JWK members, and
 * - the ECDSA-Sig-Value (SEQUENCE of two INTEGERs) from the raw `r || s` a
 *   JWS carries (RFC 7518 §3.4), which is what openssl_verify() expects.
 *
 * Only builds; never parses untrusted DER. OpenSSL then parses what was built
 * and refuses a point off the curve.
 *
 * @internal
 */
final class Der
{
    private const OID_EC_PUBLIC_KEY = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01";

    private const OID_RSA_ENCRYPTION = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01";

    /** Curve name => [OID, coordinate length in bytes]. */
    public const CURVES = [
        'P-256' => ["\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07", 32],
        'P-384' => ["\x06\x05\x2B\x81\x04\x00\x22", 48],
    ];

    public static function ecPublicKeyPem(string $curve, string $x, string $y): ?string
    {
        $spec = self::CURVES[$curve] ?? null;
        if (null === $spec || \strlen($x) !== $spec[1] || \strlen($y) !== $spec[1]) {
            return null;
        }
        $algorithm = self::sequence(self::OID_EC_PUBLIC_KEY.$spec[0]);
        $point = "\x04".$x.$y;

        return self::pem(self::sequence($algorithm.self::bitString($point)));
    }

    public static function rsaPublicKeyPem(string $modulus, string $exponent): ?string
    {
        if ('' === ltrim($modulus, "\0") || '' === ltrim($exponent, "\0")) {
            return null;
        }
        $algorithm = self::sequence(self::OID_RSA_ENCRYPTION."\x05\x00");
        $key = self::sequence(self::integer($modulus).self::integer($exponent));

        return self::pem(self::sequence($algorithm.self::bitString($key)));
    }

    /**
     * The DER ECDSA-Sig-Value of a raw JWS signature, or null when the raw
     * signature is not exactly two coordinates long.
     */
    public static function ecdsaSignature(string $raw, int $coordinateLength): ?string
    {
        if (\strlen($raw) !== 2 * $coordinateLength) {
            return null;
        }

        return self::sequence(
            self::integer(substr($raw, 0, $coordinateLength))
            .self::integer(substr($raw, $coordinateLength)),
        );
    }

    /** A non-negative INTEGER from big-endian bytes. */
    private static function integer(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");
        if ('' === $bytes) {
            $bytes = "\0";
        }
        if (\ord($bytes[0]) > 0x7F) {
            $bytes = "\0".$bytes;
        }

        return "\x02".self::length(\strlen($bytes)).$bytes;
    }

    private static function sequence(string $content): string
    {
        return "\x30".self::length(\strlen($content)).$content;
    }

    private static function bitString(string $content): string
    {
        return "\x03".self::length(\strlen($content) + 1)."\x00".$content;
    }

    private static function length(int $length): string
    {
        if ($length < 0x80) {
            return pack('C', $length);
        }
        $bytes = ltrim(pack('N', $length), "\0");

        return pack('C', 0x80 | \strlen($bytes)).$bytes;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PUBLIC KEY-----\n";
    }
}
