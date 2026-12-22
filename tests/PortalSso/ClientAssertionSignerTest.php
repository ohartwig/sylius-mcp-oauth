<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\Der;
use Koh\SyliusMcpOAuth\PortalSso\ClientAssertionSigner;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * private_key_jwt with the pod certificate: what the portal checks has to be
 * in the assertion, signed by the key that belongs to the leaf in x5c.
 */
#[CoversClass(ClientAssertionSigner::class)]
final class ClientAssertionSignerTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/koh-portal-sso-'.bin2hex(random_bytes(6));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory.'/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    /** @return iterable<string, array{array<string, mixed>, string, int|null}> */
    public static function keys(): iterable
    {
        yield 'P-384 (the platform signer)' => [['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1'], 'ES384', 48];
        yield 'P-256' => [['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'], 'ES256', 32];
        yield 'RSA' => [['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048], 'RS256', null];
    }

    /**
     * @param array<string, mixed> $keyOptions
     */
    #[DataProvider('keys')]
    public function testTheAssertionIsSignedByTheLeafKey(array $keyOptions, string $algorithm, ?int $coordinateLength): void
    {
        [$keyFile, $certFile, $leafPem, $caPem] = $this->pki($keyOptions);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]), static fn (): string => 'jti-fixed-0000000');

        $jwt = $signer->assertion(Sso::TOKEN_URL, 1_800_000_000);
        [$h, $p, $s] = explode('.', $jwt);
        $header = json_decode(self::unb64($h), true);
        $claims = json_decode(self::unb64($p), true);

        self::assertSame($algorithm, $header['alg']);
        self::assertSame('JWT', $header['typ']);
        self::assertCount(2, $header['x5c'], 'leaf and issuer, as mounted');
        self::assertSame(self::der($leafPem), base64_decode($header['x5c'][0], true));
        self::assertSame(self::der($caPem), base64_decode($header['x5c'][1], true));
        self::assertSame([
            'iss' => Sso::CLIENT_ID,
            'sub' => Sso::CLIENT_ID,
            'aud' => Sso::TOKEN_URL,
            'jti' => 'jti-fixed-0000000',
            'iat' => 1_800_000_000,
            'exp' => 1_800_000_060,
        ], $claims);

        $signature = self::unb64($s);
        if (null !== $coordinateLength) {
            self::assertSame(2 * $coordinateLength, \strlen($signature), 'raw r || s, not DER');
            $signature = (string) Der::ecdsaSignature($signature, $coordinateLength);
        }
        $digest = 'ES384' === $algorithm ? \OPENSSL_ALGO_SHA384 : \OPENSSL_ALGO_SHA256;
        $publicKey = openssl_pkey_get_public($leafPem);
        self::assertNotFalse($publicKey);
        self::assertSame(1, openssl_verify($h.'.'.$p, $signature, $publicKey, $digest));
    }

    public function testExtraClaimsTravelButReplaceNoneOfOurs(): void
    {
        [$keyFile, $certFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]));

        $claims = json_decode(self::unb64(explode('.', $signer->assertion(Sso::TOKEN_URL, time(), ['body_sha256' => 'ab', 'aud' => 'https://evil.example', 'sub' => 'somebody']))[1]), true);

        self::assertIsArray($claims);
        self::assertSame('ab', $claims['body_sha256']);
        self::assertSame(Sso::TOKEN_URL, $claims['aud']);
        self::assertSame(Sso::CLIENT_ID, $claims['sub']);
    }

    public function testARandomJtiByDefault(): void
    {
        [$keyFile, $certFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]));

        $first = json_decode(self::unb64(explode('.', $signer->assertion(Sso::TOKEN_URL, time()))[1]), true);
        $second = json_decode(self::unb64(explode('.', $signer->assertion(Sso::TOKEN_URL, time()))[1]), true);

        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $first['jti']);
        self::assertNotSame($first['jti'], $second['jti']);
    }

    public function testAtMostFiveCertificatesTravel(): void
    {
        [$keyFile, $certFile, , $caPem] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        file_put_contents($certFile, str_repeat($caPem, 5), \FILE_APPEND);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]));

        $header = json_decode(self::unb64(explode('.', $signer->assertion(Sso::TOKEN_URL, time()))[0]), true);
        self::assertCount(5, $header['x5c']);
    }

    public function testAKeyWithoutItsChainRefusesAndTheOtherWayRound(): void
    {
        [$keyFile, $certFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        while (false !== openssl_error_string()) {
            // what generating the test PKI left behind
        }
        foreach ([[$keyFile, $this->directory.'/none.crt'], [$this->directory.'/none.key', $certFile], ['', $certFile]] as [$key, $cert]) {
            try {
                (new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $key, 'clientCertFile' => $cert])))->assertion(Sso::TOKEN_URL, time());
                self::fail('signed');
            } catch (PortalSsoRefused $refused) {
                self::assertSame('client_key_unusable', $refused->reason);
            }
        }
        self::assertFalse(openssl_error_string(), 'the OpenSSL error queue is left empty');
    }

    public function testMissingFilesRefuse(): void
    {
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $this->directory.'/none.key', 'clientCertFile' => $this->directory.'/none.crt']));

        $this->expectExceptionObject(new PortalSsoRefused('client_key_unusable'));
        $signer->assertion(Sso::TOKEN_URL, time());
    }

    public function testAKeyThatIsNotTheLeafsRefuses(): void
    {
        [, $certFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        $other = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        \assert(false !== $other);
        openssl_pkey_export($other, $otherPem);
        file_put_contents($this->directory.'/other.key', $otherPem);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $this->directory.'/other.key', 'clientCertFile' => $certFile]));

        $this->expectExceptionObject(new PortalSsoRefused('client_key_unusable'));
        $signer->assertion(Sso::TOKEN_URL, time());
    }

    public function testAFileWithoutCertificatesRefuses(): void
    {
        [$keyFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        file_put_contents($this->directory.'/empty.crt', "not a certificate\n");
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $this->directory.'/empty.crt']));

        $this->expectExceptionObject(new PortalSsoRefused('client_key_unusable'));
        $signer->assertion(Sso::TOKEN_URL, time());
    }

    public function testAnUnsupportedCurveRefuses(): void
    {
        [$keyFile, $certFile] = $this->pki(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp521r1']);
        $signer = new ClientAssertionSigner(Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]));

        $this->expectExceptionObject(new PortalSsoRefused('client_key_unusable'));
        $signer->assertion(Sso::TOKEN_URL, time());
    }

    /**
     * A CA and a leaf it signed; the chain file holds leaf then CA.
     *
     * @param array<string, mixed> $keyOptions
     *
     * @return array{string, string, string, string}
     */
    private function pki(array $keyOptions): array
    {
        $caKey = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        \assert(false !== $caKey);
        $caCsr = openssl_csr_new(['commonName' => 'tenant signer'], $caKey, ['digest_alg' => 'sha384']);
        \assert(false !== $caCsr && true !== $caCsr);
        $ca = openssl_csr_sign($caCsr, null, $caKey, 1, ['digest_alg' => 'sha384']);
        \assert(false !== $ca);
        openssl_x509_export($ca, $caPem);

        $leafKey = openssl_pkey_new($keyOptions);
        \assert(false !== $leafKey);
        $leafCsr = openssl_csr_new(['commonName' => 'kunde-example/example-app'], $leafKey, ['digest_alg' => 'sha384']);
        \assert(false !== $leafCsr && true !== $leafCsr);
        $leaf = openssl_csr_sign($leafCsr, $ca, $caKey, 1, ['digest_alg' => 'sha384']);
        \assert(false !== $leaf);
        openssl_x509_export($leaf, $leafPem);
        openssl_pkey_export($leafKey, $leafKeyPem);

        file_put_contents($this->directory.'/app.key', $leafKeyPem);
        file_put_contents($this->directory.'/app.crt', $leafPem.$caPem);

        return [$this->directory.'/app.key', $this->directory.'/app.crt', (string) $leafPem, (string) $caPem];
    }

    private static function der(string $pem): string
    {
        return (string) base64_decode((string) preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), true);
    }

    private static function unb64(string $segment): string
    {
        return (string) base64_decode(strtr($segment, '-_', '+/'), true);
    }
}
