<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalSso\ClientAssertionSigner;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\PortalSso\PortalTokenClient;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

#[CoversClass(PortalTokenClient::class)]
final class PortalTokenClientTest extends TestCase
{
    private static string $keyFile;

    private static string $certFile;

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        \assert(false !== $key);
        $csr = openssl_csr_new(['commonName' => 'app'], $key, ['digest_alg' => 'sha384']);
        \assert(false !== $csr && true !== $csr);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha384']);
        \assert(false !== $certificate);
        openssl_x509_export($certificate, $certPem);
        openssl_pkey_export($key, $keyPem);
        self::$keyFile = (string) tempnam(sys_get_temp_dir(), 'koh-sso-key');
        self::$certFile = (string) tempnam(sys_get_temp_dir(), 'koh-sso-crt');
        file_put_contents(self::$keyFile, $keyPem);
        file_put_contents(self::$certFile, $certPem);
    }

    public static function tearDownAfterClass(): void
    {
        @unlink(self::$keyFile);
        @unlink(self::$certFile);
    }

    private function client(MockHttpClient|null $http): PortalTokenClient
    {
        $configuration = Sso::configuration(['clientKeyFile' => self::$keyFile, 'clientCertFile' => self::$certFile]);

        return new PortalTokenClient($configuration, new ClientAssertionSigner($configuration), $http);
    }

    public function testTheCodeIsRedeemedWithPkceAndAClientAssertion(): void
    {
        $seen = [];
        $http = new MockHttpClient(static function (string $method, string $url, array $options) use (&$seen): MockResponse {
            $seen = ['method' => $method, 'url' => $url, 'options' => $options];

            return new MockResponse('{"id_token":"the.id.token","token_type":"Bearer"}', ['http_code' => 200]);
        });

        self::assertSame('the.id.token', $this->client($http)->redeem('code-1', 'verifier-1', 'https://shop.example.com/admin/sso/callback', time()));

        self::assertSame('POST', $seen['method']);
        self::assertSame(Sso::TOKEN_URL, $seen['url']);
        self::assertSame(0, $seen['options']['max_redirects']);
        parse_str((string) $seen['options']['body'], $body);
        self::assertSame('authorization_code', $body['grant_type']);
        self::assertSame('code-1', $body['code']);
        self::assertSame('verifier-1', $body['code_verifier']);
        self::assertSame('https://shop.example.com/admin/sso/callback', $body['redirect_uri']);
        self::assertSame(Sso::CLIENT_ID, $body['client_id']);
        self::assertSame(ClientAssertionSigner::TYPE, $body['client_assertion_type']);
        self::assertSame(3, substr_count((string) $body['client_assertion'], '.') + 1);
    }

    /** @return iterable<string, array{MockResponse, string}> */
    public static function badAnswers(): iterable
    {
        yield 'error status' => [new MockResponse('{"error":"invalid_grant"}', ['http_code' => 400]), 'token_endpoint_error'];
        yield 'redirect' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://elsewhere.example/']]), 'token_endpoint_error'];
        yield 'not json' => [new MockResponse('<html>', ['http_code' => 200]), 'token_response_invalid'];
        yield 'no id_token' => [new MockResponse('{"access_token":"x"}', ['http_code' => 200]), 'token_response_invalid'];
        yield 'id_token not a string' => [new MockResponse('{"id_token":42}', ['http_code' => 200]), 'token_response_invalid'];
        yield 'too large' => [new MockResponse(str_repeat('a', 70000), ['http_code' => 200]), 'token_response_invalid'];
    }

    #[DataProvider('badAnswers')]
    public function testABadAnswerRefuses(MockResponse $response, string $reason): void
    {
        $this->expectExceptionObject(new PortalSsoRefused($reason));
        $this->client(new MockHttpClient($response))->redeem('code', 'verifier', 'https://shop.example.com/admin/sso/callback', time());
    }

    public function testATransportFailureRefuses(): void
    {
        $http = new MockHttpClient(static fn (): MockResponse => throw new TransportException('down'));

        $this->expectExceptionObject(new PortalSsoRefused('token_endpoint_unreachable'));
        $this->client($http)->redeem('code', 'verifier', 'https://shop.example.com/admin/sso/callback', time());
    }

    public function testWithoutAnHttpClientNothingIsRedeemed(): void
    {
        $this->expectExceptionObject(new PortalSsoRefused('token_endpoint_unreachable'));
        $this->client(null)->redeem('code', 'verifier', 'https://shop.example.com/admin/sso/callback', time());
    }
}
