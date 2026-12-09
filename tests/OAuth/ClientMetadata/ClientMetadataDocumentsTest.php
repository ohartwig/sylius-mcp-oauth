<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\OAuth\ClientMetadata;

use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\ClientMetadataDocuments;
use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\MetadataFetchProxy;
use Koh\SyliusMcpOAuth\OAuth\OAuthException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * Client ID Metadata Documents (MCP authorization 2026-07-28): URL rules, the
 * SSRF guard, document validation and caching.
 */
#[CoversClass(ClientMetadataDocuments::class)]
#[CoversClass(MetadataFetchProxy::class)]
final class ClientMetadataDocumentsTest extends TestCase
{
    private const URL = 'https://client.example/oauth/metadata.json';

    /** @var list<array{string, array<mixed>}> */
    private array $requests = [];

    public function testAValidDocumentDescribesTheClient(): void
    {
        $client = $this->documents([$this->document()])->find(self::URL);

        self::assertInstanceOf(McpOAuthClient::class, $client);
        self::assertSame(self::URL, $client->getClientId());
        self::assertSame('Example Client', $client->getClientName());
        self::assertTrue($client->hasRedirectUri('https://client.example/cb'));
        self::assertFalse($client->hasRedirectUri('https://attacker.example/cb'));
    }

    public function testTheFetchIsPinnedToTheCheckedAddressWithoutRedirectsAndBounded(): void
    {
        $this->documents([$this->document()])->find(self::URL);

        self::assertCount(1, $this->requests);
        [$url, $options] = $this->requests[0];
        self::assertSame(self::URL, $url);
        self::assertSame(0, $options['max_redirects']);
        self::assertSame(['client.example' => '93.184.216.34'], $options['resolve']);
        self::assertSame('*', $options['no_proxy']);
        self::assertLessThanOrEqual(5, $options['max_duration']);
    }

    public function testThroughTheMetadataProxyTheFetchIsAConnectForEveryHost(): void
    {
        self::assertInstanceOf(McpOAuthClient::class, $this->documents([$this->document()], proxy: 'http://egress-proxy:3130')->find(self::URL));

        self::assertCount(1, $this->requests);
        [, $options] = $this->requests[0];
        self::assertSame('http://egress-proxy:3130', $options['proxy']);
        self::assertSame('', $options['no_proxy']);
        self::assertSame(0, $options['max_redirects']);
        self::assertEmpty($options['resolve'] ?? []);
    }

    public function testThroughTheMetadataProxyTheOwnAddressCheckStillApplies(): void
    {
        self::assertNull($this->documents([$this->document()], resolver: static fn (): array => ['10.43.0.10'], proxy: 'http://egress-proxy:3130')->find(self::URL));
        self::assertCount(0, $this->requests);
    }

    public function testABrokenProxySettingFailsClosed(): void
    {
        self::assertNull($this->documents([$this->document()], proxy: 'egress-proxy:3130')->find(self::URL));
        self::assertCount(0, $this->requests);
    }

    /** @return iterable<string, array{?string, ?string}> */
    public static function proxySettings(): iterable
    {
        yield 'unset' => [null, null];
        yield 'empty' => ['  ', null];
        yield 'http' => ['http://egress-proxy:3130', 'http://egress-proxy:3130'];
        yield 'https, trimmed' => [' https://proxy.example:3130 ', 'https://proxy.example:3130'];
    }

    #[DataProvider('proxySettings')]
    public function testTheProxySettingIsAProxyUrlOrNothing(?string $value, ?string $expected): void
    {
        self::assertSame($expected, MetadataFetchProxy::from($value));
    }

    /** @return iterable<string, array{string}> */
    public static function brokenProxySettings(): iterable
    {
        yield 'no scheme' => ['egress-proxy:3130'];
        yield 'socks' => ['socks5://egress-proxy:1080'];
        yield 'no host' => ['http://'];
    }

    #[DataProvider('brokenProxySettings')]
    public function testABrokenProxySettingIsRefused(string $value): void
    {
        $this->expectException(\InvalidArgumentException::class);
        MetadataFetchProxy::from($value);
    }

    public function testTheProxySettingIsReadFromTheEnvironmentOnly(): void
    {
        $previous = getenv(MetadataFetchProxy::SETTING);
        $previousHttps = getenv('HTTPS_PROXY');
        unset($_SERVER[MetadataFetchProxy::SETTING], $_ENV[MetadataFetchProxy::SETTING]);
        try {
            putenv('HTTPS_PROXY=http://egress-proxy:3128');
            putenv(MetadataFetchProxy::SETTING);
            self::assertNull(MetadataFetchProxy::fromEnvironment());

            putenv(MetadataFetchProxy::SETTING.'=http://egress-proxy:3130');
            self::assertSame('http://egress-proxy:3130', MetadataFetchProxy::fromEnvironment());
        } finally {
            putenv(false === $previous ? MetadataFetchProxy::SETTING : MetadataFetchProxy::SETTING.'='.$previous);
            putenv(false === $previousHttps ? 'HTTPS_PROXY' : 'HTTPS_PROXY='.$previousHttps);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function unusableUrls(): iterable
    {
        yield 'http' => ['http://client.example/oauth/metadata.json'];
        yield 'no path' => ['https://client.example'];
        yield 'root path' => ['https://client.example/'];
        yield 'dot segment' => ['https://client.example/a/../metadata.json'];
        yield 'single dot' => ['https://client.example/./metadata.json'];
        yield 'fragment' => ['https://client.example/metadata.json#x'];
        yield 'user info' => ['https://user:pw@client.example/metadata.json'];
        yield 'ip literal' => ['https://93.184.216.34/metadata.json'];
        yield 'ipv6 literal' => ['https://[2606:4700::1111]/metadata.json'];
        yield 'single label' => ['https://localhost/metadata.json'];
        yield 'too long' => ['https://client.example/'.str_repeat('a', 200)];
        yield 'whitespace' => ["https://client.example/meta data.json"];
    }

    #[DataProvider('unusableUrls')]
    public function testUnusableUrlsAreRefusedWithoutAFetch(string $url): void
    {
        self::assertNull($this->documents([$this->document(['client_id' => $url])])->find($url));
        self::assertSame([], $this->requests);
    }

    /** @return iterable<string, array{list<string>}> */
    public static function privateAnswers(): iterable
    {
        yield 'loopback' => [['127.0.0.1']];
        yield 'metadata service' => [['169.254.169.254']];
        yield 'private' => [['10.0.0.5']];
        yield 'one of several' => [['93.184.216.34', '192.168.0.1']];
        yield 'ula' => [['fd00::1']];
        yield 'nothing' => [[]];
    }

    /** @param list<string> $addresses */
    #[DataProvider('privateAnswers')]
    public function testAHostResolvingToANonPublicAddressIsNeverFetched(array $addresses): void
    {
        $documents = $this->documents([$this->document()], resolver: static fn (): array => $addresses);

        self::assertNull($documents->find(self::URL));
        self::assertSame([], $this->requests);
    }

    public function testTheTrustPolicyLimitsHosts(): void
    {
        self::assertNull($this->documents([$this->document()], allowedHosts: ['claude.ai'])->find(self::URL));
        self::assertNotNull($this->documents([$this->document()], allowedHosts: ['client.example'])->find(self::URL));
    }

    public function testDisabledMeansNoUrlClients(): void
    {
        $documents = $this->documents([$this->document()], enabled: false);

        self::assertFalse($documents->isEnabled());
        self::assertNull($documents->find(self::URL));
        self::assertSame([], $this->requests);
    }

    public function testWithoutAnHttpClientItIsOff(): void
    {
        self::assertFalse((new ClientMetadataDocuments(null))->isEnabled());
        self::assertNull((new ClientMetadataDocuments(null))->find(self::URL));
    }

    /** @return iterable<string, array{array<string, mixed>|string}> */
    public static function invalidDocuments(): iterable
    {
        yield 'client_id mismatch' => [['client_id' => 'https://client.example/other.json']];
        yield 'client_id trailing slash' => [['client_id' => self::URL.'/']];
        yield 'no name' => [['client_name' => null]];
        yield 'blank name' => [['client_name' => '  ']];
        yield 'no redirect uris' => [['redirect_uris' => []]];
        yield 'redirect uris object' => [['redirect_uris' => ['a' => 'https://client.example/cb']]];
        yield 'redirect uri not a string' => [['redirect_uris' => [42]]];
        yield 'javascript redirect' => [['redirect_uris' => ['javascript://x']]];
        yield 'http redirect off loopback' => [['redirect_uris' => ['http://client.example/cb']]];
        yield 'too many redirects' => [['redirect_uris' => array_fill(0, 21, 'https://client.example/cb')]];
        yield 'secret' => [['client_secret' => 'x']];
        yield 'secret expiry' => [['client_secret_expires_at' => 0]];
        yield 'confidential' => [['token_endpoint_auth_method' => 'client_secret_basic']];
        yield 'private_key_jwt' => [['token_endpoint_auth_method' => 'private_key_jwt']];
        yield 'no code grant' => [['grant_types' => ['client_credentials']]];
        yield 'grant types not a list' => [['grant_types' => 'authorization_code']];
        yield 'no code response' => [['response_types' => ['token']]];
        yield 'not json' => ['{nope'];
        yield 'json list' => ['[1,2]'];
        yield 'json scalar' => ['"x"'];
    }

    /** @param array<string, mixed>|string $override */
    #[DataProvider('invalidDocuments')]
    public function testInvalidDocumentsAreRefused(array|string $override): void
    {
        $body = \is_string($override) ? new MockResponse($override) : $this->document($override);

        self::assertNull($this->documents([$body])->find(self::URL));
    }

    public function testNonOkStatusIsRefused(): void
    {
        self::assertNull($this->documents([new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location: http://169.254.169.254/']])])->find(self::URL));
        self::assertNull($this->documents([new MockResponse('{}', ['http_code' => 404])])->find(self::URL));
    }

    public function testAnOversizedDocumentIsRefused(): void
    {
        $big = json_encode(['client_id' => self::URL, 'client_name' => str_repeat('x', ClientMetadataDocuments::MAX_DOCUMENT_BYTES), 'redirect_uris' => ['https://client.example/cb']]);

        self::assertNull($this->documents([new MockResponse((string) $big)])->find(self::URL));
    }

    public function testATransportErrorIsRefused(): void
    {
        self::assertNull($this->documents([new MockResponse('', ['error' => 'timeout'])])->find(self::URL));
    }

    public function testFailuresAreLogged(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->messages[] = $level.' '.($context['reason'] ?? '');
            }
        };

        $this->documents([$this->document(['client_id' => 'https://x.example/y'])], logger: $logger)->find(self::URL);
        $this->documents([], logger: $logger)->find('http://client.example/x');

        self::assertCount(2, $logger->messages);
        self::assertStringContainsString('does not match', $logger->messages[0]);
        self::assertStringContainsString('https', $logger->messages[1]);
    }

    public function testADocumentIsCachedForItsMaxAge(): void
    {
        $cache = new ArrayAdapter();
        $first = $this->documents([$this->document([], 'max-age=600')], cache: $cache);
        self::assertNotNull($first->find(self::URL));

        $this->requests = [];
        $second = $this->documents([], cache: $cache)->find(self::URL);

        self::assertNotNull($second);
        self::assertSame('Example Client', $second->getClientName());
        self::assertSame([], $this->requests);
    }

    public function testNoStoreIsNotCached(): void
    {
        $cache = new ArrayAdapter();
        $this->documents([$this->document([], 'no-store')], cache: $cache)->find(self::URL);

        $this->requests = [];
        $this->documents([$this->document()], cache: $cache)->find(self::URL);

        self::assertCount(1, $this->requests);
    }

    public function testAFailureIsRememberedBriefly(): void
    {
        $cache = new ArrayAdapter();
        self::assertNull($this->documents([new MockResponse('{}', ['http_code' => 500])], cache: $cache)->find(self::URL));

        $this->requests = [];
        self::assertNull($this->documents([$this->document()], cache: $cache)->find(self::URL));
        self::assertSame([], $this->requests);
    }

    /** @return iterable<string, array{string, int}> */
    public static function cacheControls(): iterable
    {
        yield 'absent' => ['', 300];
        yield 'max-age' => ['public, max-age=120', 120];
        yield 'quoted' => ['max-age="60"', 60];
        yield 'capped' => ['max-age=9999999', 86400];
        yield 'zero' => ['max-age=0', 0];
        yield 'no-store' => ['no-store', 0];
        yield 'no-cache' => ['max-age=600, no-cache', 0];
        yield 'other directives' => ['public', 300];
    }

    #[DataProvider('cacheControls')]
    public function testTheCacheLifetimeFollowsCacheControl(string $header, int $ttl): void
    {
        self::assertSame($ttl, ClientMetadataDocuments::ttl($header));
    }

    public function testUrlClientIdsAreRecognised(): void
    {
        self::assertTrue(ClientMetadataDocuments::isUrlClientId(self::URL));
        self::assertTrue(ClientMetadataDocuments::isUrlClientId('HTTP://x.example/y'));
        self::assertFalse(ClientMetadataDocuments::isUrlClientId('mcpc_abc'));
    }

    public function testValidateRejectsWithAnOAuthError(): void
    {
        $this->expectException(OAuthException::class);

        (new ClientMetadataDocuments())->validate(self::URL, '{}');
    }

    /**
     * @param array<string, mixed> $override
     */
    private function document(array $override = [], string $cacheControl = ''): MockResponse
    {
        $document = array_filter(array_merge([
            'client_id' => self::URL,
            'client_name' => 'Example Client',
            'redirect_uris' => ['https://client.example/cb', 'http://127.0.0.1/cb'],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'none',
        ], $override), static fn (mixed $v): bool => null !== $v);

        return new MockResponse((string) json_encode($document), '' === $cacheControl ? [] : ['response_headers' => ['Cache-Control: '.$cacheControl]]);
    }

    /**
     * @param list<MockResponse>    $responses
     * @param list<string>          $allowedHosts
     * @param (\Closure(string): list<string>)|null $resolver
     */
    private function documents(
        array $responses,
        bool $enabled = true,
        array $allowedHosts = [],
        ?\Closure $resolver = null,
        ?ArrayAdapter $cache = null,
        ?\Psr\Log\LoggerInterface $logger = null,
        string $proxy = '',
    ): ClientMetadataDocuments {
        $http = new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            $this->requests[] = [$url, $options];

            return array_shift($responses) ?? new MockResponse('', ['http_code' => 599]);
        });

        return new ClientMetadataDocuments(
            $http,
            $cache,
            $enabled,
            $allowedHosts,
            $logger,
            $resolver ?? static fn (): array => ['93.184.216.34'],
            $proxy,
        );
    }
}
