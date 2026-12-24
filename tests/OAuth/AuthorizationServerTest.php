<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\OAuth;

use Koh\SyliusAgentContracts\Context\AgentContext;
use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Sylius\Component\Core\Model\ChannelInterface;
use Symfony\Component\HttpFoundation\Request;

#[CoversClass(AuthorizationServer::class)]
final class AuthorizationServerTest extends TestCase
{
    public function testItServesTheNamedHostsAndItsOwn(): void
    {
        $server = new AuthorizationServer('Admin.shop.example', " shop.example,\tshop.example  second.example ", 'agents/mcp');

        self::assertSame(
            ['https://shop.example/agents/mcp', 'https://second.example/agents/mcp', 'https://admin.shop.example/agents/mcp'],
            $server->resources(),
        );
        self::assertTrue($server->serves('https://SHOP.example/agents/mcp/'));
        self::assertFalse($server->serves('https://shop.example/_mcp'));
        self::assertFalse($server->serves('https://evil.example/agents/mcp'));
    }

    /** A shop without a separate admin host; nothing to report. */
    public function testWithoutAHostItIsSilentlyOff(): void
    {
        $logger = $this->logger();
        $context = $this->context('https://shop.example');

        foreach (['', 'shop.example', 'https://shop.example'] as $resourceHosts) {
            $server = new AuthorizationServer(' ', $resourceHosts, '/_mcp', $logger);
            self::assertSame([], $server->resources());
            self::assertSame($context, $server->contextFor($context));
        }
        self::assertSame([], $logger->records);
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function unusable(): iterable
    {
        yield 'no resource hosts' => ['admin.shop.example', ' , ', 'resource_hosts names no host besides host'];
        yield 'only itself' => ['shop.example', 'shop.example', 'resource_hosts names no host besides host'];
        yield 'two hosts' => ['admin.shop.example second.example', 'shop.example', 'host takes one host name'];
        yield 'a URL as host' => ['https://admin.shop.example', 'shop.example', '"https://admin.shop.example" is not a host name'];
        yield 'a path in the host' => ['admin.shop.example/admin', 'shop.example', '"admin.shop.example/admin" is not a host name'];
        yield 'one bad entry spoils the list' => ['admin.shop.example', 'shop.example https://second.example', '"https://second.example" is not a host name'];
        yield 'user information' => ['admin.shop.example', 'shop.example@evil.example', '"shop.example@evil.example" is not a host name'];
        yield 'a wildcard' => ['admin.shop.example', '*.shop.example', '"*.shop.example" is not a host name'];
    }

    #[DataProvider('unusable')]
    public function testAnUnusableValueSwitchesItOffAndIsLogged(string $host, string $resourceHosts, string $problem): void
    {
        $logger = $this->logger();
        $server = new AuthorizationServer($host, $resourceHosts, '/_mcp', $logger);
        $context = $this->context('https://shop.example');

        self::assertSame([], $server->resources());
        self::assertSame([], (new AuthorizationServer($host, $resourceHosts))->resources(), 'also without a logger');
        self::assertFalse($server->serves('https://shop.example/_mcp'));
        self::assertSame($context, $server->contextFor($context));
        self::assertSame([['error', ['problem' => $problem, 'host' => $host, 'resource_hosts' => $resourceHosts]]], $logger->records);
    }

    public function testAPortIsPartOfTheHost(): void
    {
        self::assertSame(['https://shop.example:8443/_mcp', 'https://localhost:9443/_mcp'], (new AuthorizationServer('localhost:9443', 'shop.example:8443'))->resources());
    }

    public function testTheContextMovesToTheServersHostAndKeepsTheRest(): void
    {
        $context = $this->context('https://shop.example');

        $moved = (new AuthorizationServer('admin.shop.example', 'shop.example'))->contextFor($context);

        self::assertSame('https://admin.shop.example', $moved->baseUrl);
        self::assertSame($context->channel, $moved->channel);
        self::assertSame('de_DE', $moved->localeCode);
        self::assertSame(['de_DE', 'en_US'], $moved->localeCodes);
        self::assertSame($context->request, $moved->request);
        self::assertSame('https://shop.example', $context->baseUrl);
    }

    public function testAnUnlistedHostKeepsItsContext(): void
    {
        $context = $this->context('https://other.example');

        self::assertSame($context, (new AuthorizationServer('admin.shop.example', 'shop.example'))->contextFor($context));
    }

    private function context(string $baseUrl): AgentContext
    {
        return new AgentContext($this->createStub(ChannelInterface::class), $baseUrl, 'de_DE', ['de_DE', 'en_US'], Request::create($baseUrl));
    }

    /** @return AbstractLogger&object{records: list<array{mixed, array<mixed>}>} */
    private function logger(): AbstractLogger
    {
        return new class extends AbstractLogger {
            /** @var list<array{mixed, array<mixed>}> */
            public array $records = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->records[] = [$level, $context];
            }
        };
    }
}
