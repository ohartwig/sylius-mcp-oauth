<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

#[CoversClass(PortalSsoFlow::class)]
final class PortalSsoFlowTest extends TestCase
{
    public function testTheAuthorizeRequestCarriesStateNonceAndAnS256Challenge(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $flow = new PortalSsoFlow(Sso::configuration());

        $url = $flow->begin($session, 1000);
        self::assertStringStartsWith(Sso::AUTHORIZE_URL.'?', $url);
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        self::assertSame('code', $query['response_type']);
        self::assertSame(Sso::CLIENT_ID, $query['client_id']);
        self::assertSame('https://shop.example.com/admin/sso/callback', $query['redirect_uri']);
        self::assertSame('openid', $query['scope']);
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', (string) $query['state']);

        $pending = $flow->complete($session, (string) $query['state'], 1001);
        self::assertSame($query['nonce'], $pending['nonce']);
        self::assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $pending['verifier'], true)), '+/', '-_'), '='),
            $query['code_challenge'],
        );
        self::assertGreaterThanOrEqual(43, \strlen($pending['verifier']));
    }

    public function testAStateIsSpentByItsFirstCallback(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $flow = new PortalSsoFlow(Sso::configuration());
        $state = self::stateOf($flow->begin($session, 1000));
        $flow->complete($session, $state, 1001);

        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        $flow->complete($session, $state, 1002);
    }

    public function testAnUnknownStateIsRefused(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $flow = new PortalSsoFlow(Sso::configuration());
        $flow->begin($session, 1000);

        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        $flow->complete($session, 'made-up', 1001);
    }

    public function testAnEmptyStateIsRefused(): void
    {
        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        (new PortalSsoFlow(Sso::configuration()))->complete(new Session(new MockArraySessionStorage()), '', 1001);
    }

    public function testAnOldStateIsRefused(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $flow = new PortalSsoFlow(Sso::configuration());
        $state = self::stateOf($flow->begin($session, 1000));

        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        $flow->complete($session, $state, 1000 + PortalSsoFlow::PENDING_TTL + 1);
    }

    public function testAFewSignInsMayBePendingAndTheOldestGoesFirst(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $flow = new PortalSsoFlow(Sso::configuration());
        $first = self::stateOf($flow->begin($session, 1000));
        $states = [];
        for ($i = 0; $i < 3; ++$i) {
            $states[] = self::stateOf($flow->begin($session, 1001 + $i));
        }

        foreach ($states as $state) {
            $flow->complete($session, $state, 1010);
        }
        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        $flow->complete($session, $first, 1010);
    }

    public function testGarbageInTheSessionIsIgnored(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set(PortalSsoFlow::PENDING_KEY, ['s' => 'nope', 7 => ['nonce' => 'n', 'verifier' => 'v', 'created_at' => 1000]]);

        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        (new PortalSsoFlow(Sso::configuration()))->complete($session, 's', 1001);
    }

    public function testTheCallbackUrlComesFromTheRouteUnlessConfigured(): void
    {
        $router = $this->createMock(UrlGeneratorInterface::class);
        $router->expects(self::once())->method('generate')
            ->with(PortalSsoFlow::CALLBACK_ROUTE, [], UrlGeneratorInterface::ABSOLUTE_URL)
            ->willReturn('https://admin.example.com/admin/sso/callback');

        self::assertSame('https://admin.example.com/admin/sso/callback', (new PortalSsoFlow(Sso::configuration(['redirectUri' => '']), $router))->redirectUri());
        self::assertSame('https://shop.example.com/admin/sso/callback', (new PortalSsoFlow(Sso::configuration(), $router))->redirectUri());
    }

    public function testAnAuthorizeUrlWithAQueryKeepsIt(): void
    {
        $flow = new PortalSsoFlow(Sso::configuration(['authorizeUrl' => Sso::AUTHORIZE_URL.'?tenant=x']));

        self::assertStringStartsWith(Sso::AUTHORIZE_URL.'?tenant=x&response_type=code', $flow->begin(new Session(new MockArraySessionStorage()), 1000));
    }

    private static function stateOf(string $url): string
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        return (string) $query['state'];
    }
}
