<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoBadge;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoSessionGuard;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\AdminUser;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/** 8 h absolute, 60 min idle, and the epoch a back-channel logout moves. */
#[CoversClass(PortalSsoSessionGuard::class)]
final class PortalSsoSessionGuardTest extends TestCase
{
    private const START = 1_800_000_000;

    private int $now = self::START;

    private PortalSsoIdentities $identities;

    private TokenStorage $tokens;

    private Session $session;

    private AdminUser $admin;

    private PortalSsoIdentity $identity;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    protected function setUp(): void
    {
        $this->identities = new PortalSsoIdentities(Database::entityManager());
        $this->tokens = new TokenStorage();
        $this->session = new Session(new MockArraySessionStorage());
        $this->admin = new AdminUser();
        (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($this->admin, 100);
        $this->identity = new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 100, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(self::START));
        $this->identities->save($this->identity);
        $this->tokens->setToken(new UsernamePasswordToken($this->admin, 'admin', ['ROLE_ADMIN_FULL']));
    }

    private function guard(): PortalSsoSessionGuard
    {
        $router = $this->createStub(UrlGeneratorInterface::class);
        $router->method('generate')->willReturn('/admin/login');

        return new PortalSsoSessionGuard(Sso::configuration(), $this->identities, $this->tokens, $router, new PortalSsoAudit(Sso::logger($this->records)), null, 'admin', fn (): int => $this->now);
    }

    private function login(bool $portal = true, string $firewall = 'admin'): void
    {
        $badges = $portal ? [new PortalSsoBadge((int) $this->identity->getId(), $this->identity->getEpoch(), Sso::SUBJECT, null)] : [];
        $passport = new SelfValidatingPassport(new UserBadge('portal-x', fn (): AdminUser => $this->admin), $badges);
        $request = new Request();
        $request->setSession($this->session);
        $event = new LoginSuccessEvent($this->createStub(AuthenticatorInterface::class), $passport, new UsernamePasswordToken($this->admin, $firewall), $request, null, $firewall);

        $this->guard()->onLoginSuccess($event);
    }

    private function visit(string $path = '/admin/orders', bool $xhr = false): RequestEvent
    {
        $request = Request::create($path);
        $request->setSession($this->session);
        $request->cookies->set($this->session->getName(), 'id');
        if ($xhr) {
            $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        }
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->guard()->onRequest($event);

        return $event;
    }

    private static function assertEnded(RequestEvent $event): void
    {
        self::assertSame('/admin/login', $event->getResponse()?->headers->get('Location'));
    }

    public function testListensAfterTheFirewall(): void
    {
        self::assertSame(['onRequest', 0], PortalSsoSessionGuard::getSubscribedEvents()['kernel.request']);
    }

    public function testAPortalSignInIsRememberedAndAuditedAndKeepsGoing(): void
    {
        $this->login();

        self::assertSame(['identity_id' => $this->identity->getId(), 'admin_id' => 100, 'epoch' => 0, 'started_at' => self::START, 'last_seen' => self::START], $this->session->get(PortalSsoSessionGuard::MARKER_KEY));
        self::assertSame(['login'], Sso::events($this->records));

        $this->now += 30;
        self::assertNull($this->visit()->getResponse());
        self::assertSame(self::START, $this->session->get(PortalSsoSessionGuard::MARKER_KEY)['last_seen'], 'not rewritten on every request');
        $this->now += 3000;
        self::assertNull($this->visit()->getResponse());
        self::assertSame(self::START + 3030, $this->session->get(PortalSsoSessionGuard::MARKER_KEY)['last_seen']);
    }

    public function testAnotherSignInOfTheFirewallForgetsThePortalOne(): void
    {
        $this->login();
        $this->login(false);

        self::assertFalse($this->session->has(PortalSsoSessionGuard::MARKER_KEY));
    }

    public function testASignInOfAnotherFirewallChangesNothing(): void
    {
        $this->login();
        $this->login(false, 'shop');

        self::assertTrue($this->session->has(PortalSsoSessionGuard::MARKER_KEY));
    }

    public function testTheSessionEndsAfterEightHoursHoweverBusy(): void
    {
        $this->login();
        for ($i = 0; $i < 10; ++$i) {
            $this->now += 3000;
            $event = $this->visit();
        }

        self::assertEnded($event);
        self::assertNull($this->tokens->getToken());
        self::assertFalse($this->session->has(PortalSsoSessionGuard::MARKER_KEY));
        self::assertSame(['login', 'session_ended'], Sso::events($this->records));
        self::assertSame('absolute_timeout', $this->records[1]['context']['reason']);
    }

    public function testTheSessionEndsAfterAnHourIdle(): void
    {
        $this->login();
        $this->now += 3601;

        self::assertEnded($this->visit());
        self::assertSame('idle_timeout', $this->records[1]['context']['reason']);
    }

    public function testABackChannelLogoutEndsTheSessionAtItsNextRequest(): void
    {
        $this->login();
        $this->identity->loggedOut(PortalLinkService::at($this->now));
        $this->identities->save($this->identity);
        $this->now += 5;

        self::assertEnded($this->visit());
        self::assertSame('logged_out', $this->records[1]['context']['reason']);
    }

    public function testADisabledAccountsSessionEnds(): void
    {
        $this->login();
        $marker = $this->session->get(PortalSsoSessionGuard::MARKER_KEY);
        $this->identity->disable('role_not_mapped', PortalLinkService::at($this->now));
        $this->identities->save($this->identity);
        // Same epoch in the marker, to look at the flag alone.
        $marker['epoch'] = $this->identity->getEpoch();
        $this->session->set(PortalSsoSessionGuard::MARKER_KEY, $marker);

        self::assertEnded($this->visit());
        self::assertSame('disabled', $this->records[1]['context']['reason']);
    }

    public function testAMarkerForSomeoneElseEndsTheSession(): void
    {
        $this->login();
        $other = new AdminUser();
        (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($other, 7);
        $this->tokens->setToken(new UsernamePasswordToken($other, 'admin'));

        self::assertEnded($this->visit());
        self::assertSame('user_changed', $this->records[1]['context']['reason']);
    }

    public function testAMarkerWithoutItsIdentityEndsTheSession(): void
    {
        $this->login();
        $marker = $this->session->get(PortalSsoSessionGuard::MARKER_KEY);
        $marker['identity_id'] = 999;
        $this->session->set(PortalSsoSessionGuard::MARKER_KEY, $marker);

        self::assertEnded($this->visit());
        self::assertSame('identity_missing', $this->records[1]['context']['reason']);
    }

    public function testAMangledMarkerEndsTheSession(): void
    {
        $this->session->set(PortalSsoSessionGuard::MARKER_KEY, ['identity_id' => 'x']);

        self::assertEnded($this->visit());
        self::assertSame('malformed', $this->records[0]['context']['reason']);
    }

    public function testAnXhrGets401InsteadOfARedirect(): void
    {
        $this->login();
        $this->now += 4000;

        $event = $this->visit(xhr: true);
        self::assertSame(401, $event->getResponse()?->getStatusCode());
    }

    public function testShopPagesAndSessionlessRequestsAreNotTouched(): void
    {
        $this->login();
        $this->now += 4000;

        self::assertNull($this->visit('/de/products')->getResponse(), 'the shop shares the session');
        $request = Request::create('/admin/orders');
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->guard()->onRequest($event);
        self::assertNull($event->getResponse());
        $sub = new RequestEvent($this->createStub(HttpKernelInterface::class), Request::create('/admin/orders'), HttpKernelInterface::SUB_REQUEST);
        $this->guard()->onRequest($sub);
        self::assertNull($sub->getResponse());
    }

    public function testASessionWithoutPortalSignInIsNotTouched(): void
    {
        $this->now += 99999;

        self::assertNull($this->visit()->getResponse());
    }
}
