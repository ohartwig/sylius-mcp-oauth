<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Event\PreUpdateEventArgs;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\PortalSso\PasswordResetGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoBadge;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\AdminUser;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Credentials\PasswordCredentials;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;

/** A portal account: no password login, no password reset, no local passkey. */
#[CoversClass(PortalAccountGuard::class)]
#[CoversClass(PasswordResetGuard::class)]
final class PortalAccountGuardTest extends TestCase
{
    private EntityManagerInterface $entityManager;

    private PortalSsoIdentities $identities;

    private AdminUser $portalAccount;

    private AdminUser $localAccount;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->identities = new PortalSsoIdentities($this->entityManager);
        $this->portalAccount = self::admin(100);
        $this->localAccount = self::admin(7);
        $this->identities->save(new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 100, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(time())));
    }

    private static function admin(int $id): AdminUser
    {
        $admin = new AdminUser();
        (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $id);

        return $admin;
    }

    private function guard(?TokenStorage $tokens = null, array $paths = PortalAccountGuard::DEFAULT_PASSKEY_ENROLMENT_PATHS): PortalAccountGuard
    {
        return new PortalAccountGuard($this->identities, new PortalSsoAudit(Sso::logger($this->records)), $tokens ?? new TokenStorage(), $paths);
    }

    private function checkPassport(Passport $passport): void
    {
        $this->guard()->onCheckPassport(new CheckPassportEvent($this->createStub(AuthenticatorInterface::class), $passport));
    }

    public function testThePasswordCheckRunsBeforeThePasswordIsCompared(): void
    {
        self::assertSame(['onCheckPassport', 256], PortalAccountGuard::getSubscribedEvents()[CheckPassportEvent::class]);
    }

    public function testAPortalAccountCannotSignInWithAPassword(): void
    {
        try {
            $this->checkPassport(new Passport(new UserBadge('portal-x', fn (): AdminUser => $this->portalAccount), new PasswordCredentials('guess')));
            self::fail('accepted');
        } catch (BadCredentialsException) {
        }
        self::assertSame(['refused:password_login'], Sso::events($this->records));
    }

    public function testALocalAccountStillCan(): void
    {
        $this->checkPassport(new Passport(new UserBadge('local', fn (): AdminUser => $this->localAccount), new PasswordCredentials('secret')));
        $this->checkPassport(new Passport(new UserBadge('nobody', static fn (): never => throw new UserNotFoundException()), new PasswordCredentials('secret')));

        self::assertSame([], $this->records);
    }

    /** A passkey assertion, a remember-me cookie, anything an application adds later. */
    public function testAPortalAccountCannotSignInAnyOtherLocalWay(): void
    {
        try {
            $this->checkPassport(new SelfValidatingPassport(new UserBadge('portal-x', fn (): AdminUser => $this->portalAccount)));
            self::fail('accepted');
        } catch (BadCredentialsException) {
        }
        self::assertSame(['refused:local_login'], Sso::events($this->records));
    }

    public function testThePortalSignInAndTheMcpBearerTokenStayOpen(): void
    {
        $this->checkPassport(new SelfValidatingPassport(new UserBadge('portal-x', fn (): AdminUser => $this->portalAccount), [new PortalSsoBadge(1, 0, Sso::SUBJECT, null)]));
        $bearer = new SelfValidatingPassport(new UserBadge('portal-x', fn (): AdminUser => $this->portalAccount));
        $bearer->setAttribute(McpAccessTokenAuthenticator::PASSPORT_TOKEN, new McpAccessToken('hash', 100, 'client'));
        $this->checkPassport($bearer);
        $this->checkPassport(new SelfValidatingPassport(new UserBadge('local', fn (): AdminUser => $this->localAccount)));

        self::assertSame([], $this->records);
    }

    private function enrol(AdminUser $admin, string $path, array $paths = PortalAccountGuard::DEFAULT_PASSKEY_ENROLMENT_PATHS): RequestEvent
    {
        $tokens = new TokenStorage();
        $tokens->setToken(new UsernamePasswordToken($admin, 'admin'));
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), Request::create($path, 'POST'), HttpKernelInterface::MAIN_REQUEST);
        $this->guard($tokens, $paths)->onRequest($event);

        return $event;
    }

    public function testAPortalAccountCannotEnrolAPasskey(): void
    {
        self::assertSame(403, $this->enrol($this->portalAccount, '/admin/account/passkeys/register/options')->getResponse()?->getStatusCode());
        self::assertSame(403, $this->enrol($this->portalAccount, '/admin/account/passkeys/register/')->getResponse()?->getStatusCode());
        self::assertSame(['refused:passkey_enrolment', 'refused:passkey_enrolment'], Sso::events($this->records));
    }

    public function testAPercentEncodedPathIsMatchedAsTheRouterMatchesIt(): void
    {
        self::assertSame(403, $this->enrol($this->portalAccount, '/admin/account/passkeys/regist%65r/options')->getResponse()?->getStatusCode());
        self::assertSame(403, $this->enrol($this->portalAccount, '/admin/account/passkeys/%72egister')->getResponse()?->getStatusCode());
    }

    public function testTheWebauthnCreationRoutesAreMatchedWhateverTheirPath(): void
    {
        foreach (['webauthn.controller.creation.request.koh_admin', 'webauthn.controller.creation.response.koh_admin', 'webauthn.controller.security.admin.creation.options'] as $route) {
            $tokens = new TokenStorage();
            $tokens->setToken(new UsernamePasswordToken($this->portalAccount, 'admin'));
            $request = Request::create('/somewhere/else', 'POST');
            $request->attributes->set('_route', $route);
            $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
            $this->guard($tokens)->onRequest($event);
            self::assertSame(403, $event->getResponse()?->getStatusCode(), $route);
        }
        $request = Request::create('/admin/login/passkey', 'POST');
        $request->attributes->set('_route', 'webauthn.controller.request.koh_admin_login');
        $tokens = new TokenStorage();
        $tokens->setToken(new UsernamePasswordToken($this->portalAccount, 'admin'));
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $this->guard($tokens)->onRequest($event);
        self::assertNull($event->getResponse(), 'the login ceremony is not enrolment');
    }

    public function testTheApplicationsEnrolmentPathsCount(): void
    {
        self::assertSame(403, $this->enrol($this->portalAccount, '/admin/me/passkey', ['/admin/me/passkey'])->getResponse()?->getStatusCode());
        self::assertNull($this->enrol($this->portalAccount, '/admin/account/passkeys/register', ['/admin/me/passkey'])->getResponse());
    }

    public function testALocalAccountEnrolsAndOtherPagesAreUntouched(): void
    {
        self::assertNull($this->enrol($this->localAccount, '/admin/account/passkeys/register')->getResponse());
        self::assertNull($this->enrol($this->portalAccount, '/admin/account/passkeys')->getResponse());
        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), Request::create('/admin/account/passkeys/register'), HttpKernelInterface::MAIN_REQUEST);
        $this->guard()->onRequest($event);
        self::assertNull($event->getResponse(), 'nobody signed in: the firewall answers that');
        $sub = new RequestEvent($this->createStub(HttpKernelInterface::class), Request::create('/admin/account/passkeys/register'), HttpKernelInterface::SUB_REQUEST);
        $this->guard()->onRequest($sub);
        self::assertNull($sub->getResponse());
    }

    private function resetRequested(AdminUser $admin, bool $withTime = true): PreUpdateEventArgs
    {
        $admin->setPasswordResetToken('reset-token');
        $changes = ['passwordResetToken' => [null, 'reset-token']];
        if ($withTime) {
            $admin->setPasswordRequestedAt(new \DateTime());
            $changes['passwordRequestedAt'] = [null, $admin->getPasswordRequestedAt()];
        }
        $changeSet = $changes;
        $args = new PreUpdateEventArgs($admin, $this->entityManager, $changeSet);
        (new PasswordResetGuard($this->identities, new PortalSsoAudit(Sso::logger($this->records))))->preUpdate($args);

        return $args;
    }

    public function testAPortalAccountGetsNoResetToken(): void
    {
        $args = $this->resetRequested($this->portalAccount);

        self::assertNull($args->getNewValue('passwordResetToken'));
        self::assertNull($args->getNewValue('passwordRequestedAt'));
        self::assertNull($this->portalAccount->getPasswordResetToken());
        self::assertSame(['refused:password_reset'], Sso::events($this->records));

        $this->resetRequested($this->portalAccount, false);
        self::assertNull($this->portalAccount->getPasswordResetToken());
    }

    public function testALocalAccountKeepsItsResetToken(): void
    {
        $args = $this->resetRequested($this->localAccount);

        self::assertSame('reset-token', $args->getNewValue('passwordResetToken'));
        self::assertSame([], $this->records);
    }

    public function testOtherUpdatesAreNotTheGuardsBusiness(): void
    {
        $changeSet = ['firstName' => [null, 'Erika']];
        $guard = new PasswordResetGuard($this->identities, new PortalSsoAudit(Sso::logger($this->records)));
        $guard->preUpdate(new PreUpdateEventArgs($this->portalAccount, $this->entityManager, $changeSet));
        $clearing = ['passwordResetToken' => ['old', null]];
        $guard->preUpdate(new PreUpdateEventArgs($this->portalAccount, $this->entityManager, $clearing));
        $other = ['x' => [1, 2]];
        $guard->preUpdate(new PreUpdateEventArgs(new \stdClass(), $this->entityManager, $other));

        self::assertSame([], $this->records);
    }
}
