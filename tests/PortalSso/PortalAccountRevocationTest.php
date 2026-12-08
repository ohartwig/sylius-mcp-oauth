<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Entity\McpAgentRegistration;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\Entity\McpRefreshToken;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RefreshTokenManager;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenExchange;
use Koh\SyliusMcpOAuth\PortalSso\BackchannelLogoutController;
use Koh\SyliusMcpOAuth\PortalSso\JitProvisioner;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountCredentials;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountPolicy;
use Koh\SyliusMcpOAuth\PortalSso\PortalPerson;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\FixedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\AdminUser;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\DisabledException;

/**
 * A portal account's MCP credentials end with the person's logout or
 * removal, not only its browser session (security review of !301, H1, L3,
 * L4).
 */
#[CoversClass(PortalAccountPolicy::class)]
#[CoversClass(PortalAccountCredentials::class)]
#[CoversClass(AccountStatusGuard::class)]
#[CoversClass(BackchannelLogoutController::class)]
#[CoversClass(JitProvisioner::class)]
#[CoversClass(PortalSsoIdentities::class)]
#[CoversClass(PortalSsoIdentity::class)]
#[CoversClass(PortalLinkService::class)]
#[CoversClass(\Koh\SyliusMcpOAuth\PortalSso\LogoutAlreadyDone::class)]
final class PortalAccountRevocationTest extends TestCase
{
    private const ADMIN = 100;

    private const LOCAL = 7;

    private EntityManagerInterface $entityManager;

    private PortalSsoIdentities $identities;

    private PortalSsoIdentity $identity;

    private AccessTokenManager $accessTokens;

    private RefreshTokenManager $refreshTokens;

    private InMemoryAdminAccounts $accounts;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->identities = new PortalSsoIdentities($this->entityManager);
        $this->accessTokens = new AccessTokenManager($this->entityManager);
        $this->refreshTokens = new RefreshTokenManager($this->entityManager);
        $this->accounts = new InMemoryAdminAccounts();
        foreach ([self::ADMIN, self::LOCAL] as $id) {
            $admin = new AdminUser();
            (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $id);
            $admin->setEnabled(true);
            $this->accounts->admins[$id] = $admin;
        }
        $this->identity = new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, self::ADMIN, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', PortalLinkService::at(time() - 3600));
        $this->identities->save($this->identity);
    }

    private function guard(): AccountStatusGuard
    {
        return new AccountStatusGuard(null, new PortalAccountPolicy($this->identities));
    }

    private function links(): PortalLinkService
    {
        $trust = Sso::trust();

        return new PortalLinkService($trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($this->entityManager->getConnection()), $this->entityManager, $this->accessTokens, $this->guard());
    }

    private function credentials(): PortalAccountCredentials
    {
        return new PortalAccountCredentials($this->entityManager, $this->links());
    }

    /** @return ObjectRepository<AdminUserInterface> */
    private function adminRepository(): ObjectRepository
    {
        $repository = $this->createStub(ObjectRepository::class);
        $repository->method('find')->willReturnCallback(fn (mixed $id): ?AdminUserInterface => $this->accounts->admins[(int) $id] ?? null);

        return $repository;
    }

    private function logoutAt(int $at): void
    {
        $this->identity->loggedOut(PortalLinkService::at($at));
        $this->identities->save($this->identity);
    }

    private function bearer(string $raw): bool
    {
        $authenticator = new McpAccessTokenAuthenticator($this->accessTokens, $this->adminRepository(), null, null, $this->guard(), $this->links());
        $request = Request::create('https://shop.example.com/_mcp', 'POST');
        $request->headers->set('Authorization', 'Bearer '.$raw);
        try {
            $authenticator->authenticate($request);

            return true;
        } catch (AuthenticationException) {
            return false;
        }
    }

    // -- the policy --------------------------------------------------------

    public function testTheGuardAsksThePolicyForPortalAccountsOnly(): void
    {
        $this->logoutAt(time() - 10);
        $guard = $this->guard();

        $guard->check($this->accounts->admins[self::ADMIN], new \DateTimeImmutable('-5 seconds'));
        $guard->check($this->accounts->admins[self::ADMIN]);
        $guard->check($this->accounts->admins[self::LOCAL], new \DateTimeImmutable('-1 day'));

        try {
            $guard->check($this->accounts->admins[self::ADMIN], new \DateTimeImmutable('-10 seconds'));
            self::fail('accepted');
        } catch (DisabledException $refused) {
            self::assertStringContainsString('issued_before_logout', $refused->getMessage());
            self::assertSame($this->accounts->admins[self::ADMIN], $refused->getUser());
        }
        self::assertNull((new PortalAccountPolicy($this->identities))->refusal(null));
    }

    public function testADisabledIdentityMayNotActAtAll(): void
    {
        $this->identity->disable('role_not_mapped', PortalLinkService::at(time() - 3000));
        $this->identities->save($this->identity);

        self::assertSame('portal_account_disabled', (new PortalAccountPolicy($this->identities))->refusal(self::ADMIN, new \DateTimeImmutable()));
        self::assertSame('portal_account_disabled', (new PortalAccountPolicy($this->identities))->refusal(self::ADMIN));
    }

    public function testThePolicyReadsTheDatabaseNotAStaleEntity(): void
    {
        $policy = new PortalAccountPolicy($this->identities);
        self::assertNull($policy->refusal(self::ADMIN, new \DateTimeImmutable('-1 minute')));

        // Another process logs the person out.
        $this->entityManager->getConnection()->executeStatement('UPDATE app_portal_sso_identity SET last_logout_at = ?', [PortalLinkService::at(time())->format('Y-m-d H:i:s')]);

        self::assertSame('issued_before_logout', $policy->refusal(self::ADMIN, new \DateTimeImmutable('-1 minute')));
    }

    // -- the bearer firewall, the refresh grant, the exchange ----------------

    public function testABearerTokenIssuedBeforeTheLogoutIsRefused(): void
    {
        $old = $this->accessTokens->create(self::ADMIN, 'client', expiresAt: new \DateTimeImmutable('+1 hour'))['token'];
        $local = $this->accessTokens->create(self::LOCAL, 'client', expiresAt: new \DateTimeImmutable('+1 hour'))['token'];
        self::assertTrue($this->bearer($old));

        $this->logoutAt(time());

        self::assertFalse($this->bearer($old));
        self::assertTrue($this->bearer($local), 'local administrators are untouched');
    }

    public function testABearerTokenIssuedAfterTheLogoutWorks(): void
    {
        $this->logoutAt(time() - 10);

        self::assertTrue($this->bearer($this->accessTokens->create(self::ADMIN, 'client', expiresAt: new \DateTimeImmutable('+1 hour'))['token']));
    }

    public function testARefreshTokenIssuedBeforeTheLogoutMintsNothing(): void
    {
        $family = RefreshTokenManager::newFamily();
        $raw = $this->refreshTokens->issue($family, self::ADMIN, 'client-1', ['mcp'], null, 3600)['token'];
        $this->logoutAt(time());

        $controller = new TokenController(refreshTokenTtl: 3600, refreshTokens: $this->refreshTokens, adminUsers: $this->adminRepository(), accountStatus: $this->guard());
        $response = $controller(Request::create('/mcp/oauth/token', 'POST', ['grant_type' => 'refresh_token', 'refresh_token' => $raw, 'client_id' => 'client-1']), new OAuthServer($this->entityManager), $this->accessTokens);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('invalid_grant', json_decode((string) $response->getContent(), true)['error']);
        $this->entityManager->clear();
        self::assertSame([], $this->entityManager->getRepository(McpRefreshToken::class)->findBy(['family' => $family, 'revoked' => false]), 'the family goes with it');
    }

    public function testTheExchangeRefusesALinkMadeBeforeTheLogout(): void
    {
        $now = time();
        $link = new McpPortalLink(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, self::ADMIN, ['mcp:read'], 'Erika', PortalLinkService::PORTAL_LOGIN_MARKER, PortalLinkService::at($now - 60), PortalLinkService::at($now + 3600));
        $this->entityManager->persist($link);
        $this->entityManager->flush();

        self::assertSame(200, $this->exchange()->getStatusCode(), 'before the logout');
        $this->logoutAt($now - 30);

        $response = $this->exchange();
        self::assertSame(400, $response->getStatusCode());
        self::assertSame('invalid_grant', json_decode((string) $response->getContent(), true)['error']);
    }

    private function exchange(): \Symfony\Component\HttpFoundation\Response
    {
        $trust = PortalKeys::configuration();
        $verifier = new PortalJwtVerifier($trust, new PortalKeySet($trust));
        $guard = new PortalReplayGuard($this->entityManager->getConnection());
        $factory = $this->createStub(\Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new \Koh\SyliusAgentContracts\Context\AgentContext($this->createStub(\Sylius\Component\Core\Model\ChannelInterface::class), PortalKeys::AUDIENCE, 'de_DE'));
        $exchange = new PortalTokenExchange($trust, new FixedClientIdentityProvider(PortalKeys::CLIENT_SPIFFE_ID), $verifier, $guard, new PortalLinkService($trust, $verifier, $guard, $this->entityManager, $this->accessTokens, $this->guard()), $this->accessTokens, $this->adminRepository(), $this->guard(), new \Koh\SyliusMcpOAuth\OAuth\ResourceIndicator($factory, '/_mcp'));
        $controller = new TokenController(adminUsers: $this->adminRepository(), accountStatus: $this->guard(), portalExchange: $exchange);

        return $controller(Request::create('https://shop.example.com/mcp/oauth/token', 'POST', [
            'grant_type' => PortalTokenExchange::GRANT_TYPE,
            'subject_token' => PortalKeys::subjectToken(),
            'subject_token_type' => PortalTokenExchange::SUBJECT_TOKEN_TYPE_JWT,
            'resource' => PortalKeys::AUDIENCE.'/_mcp',
            'scope' => 'mcp:read',
        ], server: ['REMOTE_ADDR' => '10.42.3.4']), new OAuthServer($this->entityManager), $this->accessTokens);
    }

    // -- revocation on logout ----------------------------------------------

    private function logoutRequest(string $token): Request
    {
        return Request::create('/_portal/backchannel-logout', 'POST', ['logout_token' => $token]);
    }

    private function logoutController(?PortalSsoIdentities $identities = null, ?PortalAccountCredentials $credentials = null): BackchannelLogoutController
    {
        $trust = Sso::trust();

        return new BackchannelLogoutController(Sso::configuration(), $trust, new FixedClientIdentityProvider(PortalKeys::CLIENT_SPIFFE_ID), new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($this->entityManager->getConnection()), $identities ?? $this->identities, new PortalSsoAudit(Sso::logger($this->records)), $credentials ?? $this->credentials());
    }

    public function testALogoutRevokesEveryMcpCredentialOfTheAccount(): void
    {
        $now = time();
        $this->accessTokens->create(self::ADMIN, 'authorized client', expiresAt: new \DateTimeImmutable('+1 day'));
        $this->accessTokens->create(self::LOCAL, 'local client', expiresAt: new \DateTimeImmutable('+1 day'));
        $this->refreshTokens->issue(RefreshTokenManager::newFamily(), self::ADMIN, 'client-1', ['mcp'], null, 1_209_600);
        $registration = new McpAgentRegistration('reg_1', 'anonymous', 'hash', PortalLinkService::at($now + 600), PortalLinkService::at($now));
        $registration->claim(self::ADMIN, ['mcp'], PortalLinkService::at($now));
        $this->entityManager->persist($registration);
        $this->entityManager->persist(new McpPortalLink(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, self::ADMIN, ['mcp:read'], 'Erika', PortalLinkService::PORTAL_LOGIN_MARKER, PortalLinkService::at($now - 60), PortalLinkService::at($now + 3600)));
        $this->entityManager->persist(new McpPortalLink(PortalKeys::ISSUER, 'person-7', PortalKeys::ORGANISATION, self::LOCAL, ['mcp:read'], 'Local', 'jti-of-a-link-request', PortalLinkService::at($now - 60), PortalLinkService::at($now + 3600)));
        $this->entityManager->flush();

        $response = ($this->logoutController())($this->logoutRequest(Sso::logoutToken(['sid' => null])));

        self::assertSame(200, $response->getStatusCode());
        $this->entityManager->clear();
        $count = fn (string $entity, array $criteria): int => \count($this->entityManager->getRepository($entity)->findBy($criteria));
        self::assertSame(0, $count(McpAccessToken::class, ['adminUserId' => self::ADMIN, 'revoked' => false]));
        self::assertSame(1, $count(McpAccessToken::class, ['adminUserId' => self::LOCAL, 'revoked' => false]));
        self::assertSame(0, $count(McpRefreshToken::class, ['adminUserId' => self::ADMIN, 'revoked' => false]));
        self::assertSame(0, $count(McpAgentRegistration::class, ['adminUserId' => self::ADMIN, 'revoked' => false]));
        self::assertSame(0, $count(McpPortalLink::class, ['adminUserId' => self::ADMIN, 'revokedAt' => null]));
        self::assertSame(1, $count(McpPortalLink::class, ['adminUserId' => self::LOCAL, 'revokedAt' => null]));
        self::assertSame(['access_tokens' => 1, 'refresh_tokens' => 1, 'agent_registrations' => 1, 'portal_links' => 1], $this->records[0]['context']['revoked']);
    }

    public function testAFailedLogoutSpendsNothingAndIsDeliveredAgain(): void
    {
        $token = Sso::logoutToken();
        $failing = $this->createStub(EntityManagerInterface::class);
        $failing->method('getConnection')->willReturn($this->entityManager->getConnection());
        $failing->method('getRepository')->willReturnCallback(fn (string $class): mixed => $this->entityManager->getRepository($class));
        $failing->method('persist')->willThrowException(new \RuntimeException('database went away'));

        try {
            ($this->logoutController(new PortalSsoIdentities($failing)))($this->logoutRequest($token));
            self::fail('swallowed');
        } catch (\RuntimeException $failure) {
            self::assertSame('database went away', $failure->getMessage());
        }
        self::assertFalse((new PortalReplayGuard($this->entityManager->getConnection()))->isSpent(PortalKeys::ISSUER, BackchannelLogoutController::REPLAY_KIND, (string) json_decode(base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true)['jti']));

        $this->entityManager->clear();
        $response = ($this->logoutController(new PortalSsoIdentities($this->entityManager)))($this->logoutRequest($token));
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['logout_received'], Sso::events($this->records), 'the second delivery does the work, not a repeat');
    }

    public function testAConcurrentDeliveryThatWonRollsThisOneBack(): void
    {
        $token = Sso::logoutToken();
        $jti = (string) json_decode(base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true)['jti'];
        $guard = new PortalReplayGuard($this->entityManager->getConnection());
        // The other delivery spends the jti while this one is inside its transaction.
        $racing = $this->createStub(EntityManagerInterface::class);
        $racing->method('getConnection')->willReturn($this->entityManager->getConnection());
        $racing->method('getRepository')->willReturnCallback(fn (string $class): mixed => $this->entityManager->getRepository($class));
        $racing->method('persist')->willReturnCallback(function (object $entity) use ($guard, $jti): void {
            $guard->spend(PortalKeys::ISSUER, BackchannelLogoutController::REPLAY_KIND, $jti, time() + 120, time());
            $this->entityManager->persist($entity);
        });
        $racing->method('flush')->willReturnCallback(fn () => $this->entityManager->flush());

        $response = ($this->logoutController(new PortalSsoIdentities($racing)))($this->logoutRequest($token));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['logout_repeated'], Sso::events($this->records));
        // (Here the "other" delivery shares the connection, so its spend is
        // rolled back with this one; across connections it stays.)
        $this->entityManager->clear();
        self::assertSame(0, $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getEpoch(), 'this delivery changed nothing');
    }

    // -- re-enabling (L4) ---------------------------------------------------

    private function provisioner(): JitProvisioner
    {
        return new JitProvisioner(Sso::configuration(['autoLink' => false]), $this->accounts, $this->identities, new PortalSsoAudit(Sso::logger($this->records)), $this->links(), $this->credentials());
    }

    private static function person(): PortalPerson
    {
        return new PortalPerson(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', ['ROLE_ADMIN_FULL'], 'Erika', null);
    }

    public function testOnlyWhatTheBundleSwitchedOffComesBackOn(): void
    {
        $this->accounts->admins[self::ADMIN]->setEnabled(false);
        $this->provisioner()->disable($this->identity, 'role_not_mapped', time());
        self::assertFalse($this->identity->hasDisabledAdmin(), 'it was off already');

        try {
            $this->provisioner()->provision(self::person(), time() + 1);
            self::fail('switched back on');
        } catch (PortalSsoRefused $refused) {
            self::assertSame('account_disabled', $refused->reason);
        }
        self::assertFalse($this->accounts->admins[self::ADMIN]->isEnabled());
    }

    public function testWhatTheBundleSwitchedOffComesBackOn(): void
    {
        $this->provisioner()->disable($this->identity, 'role_not_mapped', time());
        self::assertTrue($this->identity->hasDisabledAdmin());
        self::assertFalse($this->accounts->admins[self::ADMIN]->isEnabled());
        self::assertNotNull($this->identity->getLastLogoutAt(), 'credentials from before are dead after a re-enable too');

        self::assertTrue($this->provisioner()->provision(self::person(), time() + 1)->isEnabled());
        self::assertFalse($this->identity->hasDisabledAdmin());
    }
}
