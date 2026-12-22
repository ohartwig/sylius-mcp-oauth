<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalSso\BackchannelLogoutController;
use Koh\SyliusMcpOAuth\PortalSso\IdTokenValidator;
use Koh\SyliusMcpOAuth\PortalSso\JitProvisioner;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalPerson;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoSessionGuard;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\FixedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/**
 * The details an operator reads: what each audit record says, the exact
 * account name, and the edges of each parser.
 */
#[CoversClass(PortalSsoAudit::class)]
#[CoversClass(JitProvisioner::class)]
#[CoversClass(PortalSsoConfiguration::class)]
#[CoversClass(PortalSsoFlow::class)]
#[CoversClass(IdTokenValidator::class)]
#[CoversClass(BackchannelLogoutController::class)]
#[CoversClass(PortalSsoSessionGuard::class)]
#[CoversClass(PortalAccountGuard::class)]
final class PortalSsoDetailsTest extends TestCase
{
    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    public function testAuditRecordsNameTheirEventAndLevel(): void
    {
        $audit = new PortalSsoAudit(Sso::logger($this->records));
        $audit->record('login', ['admin_user_id' => 1, 'event' => 'ignored']);
        $audit->refused('password_login', ['admin_user_id' => 2, 'reason' => 'ignored']);
        (new PortalSsoAudit())->record('login');

        self::assertSame([
            ['level' => LogLevel::INFO, 'message' => 'portal_sso.login', 'context' => ['event' => 'portal_sso.login', 'admin_user_id' => 1]],
            ['level' => LogLevel::WARNING, 'message' => 'portal_sso.refused', 'context' => ['event' => 'portal_sso.refused', 'reason' => 'password_login', 'admin_user_id' => 2]],
        ], $this->records);
    }

    public function testTheAccountNameIsAStableHashOfIssuerAndSubject(): void
    {
        self::assertSame('portal-'.substr(hash('sha256', "https://portal.example.org\0person-42"), 0, 12), JitProvisioner::usernameOf('https://portal.example.org', 'person-42'));
        self::assertNotSame(JitProvisioner::usernameOf('https://portal.example.org', 'person-42'), JitProvisioner::usernameOf('https://portal.example.org/', 'person-42'));
    }

    public function testTheProvisioningRecordsSayWhoAndWhat(): void
    {
        $entityManager = Database::entityManager();
        $accounts = new InMemoryAdminAccounts();
        $identities = new PortalSsoIdentities($entityManager);
        $trust = PortalKeys::configuration(tenant: PortalKeys::TENANT);
        $links = new PortalLinkService($trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($entityManager->getConnection()), $entityManager, new AccessTokenManager($entityManager), new AccountStatusGuard());
        $provisioner = new JitProvisioner(Sso::configuration(['localeCode' => 'en_US']), $accounts, $identities, new PortalSsoAudit(Sso::logger($this->records)), $links);
        $person = new PortalPerson(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', ['ROLE_ADMIN_FULL'], 'Erika Mustermann', null);

        $admin = $provisioner->provision($person, time());
        self::assertSame('en_US', $admin->getLocaleCode());
        self::assertSame($admin->getUsername(), $admin->getUsernameCanonical());
        self::assertSame($admin->getEmail(), $admin->getEmailCanonical());
        self::assertMatchesRegularExpression('/^!portal-sso![0-9a-f]{48}$/', (string) $admin->getPassword());
        $identity = $identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertNotNull($identity);
        $provisioner->disable($identity, 'role_not_mapped', time());
        $provisioner->provision($person, time());

        self::assertSame(['event' => 'portal_sso.jit_created', 'admin_user_id' => 100, 'portal_subject' => Sso::SUBJECT, 'organisation' => PortalKeys::ORGANISATION, 'org_role' => 'owner', 'roles' => ['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL']], $this->records[0]['context']);
        self::assertSame(['event' => 'portal_sso.disabled', 'admin_user_id' => 100, 'portal_subject' => Sso::SUBJECT, 'reason' => 'role_not_mapped', 'links_ended' => 1, 'revoked' => null], $this->records[1]['context']);
        self::assertSame(['event' => 'portal_sso.reenabled', 'admin_user_id' => 100, 'portal_subject' => Sso::SUBJECT], $this->records[2]['context']);

        $this->records = [];
        $refusing = new JitProvisioner(Sso::configuration(['linkScopes' => ['nope']]), $accounts, $identities, new PortalSsoAudit(Sso::logger($this->records)), $links);
        $refusing->provision(new PortalPerson(PortalKeys::ISSUER, 'person-43', PortalKeys::ORGANISATION, null, 'owner', ['ROLE_ADMIN_FULL'], '', null), time());
        self::assertSame(['event' => 'portal_sso.refused', 'reason' => 'link_unknown_scope', 'admin_user_id' => 101, 'portal_subject' => 'person-43'], $this->records[1]['context']);
    }

    public function testDisablingAnAccountWhoseAdministratorIsGoneStillEndsItsSessions(): void
    {
        $identities = new PortalSsoIdentities(Database::entityManager());
        $identity = new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 55, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(time()));
        (new JitProvisioner(Sso::configuration(), new InMemoryAdminAccounts(), $identities, new PortalSsoAudit(Sso::logger($this->records))))->disable($identity, 'role_missing', time());

        self::assertSame(1, $identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getEpoch());
        self::assertSame(0, $this->records[0]['context']['links_ended']);
    }

    public function testSettingsReadTheirTypes(): void
    {
        $configuration = PortalSsoConfiguration::fromSettings([
            'enabled' => 'yes',
            'client_id' => '  '.Sso::CLIENT_ID.'  ',
            'client_key_file' => '',
            'session_idle_timeout' => 30,
            'role_map' => ['owner' => ['ROLE_A', 'ROLE_A', 'ROLE_B']],
            'link_scopes' => ['mcp:read', 7],
            'provider_name' => 'Portal',
            'locale_code' => 'en_GB',
        ], static fn (string $name): false => false);

        self::assertTrue($configuration->enabled);
        self::assertSame(Sso::CLIENT_ID, $configuration->clientId);
        self::assertSame(PortalSsoConfiguration::DEFAULT_CLIENT_KEY_FILE, $configuration->clientKeyFile);
        self::assertSame(60, $configuration->sessionIdleTimeout);
        self::assertSame(['owner' => ['ROLE_A', 'ROLE_B']], $configuration->roleMap);
        self::assertSame(['mcp:read'], $configuration->linkScopes);
        self::assertSame('Portal', $configuration->providerName);
        self::assertSame('en_GB', $configuration->localeCode);
        self::assertTrue($configuration->autoLink);
        self::assertFalse(PortalSsoConfiguration::fromSettings(['enabled' => 'no'], static fn (string $n): false => false)->enabled);
        self::assertFalse(PortalSsoConfiguration::fromSettings(['enabled' => false], static fn (string $n): false => false)->enabled);
        self::assertSame(['mcp:read', 'mcp:write'], PortalSsoConfiguration::fromSettings(['link_scopes' => 'mcp:read'], static fn (string $n): false => false)->linkScopes);
    }

    public function testAPendingSignInFromTheFutureIsIgnored(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set(PortalSsoFlow::PENDING_KEY, [
            'future' => ['nonce' => 'n', 'verifier' => 'v', 'created_at' => 2000],
            'edge' => ['nonce' => 'n', 'verifier' => 'v', 'created_at' => 1030],
            'old' => ['nonce' => 'n', 'verifier' => 'v', 'created_at' => 1000 - PortalSsoFlow::PENDING_TTL],
            'no-nonce' => ['verifier' => 'v', 'created_at' => 1000],
            'no-verifier' => ['nonce' => 'n', 'created_at' => 1000],
        ]);
        $flow = new PortalSsoFlow(Sso::configuration());

        self::assertSame(['nonce' => 'n', 'verifier' => 'v', 'created_at' => 1030], $flow->complete($session, 'edge', 1000));
        self::assertSame(['nonce' => 'n', 'verifier' => 'v', 'created_at' => 1000 - PortalSsoFlow::PENDING_TTL], $flow->complete($session, 'old', 1000));
        foreach (['future', 'no-nonce', 'no-verifier'] as $state) {
            try {
                $flow->complete($session, $state, 1000);
                self::fail($state);
            } catch (PortalSsoRefused) {
            }
        }
        $session->set(PortalSsoFlow::PENDING_KEY, 'garbage');
        $this->expectExceptionObject(new PortalSsoRefused('state_unknown'));
        $flow->complete($session, 'x', 1000);
    }

    public function testNamesAreTrimmedAndCappedAndASessionIdNeedsItsShape(): void
    {
        $trust = Sso::trust();
        $validator = new IdTokenValidator(Sso::configuration(), $trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)));

        $person = $validator->validate(Sso::idToken(['name' => '  '.str_repeat('ä', 300).'  ', 'sid' => 'bad sid']), 'nonce-1', time());
        self::assertSame(str_repeat('ä', 255), $person->name);
        self::assertNull($person->sessionId);
        self::assertSame('', $validator->validate(Sso::idToken(['name' => 42, 'sid' => 42]), 'nonce-1', time())->name);
    }

    public function testWithoutAConfiguredTenantATenantClaimIsStillRequired(): void
    {
        $trust = PortalKeys::configuration();
        $validator = new IdTokenValidator(Sso::configuration(), $trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)));

        $this->expectExceptionObject(new PortalSsoRefused('id_token_wrong_tenant'));
        $validator->validate(Sso::idToken(['tenant' => null]), 'nonce-1', time());
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function logoutOrder(): iterable
    {
        yield 'events before organisation' => [['events' => null, 'org' => 'org-0815'], 'logout_token_events_missing'];
        yield 'nonce before tenant' => [['nonce' => 'n', 'tenant' => 'other-tenant'], 'logout_token_nonce_present'];
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[DataProvider('logoutOrder')]
    public function testTheLogoutTokensOwnRulesComeFirst(array $claims, string $reason): void
    {
        $entityManager = Database::entityManager();
        $trust = Sso::trust();
        $controller = new BackchannelLogoutController(Sso::configuration(), $trust, new FixedClientIdentityProvider(PortalKeys::CLIENT_SPIFFE_ID), new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($entityManager->getConnection()), new PortalSsoIdentities($entityManager), new PortalSsoAudit(Sso::logger($this->records)));

        $response = $controller(Request::create('/_portal/backchannel-logout', 'POST', ['logout_token' => Sso::logoutToken($claims)]));

        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame(['refused:'.$reason], Sso::events($this->records));
    }

    public function testALogoutIsStoredAndRecorded(): void
    {
        $entityManager = Database::entityManager();
        $identities = new PortalSsoIdentities($entityManager);
        $identities->save(new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 100, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(time())));
        $trust = Sso::trust();
        $controller = new BackchannelLogoutController(Sso::configuration(), $trust, new FixedClientIdentityProvider(PortalKeys::CLIENT_SPIFFE_ID), new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($entityManager->getConnection()), $identities, new PortalSsoAudit(Sso::logger($this->records)));

        $controller(Request::create('/_portal/backchannel-logout', 'POST', ['logout_token' => Sso::logoutToken()]));
        $entityManager->clear();

        self::assertSame(1, $identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getEpoch(), 'flushed, not only in memory');
        self::assertSame(['event' => 'portal_sso.logout_received', 'portal_subject' => Sso::SUBJECT, 'admin_user_id' => 100, 'epoch' => 1, 'revoked' => null], $this->records[0]['context']);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function mangledMarkers(): iterable
    {
        $good = ['identity_id' => 1, 'admin_id' => 100, 'epoch' => 0, 'started_at' => 1, 'last_seen' => 1];
        foreach (['identity_id', 'epoch', 'started_at', 'last_seen'] as $key) {
            yield 'no '.$key => [array_diff_key($good, [$key => true])];
            yield $key.' as string' => [[$key => '1'] + $good];
        }
        yield 'not an array' => [['x']];
    }

    /**
     * @param array<string, mixed> $marker
     */
    #[DataProvider('mangledMarkers')]
    public function testEveryPartOfTheMarkerIsChecked(array $marker): void
    {
        $method = new \ReflectionMethod(PortalSsoSessionGuard::class, 'violation');
        $router = $this->createStub(\Symfony\Component\Routing\Generator\UrlGeneratorInterface::class);
        $guard = new PortalSsoSessionGuard(Sso::configuration(), new PortalSsoIdentities(Database::entityManager()), new \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage(), $router, new PortalSsoAudit());

        self::assertSame('malformed', $method->invoke($guard, ['x'] === $marker ? 'x' : $marker, 2));
    }

    public function testTheGuardsListenWhereTheyHaveTo(): void
    {
        self::assertSame(['onLoginSuccess', 0], PortalSsoSessionGuard::getSubscribedEvents()[LoginSuccessEvent::class]);
        self::assertSame(['onRequest', 0], PortalAccountGuard::getSubscribedEvents()['kernel.request']);
        self::assertSame(['onCheckPassport', 256], PortalAccountGuard::getSubscribedEvents()[CheckPassportEvent::class]);
    }
}
