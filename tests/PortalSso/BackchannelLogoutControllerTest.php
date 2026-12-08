<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalSso\BackchannelLogoutController;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\FixedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/** OpenID Connect Back-Channel Logout 1.0 §2.6, one refusal per rule. */
#[CoversClass(BackchannelLogoutController::class)]
final class BackchannelLogoutControllerTest extends TestCase
{
    private EntityManagerInterface $entityManager;

    private PortalSsoIdentities $identities;

    private PortalSsoIdentity $identity;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->identities = new PortalSsoIdentities($this->entityManager);
        $this->identity = new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 100, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', PortalLinkService::at(time()));
        $this->identities->save($this->identity);
    }

    private function post(?string $token, ?string $caller = PortalKeys::CLIENT_SPIFFE_ID, ?PortalSsoConfiguration $configuration = null, ?PortalExchangeConfiguration $trust = null): Response
    {
        $trust ??= Sso::trust();
        $controller = new BackchannelLogoutController(
            $configuration ?? Sso::configuration(),
            $trust,
            new FixedClientIdentityProvider($caller),
            new PortalJwtVerifier($trust, new PortalKeySet($trust)),
            new PortalReplayGuard($this->entityManager->getConnection()),
            $this->identities,
            new PortalSsoAudit(Sso::logger($this->records)),
        );

        return $controller(Request::create('/_portal/backchannel-logout', 'POST', null === $token ? [] : ['logout_token' => $token]));
    }

    public function testALogoutMovesThePersonsEpoch(): void
    {
        $response = $this->post(Sso::logoutToken());

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame(1, $this->identity->getEpoch());
        self::assertNotNull($this->identity->getLastLogoutAt());
        self::assertSame(['logout_received'], Sso::events($this->records));
        self::assertSame(100, $this->records[0]['context']['admin_user_id']);
    }

    /** Person-wide events (removal, role change, sign-out everywhere) name the person only. */
    public function testASubjectOnlyTokenEndsEverySessionOfThePerson(): void
    {
        $response = $this->post(Sso::logoutToken(['sid' => null]));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(1, $this->identity->getEpoch());
        self::assertSame(['logout_received'], Sso::events($this->records));

        self::assertSame(200, $this->post(Sso::logoutToken(['sid' => null]))->getStatusCode());
        self::assertSame(2, $this->identity->getEpoch(), 'each logout moves the epoch again');
    }

    public function testATokenWithoutSubjectIsRefusedEvenWithASessionId(): void
    {
        self::assertSame(400, $this->post(Sso::logoutToken(['sub' => null]))->getStatusCode());
        self::assertSame(0, $this->identity->getEpoch());
    }

    public function testAPersonWithoutAnAccountHereIsNoError(): void
    {
        self::assertSame(200, $this->post(Sso::logoutToken(['sub' => 'person-7']))->getStatusCode());
        self::assertSame(0, $this->identity->getEpoch());
    }

    public function testATokenNamingThisOrganisationAndTenantIsAccepted(): void
    {
        self::assertSame(200, $this->post(Sso::logoutToken(['org' => PortalKeys::ORGANISATION, 'tenant' => PortalKeys::TENANT]))->getStatusCode());
    }

    public function testARepeatedDeliveryIsAnsweredAsDoneAndChangesNothing(): void
    {
        $token = Sso::logoutToken();
        $this->post($token);

        self::assertSame(200, $this->post($token)->getStatusCode(), 'the portal retries anything but 2xx');
        self::assertSame(1, $this->identity->getEpoch());
        self::assertSame(['logout_received', 'logout_repeated'], Sso::events($this->records));
        self::assertSame(Sso::SUBJECT, $this->records[1]['context']['portal_subject']);
    }

    public function testOffIsNotFound(): void
    {
        self::assertSame(404, $this->post(Sso::logoutToken(), configuration: Sso::configuration(['enabled' => false]))->getStatusCode());
    }

    public function testOnlyTheAttestedPortalMayCall(): void
    {
        self::assertSame(401, $this->post(Sso::logoutToken(), null)->getStatusCode());
        self::assertSame(401, $this->post(Sso::logoutToken(), 'spiffe://platform.example/ns/kunde-x/sa/x-app')->getStatusCode());
        $noGatewayIdentity = new PortalExchangeConfiguration(issuer: PortalKeys::ISSUER, pinnedJwks: PortalKeys::jwks([PortalKeys::key('portal-2026-11')]), organisation: PortalKeys::ORGANISATION, tenant: PortalKeys::TENANT);
        self::assertSame(401, $this->post(Sso::logoutToken(), PortalKeys::CLIENT_SPIFFE_ID, trust: $noGatewayIdentity)->getStatusCode());
        self::assertSame(0, $this->identity->getEpoch());
        self::assertSame(['refused:logout_unattested_caller', 'refused:logout_unattested_caller', 'refused:logout_unattested_caller'], Sso::events($this->records));
    }

    public function testNoTokenIsRefused(): void
    {
        self::assertSame(400, $this->post(null)->getStatusCode());
        self::assertSame(['refused:logout_token_missing'], Sso::events($this->records));
    }

    /** @return iterable<string, array{string, string}> */
    public static function badTokens(): iterable
    {
        yield 'an id_token' => [Sso::idToken(), 'logout_token_wrong_token_type'];
        yield 'wrong audience' => [Sso::logoutToken(['aud' => 'other-tenant:sylius-admin']), 'logout_token_wrong_audience'];
        yield 'wrong issuer' => [Sso::logoutToken(['iss' => 'https://evil.example']), 'logout_token_wrong_issuer'];
        yield 'bad signature' => [substr(Sso::logoutToken(), 0, -6).'AAAAAA', 'logout_token_bad_signature'];
        yield 'expired' => [Sso::logoutToken([], time() - 700), 'logout_token_expired'];
        yield 'no jti' => [Sso::logoutToken(['jti' => null]), 'logout_token_malformed'];
        yield 'no sub' => [Sso::logoutToken(['sub' => null]), 'logout_token_malformed'];
        yield 'no events' => [Sso::logoutToken(['events' => null]), 'logout_token_events_missing'];
        yield 'another event' => [Sso::logoutToken(['events' => ['urn:example:other' => new \stdClass()]]), 'logout_token_events_missing'];
        yield 'event not an object' => [Sso::logoutToken(['events' => [BackchannelLogoutController::EVENT => 'yes']]), 'logout_token_events_missing'];
        yield 'with a nonce' => [Sso::logoutToken(['nonce' => 'n']), 'logout_token_nonce_present'];
        yield 'sid not a string' => [Sso::logoutToken(['sid' => 5]), 'logout_token_malformed'];
        yield 'another organisation' => [Sso::logoutToken(['org' => 'org-0815']), 'logout_token_wrong_organisation'];
        yield 'another tenant' => [Sso::logoutToken(['tenant' => 'other-tenant']), 'logout_token_wrong_tenant'];
    }

    #[DataProvider('badTokens')]
    public function testABadTokenIsRefused(string $token, string $reason): void
    {
        $response = $this->post($token);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('{"error":"invalid_request"}', $response->getContent());
        self::assertSame(0, $this->identity->getEpoch());
        self::assertSame(['refused:'.$reason], Sso::events($this->records));
    }
}
