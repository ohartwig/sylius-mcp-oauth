<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalSso\ClientAssertionSigner;
use Koh\SyliusMcpOAuth\PortalSso\IdTokenValidator;
use Koh\SyliusMcpOAuth\PortalSso\JitProvisioner;
use Koh\SyliusMcpOAuth\PortalSso\PortalPerson;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAuthenticator;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoBadge;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\PortalSso\PortalTokenClient;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;

#[CoversClass(PortalSsoAuthenticator::class)]
#[CoversClass(PortalSsoRefused::class)]
#[CoversClass(PortalSsoAudit::class)]
final class PortalSsoAuthenticatorTest extends TestCase
{
    private EntityManagerInterface $entityManager;

    private InMemoryAdminAccounts $accounts;

    private PortalSsoIdentities $identities;

    private Session $session;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    /** What the token endpoint answers; the nonce placeholder is filled in. */
    private ?\Closure $tokenEndpoint = null;

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->accounts = new InMemoryAdminAccounts();
        $this->identities = new PortalSsoIdentities($this->entityManager);
        $this->session = new Session(new MockArraySessionStorage());
    }

    private function authenticator(?PortalSsoConfiguration $configuration = null): PortalSsoAuthenticator
    {
        [$keyFile, $certFile] = ClientKeyFiles::files();
        $configuration ??= Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]);
        $trust = Sso::trust();
        $verifier = new PortalJwtVerifier($trust, new PortalKeySet($trust));
        $audit = new PortalSsoAudit(Sso::logger($this->records));
        $http = new MockHttpClient(fn (string $method, string $url, array $options): MockResponse => ($this->tokenEndpoint ?? static fn (): MockResponse => new MockResponse('', ['http_code' => 500]))($options));
        $links = new PortalLinkService($trust, $verifier, new PortalReplayGuard($this->entityManager->getConnection()), $this->entityManager, new AccessTokenManager($this->entityManager), new AccountStatusGuard());
        $router = $this->createStub(UrlGeneratorInterface::class);
        $router->method('generate')->willReturnCallback(static fn (string $route): string => '/route/'.$route);

        return new PortalSsoAuthenticator(
            $configuration,
            $trust,
            new PortalSsoFlow($configuration),
            new PortalTokenClient($configuration, new ClientAssertionSigner($configuration), $http),
            new IdTokenValidator($configuration, $trust, $verifier),
            new JitProvisioner($configuration, $this->accounts, $this->identities, $audit, $links),
            $this->identities,
            $audit,
            $router,
        );
    }

    /**
     * Start a sign-in, and have the portal answer the code with an id_token
     * for that sign-in's nonce.
     *
     * @param array<string, mixed> $claims
     */
    private function signIn(array $claims = [], ?PortalSsoConfiguration $configuration = null): Request
    {
        $url = (new PortalSsoFlow($configuration ?? Sso::configuration()))->begin($this->session, time());
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
        $this->tokenEndpoint = static fn (): MockResponse => new MockResponse((string) json_encode(['id_token' => Sso::idToken($claims, null, (string) $query['nonce'])]), ['http_code' => 200]);

        return $this->request(['code' => 'code-1', 'state' => (string) $query['state'], 'iss' => PortalKeys::ISSUER]);
    }

    /**
     * @param array<string, mixed> $query
     */
    private function request(array $query): Request
    {
        $request = new Request($query);
        $request->attributes->set('_route', PortalSsoFlow::CALLBACK_ROUTE);
        $request->setSession($this->session);

        return $request;
    }

    public function testOnlyTheCallbackIsHandled(): void
    {
        self::assertTrue($this->authenticator()->supports($this->request([])));
        $other = new Request();
        $other->attributes->set('_route', 'sylius_admin_login_check');
        self::assertFalse($this->authenticator()->supports($other));

        // A step-up belongs to the person signed in already, not to a sign-in.
        $url = (new PortalSsoFlow(Sso::configuration()))->begin($this->session, time(), ['binding' => str_repeat('a', 64), 'return' => '/admin/', 'identity_id' => 1]);
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
        self::assertFalse($this->authenticator()->supports($this->request(['state' => (string) $query['state']])));
        $post = $this->request([]);
        $post->setMethod('POST');
        self::assertFalse($this->authenticator()->supports($post));
    }

    public function testASignInGivesThePersonTheirAccountWithoutRememberMe(): void
    {
        $passport = $this->authenticator()->authenticate($this->signIn());

        $admin = $passport->getUser();
        self::assertSame(JitProvisioner::usernameOf(PortalKeys::ISSUER, Sso::SUBJECT), $admin->getUserIdentifier());
        self::assertSame($admin, $passport->getBadge(UserBadge::class)?->getUser());
        self::assertFalse($passport->hasBadge(RememberMeBadge::class), 'a portal sign-in never sets a remember-me cookie');
        $badge = $passport->getBadge(PortalSsoBadge::class);
        self::assertInstanceOf(PortalSsoBadge::class, $badge);
        self::assertTrue($badge->isResolved());
        self::assertSame(Sso::SUBJECT, $badge->subject);
        self::assertSame(0, $badge->epoch);
        self::assertSame('portal-session-0001', $badge->sessionId);
    }

    private function refusedWith(string $reason, Request $request, ?PortalSsoAuthenticator $authenticator = null): void
    {
        try {
            ($authenticator ?? $this->authenticator())->authenticate($request);
            self::fail('accepted');
        } catch (PortalSsoRefused $refused) {
            self::assertSame($reason, $refused->reason);
        }
    }

    public function testOffMeansNoSignIn(): void
    {
        $this->refusedWith('disabled', $this->signIn(), $this->authenticator(Sso::configuration(['enabled' => false])));
    }

    public function testNoSessionNoSignIn(): void
    {
        $request = new Request(['code' => 'c', 'state' => 's']);
        $request->attributes->set('_route', PortalSsoFlow::CALLBACK_ROUTE);

        $this->refusedWith('no_session', $request);
    }

    public function testThePortalsErrorIsTheRefusalAndSpendsTheState(): void
    {
        $url = (new PortalSsoFlow(Sso::configuration()))->begin($this->session, time());
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        $this->refusedWith('portal_access_denied', $this->request(['error' => 'access_denied', 'state' => $query['state']]));
        $this->refusedWith('state_unknown', $this->request(['code' => 'c', 'state' => $query['state']]));
        $this->refusedWith('portal_error', $this->request(['error' => 'Something <odd>']));
    }

    public function testACallbackWithoutCodeOrStateIsRefused(): void
    {
        $this->refusedWith('missing_code', $this->request(['state' => 's']));
        $this->refusedWith('missing_code', $this->request(['code' => 'c']));
        $this->refusedWith('missing_code', $this->request(['code' => ['c'], 'state' => 's']));
        $this->refusedWith('missing_code', $this->request(['code' => str_repeat('c', 3000), 'state' => 's']));
    }

    public function testAStateThisBrowserDidNotStartIsRefused(): void
    {
        $this->signIn();
        $this->refusedWith('state_unknown', $this->request(['code' => 'c', 'state' => 'forged-state']));
    }

    public function testARedirectNamingAnotherIssuerOrNoneIsAMixUp(): void
    {
        foreach (['https://evil.example', null] as $issuer) {
            $request = $this->signIn();
            if (null === $issuer) {
                $request->query->remove('iss');
            } else {
                $request->query->set('iss', $issuer);
            }
            $this->refusedWith('wrong_issuer_parameter', $request);
        }
        self::assertNull($this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT));
    }

    public function testTheTokenEndpointsRefusalIsTheSignInsRefusal(): void
    {
        $request = $this->signIn();
        $this->tokenEndpoint = static fn (): MockResponse => new MockResponse('{"error":"invalid_grant"}', ['http_code' => 400]);

        $this->refusedWith('token_endpoint_error', $request);
    }

    public function testAnIdTokenForAnotherSignInIsRefused(): void
    {
        $request = $this->signIn();
        $this->tokenEndpoint = static fn (): MockResponse => new MockResponse((string) json_encode(['id_token' => Sso::idToken([], null, 'someone-elses-nonce')]), ['http_code' => 200]);

        $this->refusedWith('id_token_wrong_nonce', $request);
        self::assertNull($this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT));
    }

    public function testAnUnmappedRoleSwitchesAnExistingPortalAccountOff(): void
    {
        $admin = $this->authenticator()->authenticate($this->signIn())->getUser();

        $this->refusedWith('role_not_mapped', $this->signIn(['org_role' => 'accounting']));

        $identity = $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertTrue($identity?->isDisabled());
        self::assertFalse($this->accounts->find((int) $identity?->getAdminUserId())?->isEnabled());
        self::assertSame($admin, $this->accounts->find((int) $identity?->getAdminUserId()));

        // A second refusal finds it off already.
        $this->refusedWith('role_not_mapped', $this->signIn(['org_role' => 'accounting']));
        self::assertSame(['jit_created', 'disabled'], Sso::events($this->records));
    }

    public function testAnUnmappedRoleWithoutAnAccountCreatesNone(): void
    {
        $this->refusedWith('role_not_mapped', $this->signIn(['org_role' => 'accounting']));

        self::assertNull($this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT));
        self::assertSame([], $this->accounts->admins);
    }

    /** @return list<McpPortalLink> */
    private function portalLinks(): array
    {
        /** @var list<McpPortalLink> $links */
        $links = $this->entityManager->getRepository(McpPortalLink::class)->findAll();

        return $links;
    }

    public function testThePlatformTeamSignsInAsAnAdminTiedToItsSubject(): void
    {
        $passport = $this->authenticator()->authenticate($this->signIn(['org_role' => null, 'operator' => true, 'amr' => ['hwk', 'user'], 'name' => 'Ops Person']));

        $admin = $passport->getUser();
        self::assertInstanceOf(AdminUserInterface::class, $admin);
        self::assertSame(JitProvisioner::usernameOf(PortalKeys::ISSUER, Sso::SUBJECT), $admin->getUserIdentifier());
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL'], $admin->getRoles());
        self::assertSame('Ops', $admin->getFirstName());
        self::assertStringStartsWith(JitProvisioner::PASSWORD_MARKER, (string) $admin->getPassword());

        $identity = $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertNotNull($identity);
        self::assertSame($admin->getId(), $identity->getAdminUserId());
        self::assertSame(PortalPerson::OPERATOR_ROLE, $identity->getOrgRole());

        self::assertSame(['jit_created', 'operator_login'], Sso::events($this->records));
        $login = $this->records[1]['context'];
        self::assertSame(Sso::SUBJECT, $login['portal_subject']);
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL'], $login['roles']);
        self::assertSame([], $this->portalLinks(), 'no MCP portal link for the platform team');

        // Every sign-in is its own record.
        $this->authenticator()->authenticate($this->signIn(['org_role' => null, 'operator' => true, 'amr' => ['hwk']]));
        self::assertSame(['jit_created', 'operator_login', 'operator_login'], Sso::events($this->records));
    }

    public function testAnOperatorWithoutAPasskeyGetsNoAccount(): void
    {
        $this->refusedWith('operator_not_passkey', $this->signIn(['org_role' => null, 'operator' => true, 'amr' => ['otp']]));

        self::assertNull($this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT));
        self::assertSame([], $this->accounts->admins);
    }

    public function testTheSameSubjectAsAMemberLaterIsNoAdminAgain(): void
    {
        [$keyFile, $certFile] = ClientKeyFiles::files();
        $configuration = Sso::configuration(['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile, 'roleMap' => ['editor' => ['ROLE_ORDER_MANAGEMENT']]]);
        $operator = $this->authenticator($configuration)->authenticate($this->signIn(['org_role' => null, 'operator' => true, 'amr' => ['hwk', 'user']], $configuration))->getUser();
        self::assertInstanceOf(AdminUserInterface::class, $operator);
        self::assertContains('ROLE_ADMIN_FULL', $operator->getRoles());

        // Now a member of the organisation (their own tenant): a normal sign-in.
        $member = $this->authenticator($configuration)->authenticate($this->signIn(['org_role' => 'editor'], $configuration))->getUser();

        self::assertInstanceOf(AdminUserInterface::class, $member);
        self::assertSame($operator->getId(), $member->getId());
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ORDER_MANAGEMENT'], $member->getRoles());
        self::assertSame('editor', $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getOrgRole());
        self::assertSame(['jit_created', 'operator_login', 'roles_changed'], Sso::events($this->records));
        self::assertSame(PortalPerson::OPERATOR_ROLE, $this->records[2]['context']['org_role_from']);
        self::assertCount(1, $this->portalLinks(), 'the member gets their MCP portal link');
    }

    public function testSuccessGoesWhereThePersonWantedOnThisHost(): void
    {
        $request = Request::create('https://shop.example.com/admin/sso/callback');
        $request->setSession($this->session);
        $token = new UsernamePasswordToken(new \Sylius\Component\Core\Model\AdminUser(), 'admin');

        $this->session->set('_security.admin.target_path', 'https://shop.example.com/admin/orders');
        self::assertSame('https://shop.example.com/admin/orders', $this->authenticator()->onAuthenticationSuccess($request, $token, 'admin')->headers->get('Location'));
        self::assertFalse($this->session->has('_security.admin.target_path'));

        foreach (['https://evil.example/admin', '//evil.example/x', '/admin\\@evil.example'] as $foreign) {
            $this->session->set('_security.admin.target_path', $foreign);
            self::assertSame('/route/sylius_admin_dashboard', $this->authenticator()->onAuthenticationSuccess($request, $token, 'admin')->headers->get('Location'), $foreign);
        }
        $this->session->set('_security.admin.target_path', '/admin/products');
        self::assertSame('/admin/products', $this->authenticator()->onAuthenticationSuccess($request, $token, 'admin')->headers->get('Location'));
        self::assertSame('/route/sylius_admin_dashboard', $this->authenticator()->onAuthenticationSuccess($request, $token, 'admin')->headers->get('Location'));
    }

    public function testFailureEndsOnTheLoginPageWithOneMessageAndTheReasonInTheAudit(): void
    {
        $response = $this->authenticator()->onAuthenticationFailure($this->request([]), new PortalSsoRefused('id_token_wrong_nonce'));

        self::assertSame('/route/sylius_admin_login', $response->headers->get('Location'));
        self::assertSame(['koh_mcp_oauth.portal_sso.refused'], $this->session->getFlashBag()->get('error'));
        self::assertSame(['refused:id_token_wrong_nonce'], Sso::events($this->records));
        self::assertSame('koh_mcp_oauth.portal_sso.refused', (new PortalSsoRefused('x'))->getMessageKey());

        $this->authenticator()->onAuthenticationFailure(new Request(), new DisabledException());
        self::assertSame(['refused:id_token_wrong_nonce', 'refused:account_status'], Sso::events($this->records));
    }
}
