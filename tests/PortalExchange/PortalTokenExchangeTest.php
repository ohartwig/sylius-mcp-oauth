<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusAgentContracts\Context\AgentContext;
use Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface;
use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusAgentContracts\Registry\AuthMethodRegistry;
use Koh\SyliusMcpOAuth\Controller\MetadataController;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiter;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiterFactory;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenExchange;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\ProxyAttestedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Sylius\Component\Core\Model\AdminUser;
use Sylius\Component\Core\Model\ChannelInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;

/**
 * The shop side of the portal gateway (THR-PMG-015 to -019, -026, -027,
 * -029), through the real token endpoint, the real authenticator and a real
 * database: an exchange succeeds only for a linked, active administrator,
 * through the gateway's client identity, once per subject token, for this
 * shop's organisation and resource — every other case is refused with a bare
 * OAuth error and a log record saying why. Mirrors the TYPO3 target's
 * PortalTokenExchangeTest.
 */
final class PortalTokenExchangeTest extends TestCase
{
    private const ADMIN = 2;

    private const OTHER_ADMIN = 3;

    private EntityManagerInterface $entityManager;

    private AccessTokenManager $accessTokens;

    /** @var array<int, AdminUser> */
    private array $admins = [];

    /** @var list<array{level: string, message: string, context: array<string, mixed>}> */
    private array $log = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->accessTokens = new AccessTokenManager($this->entityManager);
        foreach ([self::ADMIN, self::OTHER_ADMIN, 1] as $id) {
            $admin = new AdminUser();
            $admin->setEnabled(true);
            $admin->setEmail('admin'.$id.'@example.test');
            (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $id);
            $this->admins[$id] = $admin;
        }
    }

    // ------------------------------------------------------------- plumbing

    private function links(?PortalExchangeConfiguration $configuration = null): PortalLinkService
    {
        $configuration ??= PortalKeys::configuration();
        $verifier = new PortalJwtVerifier($configuration, new PortalKeySet($configuration));

        return new PortalLinkService($configuration, $verifier, new PortalReplayGuard($this->entityManager->getConnection()), $this->entityManager, $this->accessTokens, new AccountStatusGuard(), $this->logger());
    }

    /** @param array<string, mixed> $claims */
    private function link(string $ceiling = 'mcp:read mcp:write', int $admin = self::ADMIN, array $claims = []): McpPortalLink
    {
        return $this->links()->link(PortalKeys::linkRequest($claims), $admin, $this->admins[$admin], explode(' ', $ceiling), time());
    }

    private function exchangeService(?PortalExchangeConfiguration $configuration = null, ?VerifiedClientIdentityProvider $identity = null, ?int $now = null): PortalTokenExchange
    {
        $configuration ??= PortalKeys::configuration();
        $verifier = new PortalJwtVerifier($configuration, new PortalKeySet($configuration));
        $guard = new PortalReplayGuard($this->entityManager->getConnection());

        return new PortalTokenExchange(
            $configuration,
            $identity ?? new FixedClientIdentityProvider(PortalKeys::CLIENT_SPIFFE_ID),
            $verifier,
            $guard,
            new PortalLinkService($configuration, $verifier, $guard, $this->entityManager, $this->accessTokens, new AccountStatusGuard(), $this->logger()),
            $this->accessTokens,
            $this->adminRepository(),
            new AccountStatusGuard(),
            $this->resource(),
            $this->logger(),
            null === $now ? null : static fn (): int => $now,
        );
    }

    /**
     * @param array<string, mixed>|null $body null values remove a parameter
     */
    private function exchange(
        array $body = [],
        ?string $identity = PortalKeys::CLIENT_SPIFFE_ID,
        ?PortalExchangeConfiguration $configuration = null,
        ?int $now = null,
        ?EndpointRateLimiter $rateLimiter = null,
        ?VerifiedClientIdentityProvider $identityProvider = null,
        array $headers = [],
    ): Response {
        $controller = new TokenController(
            rateLimiter: $rateLimiter ?? new EndpointRateLimiter(),
            adminUsers: $this->adminRepository(),
            portalExchange: $this->exchangeService($configuration, $identityProvider ?? new FixedClientIdentityProvider($identity), $now),
        );

        return $controller($this->tokenRequest($body, $headers), new OAuthServer($this->entityManager), $this->accessTokens);
    }

    /**
     * @param array<string, mixed>  $body
     * @param array<string, string> $headers
     */
    private function tokenRequest(array $body = [], array $headers = []): Request
    {
        $body += [
            'grant_type' => PortalTokenExchange::GRANT_TYPE,
            'subject_token' => PortalKeys::subjectToken(),
            'subject_token_type' => PortalTokenExchange::SUBJECT_TOKEN_TYPE_JWT,
            'resource' => PortalKeys::AUDIENCE.'/_mcp',
            'scope' => 'mcp:read mcp:write',
        ];
        $request = Request::create('https://shop.example.com/mcp/oauth/token', 'POST', array_filter($body, static fn (mixed $value): bool => null !== $value), server: ['REMOTE_ADDR' => '10.42.3.4']);
        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return $request;
    }

    /** @return array<string, mixed> */
    private function json(Response $response): array
    {
        $decoded = json_decode((string) $response->getContent(), true);
        self::assertIsArray($decoded);

        return $decoded;
    }

    private function assertError(string $error, Response $response, int $status = 400): void
    {
        $json = $this->json($response);
        self::assertSame($status, $response->getStatusCode(), (string) json_encode($json));
        self::assertSame($error, $json['error']);
        self::assertArrayNotHasKey('access_token', $json);
    }

    private function lastRefusalReason(): string
    {
        $records = array_values(array_filter($this->log, static fn (array $record): bool => 'koh_mcp_oauth.token_exchange' === $record['message']));
        $last = end($records);
        self::assertIsArray($last);
        self::assertSame('refused', $last['context']['outcome']);

        return (string) $last['context']['reason'];
    }

    /** The bearer token at /_mcp: the passport, or null when it is refused. */
    private function authenticate(string $token, ?PortalExchangeConfiguration $configuration = null): ?Passport
    {
        $authenticator = new McpAccessTokenAuthenticator(
            $this->accessTokens,
            $this->adminRepository(),
            $this->resource(),
            null,
            new AccountStatusGuard(),
            $this->links($configuration),
        );
        $request = Request::create('https://shop.example.com/_mcp', 'POST');
        $request->headers->set('Authorization', 'Bearer '.$token);
        try {
            return $authenticator->authenticate($request);
        } catch (AuthenticationException) {
            return null;
        }
    }

    private function storedToken(string $raw): McpAccessToken
    {
        $token = $this->entityManager->getRepository(McpAccessToken::class)->findOneBy(['tokenHash' => hash('sha256', $raw)]);
        self::assertInstanceOf(McpAccessToken::class, $token);

        return $token;
    }

    /** @return ObjectRepository<AdminUser> */
    private function adminRepository(): ObjectRepository
    {
        $repository = $this->createStub(ObjectRepository::class);
        $repository->method('find')->willReturnCallback(fn (mixed $id): ?AdminUser => $this->admins[(int) $id] ?? null);

        return $repository;
    }

    private function resource(): ResourceIndicator
    {
        $factory = $this->createStub(AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new AgentContext($this->createStub(ChannelInterface::class), PortalKeys::AUDIENCE, 'de_DE'));

        return new ResourceIndicator($factory, '/_mcp');
    }

    private function logger(): AbstractLogger
    {
        $log = &$this->log;

        return new class($log) extends AbstractLogger {
            /** @param list<array{level: string, message: string, context: array<string, mixed>}> $log */
            public function __construct(private array &$log)
            {
            }

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->log[] = ['level' => (string) $level, 'message' => (string) $message, 'context' => $context];
            }
        };
    }

    private function metadata(?PortalExchangeConfiguration $configuration): MetadataController
    {
        $factory = $this->createStub(AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new AgentContext($this->createStub(ChannelInterface::class), PortalKeys::AUDIENCE, 'de_DE'));

        return new MetadataController($factory, new AuthMethodRegistry([]), new AgentJsonResponder(), '/_mcp', false, false, $configuration);
    }

    // ---------------------------------------------------------------- tests

    /**
     * THR-PMG-015: one exchange, one five-minute token naming the linked
     * administrator, bound to this shop's /_mcp, no refresh token.
     */
    public function testALinkedPersonGetsAShortLivedTokenOfTheirOwnAccount(): void
    {
        $link = $this->link();

        $response = $this->exchange();
        $json = $this->json($response);

        self::assertSame(200, $response->getStatusCode(), (string) json_encode($json));
        self::assertSame('Bearer', $json['token_type']);
        self::assertSame(300, $json['expires_in']);
        self::assertSame('urn:ietf:params:oauth:token-type:access_token', $json['issued_token_type']);
        self::assertSame('mcp:read mcp:write', $json['scope']);
        self::assertArrayNotHasKey('refresh_token', $json);
        self::assertTrue($response->headers->hasCacheControlDirective('no-store'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));

        $token = $this->storedToken($json['access_token']);
        self::assertSame(self::ADMIN, $token->getAdminUserId());
        self::assertSame(PortalKeys::AUDIENCE.'/_mcp', $token->getAudience());
        self::assertSame($link->getId(), $token->getPortalLinkId());
        self::assertNull($token->getRefreshFamily());
        self::assertEqualsWithDelta(time() + 300, $token->getExpiresAt()?->getTimestamp(), 5);
        self::assertSame('assistant-client-1', $token->getAct()['client_id'] ?? null);
        self::assertSame('grant-8', $token->getAct()['grant'] ?? null);
        self::assertNotNull($this->authenticate($json['access_token']), 'the token works at /_mcp');
    }

    /**
     * THR-PMG-026: the token carries the actor, the exchange id (the subject
     * token's jti, which the portal records too) and the link to the
     * security token, under the names sylius-mcp reads for its audit.
     */
    public function testTheExchangedTokenCarriesActorExchangeIdAndLinkForTheAudit(): void
    {
        $link = $this->link();
        $subjectToken = PortalKeys::subjectToken(['jti' => 'exchange-0123456789abcdef']);
        $token = $this->json($this->exchange(['subject_token' => $subjectToken]))['access_token'];

        $passport = $this->authenticate($token);
        self::assertNotNull($passport);
        $securityToken = (new McpAccessTokenAuthenticator($this->accessTokens, $this->adminRepository()))->createToken($passport, 'mcp');

        self::assertSame('exchange-0123456789abcdef', $securityToken->getAttribute('koh_mcp.exchange_id'));
        self::assertSame($link->getId(), $securityToken->getAttribute('koh_mcp.portal_link'));
        self::assertSame(['sub' => 'portal-gateway', 'grant' => 'grant-8', 'client_id' => 'assistant-client-1'], $securityToken->getAttribute('koh_mcp.act'));
        self::assertSame(['mcp:read', 'mcp:write'], $securityToken->getAttribute('koh_mcp.scopes'));
        self::assertSame('portal-link:'.$link->getId(), $securityToken->getAttribute('koh_mcp.rate_limit_key'), 'the MCP budget belongs to the link, not to each five-minute token');

        $allowed = array_values(array_filter($this->log, static fn (array $r): bool => 'koh_mcp_oauth.token_exchange' === $r['message'] && 'allowed' === $r['context']['outcome']));
        self::assertSame('exchange-0123456789abcdef', $allowed[0]['context']['exchange_id']);
        self::assertStringNotContainsString($token, (string) json_encode($this->log), 'no token value in the log');
        self::assertStringNotContainsString($subjectToken, (string) json_encode($this->log));
    }

    public function testATokenOfTheOAuthFlowCarriesNoExchangeAttributes(): void
    {
        $issued = $this->accessTokens->create(self::ADMIN, 'Claude', ['mcp:read'], audience: 'https://shop.example.com/_mcp');
        $passport = $this->authenticate($issued['token']);
        self::assertNotNull($passport);
        $securityToken = (new McpAccessTokenAuthenticator($this->accessTokens, $this->adminRepository()))->createToken($passport, 'mcp');

        self::assertNull($securityToken->getAttribute('koh_mcp.act'));
        self::assertNull($securityToken->getAttribute('koh_mcp.exchange_id'));
        self::assertNull($securityToken->getAttribute('koh_mcp.portal_link'));
    }

    /**
     * THR-PMG-029: without the gateway's client identity, invalid_client —
     * before the subject token is even looked at, so its jti is not spent.
     */
    public function testAnExchangeWithoutTheGatewaysClientIdentityIsInvalidClient(): void
    {
        $refused = $this->exchange(identity: null)->headers;
        self::assertTrue($refused->hasCacheControlDirective('no-store'));
        self::assertSame('no-cache', $refused->get('Pragma'));

        $this->link();
        $subjectToken = PortalKeys::subjectToken();

        $this->assertError('invalid_client', $this->exchange(['subject_token' => $subjectToken], null), 401);
        self::assertSame('no_client_identity', $this->lastRefusalReason());
        $this->assertError('invalid_client', $this->exchange(['subject_token' => $subjectToken], 'spiffe://platform.example/ns/other/sa/app'), 401);
        self::assertSame('wrong_client_identity', $this->lastRefusalReason());

        self::assertSame(200, $this->exchange(['subject_token' => $subjectToken])->getStatusCode(), 'the jti was not spent by the refused attempts');
    }

    /**
     * THR-PMG-029 through the shipped provider: an identity header from the
     * public route, without the proxy's proof, authenticates nothing.
     */
    public function testTheShippedProviderBelievesTheIdentityHeaderOnlyWithTheProxysProof(): void
    {
        $this->link();
        $secret = str_repeat('s', 40);
        $provider = new ProxyAttestedClientIdentityProvider(PortalKeys::configuration(), static fn (string $name): string|false => 'MCP_PORTAL_CLIENT_IDENTITY_PROOF' === $name ? $secret : false);
        $identity = ['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID];

        $this->assertError('invalid_client', $this->exchange(identityProvider: $provider, headers: $identity), 401);
        $response = $this->exchange(identityProvider: $provider, headers: $identity + ['X-Koh-Client-Identity-Proof' => $secret]);
        self::assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    }

    public function testErrorsSayNothingAboutWhichCheckFailed(): void
    {
        $json = $this->json($this->exchange());

        self::assertSame(['error' => 'invalid_grant', 'error_description' => 'The subject token was not accepted'], $json);
        self::assertSame('no_active_link', $this->lastRefusalReason());

        $this->link();
        foreach ([
            [['subject_token' => PortalKeys::subjectToken(['aud' => 'https://other.example.com'])], 'wrong_audience'],
            [['subject_token' => PortalKeys::subjectToken([], null, 'unknown-kid')], 'unknown_key'],
            [['subject_token' => PortalKeys::subjectToken(['org' => 'org-0815'])], 'wrong_organisation'],
        ] as [$body, $reason]) {
            self::assertSame(['error' => 'invalid_grant', 'error_description' => 'The subject token was not accepted'], $this->json($this->exchange($body)));
            self::assertSame($reason, $this->lastRefusalReason());
        }
    }

    /**
     * Claims as a function of the test's own instant.
     *
     * @return iterable<string, array{\Closure(int): array<string, mixed>, string}>
     */
    public static function refusedSubjectTokens(): iterable
    {
        yield 'expired' => [static fn (int $now): array => ['iat' => $now - 300, 'exp' => $now - 240], 'expired'];
        yield 'lives longer than a minute' => [static fn (int $now): array => ['iat' => $now, 'exp' => $now + 600], 'lifetime_too_long'];
        yield 'issued in the future' => [static fn (int $now): array => ['iat' => $now + 120, 'nbf' => $now, 'exp' => $now + 170], 'not_yet_valid'];
        yield 'another audience' => [static fn (int $now): array => ['aud' => 'https://other.example.com'], 'wrong_audience'];
        yield 'another issuer' => [static fn (int $now): array => ['iss' => 'https://evil.example'], 'wrong_issuer'];
        yield 'another organisation' => [static fn (int $now): array => ['org' => 'org-0815'], 'wrong_organisation'];
        yield 'no actor' => [static fn (int $now): array => ['act' => null], 'act_missing'];
        yield 'an incomplete actor' => [static fn (int $now): array => ['act' => ['sub' => 'portal-gateway']], 'act_missing'];
        yield 'the broad mcp scope in the grant' => [static fn (int $now): array => ['scope' => 'mcp'], 'malformed'];
    }

    /**
     * THR-PMG-015 / -018: expired, foreign-audience and foreign-organisation
     * subject tokens are refused.
     *
     * @param \Closure(int): array<string, mixed> $claims
     */
    #[DataProvider('refusedSubjectTokens')]
    public function testARefusedSubjectTokenIsAnInvalidGrant(\Closure $claims, string $reason): void
    {
        $this->link();
        $now = time();

        $this->assertError('invalid_grant', $this->exchange(['subject_token' => PortalKeys::subjectToken($claims($now), $now)], now: $now));
        self::assertSame($reason, $this->lastRefusalReason());
    }

    /** A shop the platform binds by tenant key only: the `tenant` claim must be its own. */
    public function testATenantBoundShopAcceptsOnlyItsOwnTenant(): void
    {
        $configuration = PortalKeys::configuration(organisation: '', tenant: PortalKeys::TENANT);
        $this->links($configuration)->link(PortalKeys::linkRequest(['tenant' => PortalKeys::TENANT]), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read', 'mcp:write'], time());

        $now = time();
        foreach ([[], ['tenant' => 'other-tenant']] as $claims) {
            $this->assertError('invalid_grant', $this->exchange(['subject_token' => PortalKeys::subjectToken($claims, $now)], configuration: $configuration, now: $now));
            self::assertSame('wrong_tenant', $this->lastRefusalReason());
        }
        $this->assertError('invalid_grant', $this->exchange(['subject_token' => PortalKeys::subjectToken(['tenant' => 'Not a tenant!'], $now)], configuration: $configuration, now: $now));
        self::assertSame('malformed', $this->lastRefusalReason());

        $response = $this->exchange(['subject_token' => PortalKeys::subjectToken(['tenant' => PortalKeys::TENANT], $now)], configuration: $configuration, now: $now);
        self::assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    }

    public function testALinkRequestOfAnotherTenantLinksNothing(): void
    {
        $links = $this->links(PortalKeys::configuration(organisation: '', tenant: PortalKeys::TENANT));
        foreach ([[], ['tenant' => 'other-tenant']] as $claims) {
            try {
                $links->link(PortalKeys::linkRequest($claims), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], time());
                self::fail('Linked without the right tenant');
            } catch (PortalTokenRefused $refusal) {
                self::assertSame('wrong_tenant', $refusal->reason);
            }
        }
        self::assertSame([], $links->allLinks());
    }

    public function testAWrongAlgorithmIsRefused(): void
    {
        $this->link();
        $hmac = PortalKeys::hmac(['sub' => 'person-42'], str_repeat('k', 64), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']);

        $this->assertError('invalid_grant', $this->exchange(['subject_token' => $hmac]));
        self::assertSame('algorithm_not_allowed', $this->lastRefusalReason());
    }

    /** THR-PMG-016: after the portal rotated its key, a token of the old kid no longer exchanges. */
    public function testATokenOfARetiredKeyIsRefused(): void
    {
        $this->link();
        $rotated = PortalKeys::configuration(PortalKeys::jwks([PortalKeys::key('portal-2026-12')]));

        $this->assertError('invalid_grant', $this->exchange([], PortalKeys::CLIENT_SPIFFE_ID, $rotated));
        self::assertSame('unknown_key', $this->lastRefusalReason());
        self::assertSame(200, $this->exchange(['subject_token' => PortalKeys::subjectToken([], null, 'portal-2026-12')], PortalKeys::CLIENT_SPIFFE_ID, $rotated)->getStatusCode());
    }

    public function testASubjectTokenWorksOnce(): void
    {
        $this->link();
        $subjectToken = PortalKeys::subjectToken();

        self::assertSame(200, $this->exchange(['subject_token' => $subjectToken])->getStatusCode());
        $this->assertError('invalid_grant', $this->exchange(['subject_token' => $subjectToken]));
        self::assertSame('replayed', $this->lastRefusalReason());
    }

    /**
     * THR-PMG-017: no link, a removed link, an expired link — refused. And a
     * removed link takes the tokens issued through it.
     */
    public function testWithoutAnActiveLinkThereIsNoToken(): void
    {
        $this->assertError('invalid_grant', $this->exchange());
        self::assertSame('no_active_link', $this->lastRefusalReason());

        $link = $this->link();
        $token = $this->json($this->exchange())['access_token'];
        self::assertNotNull($this->authenticate($token));

        self::assertTrue($this->links()->revoke((int) $link->getId(), self::ADMIN, false, time()));
        self::assertNull($this->authenticate($token), 'removing the link ends its tokens');
        self::assertTrue($this->storedToken($token)->isRevoked());
        $this->assertError('invalid_grant', $this->exchange());
        self::assertSame('no_active_link', $this->lastRefusalReason());

        $link = $this->link();
        $token = $this->json($this->exchange())['access_token'];
        (new \ReflectionProperty(McpPortalLink::class, 'expiresAt'))->setValue($link, PortalLinkService::at(time() - 1));
        $this->entityManager->flush();
        $this->assertError('invalid_grant', $this->exchange());
        self::assertSame('no_active_link', $this->lastRefusalReason());
        self::assertNull($this->authenticate($token), 'an expired link ends its tokens at the next use');
    }

    public function testALinkLastsTwelveMonths(): void
    {
        $now = time();
        $link = $this->links()->link(PortalKeys::linkRequest([], $now), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], $now);

        self::assertSame((new \DateTimeImmutable('@'.$now))->modify('+12 months')->getTimestamp(), $link->getExpiresAt()->getTimestamp());
    }

    /** AUD-011-F01 reused: a disabled administrator gets nothing, and loses what they have. */
    public function testADisabledAdministratorGetsNoTokenAndLosesTheOneTheyHave(): void
    {
        $this->link();
        $token = $this->json($this->exchange())['access_token'];
        $this->admins[self::ADMIN]->setEnabled(false);

        $this->assertError('invalid_grant', $this->exchange());
        self::assertSame('user_inactive', $this->lastRefusalReason());
        self::assertNull($this->authenticate($token));
    }

    /**
     * THR-PMG-019: the token never exceeds the link's ceiling nor the scope
     * the person granted in the portal; never the broad `mcp` scope.
     */
    public function testTheScopeNeverExceedsTheLinkCeilingOrThePortalGrant(): void
    {
        $this->link('mcp:read');
        self::assertSame('mcp:read', $this->json($this->exchange(['scope' => 'mcp:read mcp:write']))['scope'], 'the ceiling');

        $this->link('mcp:read mcp:write');
        self::assertSame('mcp:read', $this->json($this->exchange(['subject_token' => PortalKeys::subjectToken(['scope' => 'mcp:read']), 'scope' => 'mcp:read mcp:write']))['scope'], 'a portal grant without write yields read only');
        self::assertSame('mcp:read', $this->json($this->exchange(['scope' => '']))['scope'], 'no scope means read');
        self::assertSame('mcp:read mcp:write', $this->json($this->exchange(['scope' => 'mcp:write']))['scope'], 'write implies read');

        $this->assertError('invalid_scope', $this->exchange(['scope' => 'mcp:admin']));
        $this->assertError('invalid_scope', $this->exchange(['scope' => 'mcp']));
        self::assertSame(['error' => 'invalid_scope', 'error_description' => 'Unknown scope'], $this->json($this->exchange(['scope' => 'mcp'])));
    }

    public function testAWrongResourceIsAnInvalidTarget(): void
    {
        $this->link();

        $this->assertError('invalid_target', $this->exchange(['resource' => 'https://other.example.com/_mcp']));
        $this->assertError('invalid_target', $this->exchange(['resource' => PortalKeys::AUDIENCE.'/mcp']));
        $this->assertError('invalid_target', $this->exchange(['resource' => null]));
    }

    /** An audience that is not the channel's URL would mint tokens /_mcp refuses; the exchange refuses first. */
    public function testAnAudienceThatIsNotThisShopsResourceIsAnInvalidTarget(): void
    {
        $configuration = new PortalExchangeConfiguration(
            issuer: PortalKeys::ISSUER,
            pinnedJwks: PortalKeys::jwks([PortalKeys::key('portal-2026-11')]),
            audience: 'https://admin.shop.example.com',
            organisation: PortalKeys::ORGANISATION,
            clientSpiffeId: PortalKeys::CLIENT_SPIFFE_ID,
        );

        $this->assertError('invalid_target', $this->exchange(['resource' => 'https://admin.shop.example.com/_mcp'], configuration: $configuration));
        self::assertSame('audience_not_this_resource', $this->lastRefusalReason());
    }

    public function testMalformedRequestsAreInvalidRequests(): void
    {
        $this->link();

        $this->assertError('invalid_request', $this->exchange(['subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token']));
        $this->assertError('invalid_request', $this->exchange(['subject_token' => '']));
        $this->assertError('invalid_request', $this->exchange(['subject_token' => ['a', 'b']]));
        $this->assertError('invalid_request', $this->exchange(['actor_token' => 'x', 'actor_token_type' => PortalTokenExchange::SUBJECT_TOKEN_TYPE_JWT]));
        $this->assertError('invalid_request', $this->exchange(['requested_token_type' => 'urn:ietf:params:oauth:token-type:refresh_token']));
    }

    /**
     * THR-PMG-027: without the configuration the grant does not exist, the
     * metadata does not name it, and tokens already exchanged stop working.
     */
    public function testWithoutConfigurationTheGrantDoesNotExist(): void
    {
        $this->link();
        $token = $this->json($this->exchange())['access_token'];
        $removed = new PortalExchangeConfiguration();

        $this->assertError('unsupported_grant_type', $this->exchange(configuration: $removed));
        self::assertNotContains(PortalTokenExchange::GRANT_TYPE, $this->json($this->metadata($removed)->authorizationServer(new Request()))['grant_types_supported']);
        self::assertNotContains(PortalTokenExchange::GRANT_TYPE, $this->json($this->metadata(null)->authorizationServer(new Request()))['grant_types_supported']);
        self::assertNull($this->authenticate($token, $removed), 'an exchanged token fails closed without the configuration');
    }

    public function testTheGrantIsAdvertisedWhereItIsConfigured(): void
    {
        self::assertContains(PortalTokenExchange::GRANT_TYPE, $this->json($this->metadata(PortalKeys::configuration())->authorizationServer(new Request()))['grant_types_supported']);
    }

    /** Every exchange comes from the proxy's address: a bucket of its own, apart from the OAuth clients'. */
    public function testTheExchangeHasItsOwnRateLimit(): void
    {
        $this->link();
        $limiter = EndpointRateLimiterFactory::create([
            'token' => ['limit' => 1, 'interval' => '1 minute'],
            'exchange' => ['limit' => 2, 'interval' => '1 minute'],
        ], new ArrayAdapter());
        $limiter->check('token', $this->tokenRequest());
        self::assertNotNull($limiter->check('token', $this->tokenRequest()), 'the token bucket is empty');

        self::assertSame(200, $this->exchange(rateLimiter: $limiter)->getStatusCode());
        self::assertSame(200, $this->exchange(rateLimiter: $limiter)->getStatusCode());
        self::assertSame(429, $this->exchange(rateLimiter: $limiter)->getStatusCode());
    }

    // ----------------------------------------------------------------- links

    public function testALinkRequestWorksOnceAndNotAsASubjectToken(): void
    {
        $request = PortalKeys::linkRequest();
        $this->links()->link($request, self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], time());

        try {
            $this->links()->link($request, self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], time());
            self::fail('A link request was accepted twice');
        } catch (PortalTokenRefused $refusal) {
            self::assertSame('replayed', $refusal->reason);
        }

        $this->assertError('invalid_grant', $this->exchange(['subject_token' => PortalKeys::linkRequest()]));
        self::assertSame('wrong_token_type', $this->lastRefusalReason());
    }

    public function testALinkRequestOfAnotherOrganisationOrAnExpiredOneLinksNothing(): void
    {
        $now = time();
        foreach ([[['org' => 'org-0815'], 'wrong_organisation'], [['iat' => $now - 900, 'exp' => $now - 300], 'expired'], [['iat' => $now, 'exp' => $now + 3600], 'lifetime_too_long']] as [$claims, $reason]) {
            try {
                $this->links()->link(PortalKeys::linkRequest($claims, $now), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], $now);
                self::fail('Linked with '.$reason);
            } catch (PortalTokenRefused $refusal) {
                self::assertSame($reason, $refusal->reason);
            }
        }
        self::assertSame([], $this->links()->allLinks());
    }

    public function testADisabledAdministratorCannotLink(): void
    {
        $this->admins[self::ADMIN]->setEnabled(false);

        $this->expectExceptionObject(PortalTokenRefused::grant('user_inactive'));
        $this->link();
    }

    /** One portal identity, one active link: linking again (from any account) ends the previous link and its tokens. */
    public function testLinkingAgainReplacesThePreviousLink(): void
    {
        $first = $this->link('mcp:read mcp:write', self::OTHER_ADMIN);
        $token = $this->json($this->exchange())['access_token'];
        $second = $this->link('mcp:read', self::ADMIN);

        self::assertNull($this->authenticate($token));
        self::assertSame('relinked', $first->getRevokeReason());
        $active = $this->links()->findActive('person-42', PortalKeys::ORGANISATION, time());
        self::assertNotNull($active);
        self::assertSame($second->getId(), $active->getId());

        $json = $this->json($this->exchange());
        self::assertSame(self::ADMIN, $this->storedToken($json['access_token'])->getAdminUserId());
        self::assertSame('mcp:read', $json['scope']);
    }

    public function testAnAdministratorRemovesOnlyTheirOwnLinksAndAFullAdministratorAny(): void
    {
        $link = $this->link();

        self::assertFalse($this->links()->revoke((int) $link->getId(), self::OTHER_ADMIN, false, time()), 'someone else\'s link');
        self::assertTrue($this->links()->revoke((int) $link->getId(), self::OTHER_ADMIN, true, time()), 'with the overview role');
        self::assertFalse($this->links()->revoke((int) $link->getId(), self::OTHER_ADMIN, true, time()), 'already removed');
    }
}
