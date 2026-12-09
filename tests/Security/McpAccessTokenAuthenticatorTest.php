<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\Security;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusAgentContracts\Context\AgentContext;
use Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiter;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiterFactory;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Sylius\Component\Core\Model\ChannelInterface;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\RateLimiter\LimiterInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authentication\AuthenticatorManager;

/**
 * This authenticator turns a bearer token into an admin identity on /_mcp, so
 * it is the boundary that decides whether a caller acts as a shop
 * administrator. Its 401 also carries the RFC 9728 pointer MCP clients follow
 * to find the authorization server — without it a client cannot discover how to
 * authenticate at all, so the header is part of the contract, not decoration.
 */
#[CoversClass(McpAccessTokenAuthenticator::class)]
final class McpAccessTokenAuthenticatorTest extends TestCase
{
    public function testItClaimsRequestsCarryingABearerToken(): void
    {
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer tbmcp_abc');

        self::assertTrue($this->authenticator()->supports($request));
    }

    #[DataProvider('unsupportedAuthorizationHeaders')]
    public function testItIgnoresRequestsItCannotAuthenticate(?string $header): void
    {
        // Claiming a Basic or an absent credential would break other
        // authenticators on the same firewall.
        $request = new Request();
        if ($header !== null) {
            $request->headers->set('Authorization', $header);
        }

        self::assertFalse($this->authenticator()->supports($request));
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function unsupportedAuthorizationHeaders(): iterable
    {
        yield 'no header' => [null];
        yield 'basic auth' => ['Basic dXNlcjpwYXNz'];
        yield 'empty' => [''];
        yield 'bearer without a space' => ['Bearertbmcp_abc'];
    }

    public function testAValidTokenAuthenticatesAsItsOwningAdmin(): void
    {
        $admin = $this->admin('ohartwig');
        $passport = $this->authenticator($this->knownToken(), $admin)
            ->authenticate($this->bearerRequest());

        self::assertSame('ohartwig', $passport->getUser()->getUserIdentifier());
        self::assertSame($admin, $passport->getUser());
    }

    public function testAnInvalidTokenIsRefused(): void
    {
        // findValid() returns null for unknown, revoked and expired tokens
        // alike; all three must end here rather than authenticating.
        $this->expectException(CustomUserMessageAuthenticationException::class);
        $this->expectExceptionMessage('Invalid or expired MCP access token.');

        // No token resolves for this hash, which is what an unknown, revoked or
        // expired token looks like from here.
        $this->authenticator()->authenticate($this->bearerRequest());
    }

    public function testATokenWhoseOwnerWasDeletedIsRefused(): void
    {
        // Deleting an admin must revoke their access even though the token row
        // survives; otherwise the token authenticates as nobody.
        $this->expectException(CustomUserMessageAuthenticationException::class);
        $this->expectExceptionMessage('The MCP token owner no longer exists.');

        $this->authenticator($this->knownToken(), adminExists: false)
            ->authenticate($this->bearerRequest());
    }

    public function testTheTokenIsReadFromAnOrdinarySingleSpaceHeader(): void
    {
        // The common case. Slicing one character too far would eat the first
        // character of the token and every request would read as unauthorised.
        $raw = 'tbmcp_' . str_repeat('d', 64);
        $authenticator = $this->authenticator($this->knownToken(raw: $raw));

        $request = new Request();
        $request->headers->set('Authorization', 'Bearer ' . $raw);

        $passport = $authenticator->authenticate($request);

        self::assertSame('admin@example.test', $passport->getUser()->getUserIdentifier());
    }

    public function testTheTokenIsReadWithoutItsBearerPrefixAndSurroundingSpace(): void
    {
        // A mis-sliced header would send "earer tbmcp_…" to the manager, which
        // fails the prefix check and reads as an invalid token.
        // The repository only resolves the hash of the exactly-trimmed value, so
        // this passes only if the header was sliced and trimmed correctly.
        $raw = 'tbmcp_' . str_repeat('c', 64);
        $authenticator = $this->authenticator($this->knownToken(raw: $raw));

        $request = new Request();
        $request->headers->set('Authorization', 'Bearer   ' . $raw . '   ');

        $passport = $authenticator->authenticate($request);

        self::assertSame('admin@example.test', $passport->getUser()->getUserIdentifier());
    }

    public function testAFailedAuthenticationAnswers401(): void
    {
        $response = $this->authenticator()->onAuthenticationFailure(
            new Request(),
            new CustomUserMessageAuthenticationException('Invalid or expired MCP access token.'),
        );

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
    }

    public function testAFailedAuthenticationPointsAtTheProtectedResourceMetadata(): void
    {
        // RFC 9728. This header is how an MCP client discovers the authorization
        // server; without it the client has nowhere to go after a 401.
        $request = Request::create('https://shop.example/_mcp');

        $response = $this->authenticator()->onAuthenticationFailure(
            $request,
            new CustomUserMessageAuthenticationException('nope'),
        );

        self::assertSame(
            'Bearer error="invalid_token", resource_metadata="https://shop.example/.well-known/oauth-protected-resource/_mcp"',
            $response->headers->get('WWW-Authenticate'),
        );
    }

    /**
     * MCP authorization 2026-07-28, "Scope Selection Strategy": the challenge
     * names the scopes to ask for, so a client does not fall back to every
     * scope in scopes_supported.
     */
    public function testTheChallengeNamesTheScopesToRequest(): void
    {
        $authenticator = new McpAccessTokenAuthenticator($this->manager([]), $this->adminRepository($this->admin()), challengeScopes: ['mcp:read', 'mcp:write']);

        $response = $authenticator->start(Request::create('https://shop.example/_mcp'));

        self::assertSame(
            'Bearer resource_metadata="https://shop.example/.well-known/oauth-protected-resource/_mcp", scope="mcp:read mcp:write"',
            $response->headers->get('WWW-Authenticate'),
        );
    }

    public function testARefusedTokenIsChallengedWithInvalidTokenAndTheScopes(): void
    {
        $authenticator = new McpAccessTokenAuthenticator($this->manager([]), $this->adminRepository($this->admin()), challengeScopes: ['mcp']);

        $response = $authenticator->onAuthenticationFailure(
            Request::create('https://shop.example/_mcp'),
            new CustomUserMessageAuthenticationException('nope'),
        );

        self::assertSame(
            'Bearer error="invalid_token", resource_metadata="https://shop.example/.well-known/oauth-protected-resource/_mcp", scope="mcp"',
            $response->headers->get('WWW-Authenticate'),
        );
    }

    /** RFC 6750 §3.1: a request without credentials gets no error code. */
    public function testAMissingTokenCarriesNoErrorCode(): void
    {
        $response = $this->authenticator()->start(Request::create('https://shop.example/_mcp'));

        self::assertStringNotContainsString('error=', (string) $response->headers->get('WWW-Authenticate'));
    }

    /** A value that would break the quoted string never reaches the header. */
    public function testScopesThatCannotBeQuotedAreDropped(): void
    {
        $authenticator = new McpAccessTokenAuthenticator($this->manager([]), $this->adminRepository($this->admin()), challengeScopes: ['mcp', 'bad"scope', 'with space', 'back\\slash', 'mcp', '']);

        $header = (string) $authenticator->start(Request::create('https://shop.example/_mcp'))->headers->get('WWW-Authenticate');

        self::assertStringEndsWith(', scope="mcp"', $header);
    }

    public function testTheEntryPointAlsoAnswers401WithTheDiscoveryPointer(): void
    {
        // An unauthenticated request never reaches authenticate(), so the entry
        // point must carry the same pointer or discovery breaks for new clients.
        $response = $this->authenticator()->start(Request::create('https://shop.example/_mcp'));

        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertStringContainsString(
            'resource_metadata="https://shop.example/.well-known/oauth-protected-resource/_mcp"',
            (string) $response->headers->get('WWW-Authenticate'),
        );
    }

    public function testTheDiscoveryPointerFollowsTheRequestHost(): void
    {
        // Multi-tenant installs answer on several hosts; a hardcoded host would
        // send every client to one tenant's metadata.
        $response = $this->authenticator()->start(Request::create('https://other.example/_mcp'));

        self::assertStringContainsString('https://other.example/', (string) $response->headers->get('WWW-Authenticate'));
    }

    public function testTheFailureBodyNamesTheErrorWithoutLeakingTheToken(): void
    {
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer tbmcp_secret_value');

        $response = $this->authenticator()->onAuthenticationFailure(
            $request,
            new CustomUserMessageAuthenticationException('Invalid or expired MCP access token.'),
        );

        $body = (string) $response->getContent();

        self::assertStringContainsString('unauthorized', $body);
        self::assertStringNotContainsString('tbmcp_secret_value', $body);
    }

    public function testASuccessfulAuthenticationLetsTheRequestContinue(): void
    {
        // Returning a response here would answer the caller instead of running
        // the MCP controller they asked for.
        self::assertNull(
            $this->authenticator()->onAuthenticationSuccess(
                new Request(),
                $this->createStub(\Symfony\Component\Security\Core\Authentication\Token\TokenInterface::class),
                'mcp',
            ),
        );
    }

    /**
     * RFC 8707: a token bound to another resource is refused, however valid
     * it is otherwise.
     */
    public function testATokenForAnotherResourceIsRefused(): void
    {
        $token = new McpAccessToken(hash('sha256', self::RAW), 7, 'laptop', audience: 'https://other.example/_mcp');

        $this->expectException(CustomUserMessageAuthenticationException::class);
        $this->expectExceptionMessage('different resource');

        $this->authenticator($this->knownToken($token), resource: $this->resource())->authenticate($this->bearerRequest());
    }

    public function testATokenForThisResourceIsAccepted(): void
    {
        $token = new McpAccessToken(hash('sha256', self::RAW), 7, 'laptop', audience: 'https://shop.example/_mcp');

        $passport = $this->authenticator($this->knownToken($token), resource: $this->resource())->authenticate($this->bearerRequest());

        self::assertSame('admin@example.test', $passport->getUser()->getUserIdentifier());
    }

    /**
     * MCP authorization 2026-07-28: a server MUST validate that a token was
     * issued for it. A token bound to nothing is refused outright when no
     * grace is configured.
     */
    public function testATokenWithoutAudienceIsRefused(): void
    {
        $this->expectException(CustomUserMessageAuthenticationException::class);
        $this->expectExceptionMessage('not bound');

        $this->authenticator($this->knownToken(), resource: $this->resource())->authenticate($this->bearerRequest());
    }

    /** Within the grace it still works, and the operator is told which token it is — once. */
    public function testATokenWithoutAudienceIsAcceptedAndLoggedOnceDuringTheGrace(): void
    {
        $logger = new class extends \Psr\Log\AbstractLogger {
            /** @var list<array{string, string, array<mixed>}> */
            public array $records = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->records[] = [(string) $level, (string) $message, $context];
            }
        };
        $authenticator = $this->graceAuthenticator('2027-02-01', '2027-01-31 23:59:59', $logger);

        $authenticator->authenticate($this->bearerRequest());
        $passport = $authenticator->authenticate($this->bearerRequest());

        self::assertSame('admin@example.test', $passport->getUser()->getUserIdentifier());
        self::assertCount(1, $logger->records);
        self::assertSame('warning', $logger->records[0][0]);
        self::assertSame('laptop', $logger->records[0][2]['name']);
        self::assertSame('2027-02-01T00:00:00+00:00', $logger->records[0][2]['until']);
    }

    public function testATokenWithoutAudienceIsRefusedOnceTheGraceIsOver(): void
    {
        $this->expectException(CustomUserMessageAuthenticationException::class);

        $this->graceAuthenticator('2027-02-01', '2027-02-01 00:00:00')->authenticate($this->bearerRequest());
    }

    public function testAnUnparseableGraceEndRefuses(): void
    {
        $this->expectException(CustomUserMessageAuthenticationException::class);

        $this->graceAuthenticator('soon', '2026-01-01 00:00:00')->authenticate($this->bearerRequest());
    }

    public function testAGraceEndGivenAsADateObjectIsHonoured(): void
    {
        $authenticator = new McpAccessTokenAuthenticator(
            $this->manager($this->knownToken()),
            $this->adminRepository($this->admin()),
            $this->resource(),
            unboundTokensAcceptedUntil: new \DateTimeImmutable('+1 day'),
        );

        self::assertSame('admin@example.test', $authenticator->authenticate($this->bearerRequest())->getUser()->getUserIdentifier());
    }

    /** The grace never covers a token bound elsewhere. */
    public function testTheGraceDoesNotAdmitATokenForAnotherResource(): void
    {
        $token = new McpAccessToken(hash('sha256', self::RAW), 7, 'laptop', audience: 'https://other.example/_mcp');
        $authenticator = new McpAccessTokenAuthenticator(
            $this->manager($this->knownToken($token)),
            $this->adminRepository($this->admin()),
            $this->resource(),
            unboundTokensAcceptedUntil: '2999-01-01',
        );

        $this->expectException(CustomUserMessageAuthenticationException::class);
        $this->expectExceptionMessage('different resource');

        $authenticator->authenticate($this->bearerRequest());
    }

    private function graceAuthenticator(string $until, string $now, ?\Psr\Log\LoggerInterface $logger = null): McpAccessTokenAuthenticator
    {
        return new McpAccessTokenAuthenticator(
            $this->manager($this->knownToken()),
            $this->adminRepository($this->admin()),
            $this->resource(),
            unboundTokensAcceptedUntil: $until,
            logger: $logger,
            clock: static fn (): \DateTimeImmutable => new \DateTimeImmutable($now, new \DateTimeZone('UTC')),
        );
    }

    /**
     * The contract with koh/sylius-mcp: the scopes and the token's identity
     * travel as security-token attributes under these exact names.
     */
    public function testTheTokenFactsBecomeSecurityTokenAttributes(): void
    {
        $token = new McpAccessToken(hash('sha256', self::RAW), 7, 'laptop', ['mcp:read'], clientId: 'mcpc_x', audience: null);
        $authenticator = $this->authenticator($this->knownToken($token));

        $securityToken = $authenticator->createToken($authenticator->authenticate($this->bearerRequest()), 'mcp');

        self::assertSame(['mcp:read'], $securityToken->getAttribute('koh_mcp.scopes'));
        self::assertSame('mcpc_x', $securityToken->getAttribute('koh_mcp.client_id'));
        self::assertTrue($securityToken->hasAttribute('koh_mcp.token_id'));
        self::assertTrue($securityToken->hasAttribute('koh_mcp.audience'));
    }

    public function testTheCallersAddressIsRecordedOnTheToken(): void
    {
        $token = $this->validToken();
        $request = $this->bearerRequest();
        $request->server->set('REMOTE_ADDR', '198.51.100.23');

        $this->authenticator($this->knownToken($token))->authenticate($request);

        self::assertSame('198.51.100.23', $token->getLastUsedIp());
        self::assertNotNull($token->getLastUsedAt());
    }

    /**
     * AUD-068-F01, the reproduction of the finding: one token in a tight loop
     * against /_mcp. Run through Symfony's own authenticator manager, so a
     * response from onAuthenticationSuccess() really ends the request.
     */
    public function testATokenOverItsLimitIsAnswered429WithRetryAfter(): void
    {
        $manager = $this->firewall($this->authenticator(
            $this->knownToken($this->persistedToken(1)),
            rateLimiter: EndpointRateLimiterFactory::create(['mcp' => ['limit' => 3, 'interval' => '1 minute']], new ArrayAdapter()),
        ));

        for ($i = 0; $i < 3; ++$i) {
            self::assertNull($this->call($manager, $this->bearerRequest()), 'within the limit the request reaches the MCP controller');
        }
        $refused = $this->call($manager, $this->bearerRequest());

        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $refused?->getStatusCode());
        self::assertGreaterThan(0, (int) $refused->headers->get('Retry-After'));
    }

    public function testTwoTokensAreLimitedIndependently(): void
    {
        $other = 'tbmcp_'.str_repeat('b', 64);
        $manager = $this->firewall($this->authenticator(
            $this->knownToken($this->persistedToken(1)) + $this->knownToken($this->persistedToken(2, $other), $other),
            rateLimiter: EndpointRateLimiterFactory::create(['mcp' => ['limit' => 1, 'interval' => '1 minute']], new ArrayAdapter()),
        ));

        self::assertNull($this->call($manager, $this->bearerRequest()));
        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $this->call($manager, $this->bearerRequest())?->getStatusCode());
        self::assertNull($this->call($manager, $this->bearerRequest($other)), 'the second token still has its whole budget');
    }

    /** The limiter key goes into the cache; the bearer value must not. */
    public function testTheRawTokenNeverBecomesALimiterKey(): void
    {
        $keys = [];
        $spy = new class($keys) implements RateLimiterFactoryInterface {
            /** @param list<string|null> $keys */
            public function __construct(private array &$keys)
            {
            }

            public function create(?string $key = null): LimiterInterface
            {
                $this->keys[] = $key;

                return (new RateLimiterFactory(['id' => 'spy', 'policy' => 'sliding_window', 'limit' => 100, 'interval' => '1 minute'], new InMemoryStorage()))->create($key);
            }
        };
        $grant = new McpAccessToken(hash('sha256', self::RAW), 7, 'agent', refreshFamily: str_repeat('f', 32));
        $manager = $this->firewall($this->authenticator(
            $this->knownToken($grant),
            rateLimiter: new EndpointRateLimiter([EndpointRateLimiter::MCP => $spy]),
        ));

        self::assertNull($this->call($manager, $this->bearerRequest()));

        self::assertSame(['grant:'.str_repeat('f', 32)], $keys);
        self::assertStringNotContainsString(self::RAW, (string) $keys[0]);
    }

    /** No limiter configured (or limit 0): the authenticator behaves as before. */
    public function testWithoutALimiterEveryAuthenticatedRequestContinues(): void
    {
        $manager = $this->firewall($this->authenticator($this->knownToken($this->persistedToken(1))));

        for ($i = 0; $i < 20; ++$i) {
            self::assertNull($this->call($manager, $this->bearerRequest()));
        }
    }

    // --- helpers -------------------------------------------------------------

    private function persistedToken(int $id, string $raw = self::RAW): McpAccessToken
    {
        $token = new McpAccessToken(hash('sha256', $raw), 7, 'agent');
        (new \ReflectionProperty(McpAccessToken::class, 'id'))->setValue($token, $id);

        return $token;
    }

    private function firewall(McpAccessTokenAuthenticator $authenticator): AuthenticatorManager
    {
        return new AuthenticatorManager([$authenticator], new TokenStorage(), new EventDispatcher(), 'mcp');
    }

    private function call(AuthenticatorManager $manager, Request $request): ?Response
    {
        self::assertNotFalse($manager->supports($request));

        return $manager->authenticateRequest($request);
    }

    private function resource(): ResourceIndicator
    {
        $factory = $this->createStub(AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new AgentContext($this->createStub(ChannelInterface::class), 'https://shop.example', 'en_US'));

        return new ResourceIndicator($factory, '/_mcp');
    }

    private const RAW = 'tbmcp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private function bearerRequest(string $raw = self::RAW): Request
    {
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer ' . $raw);

        return $request;
    }

    private function validToken(int $adminUserId = 7): McpAccessToken
    {
        return new McpAccessToken(
            tokenHash: hash('sha256', self::RAW),
            adminUserId: $adminUserId,
            name: 'laptop',
        );
    }

    private function admin(string $identifier = 'admin@example.test'): AdminUserInterface
    {
        $admin = $this->createStub(AdminUserInterface::class);
        $admin->method('getUserIdentifier')->willReturn($identifier);
        $admin->method('isEnabled')->willReturn(true);

        return $admin;
    }

    /**
     * @return ObjectRepository<AdminUserInterface>
     */
    private function adminRepository(?AdminUserInterface $admin): ObjectRepository
    {
        $repository = $this->createStub(ObjectRepository::class);
        $repository->method('find')->willReturn($admin);

        return $repository;
    }

    /**
     * AccessTokenManager is final, so it is built for real over a stubbed entity
     * manager. The repository resolves a token only for the exact hash it is
     * keyed on, which means the manager's own prefix and hashing behaviour is
     * exercised rather than mocked away.
     *
     * @param array<string, McpAccessToken> $tokensByHash
     */
    private function manager(array $tokensByHash): AccessTokenManager
    {
        $repository = $this->createStub(EntityRepository::class);
        $repository->method('findOneBy')->willReturnCallback(
            static fn (array $criteria): ?McpAccessToken => $tokensByHash[$criteria['tokenHash']] ?? null,
        );

        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('getRepository')->willReturn($repository);

        return new AccessTokenManager($entityManager);
    }

    /**
     * @param array<string, McpAccessToken>|null $tokensByHash null means no token resolves at all
     */
    private function authenticator(
        ?array $tokensByHash = null,
        ?AdminUserInterface $admin = null,
        bool $adminExists = true,
        ?ResourceIndicator $resource = null,
        ?EndpointRateLimiter $rateLimiter = null,
    ): McpAccessTokenAuthenticator {
        return new McpAccessTokenAuthenticator(
            $this->manager($tokensByHash ?? []),
            $this->adminRepository($adminExists ? ($admin ?? $this->admin()) : null),
            $resource,
            $rateLimiter,
        );
    }

    /**
     * @return array<string, McpAccessToken>
     */
    private function knownToken(?McpAccessToken $token = null, string $raw = self::RAW): array
    {
        return [hash('sha256', $raw) => $token ?? $this->validToken()];
    }
}
