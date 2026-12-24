<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\Controller;

use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\Query;
use Koh\SyliusAgentContracts\Context\AgentContextFactory;
use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusAgentContracts\Registry\AuthMethodRegistry;
use Koh\SyliusMcpOAuth\Controller\AuthorizeController;
use Koh\SyliusMcpOAuth\Controller\MetadataController;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use Koh\SyliusMcpOAuth\OAuth\RefreshTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Channel\Context\ChannelContextInterface;
use Sylius\Component\Channel\Repository\ChannelRepositoryInterface;
use Sylius\Component\Core\Model\AdminUser;
use Sylius\Component\Core\Model\ChannelInterface;
use Sylius\Component\Locale\Context\LocaleContextInterface;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

/**
 * The whole sign-in, as a client runs it: 401 challenge, both metadata
 * documents, consent, code, token, /_mcp. The consent screen
 * is reached where the metadata says it is, on the admin host.
 */
#[CoversClass(AuthorizationServer::class)]
#[CoversClass(ResourceIndicator::class)]
#[CoversClass(MetadataController::class)]
#[CoversClass(AuthorizeController::class)]
#[CoversClass(TokenController::class)]
#[CoversClass(McpAccessTokenAuthenticator::class)]
final class AdminHostSignInTest extends TestCase
{
    private const SHOP = 'shop.example';
    private const ADMIN = 'admin.example';
    private const OTHER = 'other-channel.example';
    private const CALLBACK = 'https://client.example/callback';
    private const VERIFIER = 'a-verifier-long-enough-to-be-realistic-0123456789';
    private const BOTH = 'https://shop.example/_mcp https://admin.example/_mcp';

    /** @var list<object> */
    private array $rows = [];
    private RequestStack $stack;
    private AgentContextFactory $contexts;
    private AuthorizationServer $authorizationServer;
    private ResourceIndicator $resource;
    private EntityManagerInterface $entityManager;
    private AdminUser $admin;

    protected function setUp(): void
    {
        $this->rows = [new McpOAuthClient('mcpc_abc', 'Client', [self::CALLBACK])];
        $this->stack = new RequestStack();
        $this->admin = new AdminUser();
        (new \ReflectionProperty($this->admin, 'id'))->setValue($this->admin, 7);
        $this->admin->setEnabled(true);
        $this->admin->setEmail('admin@shop.example');
        $this->admin->setUsername('admin@shop.example');
        $this->entityManager = $this->entityManager();
        $this->configure(new AuthorizationServer(self::ADMIN, self::SHOP));
    }

    /** @return iterable<string, array{string, bool, string}> */
    public static function clients(): iterable
    {
        yield 'shop URL, resource sent' => [self::SHOP, true, 'https://shop.example/_mcp'];
        yield 'shop URL, no resource' => [self::SHOP, false, self::BOTH];
        yield 'admin URL, resource sent' => [self::ADMIN, true, 'https://admin.example/_mcp'];
        yield 'admin URL, no resource' => [self::ADMIN, false, self::BOTH];
    }

    #[DataProvider('clients')]
    public function testAClientSignsInWithTheUrlItAlreadyHas(string $host, bool $sendsResource, string $audience): void
    {
        $server = $this->discover($host);
        self::assertSame('https://admin.example', $server['issuer']);

        $callback = $this->consent($server, $sendsResource ? ['resource' => $server['resource']] : []);
        self::assertSame($server['issuer'], $callback['iss']);

        $tokens = $this->token($server, ['grant_type' => 'authorization_code', 'code' => $callback['code'], 'redirect_uri' => self::CALLBACK, 'code_verifier' => self::VERIFIER]
            + ($sendsResource ? ['resource' => $server['resource']] : []));
        self::assertSame($audience, $this->audienceOf($tokens['access_token']));
        self::assertSame('accepted', $this->call($host, $tokens['access_token']));

        $refreshed = $this->token($server, ['grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token']] + ($sendsResource ? ['resource' => $server['resource']] : []));
        self::assertSame($audience, $this->audienceOf($refreshed['access_token']));
        self::assertSame('accepted', $this->call($host, $refreshed['access_token']));
    }

    /** RFC 8414 §3.3: a client compares the issuer with the URL it took from the resource metadata. */
    public function testBothHostsNameOneAuthorizationServer(): void
    {
        foreach ([self::SHOP, self::ADMIN] as $host) {
            $resource = $this->json("https://$host/.well-known/oauth-protected-resource/_mcp", 'protectedResource');
            $server = $this->json("https://$host/.well-known/oauth-authorization-server", 'authorizationServer');

            self::assertSame("https://$host/_mcp", $resource['resource']);
            self::assertSame(['https://admin.example'], $resource['authorization_servers']);
            self::assertSame("https://$host/auth.md", $resource['resource_documentation']);
            self::assertSame('https://admin.example', $server['issuer']);
            self::assertSame('https://admin.example/admin/mcp/authorize', $server['authorization_endpoint']);
            self::assertSame('https://admin.example/mcp/oauth/token', $server['token_endpoint']);
            self::assertSame('https://admin.example/mcp/oauth/register', $server['registration_endpoint']);
            self::assertSame('https://admin.example/mcp/oauth/revoke', $server['revocation_endpoint']);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function foreignResources(): iterable
    {
        yield 'another site' => ['https://evil.example/_mcp'];
        yield 'another path' => ['https://shop.example/other'];
        yield 'a fragment' => ['https://shop.example/_mcp#x'];
        yield 'user information' => ['https://evil.example@shop.example/_mcp'];
        yield 'a longer host' => ['https://shop.example.evil.example/_mcp'];
        yield 'plain http' => ['http://shop.example/_mcp'];
        yield 'a channel that is not listed' => ['https://other-channel.example/_mcp'];
        yield 'a list' => [self::BOTH];
        yield 'a list with a foreign entry' => ['https://shop.example/_mcp https://evil.example/_mcp'];
    }

    #[DataProvider('foreignResources')]
    public function testAForeignResourceIsRefused(string $resource): void
    {
        $server = $this->discover(self::SHOP);

        $callback = $this->consent($server, ['resource' => $resource]);

        self::assertSame('invalid_target', $callback['error'] ?? null);
        self::assertArrayNotHasKey('code', $callback);
        self::assertSame($server['issuer'], $callback['iss']);
    }

    /** The request's host is not a source of resources: an unknown one gets the channel's answer. */
    public function testTheRequestHostAddsNoResource(): void
    {
        $callback = $this->consent(['authorize' => 'https://evil.example/admin/mcp/authorize'], ['resource' => 'https://evil.example/_mcp']);
        self::assertSame('invalid_target', $callback['error'] ?? null);

        $document = $this->json('https://evil.example/.well-known/oauth-protected-resource/_mcp', 'protectedResource');
        self::assertSame('https://shop.example/_mcp', $document['resource']);
        self::assertSame(['https://admin.example'], $document['authorization_servers']);
    }

    public function testATokenForOneHostIsRefusedAtTheOther(): void
    {
        foreach ([[self::SHOP, self::ADMIN], [self::ADMIN, self::SHOP]] as [$host, $other]) {
            $token = $this->accessToken("https://$host/_mcp");

            self::assertSame('accepted', $this->call($host, $token));
            self::assertSame('This MCP access token was issued for a different resource.', $this->call($other, $token));
        }
    }

    /** A sign-in without resource may be narrowed at the token endpoint; the refresh token keeps the grant (RFC 8707 §2.2). */
    public function testANamedResourceNarrowsTheAccessTokenOnly(): void
    {
        $server = $this->discover(self::SHOP);
        $callback = $this->consent($server);
        $tokens = $this->token($server, ['grant_type' => 'authorization_code', 'code' => $callback['code'], 'redirect_uri' => self::CALLBACK, 'code_verifier' => self::VERIFIER, 'resource' => 'https://SHOP.example/_mcp/']);

        self::assertSame('https://shop.example/_mcp', $this->audienceOf($tokens['access_token']));

        $refreshed = $this->token($server, ['grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token'], 'resource' => 'https://admin.example/_mcp']);
        self::assertSame('https://admin.example/_mcp', $this->audienceOf($refreshed['access_token']));
    }

    /** The audience is stored as the client spelled it; its later spelling may differ (RFC 3986 §6.2.2.1). */
    public function testTheSpellingOfTheResourceMayChangeBetweenTheSteps(): void
    {
        $server = $this->discover(self::SHOP);
        $callback = $this->consent($server, ['resource' => 'https://SHOP.example/_mcp/']);
        $tokens = $this->token($server, ['grant_type' => 'authorization_code', 'code' => $callback['code'], 'redirect_uri' => self::CALLBACK, 'code_verifier' => self::VERIFIER, 'resource' => 'https://shop.example/_mcp']);

        self::assertSame('https://SHOP.example/_mcp/', $this->audienceOf($tokens['access_token']));
        self::assertSame('accepted', $this->call(self::SHOP, $tokens['access_token']));
    }

    /** What an installation has in its database on the day the setting is switched on. */
    public function testOldGrantsKeepWorkingAndKeepTheirAudience(): void
    {
        $refreshTokens = new RefreshTokenManager($this->entityManager);
        $old = $refreshTokens->issue(RefreshTokenManager::newFamily(), 7, 'mcpc_abc', ['mcp'], 'https://shop.example/_mcp', 86400)['token'];

        // The client still knows the token endpoint on the shop host, or has discovered the new one.
        foreach (['https://shop.example/mcp/oauth/token', 'https://admin.example/mcp/oauth/token'] as $endpoint) {
            $tokens = $this->token(['token' => $endpoint], ['grant_type' => 'refresh_token', 'refresh_token' => $old]);
            self::assertSame('https://shop.example/_mcp', $this->audienceOf($tokens['access_token']));
            self::assertSame('accepted', $this->call(self::SHOP, $tokens['access_token']));
            $old = $tokens['refresh_token'];
        }

        $error = $this->token(['token' => 'https://admin.example/mcp/oauth/token'], ['grant_type' => 'refresh_token', 'refresh_token' => $old, 'resource' => 'https://admin.example/_mcp'], Response::HTTP_BAD_REQUEST);
        self::assertSame('invalid_target', $error['error']);
    }

    /** A client with the old metadata in its cache, before the proxy redirects: it expects the shop as issuer. */
    public function testConsentOnTheShopHostAnswersWithTheIssuerDiscoveredThere(): void
    {
        $callback = $this->consent(['authorize' => 'https://shop.example/admin/mcp/authorize'], ['resource' => 'https://shop.example/_mcp']);

        self::assertArrayHasKey('code', $callback);
        self::assertSame('https://shop.example', $callback['iss']);
    }

    /** A channel the operator did not list stays its own authorization server. */
    public function testAnUnlistedChannelDescribesItself(): void
    {
        $this->configure(new AuthorizationServer(self::ADMIN, self::OTHER));
        $server = $this->discover(self::SHOP);

        self::assertSame('https://shop.example', $server['issuer']);
        self::assertSame('https://shop.example/mcp/oauth/token', $server['token']);
    }

    /** Without the setting each host speaks for itself, as before. */
    public function testWithoutTheSettingNothingChanges(): void
    {
        $this->configure(new AuthorizationServer());

        foreach ([self::SHOP, self::ADMIN] as $host) {
            $server = $this->discover($host);
            self::assertSame("https://$host", $server['issuer']);
            self::assertSame("https://$host/admin/mcp/authorize", $server['authorize']);

            $callback = $this->consent($server);
            self::assertSame("https://$host", $callback['iss']);
            $tokens = $this->token($server, ['grant_type' => 'authorization_code', 'code' => $callback['code'], 'redirect_uri' => self::CALLBACK, 'code_verifier' => self::VERIFIER]);
            self::assertSame("https://$host/_mcp", $this->audienceOf($tokens['access_token']));
        }

        self::assertSame('invalid_target', $this->consent($this->discover(self::ADMIN), ['resource' => 'https://shop.example/_mcp'])['error'] ?? null);
    }

    private function configure(AuthorizationServer $authorizationServer): void
    {
        $channel = $this->createStub(ChannelInterface::class);
        $channel->method('getHostname')->willReturn(self::SHOP);
        $channel->method('getLocales')->willReturn(new ArrayCollection());
        $channelContext = $this->createStub(ChannelContextInterface::class);
        $channelContext->method('getChannel')->willReturn($channel);
        $locale = $this->createStub(LocaleContextInterface::class);
        $locale->method('getLocaleCode')->willReturn('en_US');

        $this->contexts = new AgentContextFactory($channelContext, $this->createStub(ChannelRepositoryInterface::class), $locale, $this->stack, 'https', false, self::ADMIN);
        $this->authorizationServer = $authorizationServer;
        $this->resource = new ResourceIndicator($this->contexts, '/_mcp', $authorizationServer);
    }

    /** @return array{resource: string, issuer: string, authorize: string, token: string} */
    private function discover(string $host): array
    {
        $challenge = $this->on(Request::create("https://$host/_mcp", 'POST'), fn (Request $r): Response => $this->authenticator()->start($r));
        self::assertSame(1, preg_match('/resource_metadata="([^"]+)"/', (string) $challenge->headers->get('WWW-Authenticate'), $match));
        $resource = $this->json($match[1], 'protectedResource');
        $issuer = $resource['authorization_servers'][0];
        $server = $this->json($issuer.'/.well-known/oauth-authorization-server', 'authorizationServer');
        self::assertSame($issuer, $server['issuer']);

        return ['resource' => $resource['resource'], 'issuer' => $server['issuer'], 'authorize' => $server['authorization_endpoint'], 'token' => $server['token_endpoint']];
    }

    /**
     * @param array{authorize: string}&array<string, string> $server
     * @param array<string, string>                          $extra
     *
     * @return array<string, string> the parameters the client gets back
     */
    private function consent(array $server, array $extra = []): array
    {
        $controller = new AuthorizeController(null, $this->resource, ['mcp'], $this->contexts);
        $tokens = new TokenStorage();
        $tokens->setToken(new UsernamePasswordToken($this->admin, 'admin', []));
        $csrf = $this->createStub(CsrfTokenManagerInterface::class);
        $csrf->method('isTokenValid')->willReturn(true);
        $container = new Container();
        $container->set('security.token_storage', $tokens);
        $container->set('security.csrf.token_manager', $csrf);
        $controller->setContainer($container);

        $request = Request::create($server['authorize'], 'POST', $extra + [
            'client_id' => 'mcpc_abc',
            'redirect_uri' => self::CALLBACK,
            'response_type' => 'code',
            'state' => 'xyz',
            'scope' => 'mcp',
            'code_challenge_method' => 'S256',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::VERIFIER, true)), '+/', '-_'), '='),
            'decision' => 'approve',
            '_csrf_token' => 'token',
        ]);
        $response = $this->on($request, fn (Request $r): Response => $controller($r, $this->server()));
        parse_str((string) parse_url((string) $response->headers->get('Location'), \PHP_URL_QUERY), $parameters);

        /** @var array<string, string> $parameters */
        return $parameters;
    }

    /**
     * @param array{token: string}&array<string, string> $server
     * @param array<string, string>                      $parameters
     *
     * @return array<string, string>
     */
    private function token(array $server, array $parameters, int $status = Response::HTTP_OK): array
    {
        $controller = new TokenController(86400, 1209600, new RefreshTokenManager($this->entityManager), $this->resource, contextFactory: $this->contexts, authorizationServer: $this->authorizationServer);
        $response = $this->on(
            Request::create($server['token'], 'POST', $parameters + ['client_id' => 'mcpc_abc']),
            fn (Request $r): Response => $controller($r, $this->server(), new AccessTokenManager($this->entityManager)),
        );
        self::assertSame($status, $response->getStatusCode(), (string) $response->getContent());

        return $this->decode($response);
    }

    private function accessToken(string $audience): string
    {
        return (new AccessTokenManager($this->entityManager))->create(7, 'token', audience: $audience)['token'];
    }

    private function audienceOf(string $token): ?string
    {
        return (new AccessTokenManager($this->entityManager))->findValid($token)?->getAudience();
    }

    private function call(string $host, string $token): string
    {
        try {
            $this->on(
                Request::create("https://$host/_mcp", 'POST', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$token]),
                fn (Request $r): object => $this->authenticator()->authenticate($r),
            );

            return 'accepted';
        } catch (AuthenticationException $e) {
            return $e->getMessageKey();
        }
    }

    private function authenticator(): McpAccessTokenAuthenticator
    {
        $admins = $this->createStub(EntityRepository::class);
        $admins->method('find')->willReturn($this->admin);

        return new McpAccessTokenAuthenticator(new AccessTokenManager($this->entityManager), $admins, $this->resource);
    }

    private function server(): OAuthServer
    {
        return new OAuthServer($this->entityManager, null, new RedirectUriPolicy([self::CALLBACK]));
    }

    /** @return array<string, mixed> */
    private function json(string $url, string $action): array
    {
        $controller = new MetadataController($this->contexts, new AuthMethodRegistry([]), new AgentJsonResponder(), '/_mcp', true, authorizationServer: $this->authorizationServer);

        return $this->decode($this->on(Request::create($url), static fn (Request $r): Response => $controller->{$action}($r)));
    }

    /** @return array<string, mixed> */
    private function decode(Response $response): array
    {
        $body = json_decode((string) $response->getContent(), true, 16, \JSON_THROW_ON_ERROR);
        self::assertIsArray($body);

        return $body;
    }

    /**
     * @template T of object
     *
     * @param \Closure(Request): T $handler
     *
     * @return T
     */
    private function on(Request $request, \Closure $handler): object
    {
        $this->stack->push($request);
        try {
            return $handler($request);
        } finally {
            $this->stack->pop();
        }
    }

    private function entityManager(): EntityManagerInterface
    {
        $query = $this->createStub(Query::class);
        $query->method('setParameter')->willReturnSelf();
        $query->method('execute')->willReturn(1);
        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('createQuery')->willReturn($query);
        $entityManager->method('persist')->willReturnCallback(function (object $entity): void {
            $this->rows[] = $entity;
        });
        $entityManager->method('getRepository')->willReturnCallback(function (string $class): EntityRepository {
            $repository = $this->createStub(EntityRepository::class);
            $repository->method('findOneBy')->willReturnCallback(function (array $criteria) use ($class): ?object {
                foreach ($this->rows as $row) {
                    if ($row::class === $class && [] === array_filter($criteria, static fn (mixed $value, string $field): bool => (new \ReflectionProperty($row, $field))->getValue($row) !== $value, \ARRAY_FILTER_USE_BOTH)) {
                        return $row;
                    }
                }

                return null;
            });

            return $repository;
        });

        return $entityManager;
    }
}
