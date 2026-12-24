<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\Controller;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Koh\SyliusMcpOAuth\Controller\AuthorizeController;
use Koh\SyliusMcpOAuth\Entity\McpAuthorizationCode;
use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Twig\Environment;

/**
 * The consent endpoint is the only place an admin's session is turned into an
 * authorization code. Its sharpest edge is the redirect: anything echoed into a
 * Location header before the client is validated is an open redirect, and in
 * this protocol an open redirect is a code-delivery mechanism for an attacker.
 * The order of the checks is therefore part of the behaviour, not a detail.
 */
#[CoversClass(AuthorizeController::class)]
final class AuthorizeFlowTest extends TestCase
{
    private const CLIENT_ID = 'mcpc_abc';
    private const REDIRECT_URI = 'https://client.example/cb';
    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    public function testAnUnknownClientGetsAnOnSiteErrorRatherThanARedirect(): void
    {
        // Redirecting here would echo an attacker-chosen URI before anything
        // about it has been checked.
        $response = $this->authorize($this->query(['client_id' => 'mcpc_unknown']), clientExists: false);

        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
    }

    public function testARedirectUriTheClientNeverRegisteredGetsAnOnSiteError(): void
    {
        // The registered set is the whole defence: without this check a caller
        // could name any destination and have the code delivered there.
        $response = $this->authorize($this->query(['redirect_uri' => 'https://attacker.example/steal']));

        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
    }

    public function testTheOnSiteErrorDoesNotReflectTheSubmittedUri(): void
    {
        // The rejected URI must not come back in the page either, or the error
        // page becomes the injection point instead of the Location header.
        $response = $this->authorize($this->query([
            'redirect_uri' => 'https://attacker.example/"><script>alert(1)</script>',
        ]));

        self::assertStringNotContainsString('<script>', (string) $response->getContent());
        self::assertStringNotContainsString('attacker.example', (string) $response->getContent());
    }

    public function testAMissingCodeChallengeIsRefused(): void
    {
        // PKCE is mandatory. Issuing a code without a challenge would make an
        // intercepted redirect sufficient to obtain a token.
        $response = $this->authorize($this->query(['code_challenge' => '']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=invalid_request', $response->getTargetUrl());
    }

    public function testAChallengeMethodOtherThanS256IsRefused(): void
    {
        // "plain" would put the verifier in the same redirect as the code.
        $response = $this->authorize($this->query(['code_challenge_method' => 'plain']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=invalid_request', $response->getTargetUrl());
    }

    public function testAnUnsupportedResponseTypeIsRefused(): void
    {
        $response = $this->authorize($this->query(['response_type' => 'token']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=unsupported_response_type', $response->getTargetUrl());
    }

    public function testAnUnsupportedScopeIsRefused(): void
    {
        $response = $this->authorize($this->query(['scope' => 'mcp admin']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=invalid_scope', $response->getTargetUrl());
    }

    public function testProtocolErrorsCarryTheStateBack(): void
    {
        // Without state the client cannot tie the answer to its own request,
        // which is the CSRF defence on the client side of the flow.
        $response = $this->authorize($this->query(['response_type' => 'token', 'state' => 'xyz789']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('state=xyz789', $response->getTargetUrl());
    }

    public function testAnUnauthenticatedRequestDoesNotIssueACode(): void
    {
        $response = $this->authorize($this->query(), authenticated: false);

        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
    }

    public function testAGetRequestRendersTheConsentScreenWithoutIssuingACode(): void
    {
        // Merely visiting the URL must not authorise anything; a code issued on
        // GET would be obtainable by making an admin load an image.
        $persisted = [];
        $response = $this->authorize($this->query(), persisted: $persisted);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame([], $persisted);
    }

    /**
     * The template is stubbed in every other test, which hides whether the
     * consent screen actually receives what it needs to render the client's
     * identity and to re-submit the same request as the POST. Losing either
     * silently breaks the page rather than the protocol.
     */
    public function testTheConsentScreenReceivesTheClientAndTheOriginalRequestParameters(): void
    {
        $renderContext = null;
        $this->authorize($this->query(), renderContext: $renderContext);

        self::assertIsArray($renderContext);
        self::assertArrayHasKey('client', $renderContext);
        self::assertInstanceOf(McpOAuthClient::class, $renderContext['client']);
        self::assertSame(self::CLIENT_ID, $renderContext['client']->getClientId());

        self::assertArrayHasKey('query', $renderContext);
        self::assertSame(self::CLIENT_ID, $renderContext['query']['client_id']);
        self::assertSame(self::REDIRECT_URI, $renderContext['query']['redirect_uri']);
    }

    /**
     * When the admin has an email, the consent screen must show *the email*,
     * not merely some identifying string — the two happen to be equal for the
     * default test admin, which is exactly what let a swapped branch here go
     * unnoticed.
     */
    public function testTheConsentScreenShowsTheAdminsEmailRatherThanTheBareIdentifier(): void
    {
        $admin = $this->createStub(AdminUserInterface::class);
        $admin->method('getId')->willReturn(99);
        $admin->method('getEmail')->willReturn('admin@example.test');
        $admin->method('getUserIdentifier')->willReturn('ohartwig');

        $renderContext = null;
        $this->authorize($this->query(), admin: $admin, renderContext: $renderContext);

        self::assertIsArray($renderContext);
        self::assertSame('admin@example.test', $renderContext['admin_label']);
    }

    public function testApprovingIssuesACodeAndRedirectsBackToTheClient(): void
    {
        $response = $this->authorize($this->postRequest(['decision' => 'approve']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringStartsWith(self::REDIRECT_URI . '?', $response->getTargetUrl());
        self::assertStringContainsString('code=', $response->getTargetUrl());
        self::assertStringNotContainsString('error=', $response->getTargetUrl());
    }

    public function testTheIssuedCodeIsBoundToTheLoggedInAdmin(): void
    {
        // The code carries the identity the token will be minted for, so binding
        // it to anyone but the admin who consented would be a privilege swap.
        $persisted = [];
        $this->authorize($this->postRequest(['decision' => 'approve']), persisted: $persisted);

        $codes = array_values(array_filter(
            $persisted,
            static fn (object $e): bool => $e instanceof McpAuthorizationCode,
        ));

        self::assertCount(1, $codes);
        self::assertSame(99, $codes[0]->getAdminUserId());
        self::assertSame(self::REDIRECT_URI, $codes[0]->getRedirectUri());
        self::assertSame(self::CHALLENGE, $codes[0]->getCodeChallenge());
    }

    /**
     * RFC 8707: the code — and so the token — is bound to the MCP endpoint,
     * also when the client did not name it.
     */
    public function testTheCodeIsBoundToTheResource(): void
    {
        foreach ([[], ['resource' => 'https://SHOP.example/_mcp/']] as $extra) {
            $persisted = [];
            $this->authorize($this->postRequest(['decision' => 'approve'] + $extra), persisted: $persisted, controller: $this->resourceAware());

            $codes = array_values(array_filter($persisted, static fn (object $e): bool => $e instanceof McpAuthorizationCode));
            self::assertCount(1, $codes);
            self::assertNotNull($codes[0]->getResource());
            self::assertStringEndsWith('/_mcp', rtrim((string) $codes[0]->getResource(), '/'));
        }
    }

    public function testWithoutAResourceIndicatorTheRequestedResourceIsKept(): void
    {
        $persisted = [];
        $this->authorize($this->postRequest(['decision' => 'approve', 'resource' => 'https://shop.example/_mcp']), persisted: $persisted);

        self::assertInstanceOf(McpAuthorizationCode::class, $persisted[0]);
        self::assertSame('https://shop.example/_mcp', $persisted[0]->getResource());
    }

    /** A token for another server is not ours to issue. */
    public function testAForeignResourceIsRefusedWithInvalidTarget(): void
    {
        $persisted = [];
        $response = $this->authorize(
            $this->postRequest(['decision' => 'approve', 'resource' => 'https://other.example/mcp']),
            persisted: $persisted,
            controller: $this->resourceAware(),
        );

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=invalid_target', $response->getTargetUrl());
        self::assertSame([], $persisted);
    }

    public function testTheDefaultScopesApplyWhenTheClientAsksForNone(): void
    {
        $persisted = [];
        $this->authorize(
            $this->postRequest(['decision' => 'approve', 'scope' => '']),
            persisted: $persisted,
            controller: new AuthorizeController(null, null, ['mcp:read']),
        );

        $codes = array_values(array_filter($persisted, static fn (object $e): bool => $e instanceof McpAuthorizationCode));
        self::assertSame(['mcp:read'], $codes[0]->getScopes());
    }

    public function testTheSplitScopesAreAccepted(): void
    {
        $persisted = [];
        $this->authorize($this->postRequest(['decision' => 'approve', 'scope' => 'mcp:read mcp:write']), persisted: $persisted);

        $codes = array_values(array_filter($persisted, static fn (object $e): bool => $e instanceof McpAuthorizationCode));
        self::assertSame(['mcp:read', 'mcp:write'], $codes[0]->getScopes());
    }

    private function resourceAware(): AuthorizeController
    {
        $channel = $this->createStub(\Sylius\Component\Core\Model\ChannelInterface::class);
        $factory = $this->createStub(\Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new \Koh\SyliusAgentContracts\Context\AgentContext($channel, 'https://shop.example', 'en_US'));

        return new AuthorizeController(null, new \Koh\SyliusMcpOAuth\OAuth\ResourceIndicator($factory, '/_mcp'));
    }

    public function testApprovalCarriesTheStateBack(): void
    {
        $response = $this->authorize($this->postRequest(['decision' => 'approve', 'state' => 'xyz789']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('state=xyz789', $response->getTargetUrl());
    }

    public function testDecliningIssuesNoCodeAndReportsAccessDenied(): void
    {
        $persisted = [];
        $response = $this->authorize($this->postRequest(['decision' => 'deny']), persisted: $persisted);

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=access_denied', $response->getTargetUrl());
        self::assertStringNotContainsString('code=', $response->getTargetUrl());
        self::assertSame([], $persisted);
    }

    public function testAnAbsentDecisionIsTreatedAsRefusal(): void
    {
        // Anything that is not an explicit approval must not authorise.
        $response = $this->authorize($this->postRequest([]));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=access_denied', $response->getTargetUrl());
    }

    public function testApprovalWithoutAValidCsrfTokenIssuesNoCode(): void
    {
        // Without this, a cross-site form could make a logged-in admin authorise
        // an attacker's client silently.
        $persisted = [];
        $response = $this->authorize(
            $this->postRequest(['decision' => 'approve']),
            csrfValid: false,
            persisted: $persisted,
        );

        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertSame([], $persisted);
    }

    public function testAnExistingQueryOnTheRedirectUriIsPreserved(): void
    {
        $uri = 'https://client.example/cb?tenant=de';
        $response = $this->authorize(
            $this->postRequest(['decision' => 'approve', 'redirect_uri' => $uri]),
            registeredRedirectUri: $uri,
        );

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('tenant=de', $response->getTargetUrl());
        self::assertStringContainsString('&code=', $response->getTargetUrl());
    }

    /**
     * THR-AGENT-014 at the authorize endpoint. A client registered before the
     * allow-list was enforced — or before the operator removed its entry —
     * still has the URI in its own record. That must no longer be enough to
     * receive a code, and the refusal must not redirect to the URI either.
     */
    public function testARegisteredRedirectUriOffTheAllowListGetsAnOnSiteError(): void
    {
        $persisted = [];
        $response = $this->authorize(
            $this->postRequest(['decision' => 'approve']),
            persisted: $persisted,
            allowed: ['https://other.example/cb'],
        );

        self::assertNotInstanceOf(RedirectResponse::class, $response);
        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertSame([], $persisted);
        self::assertStringContainsString('invalid_request', (string) $response->getContent());
        self::assertStringContainsString('allow-list', (string) $response->getContent());
    }

    public function testTheConsentScreenIsNotRenderedForARedirectUriOffTheAllowList(): void
    {
        $renderContext = null;
        $response = $this->authorize($this->query(), renderContext: $renderContext, allowed: []);

        self::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        self::assertNull($renderContext);
    }

    public function testAMalformedCodeChallengeIsRefused(): void
    {
        // S256 yields 43 base64url characters; anything shorter cannot be a
        // SHA-256 digest and would only ever fail later, at the token endpoint.
        $response = $this->authorize($this->query(['code_challenge' => 'too-short']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=invalid_request', $response->getTargetUrl());
    }

    public function testDecliningCarriesTheStateBack(): void
    {
        $response = $this->authorize($this->postRequest(['decision' => 'deny', 'state' => 'xyz789']));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertStringContainsString('error=access_denied', $response->getTargetUrl());
        self::assertStringContainsString('state=xyz789', $response->getTargetUrl());
    }

    /**
     * THR-AGENT-021: the bundle ships its own consent template. Rendering a
     * host-only name meant a fresh install failed with a Twig error.
     */
    public function testTheConsentScreenUsesTheBundledTemplate(): void
    {
        $renderedTemplate = null;
        $renderContext = null;
        $this->authorize($this->query(), renderContext: $renderContext, renderedTemplate: $renderedTemplate);

        self::assertSame('@KohSyliusMcpOAuth/oauth/authorize.html.twig', $renderedTemplate);
        self::assertIsArray($renderContext);
        self::assertSame('koh_mcp_oauth', $renderContext['translation_domain']);
        self::assertSame(self::REDIRECT_URI, $renderContext['redirect_uri']);
    }

    public function testTheConsentScreenCannotBeFramedOrCached(): void
    {
        $response = $this->authorize($this->query());

        self::assertSame('DENY', $response->headers->get('X-Frame-Options'));
        self::assertStringContainsString("frame-ancestors 'none'", (string) $response->headers->get('Content-Security-Policy'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function testErrorPagesCannotBeFramedEither(): void
    {
        $response = $this->authorize($this->query(['client_id' => 'mcpc_unknown']), clientExists: false);

        self::assertSame('DENY', $response->headers->get('X-Frame-Options'));
    }

    /**
     * RFC 9207 §2: the code carries the issuer identifier, so a client that
     * talks to several authorization servers can detect a mix-up.
     */
    public function testApprovalCarriesTheIssuer(): void
    {
        $response = $this->authorize($this->postRequest(['decision' => 'approve']), controller: $this->issuerAware());

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertSame('https://shop.example', $this->redirectParams($response)['iss'] ?? null);
    }

    /** RFC 9207 §2: error responses carry it as well. */
    public function testErrorRedirectsCarryTheIssuer(): void
    {
        foreach ([
            $this->query(['response_type' => 'token']),
            $this->query(['code_challenge' => '']),
            $this->query(['scope' => 'mcp admin']),
            $this->postRequest(['decision' => 'deny']),
        ] as $request) {
            $response = $this->authorize($request, controller: $this->issuerAware());

            self::assertInstanceOf(RedirectResponse::class, $response);
            $params = $this->redirectParams($response);
            self::assertArrayHasKey('error', $params);
            self::assertSame('https://shop.example', $params['iss'] ?? null);
        }
    }

    /** Without a channel the request's origin stands in, never an empty value. */
    public function testTheIssuerFallsBackToTheRequestOrigin(): void
    {
        $request = Request::create('https://fallback.example/admin/mcp/authorize', 'GET', $this->params(['response_type' => 'token']));
        $response = $this->authorize($request);

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertSame('https://fallback.example', $this->redirectParams($response)['iss'] ?? null);
    }

    public function testTheIssuerFallsBackToTheRequestWhenNoChannelResolves(): void
    {
        $factory = $this->createStub(\Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface::class);
        $factory->method('create')->willThrowException(new \RuntimeException('no channel'));
        $request = Request::create('https://fallback.example/admin/mcp/authorize', 'GET', $this->params(['response_type' => 'token']));

        $response = $this->authorize($request, controller: new AuthorizeController(null, null, ['mcp'], $factory));

        self::assertInstanceOf(RedirectResponse::class, $response);
        self::assertSame('https://fallback.example', $this->redirectParams($response)['iss'] ?? null);
    }

    /** The on-site error is not an authorization response and goes nowhere. */
    public function testOnSiteErrorsDoNotRedirect(): void
    {
        $response = $this->authorize($this->query(['client_id' => 'mcpc_unknown']), clientExists: false, controller: $this->issuerAware());

        self::assertNotInstanceOf(RedirectResponse::class, $response);
    }

    private function issuerAware(): AuthorizeController
    {
        $channel = $this->createStub(\Sylius\Component\Core\Model\ChannelInterface::class);
        $factory = $this->createStub(\Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface::class);
        $factory->method('create')->willReturn(new \Koh\SyliusAgentContracts\Context\AgentContext($channel, 'https://shop.example', 'en_US'));

        return new AuthorizeController(null, null, ['mcp'], $factory);
    }

    /** @return array<string, string> */
    private function redirectParams(RedirectResponse $response): array
    {
        parse_str((string) parse_url($response->getTargetUrl(), \PHP_URL_QUERY), $params);

        /** @var array<string, string> $params */
        return $params;
    }

    // --- helpers -------------------------------------------------------------

    /**
     * @param array<string, string> $overrides
     *
     * @return array<string, string>
     */
    private function params(array $overrides = []): array
    {
        return array_merge([
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'response_type' => 'code',
            'scope' => 'mcp',
            'code_challenge' => self::CHALLENGE,
            'code_challenge_method' => 'S256',
            'state' => '',
        ], $overrides);
    }

    /**
     * @param array<string, string> $overrides
     */
    private function query(array $overrides = []): Request
    {
        return new Request(query: $this->params($overrides));
    }

    /**
     * @param array<string, string> $overrides
     */
    private function postRequest(array $overrides = []): Request
    {
        $request = new Request(request: $this->params($overrides) + ['_csrf_token' => 'valid']);
        $request->setMethod('POST');

        return $request;
    }

    /**
     * @param array<object>             $persisted
     * @param array<string, mixed>|null $renderContext
     * @param list<string>|null         $allowed       null = exactly the registered URI
     */
    private function authorize(
        Request $request,
        bool $clientExists = true,
        ?AdminUserInterface $admin = null,
        bool $authenticated = true,
        bool $csrfValid = true,
        string $registeredRedirectUri = self::REDIRECT_URI,
        array &$persisted = [],
        ?array &$renderContext = null,
        ?array $allowed = null,
        ?string &$renderedTemplate = null,
        ?AuthorizeController $controller = null,
    ): Response {
        $clients = $this->createStub(EntityRepository::class);
        $clients->method('findOneBy')->willReturn(
            $clientExists ? new McpOAuthClient(self::CLIENT_ID, 'My Client', [$registeredRedirectUri]) : null,
        );

        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('getRepository')->willReturn($clients);
        $entityManager->method('persist')->willReturnCallback(
            function (object $entity) use (&$persisted): void {
                $persisted[] = $entity;
            },
        );

        $controller ??= new AuthorizeController();
        $controller->setContainer($this->container(
            $authenticated ? ($admin ?? $this->admin()) : null,
            $csrfValid,
            $renderContext,
            $renderedTemplate,
        ));

        return $controller(
            $request,
            new OAuthServer($entityManager, null, new RedirectUriPolicy($allowed ?? [$registeredRedirectUri])),
        );
    }

    private function admin(int $id = 99): AdminUserInterface
    {
        $admin = $this->createStub(AdminUserInterface::class);
        $admin->method('getId')->willReturn($id);
        $admin->method('getEmail')->willReturn('admin@example.test');
        $admin->method('getUserIdentifier')->willReturn('admin@example.test');

        return $admin;
    }

    /** @param array<string, mixed>|null $renderContext */
    private function container(
        ?AdminUserInterface $admin,
        bool $csrfValid,
        ?array &$renderContext = null,
        ?string &$renderedTemplate = null,
    ): ContainerInterface
    {
        $tokenStorage = $this->createStub(TokenStorageInterface::class);
        if ($admin !== null) {
            $securityToken = $this->createStub(TokenInterface::class);
            $securityToken->method('getUser')->willReturn($admin);
            $tokenStorage->method('getToken')->willReturn($securityToken);
        } else {
            $tokenStorage->method('getToken')->willReturn(null);
        }

        $csrf = $this->createStub(CsrfTokenManagerInterface::class);
        $csrf->method('isTokenValid')->willReturn($csrfValid);

        $twig = $this->createStub(Environment::class);
        $twig->method('render')->willReturnCallback(
            function (string $name, array $context) use (&$renderContext, &$renderedTemplate): string {
                $renderContext = $context;
                $renderedTemplate = $name;

                return '<html>consent</html>';
            },
        );

        $services = [
            'security.token_storage' => $tokenStorage,
            'security.csrf.token_manager' => $csrf,
            'twig' => $twig,
        ];

        return new class($services) implements ContainerInterface {
            /** @param array<string, object> $services */
            public function __construct(private readonly array $services)
            {
            }

            public function get(string $id): object
            {
                return $this->services[$id] ?? throw new \RuntimeException("Service not stubbed: {$id}");
            }

            public function has(string $id): bool
            {
                return isset($this->services[$id]);
            }
        };
    }
}
