<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Security;

use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiter;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Psr\Log\LoggerInterface;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AccountStatusException;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

/**
 * Authenticates requests to /_mcp by a Bearer MCP access token, resolving it to
 * the owning Sylius admin user. On missing/invalid credentials it returns a 401
 * with a `WWW-Authenticate: Bearer resource_metadata=…` header — the RFC 9728
 * pointer MCP clients follow to discover the OAuth authorization server — and
 * `scope=…`, the scopes a client should ask for (RFC 6750 §3; MCP
 * authorization 2026-07-28, "Scope Selection Strategy"): the configured
 * default scopes, what a request without `scope` is granted anyway. A request
 * that presented a token which was refused also carries
 * `error="invalid_token"` (RFC 6750 §3.1); one without credentials carries no
 * error code (§3.1: "SHOULD NOT include an error code").
 *
 * A token is accepted only at the resource it is bound to (RFC 8707; MCP
 * authorization 2026-07-28, "Token Audience Binding and Validation": servers
 * MUST validate that a token was issued for them). A token bound to nothing —
 * issued before 3.0, or by `mcp:token:create` before 3.8 — is refused once
 * `unbound_tokens_accepted_until` has passed. Until then it is still
 * accepted, and every token that uses the grace is logged once per process
 * (warning, with its id, name and client), so the operator can see which
 * integrations still need a new token before the date.
 * The facts about the token — id, client, scopes, audience — go onto the
 * security token as attributes, under the names koh/sylius-mcp reads
 * ({@see self::ATTRIBUTE_SCOPES} and siblings): that is how the MCP server
 * learns what the token may do without depending on this package.
 *
 * Every authenticated request then spends one unit of the credential's rate
 * limit (`rate_limits.mcp`). Over the limit the request ends here with a 429
 * and `Retry-After`, before any tool runs. The check sits after
 * authentication on purpose: only then is the credential known, and an
 * unauthenticated request is already answered with a 401.
 *
 * The token's administrator must still be allowed to act: a disabled account
 * (or whatever else the application's user checker refuses) ends the request
 * with a 401, the same as an unknown token ({@see AccountStatusGuard},
 * AUD-011-F01).
 *
 * A token from the portal token exchange is accepted only while its account
 * link is: on every use the link must still exist, be neither revoked nor
 * expired, and the exchange must still be configured (THR-PMG-017, -027).
 * Its actor, exchange id and link id go onto the security token as well
 * ({@see self::ATTRIBUTE_ACT} and siblings), for sylius-mcp's audit
 * (THR-PMG-026).
 */
final class McpAccessTokenAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    public const ATTRIBUTE_TOKEN_ID = 'koh_mcp.token_id';

    public const ATTRIBUTE_CLIENT_ID = 'koh_mcp.client_id';

    public const ATTRIBUTE_SCOPES = 'koh_mcp.scopes';

    public const ATTRIBUTE_AUDIENCE = 'koh_mcp.audience';

    /** array{sub: string, grant: string, client_id: string}|null — the actor of a portal token exchange. */
    public const ATTRIBUTE_ACT = 'koh_mcp.act';

    /** string|null — the subject token's jti; the same id in the portal's audit. */
    public const ATTRIBUTE_EXCHANGE_ID = 'koh_mcp.exchange_id';

    /** int|null — the portal account link the token was exchanged through. */
    public const ATTRIBUTE_PORTAL_LINK = 'koh_mcp.portal_link';

    /** The limiter key of {@see EndpointRateLimiter::credentialKey()}; never the bearer value. */
    public const ATTRIBUTE_RATE_LIMIT_KEY = 'koh_mcp.rate_limit_key';

    /** Passport attribute holding the McpAccessToken; how other listeners tell a bearer login apart. */
    public const PASSPORT_TOKEN = 'koh_mcp.access_token';

    /** @var array<string, true> token ids already reported as unbound in this process; bounded so a worker cannot grow it forever */
    private array $reportedUnbound = [];

    /**
     * @param ObjectRepository<AdminUserInterface>   $adminUsers
     * @param list<string>                           $challengeScopes            the `scope` of the 401 challenge; empty leaves it out
     * @param \DateTimeImmutable|string|null         $unboundTokensAcceptedUntil end of the grace for tokens without audience (a Y-m-d string is midnight UTC); null refuses them
     * @param (\Closure(): \DateTimeImmutable)|null $clock                      for tests
     */
    public function __construct(
        private readonly AccessTokenManager $tokens,
        #[Autowire(service: 'sylius.repository.admin_user')]
        private readonly ObjectRepository $adminUsers,
        private readonly ?ResourceIndicator $resource = null,
        private readonly ?EndpointRateLimiter $rateLimiter = null,
        private readonly AccountStatusGuard $accountStatus = new AccountStatusGuard(),
        private readonly ?PortalLinkService $portalLinks = null,
        private readonly array $challengeScopes = [],
        private readonly \DateTimeImmutable|string|null $unboundTokensAcceptedUntil = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Closure $clock = null,
    ) {
    }

    public function supports(Request $request): bool
    {
        return str_starts_with($request->headers->get('Authorization', ''), 'Bearer ');
    }

    public function authenticate(Request $request): Passport
    {
        $raw = trim(substr($request->headers->get('Authorization', ''), 7));

        $token = $this->tokens->findValid($raw, $request->getClientIp());
        if ($token === null) {
            throw new CustomUserMessageAuthenticationException('Invalid or expired MCP access token.');
        }

        // Audience binding: a token issued for another resource is refused
        // here, however valid it is otherwise.
        $audience = $token->getAudience();
        if (null !== $this->resource) {
            if (null === $audience) {
                $this->assertUnboundTokenInGrace($token);
            } elseif (!$this->resource->matches($audience, $request)) {
                throw new CustomUserMessageAuthenticationException('This MCP access token was issued for a different resource.');
            }
        }

        // An exchanged token lives exactly as long as its link (and the
        // exchange configuration). Without the link service nothing vouches
        // for it, so it is refused rather than accepted on its own.
        $portalLinkId = $token->getPortalLinkId();
        if (null !== $portalLinkId && (null === $this->portalLinks || !$this->portalLinks->isActive($portalLinkId, time()))) {
            throw new CustomUserMessageAuthenticationException('Invalid or expired MCP access token.');
        }

        $user = $this->adminUsers->find($token->getAdminUserId());
        if (!$user instanceof UserInterface) {
            throw new CustomUserMessageAuthenticationException('The MCP token owner no longer exists.');
        }

        try {
            $this->accountStatus->check($user, $token->getCreatedAt());
        } catch (AccountStatusException) {
            throw new CustomUserMessageAuthenticationException('The MCP token owner may not sign in.');
        }

        $passport = new SelfValidatingPassport(new UserBadge($user->getUserIdentifier(), static fn (): UserInterface => $user));
        $passport->setAttribute(self::PASSPORT_TOKEN, $token);

        return $passport;
    }

    private function assertUnboundTokenInGrace(McpAccessToken $token): void
    {
        $now = null !== $this->clock ? ($this->clock)() : new \DateTimeImmutable();
        $until = $this->unboundGraceEnd();
        if (null === $until || $now >= $until) {
            throw new CustomUserMessageAuthenticationException('This MCP access token is not bound to this resource; create a new one.');
        }

        $id = 't'.$token->getId();
        if (!isset($this->reportedUnbound[$id])) {
            if (\count($this->reportedUnbound) >= 1000) {
                $this->reportedUnbound = [];
            }
            $this->reportedUnbound[$id] = true;
            $this->logger?->warning('MCP access token {token_id} ("{name}", client {client_id}) has no audience; it is accepted until {until} and refused afterwards. Issue a new token.', [
                'token_id' => $token->getId(),
                'name' => $token->getName(),
                'client_id' => $token->getClientId() ?? 'cli',
                'until' => $until->format(\DATE_ATOM),
            ]);
        }
    }

    private function unboundGraceEnd(): ?\DateTimeImmutable
    {
        if (!\is_string($this->unboundTokensAcceptedUntil)) {
            return $this->unboundTokensAcceptedUntil;
        }

        $until = \DateTimeImmutable::createFromFormat('!Y-m-d', $this->unboundTokensAcceptedUntil, new \DateTimeZone('UTC'));

        // Unparseable reads as "no grace": the strict side, never the lenient one.
        return false === $until ? null : $until;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $securityToken = parent::createToken($passport, $firewallName);

        $token = $passport->getAttribute(self::PASSPORT_TOKEN);
        if ($token instanceof McpAccessToken) {
            $securityToken->setAttribute(self::ATTRIBUTE_TOKEN_ID, $token->getId());
            $securityToken->setAttribute(self::ATTRIBUTE_CLIENT_ID, $token->getClientId());
            $securityToken->setAttribute(self::ATTRIBUTE_SCOPES, $token->getScopes());
            $securityToken->setAttribute(self::ATTRIBUTE_AUDIENCE, $token->getAudience());
            $securityToken->setAttribute(self::ATTRIBUTE_RATE_LIMIT_KEY, EndpointRateLimiter::credentialKey($token));
            $securityToken->setAttribute(self::ATTRIBUTE_ACT, $token->getAct());
            $securityToken->setAttribute(self::ATTRIBUTE_EXCHANGE_ID, $token->getExchangeId());
            $securityToken->setAttribute(self::ATTRIBUTE_PORTAL_LINK, $token->getPortalLinkId());
        }

        return $securityToken;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        // A response here answers the caller instead of running the MCP
        // controller; that is exactly what an exhausted limit should do.
        if (null !== $this->rateLimiter && $token->hasAttribute(self::ATTRIBUTE_RATE_LIMIT_KEY)) {
            $key = $token->getAttribute(self::ATTRIBUTE_RATE_LIMIT_KEY);
            if (\is_string($key) && '' !== $key) {
                return $this->rateLimiter->checkCredential($key);
            }
        }

        return null; // let the request continue to the MCP controller
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return $this->challenge($request, $exception->getMessageKey(), 'invalid_token');
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return $this->challenge($request, 'Authentication required.', null);
    }

    private function challenge(Request $request, string $message, ?string $error): Response
    {
        // RFC 9728 §3.1 / MCP authorization 2026-07-28: the metadata of the
        // MCP endpoint, at its path-inserted location. The bare URI describes
        // the origin and, next to koh/sylius-poppy, names the Poppy issuer.
        $resourceMetadata = $this->resource?->metadataUrl($request)
            ?? ResourceIndicator::insertWellKnown($request->getSchemeAndHttpHost().'/_mcp');

        $params = [];
        if (null !== $error) {
            $params[] = sprintf('error="%s"', $error);
        }
        $params[] = sprintf('resource_metadata="%s"', $resourceMetadata);
        $scope = $this->challengeScope();
        if ('' !== $scope) {
            $params[] = sprintf('scope="%s"', $scope);
        }

        return new JsonResponse(
            ['error' => 'unauthorized', 'error_description' => $message],
            Response::HTTP_UNAUTHORIZED,
            ['WWW-Authenticate' => 'Bearer '.implode(', ', $params)],
        );
    }

    /**
     * RFC 6749 §3.3 scope-tokens never contain `"`, `\` or a space; anything
     * that does is dropped rather than allowed to break the quoted string.
     */
    private function challengeScope(): string
    {
        $tokens = array_filter(
            $this->challengeScopes,
            static fn (string $s): bool => 1 === preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/', $s),
        );

        return implode(' ', array_values(array_unique($tokens)));
    }
}
