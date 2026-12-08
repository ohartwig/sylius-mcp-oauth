<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AccountStatusException;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * RFC 8693 token exchange for the customer portal's MCP gateway
 * (THR-PMG-015 to -019, -026, -029), mirroring the TYPO3 target.
 *
 * The gateway presents a subject token it signed for one person and gets a
 * five-minute access token at this shop that names that person's Sylius
 * administrator account — never a shared credential, never a refresh token.
 *
 * The checks run in this order, and the first that fails ends the exchange:
 *
 *   1. client authentication: the verified client identity of the TLS
 *      connection is exactly the configured SPIFFE ID   → invalid_client (401)
 *   2. request shape: subject_token_type, a subject_token, no actor token,
 *      resource naming this shop's /_mcp, known scopes   → invalid_request,
 *                                                          invalid_target,
 *                                                          invalid_scope
 *   3. the subject token: typ, alg, kid, signature, iss, aud, exp ≤ 60 s
 *      after iat, nbf/iat, sub/org/jti shape (PortalJwtVerifier) → invalid_grant
 *   4. the actor: `act` with the gateway, the portal grant and the
 *      assistant's client id                              → invalid_grant
 *   5. `jti` single use                                   → invalid_grant
 *   6. `org`/`tenant` are this shop's (configured)         → invalid_grant
 *   7. an active, unexpired link for (iss, sub, org)      → invalid_grant
 *   8. the linked administrator may still sign in         → invalid_grant
 *   9. scope = requested ∩ the subject token's `scope` ∩ the link ceiling
 *
 * Every outcome is logged with a fixed reason word; the response says only
 * the error code. What the token may then do is decided by the shop as for a
 * directly connected token: the administrator's own roles, sylius-mcp's
 * write gate and confirmation tokens.
 */
final class PortalTokenExchange
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    public const SUBJECT_TOKEN_TYPE_JWT = 'urn:ietf:params:oauth:token-type:jwt';

    public const ISSUED_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

    /** Owner decision: subject tokens live at most a minute. */
    public const SUBJECT_TOKEN_MAX_LIFETIME = 60;

    /** Fixed: the gateway exchanges again rather than refreshing. */
    public const ACCESS_TOKEN_TTL = 300;

    private const ACT_VALUE_PATTERN = '/^[A-Za-z0-9._:@\/+=-]{1,255}$/D';

    /**
     * @param ObjectRepository<object> $adminUsers the Sylius admin users
     * @param \Closure(): int|null     $clock
     */
    public function __construct(
        private readonly PortalExchangeConfiguration $configuration,
        private readonly VerifiedClientIdentityProvider $clientIdentity,
        private readonly PortalJwtVerifier $verifier,
        private readonly PortalReplayGuard $replayGuard,
        private readonly PortalLinkService $links,
        private readonly AccessTokenManager $accessTokens,
        private readonly ObjectRepository $adminUsers,
        private readonly AccountStatusGuard $accountStatus = new AccountStatusGuard(),
        private readonly ?ResourceIndicator $resource = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Closure $clock = null,
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->configuration->isEnabled();
    }

    /**
     * @param array<string, mixed> $parameters the token request body
     *
     * @return array{access_token: string, issued_token_type: string, token_type: string, expires_in: int, scope: string}
     *
     * @throws PortalTokenRefused
     */
    public function exchange(Request $request, array $parameters): array
    {
        $now = null !== $this->clock ? ($this->clock)() : time();
        $context = ['address' => $request->getClientIp()];
        try {
            $response = $this->run($request, $parameters, $now, $context);
        } catch (PortalTokenRefused $refusal) {
            $this->logger?->notice('koh_mcp_oauth.token_exchange', ['outcome' => 'refused', 'error' => $refusal->error, 'reason' => $refusal->reason] + $context);

            throw $refusal;
        }
        $this->logger?->info('koh_mcp_oauth.token_exchange', ['outcome' => 'allowed'] + $context);

        return $response;
    }

    /**
     * @param array<string, mixed> $parameters
     * @param array<string, mixed> $context    filled in for the log record as the checks pass
     *
     * @return array{access_token: string, issued_token_type: string, token_type: string, expires_in: int, scope: string}
     */
    private function run(Request $request, array $parameters, int $now, array &$context): array
    {
        if (!$this->isEnabled()) {
            throw new PortalTokenRefused('unsupported_grant_type', 'exchange_disabled');
        }

        // 1. Client authentication (THR-PMG-029).
        $presented = $this->clientIdentity->verifiedSpiffeId($request);
        if (null === $presented || !hash_equals($this->configuration->clientSpiffeId, $presented)) {
            throw new PortalTokenRefused('invalid_client', null === $presented ? 'no_client_identity' : 'wrong_client_identity');
        }

        // 2. Request shape.
        if (($parameters['subject_token_type'] ?? null) !== self::SUBJECT_TOKEN_TYPE_JWT) {
            throw new PortalTokenRefused('invalid_request', 'subject_token_type');
        }
        $subjectToken = $parameters['subject_token'] ?? null;
        if (!\is_string($subjectToken) || '' === $subjectToken) {
            throw new PortalTokenRefused('invalid_request', 'subject_token_missing');
        }
        foreach (['actor_token', 'actor_token_type'] as $unsupported) {
            // The actor comes from the signed subject token, not from a second
            // token this server would have to trust as well.
            if (isset($parameters[$unsupported])) {
                throw new PortalTokenRefused('invalid_request', 'actor_token_unsupported');
            }
        }
        $requestedType = $parameters['requested_token_type'] ?? null;
        if (null !== $requestedType && self::ISSUED_TOKEN_TYPE !== $requestedType) {
            throw new PortalTokenRefused('invalid_request', 'requested_token_type');
        }
        $resource = $parameters['resource'] ?? null;
        if (!\is_string($resource) || rtrim($resource, '/') !== $this->configuration->resource()) {
            throw new PortalTokenRefused('invalid_target', 'wrong_resource');
        }
        // The token is checked at /_mcp against the ResourceIndicator (the
        // channel's URL). An audience that is not that URL would mint tokens
        // the MCP endpoint refuses; say so here, once, in the log.
        if (null !== $this->resource && !$this->resource->matches($this->configuration->resource(), $request)) {
            throw new PortalTokenRefused('invalid_target', 'audience_not_this_resource');
        }
        $requestedScope = $parameters['scope'] ?? '';
        if (!\is_string($requestedScope) || !ExchangeScope::isKnown($requestedScope)) {
            throw new PortalTokenRefused('invalid_scope', 'unknown_scope');
        }

        // 3. The subject token.
        $claims = $this->verifier->verify($subjectToken, PortalJwtVerifier::TYPE_SUBJECT_TOKEN, self::SUBJECT_TOKEN_MAX_LIFETIME, $now);
        $jti = (string) $claims['jti'];
        $context['exchange_id'] = $jti;
        $context['portal_subject'] = (string) $claims['sub'];

        // 4. The actor (RFC 8693 §4.1), required: a proxied call that cannot
        //    be attributed to an assistant is not one this shop takes.
        $act = self::actOf($claims['act'] ?? null);
        $context['act'] = $act;

        // 5. Single use.
        if (!$this->replayGuard->spend($this->configuration->issuer, PortalReplayGuard::KIND_SUBJECT_TOKEN, $jti, (int) $claims['exp'], $now)) {
            throw PortalTokenRefused::grant('replayed');
        }

        // 6. The organisation and/or platform tenant this shop belongs to
        //    (THR-PMG-018): each one configured must match.
        $refusal = $this->configuration->bindingRefusal($claims);
        if (null !== $refusal) {
            throw PortalTokenRefused::grant($refusal);
        }

        // 7. The link the person created here (THR-PMG-017).
        $link = $this->links->findActive((string) $claims['sub'], (string) $claims['org'], $now);
        $linkId = $link?->getId();
        if (null === $link || null === $linkId) {
            throw PortalTokenRefused::grant('no_active_link');
        }
        $adminUserId = $link->getAdminUserId();
        $context['link_id'] = $linkId;
        $context['admin_user_id'] = $adminUserId;

        // 8. The account (AUD-011-F01).
        $admin = $this->adminUsers->find($adminUserId);
        if (!$admin instanceof UserInterface) {
            throw PortalTokenRefused::grant('user_inactive');
        }
        try {
            $this->accountStatus->check($admin, $link->getCreatedAt());
        } catch (AccountStatusException) {
            throw PortalTokenRefused::grant('user_inactive');
        }

        // 9. Scope (THR-PMG-019): what the gateway asks for, within what the
        //    person granted in the portal (the subject token's `scope`, when
        //    it carries one) and within the ceiling set here.
        $limits = [ExchangeScope::of($requestedScope), $link->getCeilingScopes()];
        if (\array_key_exists('scope', $claims)) {
            if (!\is_string($claims['scope']) || !ExchangeScope::isKnown($claims['scope'])) {
                throw PortalTokenRefused::grant('malformed');
            }
            $limits[] = ExchangeScope::of($claims['scope']);
        }
        $scopes = ExchangeScope::intersect(...$limits);
        $context['scope'] = implode(' ', $scopes);

        $this->links->touch($link, $now);

        $issued = $this->accessTokens->create(
            adminUserId: $adminUserId,
            name: mb_substr('Portal gateway: '.$link->getLabel(), 0, 191),
            scopes: $scopes,
            expiresAt: PortalLinkService::at($now + self::ACCESS_TOKEN_TTL),
            clientId: mb_substr('portal:'.$act['client_id'], 0, 191),
            audience: $this->configuration->resource(),
            ip: $request->getClientIp(),
            portalLinkId: $linkId,
            exchangeId: $jti,
            act: $act,
        );

        return [
            'access_token' => $issued['token'],
            'issued_token_type' => self::ISSUED_TOKEN_TYPE,
            'token_type' => 'Bearer',
            'expires_in' => self::ACCESS_TOKEN_TTL,
            'scope' => implode(' ', $scopes),
        ];
    }

    /**
     * @return array{sub: string, grant: string, client_id: string}
     *
     * @throws PortalTokenRefused
     */
    private static function actOf(mixed $act): array
    {
        if (!\is_array($act)) {
            throw PortalTokenRefused::grant('act_missing');
        }
        $values = [];
        foreach (['sub', 'grant', 'client_id'] as $member) {
            $value = $act[$member] ?? null;
            if (!\is_string($value) || 1 !== preg_match(self::ACT_VALUE_PATTERN, $value)) {
                throw PortalTokenRefused::grant('act_missing');
            }
            $values[$member] = $value;
        }

        return ['sub' => $values['sub'], 'grant' => $values['grant'], 'client_id' => $values['client_id']];
    }
}
