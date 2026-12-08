<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * POST /_portal/backchannel-logout: the portal ends a person's admin sessions
 * here (OpenID Connect Back-Channel Logout 1.0) on member removal, role
 * change, sign-out everywhere and a disabled organisation.
 *
 * Reached only over the internal mTLS listener of caddy-proxy, which admits
 * the portal's pod certificate alone and attests it the way it does for the
 * token exchange ({@see VerifiedClientIdentityProvider}); the attested SPIFFE
 * ID must be MCP_PORTAL_CLIENT_SPIFFE_ID. The `logout_token` is then verified
 * per BCL §2.6: the portal's keys, `typ` logout+jwt, `iss`, `aud` exactly the
 * SSO client id, `iat`/`exp`, `jti` (single use, replay table), a `sub`, the
 * `events` member http://schemas.openid.net/event/backchannel-logout, and no
 * `nonce`.
 *
 * Effect: the person's epoch moves, so every session they have here ends at
 * its next request ({@see PortalSsoSessionGuard}), and every MCP credential
 * of their account is revoked ({@see PortalAccountCredentials}). A person without an
 * account here is no error: 200 all the same.
 *
 * Removal is not told apart from the other causes: the contract's logout
 * token carries no reason, and inventing one here would be a second contract.
 * A removed member's account keeps no way in, though: it has no password,
 * no passkey and no reset, and its next portal sign-in is refused by the
 * portal; where the portal still answers with an id_token whose role maps to
 * nothing here, the account is switched off ({@see PortalSsoAuthenticator}).
 */
final class BackchannelLogoutController
{
    public const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    public const MAX_LIFETIME = 600;

    public const REPLAY_KIND = 'logout';

    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
        private readonly VerifiedClientIdentityProvider $clientIdentity,
        private readonly PortalJwtVerifier $verifier,
        private readonly PortalReplayGuard $replayGuard,
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
        private readonly ?PortalAccountCredentials $credentials = null,
        private readonly ?\Closure $clock = null,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        if (!$this->configuration->isEnabled($this->trust)) {
            return self::refuse('not_found', 404);
        }
        $caller = $this->clientIdentity->verifiedSpiffeId($request);
        if (null === $caller || '' === $this->trust->clientSpiffeId || !hash_equals($this->trust->clientSpiffeId, $caller)) {
            $this->audit->refused('logout_unattested_caller');

            return self::refuse('invalid_request', 401);
        }
        $token = $request->request->all()['logout_token'] ?? null;
        if (!$request->isMethod('POST') || !\is_string($token) || '' === $token) {
            $this->audit->refused('logout_token_missing');

            return self::refuse('invalid_request');
        }

        $now = $this->now();
        try {
            $claims = $this->verifier->verifyPortalToken(
                $token,
                PortalJwtVerifier::TYPE_LOGOUT_TOKEN,
                $this->configuration->clientId,
                self::MAX_LIFETIME,
                $now,
                requireJti: true,
                requireOrganisation: false,
            );
        } catch (PortalTokenRefused $refused) {
            $this->audit->refused('logout_token_'.$refused->reason);

            return self::refuse('invalid_request');
        }
        $reason = self::logoutTokenRefusal($claims) ?? $this->trust->bindingRefusal($this->bindingClaims($claims));
        if (null !== $reason) {
            $this->audit->refused('logout_token_'.$reason);

            return self::refuse('invalid_request');
        }
        $subject = (string) $claims['sub'];
        $jti = (string) $claims['jti'];
        if ($this->replayGuard->isSpent($this->trust->issuer, self::REPLAY_KIND, $jti)) {
            return $this->repeated($subject);
        }

        // The epoch, the revocations and spending the jti in one transaction:
        // if anything fails, nothing is spent, the portal gets a 5xx and
        // delivers again; a logout is never swallowed as a repeat.
        try {
            [$identity, $revoked] = $this->identities->transactional(function () use ($subject, $jti, $claims, $now): array {
                $identity = $this->identities->bySubject($this->trust->issuer, $subject);
                $revoked = null;
                if (null !== $identity) {
                    $identity->loggedOut(PortalLinkService::at($now));
                    $this->identities->save($identity);
                    $revoked = $this->credentials?->revokeAll($identity->getAdminUserId(), 'portal_logout', $now);
                }
                if (!$this->replayGuard->spend($this->trust->issuer, self::REPLAY_KIND, $jti, (int) $claims['exp'], $now)) {
                    throw new LogoutAlreadyDone();
                }

                return [$identity, $revoked];
            });
        } catch (LogoutAlreadyDone) {
            // A concurrent delivery of the same token won; this one is rolled back.
            return $this->repeated($subject);
        }
        $this->audit->record('logout_received', [
            'portal_subject' => $subject,
            'admin_user_id' => $identity?->getAdminUserId(),
            'epoch' => $identity?->getEpoch(),
            'revoked' => $revoked,
        ]);

        return new JsonResponse(null, 200, ['Cache-Control' => 'no-store']);
    }

    /**
     * The portal retries until it gets a 2xx; a second delivery of a logout
     * already done (its answer lost on the way) is answered as done, and
     * changes nothing.
     */
    private function repeated(string $subject): JsonResponse
    {
        $this->audit->record('logout_repeated', ['portal_subject' => $subject]);

        return new JsonResponse(null, 200, ['Cache-Control' => 'no-store']);
    }

    /**
     * BCL 1.0 §2.4/§2.6 beyond what the verifier checks.
     *
     * @param array<string, mixed> $claims
     */
    private static function logoutTokenRefusal(array $claims): ?string
    {
        $events = $claims['events'] ?? null;
        if (!\is_array($events) || !\array_key_exists(self::EVENT, $events) || !\is_array($events[self::EVENT])) {
            return 'events_missing';
        }
        if (\array_key_exists('nonce', $claims)) {
            return 'nonce_present';
        }
        if (\array_key_exists('sid', $claims) && !\is_string($claims['sid'])) {
            return 'malformed';
        }

        return null;
    }

    /**
     * A logout token need not name the organisation or tenant; where it does,
     * they have to be this installation's.
     *
     * @param array<string, mixed> $claims
     *
     * @return array<string, mixed>
     */
    private function bindingClaims(array $claims): array
    {
        $binding = $claims;
        if (!\array_key_exists('org', $claims)) {
            $binding['org'] = $this->trust->organisation;
        }
        if (!\array_key_exists('tenant', $claims)) {
            $binding['tenant'] = $this->trust->tenant;
        }

        return $binding;
    }

    private static function refuse(string $error, int $status = 400): JsonResponse
    {
        return new JsonResponse(['error' => $error], $status, ['Cache-Control' => 'no-store']);
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
