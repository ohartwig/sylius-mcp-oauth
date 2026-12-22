<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Util\TargetPathTrait;

/**
 * Signs a portal person in to the Sylius admin at /admin/sso/callback.
 *
 * Add it to the admin firewall's custom_authenticators. It handles only the
 * callback route: state back from the session (once), `iss` of the
 * redirect checked (RFC 9207), code redeemed at the
 * token endpoint with PKCE and private_key_jwt, id_token verified, account
 * created or updated just in time ({@see JitProvisioner}). The passport
 * carries no RememberMeBadge, so a portal sign-in never sets a remember-me
 * cookie; {@see PortalSsoSessionGuard} enforces the session limits.
 *
 * A refusal ends on the login page with one generic message; the reason goes
 * to the audit channel. A refusal in which the portal itself says the person
 * has no role here switches their existing portal account off.
 */
final class PortalSsoAuthenticator extends AbstractAuthenticator
{
    use TargetPathTrait;

    public const LOGIN_ROUTE = 'sylius_admin_login';

    public const DEFAULT_TARGET_ROUTE = 'sylius_admin_dashboard';

    /** @internal */
    public const MAX_PARAMETER_LENGTH = 2048;

    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
        private readonly PortalSsoFlow $flow,
        private readonly PortalTokenClient $tokenClient,
        private readonly IdTokenValidator $validator,
        private readonly JitProvisioner $provisioner,
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
        private readonly UrlGeneratorInterface $urlGenerator,
        private readonly string $firewallName = 'admin',
        private readonly ?\Closure $clock = null,
    ) {
    }

    public function supports(Request $request): bool
    {
        return PortalSsoFlow::CALLBACK_ROUTE === $request->attributes->get('_route') && $request->isMethod('GET')
            // A step-up confirms something for the person already signed in;
            // the controller takes it, and the session stays as it is.
            && !($request->hasSession() && null !== $this->flow->stepUpOf($request->getSession(), self::parameter($request, 'state'), $this->now()));
    }

    public function authenticate(Request $request): Passport
    {
        if (!$this->configuration->isEnabled($this->trust)) {
            throw new PortalSsoRefused('disabled');
        }
        if (!$request->hasSession()) {
            throw new PortalSsoRefused('no_session');
        }
        $now = $this->now();
        $state = self::parameter($request, 'state');
        if ($request->query->has('error')) {
            if ('' !== $state) {
                try {
                    $this->flow->complete($request->getSession(), $state, $now);
                } catch (PortalSsoRefused) {
                    // spent or unknown; the portal's error is the refusal either way
                }
            }
            $error = self::parameter($request, 'error');
            throw new PortalSsoRefused(1 === preg_match('/^[a-z_]{1,64}$/D', $error) ? 'portal_'.$error : 'portal_error');
        }
        $code = self::parameter($request, 'code');
        if ('' === $code || '' === $state) {
            throw new PortalSsoRefused('missing_code');
        }
        $pending = $this->flow->complete($request->getSession(), $state, $now);
        // RFC 9207: the portal names itself in the redirect. A response that
        // names another issuer, or none, is a mix-up, not a sign-in.
        $issuer = self::parameter($request, 'iss');
        if ('' === $issuer || !hash_equals($this->trust->issuer, $issuer)) {
            throw new PortalSsoRefused('wrong_issuer_parameter');
        }

        $idToken = $this->tokenClient->redeem($code, $pending['verifier'], $this->flow->redirectUri(), $now);
        try {
            $person = $this->validator->validate($idToken, $pending['nonce'], $now);
        } catch (PortalSsoRefused $refused) {
            $this->disableIfAttributable($refused, $now);

            throw $refused;
        }
        $admin = $this->provisioner->provision($person, $now);
        $identity = $this->identities->bySubject($person->issuer, $person->subject);
        if (null === $identity || null === $identity->getId()) {
            throw new PortalSsoRefused('account_missing');
        }

        return new SelfValidatingPassport(
            new UserBadge($admin->getUserIdentifier(), static fn () => $admin),
            [new PortalSsoBadge($identity->getId(), $identity->getEpoch(), $person->subject, $person->sessionId)],
        );
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $session = $request->getSession();
        $target = $this->getTargetPath($session, $firewallName);
        $this->removeTargetPath($session, $firewallName);

        return new RedirectResponse(\is_string($target) && self::isOwnUrl($request, $target)
            ? $target
            : $this->urlGenerator->generate(self::DEFAULT_TARGET_ROUTE));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        $reason = $exception instanceof PortalSsoRefused ? $exception->reason : 'account_status';
        $this->audit->refused($reason, ['firewall' => $this->firewallName]);

        if ($request->hasSession()) {
            $session = $request->getSession();
            if ($session instanceof FlashBagAwareSessionInterface) {
                $session->getFlashBag()->add('error', 'koh_mcp_oauth.portal_sso.refused');
            }
        }

        return new RedirectResponse($this->urlGenerator->generate(self::LOGIN_ROUTE));
    }

    private function disableIfAttributable(PortalSsoRefused $refused, int $now): void
    {
        if (null === $refused->subject) {
            return;
        }
        $identity = $this->identities->bySubject($this->trust->issuer, $refused->subject);
        if (null !== $identity && !$identity->isDisabled()) {
            $this->provisioner->disable($identity, $refused->reason, $now);
        }
    }

    private static function parameter(Request $request, string $name): string
    {
        $value = $request->query->all()[$name] ?? null;

        return \is_string($value) && \strlen($value) <= self::MAX_PARAMETER_LENGTH ? $value : '';
    }

    /**
     * The firewall stores the page the person wanted as an absolute URL; only
     * one on this host is followed, never a `//host` or backslash variant.
     */
    private static function isOwnUrl(Request $request, string $target): bool
    {
        if (str_contains($target, '\\')) {
            return false;
        }
        if (str_starts_with($target, $request->getSchemeAndHttpHost().'/')) {
            return true;
        }

        return str_starts_with($target, '/') && !str_starts_with($target, '//');
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
