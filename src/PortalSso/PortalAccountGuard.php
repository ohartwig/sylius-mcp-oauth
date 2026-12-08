<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Http\Authenticator\Passport\Credentials\PasswordCredentials;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;

/**
 * A portal account signs in through the portal and nowhere else.
 *
 * - Any login of a portal account that is not the portal sign-in (no
 *   {@see PortalSsoBadge}) is refused like a wrong password, before any
 *   credential is compared: the admin form, the admin API's json_login, a
 *   passkey assertion, a remember-me cookie, and whatever authenticator an
 *   application adds later. The one other way in that stays open is the MCP
 *   bearer token ({@see McpAccessTokenAuthenticator}), which
 *   {@see PortalAccountPolicy} limits to tokens issued since the person's
 *   last logout.
 * - Local passkey enrolment (koh/sylius-passkey): the WebAuthn creation
 *   endpoints answer 403 to a portal account, so it never holds a credential
 *   the portal cannot revoke. Matched by route (any `webauthn.*` route of the
 *   creation ceremony) and by path as the router decodes it, so a
 *   percent-encoded path does not slip past. The paths are
 *   koh_sylius_passkey.enrolment's (wired when koh/sylius-passkey is
 *   installed).
 *
 * Password reset is {@see PasswordResetGuard}'s and
 * {@see PasswordResetRequestFilter}'s.
 */
final class PortalAccountGuard implements EventSubscriberInterface
{
    /** Default koh/sylius-passkey enrolment endpoints. */
    public const DEFAULT_PASSKEY_ENROLMENT_PATHS = [
        '/admin/account/passkeys/register/options',
        '/admin/account/passkeys/register',
    ];

    /**
     * @param list<string> $passkeyEnrolmentPaths
     */
    public function __construct(
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly array $passkeyEnrolmentPaths = self::DEFAULT_PASSKEY_ENROLMENT_PATHS,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            // Ahead of the password check itself (CheckCredentialsListener, 0)
            // and of koh/sylius-passkey's enforcement (-10).
            CheckPassportEvent::class => ['onCheckPassport', 256],
            // After the firewall (8): the signed-in admin is known.
            KernelEvents::REQUEST => ['onRequest', 0],
        ];
    }

    public function onCheckPassport(CheckPassportEvent $event): void
    {
        $passport = $event->getPassport();
        if ($passport->hasBadge(PortalSsoBadge::class)
            || $passport->getAttribute(McpAccessTokenAuthenticator::PASSPORT_TOKEN) instanceof McpAccessToken) {
            return;
        }
        try {
            $user = $passport->getUser();
        } catch (AuthenticationException) {
            // Unknown user: the regular checks answer that.
            return;
        }
        if (!$user instanceof AdminUserInterface || !$this->identities->isPortalAccount($user->getId())) {
            return;
        }
        $this->audit->refused(
            $passport->hasBadge(PasswordCredentials::class) ? 'password_login' : 'local_login',
            ['admin_user_id' => $user->getId()],
        );

        throw new BadCredentialsException('Portal accounts sign in through the portal.');
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        if (!$this->isPasskeyEnrolment($event->getRequest())) {
            return;
        }
        $user = $this->tokenStorage->getToken()?->getUser();
        if (!$user instanceof AdminUserInterface || !$this->identities->isPortalAccount($user->getId())) {
            return;
        }
        $this->audit->refused('passkey_enrolment', ['admin_user_id' => $user->getId()]);
        $event->setResponse(new JsonResponse([
            'status' => 'error',
            'errorMessage' => 'Portal accounts sign in through the portal and cannot enrol a passkey here.',
        ], 403));
    }

    private function isPasskeyEnrolment(Request $request): bool
    {
        $route = $request->attributes->get('_route');
        if (\is_string($route) && str_starts_with($route, 'webauthn.') && str_contains($route, '.creation.')) {
            return true;
        }
        // As the router matches it: decoded, without a trailing slash.
        $path = rtrim(rawurldecode($request->getPathInfo()), '/');

        return \in_array($path, $this->passkeyEnrolmentPaths, true);
    }
}
