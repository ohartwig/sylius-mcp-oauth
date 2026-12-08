<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/**
 * The limits of a portal sign-in's session, checked on every request after
 * the firewall: SESSION_MAX_LIFETIME (8 h) from the sign-in, the idle timeout
 * (60 min) since the last request, and the person's epoch, which a
 * back-channel logout moves ({@see BackchannelLogoutController}). Past any of
 * them, or when the account was switched off, the session is invalidated and
 * the person lands on the login page.
 *
 * The session remembers its sign-in under MARKER_KEY, written on a
 * successful portal sign-in and removed on any other one of the same firewall
 * (a password or passkey login in the same browser is not limited by a portal
 * sign-in before it). Only requests of that firewall are checked: the shop
 * shares the PHP session, and a shop page must neither end nor be ended by an
 * admin sign-in.
 */
final class PortalSsoSessionGuard implements EventSubscriberInterface
{
    public const MARKER_KEY = 'koh_portal_sso.session';

    /** Write the last-seen time back at most this often. */
    private const TOUCH_INTERVAL = 60;

    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalSsoIdentities $identities,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly UrlGeneratorInterface $urlGenerator,
        private readonly PortalSsoAudit $audit,
        private readonly ?Security $security = null,
        private readonly string $firewallName = 'admin',
        private readonly ?\Closure $clock = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            // After the firewall (8): the token is there to compare with.
            KernelEvents::REQUEST => ['onRequest', 0],
            LoginSuccessEvent::class => ['onLoginSuccess', 0],
        ];
    }

    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        $request = $event->getRequest();
        if (!$request->hasSession() || $event->getFirewallName() !== $this->firewallName) {
            return;
        }
        $session = $request->getSession();
        $passport = $event->getPassport();
        $badge = $passport->hasBadge(PortalSsoBadge::class) ? $passport->getBadge(PortalSsoBadge::class) : null;
        if (!$badge instanceof PortalSsoBadge) {
            $session->remove(self::MARKER_KEY);

            return;
        }
        $user = $event->getUser();
        $now = $this->now();
        $session->set(self::MARKER_KEY, [
            'identity_id' => $badge->identityId,
            'admin_id' => $user instanceof AdminUserInterface ? $user->getId() : null,
            'epoch' => $badge->epoch,
            'started_at' => $now,
            'last_seen' => $now,
        ]);
        $this->audit->record('login', [
            'admin_user_id' => $user instanceof AdminUserInterface ? $user->getId() : null,
            'portal_subject' => $badge->subject,
        ]);
    }

    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $request = $event->getRequest();
        if (!$request->hasPreviousSession() || !$this->isGuardedFirewall($request)) {
            return;
        }
        $session = $request->getSession();
        $marker = $session->get(self::MARKER_KEY);
        if (null === $marker) {
            return;
        }
        $reason = $this->violation($marker, $this->now());
        if (null === $reason) {
            \assert(\is_array($marker));
            $this->touch($session, $marker);

            return;
        }

        $session->invalidate();
        $this->tokenStorage->setToken(null);
        $this->audit->record('session_ended', [
            'reason' => $reason,
            'admin_user_id' => \is_array($marker) ? ($marker['admin_id'] ?? null) : null,
        ]);
        $login = $this->urlGenerator->generate(PortalSsoAuthenticator::LOGIN_ROUTE);
        $event->setResponse($request->isXmlHttpRequest() || 'json' === $request->getPreferredFormat()
            ? new JsonResponse(['error' => 'session_ended', 'login' => $login], 401)
            : new RedirectResponse($login));
    }

    private function isGuardedFirewall(Request $request): bool
    {
        if (null === $this->security) {
            return str_starts_with($request->getPathInfo(), '/admin');
        }

        return $this->security->getFirewallConfig($request)?->getName() === $this->firewallName;
    }

    private function violation(mixed $marker, int $now): ?string
    {
        if (!\is_array($marker) || !\is_int($marker['identity_id'] ?? null) || !\is_int($marker['epoch'] ?? null)
            || !\is_int($marker['started_at'] ?? null) || !\is_int($marker['last_seen'] ?? null)) {
            return 'malformed';
        }
        $user = $this->tokenStorage->getToken()?->getUser();
        if (!$user instanceof AdminUserInterface || $user->getId() !== ($marker['admin_id'] ?? null)) {
            return 'user_changed';
        }
        if ($now - $marker['started_at'] > $this->configuration->sessionMaxLifetime) {
            return 'absolute_timeout';
        }
        if ($now - $marker['last_seen'] > $this->configuration->sessionIdleTimeout) {
            return 'idle_timeout';
        }
        $identity = $this->identities->byId($marker['identity_id']);
        if (null === $identity || $identity->getAdminUserId() !== $user->getId()) {
            return 'identity_missing';
        }
        if ($identity->isDisabled()) {
            return 'disabled';
        }
        if ($identity->getEpoch() !== $marker['epoch']) {
            return 'logged_out';
        }

        return null;
    }

    /**
     * @param array<mixed> $marker
     */
    private function touch(SessionInterface $session, array $marker): void
    {
        $now = $this->now();
        if ($now - (int) $marker['last_seen'] < self::TOUCH_INTERVAL) {
            return;
        }
        $marker['last_seen'] = $now;
        $session->set(self::MARKER_KEY, $marker);
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
