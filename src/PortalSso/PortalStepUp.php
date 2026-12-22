<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

/**
 * A fresh confirmation at the portal for one action of a signed-in admin.
 *
 * begin() sends the browser to the portal with `prompt=login`: the portal asks
 * for a new confirmation whatever happened before (a passkey, or for members
 * also a link by e-mail; the platform team a passkey only). finish() takes the
 * callback, and consume() spends the confirmation when the action is done.
 *
 * What is confirmed is named by a binding, a SHA-256 the caller computes over
 * the thing the person looks at. It stays in this session under the request's
 * `state`; the portal never sees it. So a confirmation for one thing is
 * worthless for another, and worthless once the thing itself has changed,
 * because the caller computes the binding again at that moment.
 *
 * This is not a sign-in: the session, its limits and the account stay as they
 * are, and an ordinary sign-in never counts as a confirmation.
 */
final class PortalStepUp
{
    public const MARKER_KEY = 'koh_portal_sso.step_up';

    /** How long a confirmation may be used, counted from auth_time. */
    public const WINDOW = 300;

    /** The portal's clock and ours. */
    private const CLOCK_SKEW = 5;

    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
        private readonly PortalSsoFlow $flow,
        private readonly PortalTokenClient $tokenClient,
        private readonly IdTokenValidator $validator,
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
        private readonly ?\Closure $clock = null,
    ) {
    }

    /** Whether this session is a portal sign-in, the only kind that can confirm. */
    public function isAvailable(SessionInterface $session): bool
    {
        return $this->configuration->isEnabled($this->trust) && null !== $this->identityOf($session);
    }

    /**
     * The portal URL to send the browser to.
     *
     * @param string $binding    SHA-256, 64 lower-case hex characters
     * @param string $returnPath local path to come back to, confirmed or not
     *
     * @throws PortalSsoRefused step_up_unavailable when this is no portal session
     */
    public function begin(SessionInterface $session, string $binding, string $returnPath): string
    {
        if (1 !== preg_match('/^[0-9a-f]{64}$/D', $binding)) {
            throw new \InvalidArgumentException('The binding of a step-up is a SHA-256 in lower-case hex.');
        }
        if (1 !== preg_match('#^/(?![/\\\\])[^\\\\\x00-\x20]*$#D', $returnPath)) {
            throw new \InvalidArgumentException('A step-up returns to a local path.');
        }
        $identity = $this->configuration->isEnabled($this->trust) ? $this->identityOf($session) : null;
        if (null === $identity) {
            throw new PortalSsoRefused('step_up_unavailable');
        }
        $session->remove(self::MARKER_KEY);

        return $this->flow->begin($session, $this->now(), [
            'binding' => $binding,
            'return' => $returnPath,
            'identity_id' => (int) $identity->getId(),
        ]);
    }

    /** Whether a callback answers a step-up begun in this session. */
    public function handles(Request $request): bool
    {
        return $request->hasSession()
            && null !== $this->flow->stepUpOf($request->getSession(), self::parameter($request, 'state'), $this->now());
    }

    /**
     * Take the portal's answer. Spends the `state` in every case; on success
     * the confirmation waits in the session for {@see consume()}.
     *
     * @return array{path: string, confirmed: bool} where to send the browser
     */
    public function finish(Request $request): array
    {
        $session = $request->getSession();
        $now = $this->now();
        $state = self::parameter($request, 'state');
        $step = $this->flow->stepUpOf($session, $state, $now);
        if (null === $step) {
            throw new PortalSsoRefused('state_unknown');
        }
        $context = ['portal_identity' => $step['identity_id'], 'binding' => $step['binding']];
        try {
            $pending = $this->flow->complete($session, $state, $now);
            $authTime = $this->confirmation($request, $pending, $step['identity_id'], $now);
        } catch (PortalSsoRefused $refused) {
            $this->audit->refused('step_up_'.$refused->reason, $context);

            return ['path' => $step['return'], 'confirmed' => false];
        }
        $session->set(self::MARKER_KEY, [
            'binding' => $step['binding'],
            'identity_id' => $step['identity_id'],
            'auth_time' => $authTime,
        ]);
        $this->audit->record('step_up', $context);

        return ['path' => $step['return'], 'confirmed' => true];
    }

    /** Whether an unused confirmation for this binding waits, for the page to show. */
    public function isConfirmed(SessionInterface $session, string $binding): bool
    {
        $marker = $session->get(self::MARKER_KEY);
        $identity = $this->identityOf($session);
        $now = $this->now();

        return \is_array($marker) && null !== $identity
            && \is_string($marker['binding'] ?? null) && hash_equals($marker['binding'], $binding)
            && ($marker['identity_id'] ?? null) === $identity->getId()
            && \is_int($marker['auth_time'] ?? null)
            && $marker['auth_time'] <= $now + self::CLOCK_SKEW
            && $now - $marker['auth_time'] <= self::WINDOW;
    }

    /**
     * Spend the confirmation. Call it right before the action, with the
     * binding computed from what is stored at that moment. False means: not
     * confirmed, do nothing. Whatever waited is gone afterwards.
     */
    public function consume(SessionInterface $session, string $binding): bool
    {
        $confirmed = $this->isConfirmed($session, $binding);
        $session->remove(self::MARKER_KEY);

        return $confirmed;
    }

    /**
     * @param array{nonce: string, verifier: string, created_at: int} $pending
     *
     * @throws PortalSsoRefused
     */
    private function confirmation(Request $request, array $pending, int $identityId, int $now): int
    {
        $session = $request->getSession();
        if (!$this->configuration->isEnabled($this->trust)) {
            throw new PortalSsoRefused('disabled');
        }
        if ($request->query->has('error')) {
            throw new PortalSsoRefused('portal_error');
        }
        $code = self::parameter($request, 'code');
        if ('' === $code) {
            throw new PortalSsoRefused('missing_code');
        }
        // RFC 9207, as at the sign-in.
        $issuer = self::parameter($request, 'iss');
        if ('' === $issuer || !hash_equals($this->trust->issuer, $issuer)) {
            throw new PortalSsoRefused('wrong_issuer_parameter');
        }
        $person = $this->validator->validate(
            $this->tokenClient->redeem($code, $pending['verifier'], $this->flow->redirectUri(), $now),
            $pending['nonce'],
            $now,
        );
        // The session's own person, still signed in here, and the same one
        // who started: not whoever is signed in at the portal by now.
        $identity = $this->identityOf($session);
        if (null === $identity || $identity->getId() !== $identityId
            || $identity->getIssuer() !== $person->issuer || $identity->getSubject() !== $person->subject) {
            throw new PortalSsoRefused('other_person');
        }
        // A confirmation from before the request is an old one the portal
        // reused, which prompt=login rules out.
        if (null === $person->authTime || $person->authTime < $pending['created_at'] - self::CLOCK_SKEW
            || $person->authTime > $now + self::CLOCK_SKEW) {
            throw new PortalSsoRefused('not_fresh');
        }

        return $person->authTime;
    }

    /** The portal identity this session signed in with, while it is still good. */
    private function identityOf(SessionInterface $session): ?PortalSsoIdentity
    {
        $marker = $session->get(PortalSsoSessionGuard::MARKER_KEY);
        if (!\is_array($marker) || !\is_int($marker['identity_id'] ?? null)) {
            return null;
        }
        $identity = $this->identities->byId($marker['identity_id']);

        return null !== $identity && !$identity->isDisabled() && $identity->getEpoch() === ($marker['epoch'] ?? null)
            ? $identity
            : null;
    }

    private static function parameter(Request $request, string $name): string
    {
        $value = $request->query->all()[$name] ?? null;

        return \is_string($value) && \strlen($value) <= PortalSsoAuthenticator::MAX_PARAMETER_LENGTH ? $value : '';
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
