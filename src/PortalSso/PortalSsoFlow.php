<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * The browser half of the authorization code flow: what the sign-in keeps in
 * the session between /admin/sso/start and /admin/sso/callback.
 *
 * begin() draws `state`, `nonce` and a PKCE verifier (RFC 7636, S256), keeps
 * them in the session and returns the portal's authorize URL. complete()
 * takes them back out for a `state`, once: a state is spent by its first
 * callback, and lives PENDING_TTL seconds at most. A few sign-ins may be
 * pending at once (MAX_PENDING), say from two tabs; the oldest goes first.
 *
 * A step-up ({@see PortalStepUp}) runs through the same flow with
 * `prompt=login`, and its entry says so: a state begun as a sign-in never
 * completes a step-up, and the other way round.
 */
final class PortalSsoFlow
{
    public const CALLBACK_ROUTE = 'koh_portal_sso_callback';

    public const PENDING_KEY = 'koh_portal_sso.pending';

    public const PENDING_TTL = 600;

    private const MAX_PENDING = 3;

    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly ?UrlGeneratorInterface $urlGenerator = null,
    ) {
    }

    /**
     * @param array{binding: string, return: string, identity_id: int}|null $stepUp
     */
    public function begin(SessionInterface $session, int $now, ?array $stepUp = null): string
    {
        $state = self::random();
        $nonce = self::random();
        $verifier = self::random().self::random();

        $pending = $this->pendingOf($session, $now);
        $pending[$state] = ['nonce' => $nonce, 'verifier' => $verifier, 'created_at' => $now]
            + (null !== $stepUp ? ['step_up' => $stepUp] : []);
        $session->set(self::PENDING_KEY, \array_slice($pending, -self::MAX_PENDING, null, true));

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $this->configuration->clientId,
            'redirect_uri' => $this->redirectUri(),
            'scope' => 'openid',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => self::b64(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ] + (null !== $stepUp ? ['prompt' => 'login'] : []), '', '&', \PHP_QUERY_RFC3986);
        $authorizeUrl = $this->configuration->authorizeUrl;

        return $authorizeUrl.(str_contains($authorizeUrl, '?') ? '&' : '?').$query;
    }

    /**
     * What a pending state confirms, or null for a sign-in or an unknown one.
     * Spends nothing.
     *
     * @return array{binding: string, return: string, identity_id: int}|null
     */
    public function stepUpOf(SessionInterface $session, string $state, int $now): ?array
    {
        return $this->pendingOf($session, $now)[$state]['step_up'] ?? null;
    }

    /**
     * @return array{nonce: string, verifier: string, created_at: int}
     *
     * @throws PortalSsoRefused state_unknown
     */
    public function complete(SessionInterface $session, string $state, int $now): array
    {
        $pending = $this->pendingOf($session, $now);
        $entry = '' !== $state ? ($pending[$state] ?? null) : null;
        unset($pending[$state]);
        $session->set(self::PENDING_KEY, $pending);
        if (null === $entry) {
            throw new PortalSsoRefused('state_unknown');
        }

        return ['nonce' => $entry['nonce'], 'verifier' => $entry['verifier'], 'created_at' => $entry['created_at']];
    }

    /**
     * The callback URL, exactly as the portal has it registered: configured,
     * or this installation's route as an absolute URL.
     */
    public function redirectUri(): string
    {
        if ('' !== $this->configuration->redirectUri || null === $this->urlGenerator) {
            return $this->configuration->redirectUri;
        }

        return $this->urlGenerator->generate(self::CALLBACK_ROUTE, [], UrlGeneratorInterface::ABSOLUTE_URL);
    }

    /**
     * @return array<string, array{nonce: string, verifier: string, created_at: int, step_up?: array{binding: string, return: string, identity_id: int}}>
     */
    private function pendingOf(SessionInterface $session, int $now): array
    {
        $stored = $session->get(self::PENDING_KEY);
        if (!\is_array($stored)) {
            return [];
        }
        $pending = [];
        foreach ($stored as $state => $entry) {
            if (\is_string($state) && \is_array($entry)
                && \is_string($entry['nonce'] ?? null) && \is_string($entry['verifier'] ?? null)
                && \is_int($entry['created_at'] ?? null) && $now - $entry['created_at'] <= self::PENDING_TTL
                && $entry['created_at'] <= $now + 30) {
                $pending[$state] = ['nonce' => $entry['nonce'], 'verifier' => $entry['verifier'], 'created_at' => $entry['created_at']];
                $stepUp = $entry['step_up'] ?? null;
                if (\is_array($stepUp) && \is_string($stepUp['binding'] ?? null) && \is_string($stepUp['return'] ?? null) && \is_int($stepUp['identity_id'] ?? null)) {
                    $pending[$state]['step_up'] = ['binding' => $stepUp['binding'], 'return' => $stepUp['return'], 'identity_id' => $stepUp['identity_id']];
                } elseif (null !== $stepUp) {
                    // Never let a broken step-up pass for a sign-in.
                    unset($pending[$state]);
                }
            }
        }

        return $pending;
    }

    private static function random(): string
    {
        return self::b64(random_bytes(32));
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
