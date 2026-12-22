<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Psr\Log\LoggerInterface;

/**
 * The audit trail of portal sign-ins, on the monolog channel
 * `koh_portal_sso` (CHANNEL). One INFO record per event, `event` naming it:
 *
 * - portal_sso.login          a sign-in succeeded
 * - portal_sso.jit_created    an account was created for a portal person
 * - portal_sso.roles_changed  the portal role changed, or changed the account's roles
 * - portal_sso.operator_login the platform team signed in (full admin), on every such sign-in
 * - portal_sso.logout_received a back-channel logout ended the person's sessions
 * - portal_sso.logout_repeated  the same logout delivered again (answered 200)
 * - portal_sso.session_ended  a session hit its limit, or its epoch moved
 * - portal_sso.disabled / portal_sso.reenabled
 * - portal_sso.step_up        a fresh confirmation for one action, with its binding
 * - portal_sso.refused        with `reason`; WARNING
 *
 * Never a token, code, nonce or e-mail address: subject, admin id, roles and
 * the reason are what an operator needs to follow what happened.
 */
final class PortalSsoAudit
{
    public const CHANNEL = 'koh_portal_sso';

    public function __construct(
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @param array<string, mixed> $context
     */
    public function record(string $event, array $context = []): void
    {
        $this->logger?->info('portal_sso.'.$event, ['event' => 'portal_sso.'.$event] + $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public function refused(string $reason, array $context = []): void
    {
        $this->logger?->warning('portal_sso.refused', ['event' => 'portal_sso.refused', 'reason' => $reason] + $context);
    }
}
