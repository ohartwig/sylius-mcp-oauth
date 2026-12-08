<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Symfony\Component\Security\Http\Authenticator\Passport\Badge\BadgeInterface;

/**
 * Marks a passport as a portal sign-in, with what the session has to remember
 * to enforce its limits ({@see PortalSsoSessionGuard}).
 */
final class PortalSsoBadge implements BadgeInterface
{
    public function __construct(
        public readonly int $identityId,
        public readonly int $epoch,
        public readonly string $subject,
        public readonly ?string $sessionId,
    ) {
    }

    public function isResolved(): bool
    {
        return true;
    }
}
