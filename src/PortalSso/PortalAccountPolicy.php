<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

/**
 * Whether a credential of a portal account may still be used: an MCP access
 * token, a refresh token, an agent registration, a portal link.
 *
 * Asked by {@see \Koh\SyliusMcpOAuth\Security\AccountStatusGuard} wherever
 * the bundle checks that an administrator may act (the bearer firewall, the
 * token endpoint's grants, the portal token exchange). A portal account
 * whose identity is switched off may not act at all; a credential issued at
 * or before the person's last back-channel logout is dead, even if the
 * revocation that went with the logout missed it.
 *
 * Accounts without an identity row (local administrators) are not this
 * class's business: null.
 */
final class PortalAccountPolicy
{
    public function __construct(
        private readonly PortalSsoIdentities $identities,
    ) {
    }

    /**
     * The refusal reason, or null when the credential may be used.
     */
    public function refusal(?int $adminUserId, ?\DateTimeInterface $credentialIssuedAt = null): ?string
    {
        if (null === $adminUserId) {
            return null;
        }
        $identity = $this->identities->currentForAdmin($adminUserId);
        if (null === $identity) {
            return null;
        }
        if ($identity->isDisabled()) {
            return 'portal_account_disabled';
        }
        $logout = $identity->getLastLogoutAt();
        if (null !== $credentialIssuedAt && null !== $logout && $credentialIssuedAt->getTimestamp() <= $logout->getTimestamp()) {
            return 'issued_before_logout';
        }

        return null;
    }
}
