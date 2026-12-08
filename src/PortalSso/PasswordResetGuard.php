<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Doctrine\ORM\Event\PreUpdateEventArgs;
use Sylius\Component\Core\Model\AdminUserInterface;

/**
 * A portal account gets no password reset token.
 *
 * Sylius sets the token in several places (the admin's forgotten-password
 * form, the admin API, anything an application adds), all through the
 * entity. A Doctrine preUpdate listener sees every one of them: a token about
 * to be stored for a portal account is dropped, and the refusal audited. The
 * account's address lies under `.invalid`, so no reset mail reaches anyone
 * either; this makes it a rule, not luck.
 */
final class PasswordResetGuard
{
    public function __construct(
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
    ) {
    }

    public function preUpdate(PreUpdateEventArgs $args): void
    {
        $admin = $args->getObject();
        if (!$admin instanceof AdminUserInterface || !$args->hasChangedField('passwordResetToken')) {
            return;
        }
        if (null === $args->getNewValue('passwordResetToken') || !$this->identities->isPortalAccount($admin->getId())) {
            return;
        }
        $args->setNewValue('passwordResetToken', null);
        $admin->setPasswordResetToken(null);
        if ($args->hasChangedField('passwordRequestedAt')) {
            $args->setNewValue('passwordRequestedAt', null);
            $admin->setPasswordRequestedAt(null);
        }
        $this->audit->refused('password_reset', ['admin_user_id' => $admin->getId()]);
    }
}
