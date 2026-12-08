<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Doctrine\Persistence\ObjectRepository;
use Sylius\Bundle\CoreBundle\Command\Admin\Account\RequestResetPasswordEmail;
use Sylius\Component\Core\Model\AdminUserInterface;

/**
 * Decorates Sylius's handler of the admin's "forgotten password" request
 * (the form and the admin API send the same message): a request for a
 * portal account is answered exactly like one for an address nobody has.
 * No token, no mail, no error.
 *
 * Without it the request reached the handler, {@see PasswordResetGuard}
 * dropped the token, and Sylius then tried to render a reset mail without
 * one, which ended in a 500 for whoever typed the address. The guard stays
 * as the second line for every other way a token could be set.
 *
 * A portal account is recognised by its address (JitProvisioner::EMAIL_DOMAIN)
 * and, in case an administrator changed that, by its identity row.
 */
final class PasswordResetRequestFilter
{
    public const SYLIUS_HANDLER = 'sylius.command_handler.admin.account.request_reset_password_email';

    private readonly \Closure $inner;

    /**
     * @param callable(RequestResetPasswordEmail): mixed $inner      Sylius's handler
     * @param ObjectRepository<AdminUserInterface>     $adminUsers sylius.repository.admin_user
     */
    public function __construct(
        callable $inner,
        private readonly ObjectRepository $adminUsers,
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
    ) {
        $this->inner = $inner(...);
    }

    public function __invoke(RequestResetPasswordEmail $message): void
    {
        $email = mb_strtolower(trim($message->email));
        if (str_ends_with($email, '@'.JitProvisioner::EMAIL_DOMAIN)) {
            $this->audit->refused('password_reset_request');

            return;
        }
        $admin = $this->adminUsers->findOneBy(['emailCanonical' => $email]);
        if ($admin instanceof AdminUserInterface && $this->identities->isPortalAccount($admin->getId())) {
            $this->audit->refused('password_reset_request', ['admin_user_id' => $admin->getId()]);

            return;
        }

        ($this->inner)($message);
    }
}
