<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalSso\AdminAccounts;
use Sylius\Component\Core\Model\AdminUser;
use Sylius\Component\Core\Model\AdminUserInterface;

/** Sylius administrators in an array, ids from 100 on. */
final class InMemoryAdminAccounts implements AdminAccounts
{
    /** @var array<int, AdminUserInterface> */
    public array $admins = [];

    private int $nextId = 100;

    public function create(): AdminUserInterface
    {
        return new AdminUser();
    }

    public function find(int $id): ?AdminUserInterface
    {
        return $this->admins[$id] ?? null;
    }

    public function save(AdminUserInterface $admin): void
    {
        if (null === $admin->getId()) {
            (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $this->nextId++);
        }
        $this->admins[(int) $admin->getId()] = $admin;
    }

    /** A local administrator, as the shop has them. */
    public function local(string $email, bool $enabled = true): AdminUserInterface
    {
        $admin = new AdminUser();
        $admin->setUsername(strstr($email, '@', true) ?: $email);
        $admin->setEmail($email);
        $admin->setEnabled($enabled);
        $admin->setPassword('$argon2i$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$ZXhhbXBsZQ');
        $admin->addRole('ROLE_ADMIN_FULL');
        $this->save($admin);

        return $admin;
    }
}
