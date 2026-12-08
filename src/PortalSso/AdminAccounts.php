<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Sylius\Component\Core\Model\AdminUserInterface;

/**
 * Where portal accounts live: the shop's Sylius administrators.
 * {@see SyliusAdminAccounts} in an application; a fake in the tests.
 */
interface AdminAccounts
{
    /** A new, unsaved administrator. */
    public function create(): AdminUserInterface;

    public function find(int $id): ?AdminUserInterface;

    /** Persist and flush; afterwards a new administrator has its id. */
    public function save(AdminUserInterface $admin): void;
}
