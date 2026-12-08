<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ObjectRepository;
use Sylius\Component\Core\Model\AdminUserInterface;
use Sylius\Resource\Factory\FactoryInterface;

/**
 * {@see AdminAccounts} over Sylius's admin-user factory and repository, so an
 * application with its own AdminUser class gets that class.
 */
final class SyliusAdminAccounts implements AdminAccounts
{
    /**
     * @param FactoryInterface<AdminUserInterface>  $factory    sylius.factory.admin_user
     * @param ObjectRepository<AdminUserInterface> $repository sylius.repository.admin_user
     */
    public function __construct(
        private readonly FactoryInterface $factory,
        private readonly ObjectRepository $repository,
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    public function create(): AdminUserInterface
    {
        return $this->factory->createNew();
    }

    public function find(int $id): ?AdminUserInterface
    {
        $admin = $this->repository->find($id);

        return $admin instanceof AdminUserInterface ? $admin : null;
    }

    public function save(AdminUserInterface $admin): void
    {
        $this->entityManager->persist($admin);
        $this->entityManager->flush();
    }
}
