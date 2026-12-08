<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;

/**
 * Reads and writes {@see PortalSsoIdentity} rows.
 *
 * isPortalAccount() is asked by the guards on password login, password reset
 * and passkey enrolment. Only a "yes" is remembered (in a worker, across
 * requests): an identity row is never removed, so a portal account stays one.
 */
final class PortalSsoIdentities
{
    /** @var array<int, bool> */
    private array $portalAccounts = [];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    public function bySubject(string $issuer, string $subject): ?PortalSsoIdentity
    {
        $identity = $this->entityManager->getRepository(PortalSsoIdentity::class)
            ->findOneBy(['issuer' => $issuer, 'subject' => $subject]);

        return $identity instanceof PortalSsoIdentity ? $identity : null;
    }

    public function byAdmin(int $adminUserId): ?PortalSsoIdentity
    {
        $identity = $this->entityManager->getRepository(PortalSsoIdentity::class)
            ->findOneBy(['adminUserId' => $adminUserId]);

        return $identity instanceof PortalSsoIdentity ? $identity : null;
    }

    public function byId(int $id): ?PortalSsoIdentity
    {
        $identity = $this->entityManager->find(PortalSsoIdentity::class, $id);
        if ($identity instanceof PortalSsoIdentity) {
            // A long-running worker keeps the entity manager between
            // requests: the epoch a back-channel logout moved in another
            // process has to be read from the database, not the identity map.
            $this->entityManager->refresh($identity);
        }

        return $identity instanceof PortalSsoIdentity ? $identity : null;
    }

    /**
     * The identity of an administrator as the database has it now (a worker
     * keeps the entity manager between requests; a logout may have happened
     * in another process).
     */
    public function currentForAdmin(int $adminUserId): ?PortalSsoIdentity
    {
        $identity = $this->byAdmin($adminUserId);
        if (null !== $identity) {
            $this->entityManager->refresh($identity);
        }

        return $identity;
    }

    /**
     * Run $work in one database transaction; rolled back if it throws.
     * Not wrapInTransaction(): that closes the entity manager on failure,
     * and a closed one is useless to every later request of a worker.
     *
     * @template T
     *
     * @param \Closure(): T $work
     *
     * @return T
     */
    public function transactional(\Closure $work): mixed
    {
        $connection = $this->entityManager->getConnection();
        $connection->beginTransaction();
        try {
            $result = $work();
            $connection->commit();
        } catch (\Throwable $failure) {
            $connection->rollBack();

            throw $failure;
        }

        return $result;
    }

    /** Whether the administrator is an account a portal sign-in created. */
    public function isPortalAccount(?int $adminUserId): bool
    {
        if (null === $adminUserId) {
            return false;
        }

        if (isset($this->portalAccounts[$adminUserId])) {
            return true;
        }
        if (null === $this->byAdmin($adminUserId)) {
            return false;
        }

        return $this->portalAccounts[$adminUserId] = true;
    }

    public function save(PortalSsoIdentity $identity): void
    {
        $this->entityManager->persist($identity);
        $this->entityManager->flush();
        $this->portalAccounts[$identity->getAdminUserId()] = true;
    }
}
