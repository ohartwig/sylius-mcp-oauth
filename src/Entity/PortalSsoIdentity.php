<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Entity;

use Doctrine\ORM\Mapping as ORM;

/**
 * The account a portal sign-in created: portal person `subject`, named by
 * `issuer`, is Sylius administrator `adminUserId`
 * ({@see \Koh\SyliusMcpOAuth\PortalSso\JitProvisioner}).
 *
 * Keyed by (issuer, subject) and nothing else: never by e-mail or name. A row
 * here is also what makes an administrator a portal account, which may not
 * sign in with a password, reset one, or enrol a local passkey.
 *
 * `epoch` counts back-channel logouts; a session remembers the epoch it began
 * in and ends as soon as it moved. `disabledAt` is set when this bundle
 * switched the account off (a refusal it could attribute to the person), not
 * when an administrator did so in the admin; `disabledAdmin` records whether
 * that switched the administrator off too (it was on), so only then does a
 * later sign-in switch it back on.
 */
#[ORM\Entity]
#[ORM\Table(name: 'app_portal_sso_identity')]
#[ORM\UniqueConstraint(name: 'UNIQ_portal_sso_identity_subject', columns: ['issuer', 'subject'])]
#[ORM\UniqueConstraint(name: 'UNIQ_portal_sso_identity_admin', columns: ['admin_user_id'])]
class PortalSsoIdentity
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    private ?int $id = null;

    #[ORM\Column(type: 'string', length: 255)]
    private string $issuer;

    #[ORM\Column(type: 'string', length: 255)]
    private string $subject;

    /** FK to sylius_admin_user.id (plain id, like the other tables of the bundle). */
    #[ORM\Column(name: 'admin_user_id', type: 'integer')]
    private int $adminUserId;

    #[ORM\Column(type: 'string', length: 255)]
    private string $organisation;

    #[ORM\Column(type: 'string', length: 255, nullable: true)]
    private ?string $tenant;

    #[ORM\Column(name: 'org_role', type: 'string', length: 64)]
    private string $orgRole;

    #[ORM\Column(type: 'integer')]
    private int $epoch = 0;

    #[ORM\Column(name: 'created_at', type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'last_login_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $lastLoginAt = null;

    #[ORM\Column(name: 'last_logout_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $lastLogoutAt = null;

    #[ORM\Column(name: 'disabled_at', type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $disabledAt = null;

    #[ORM\Column(name: 'disabled_reason', type: 'string', length: 64, nullable: true)]
    private ?string $disabledReason = null;

    /** Whether the bundle's disable() switched the administrator off (it was on). */
    #[ORM\Column(name: 'disabled_admin', type: 'boolean', options: ['default' => false])]
    private bool $disabledAdmin = false;

    public function __construct(
        string $issuer,
        string $subject,
        int $adminUserId,
        string $organisation,
        ?string $tenant,
        string $orgRole,
        \DateTimeImmutable $createdAt,
    ) {
        $this->issuer = $issuer;
        $this->subject = $subject;
        $this->adminUserId = $adminUserId;
        $this->organisation = $organisation;
        $this->tenant = $tenant;
        $this->orgRole = $orgRole;
        $this->createdAt = $createdAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }

    public function getSubject(): string
    {
        return $this->subject;
    }

    public function getAdminUserId(): int
    {
        return $this->adminUserId;
    }

    public function getOrganisation(): string
    {
        return $this->organisation;
    }

    public function getTenant(): ?string
    {
        return $this->tenant;
    }

    public function getOrgRole(): string
    {
        return $this->orgRole;
    }

    public function getEpoch(): int
    {
        return $this->epoch;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getLastLoginAt(): ?\DateTimeImmutable
    {
        return $this->lastLoginAt;
    }

    public function getLastLogoutAt(): ?\DateTimeImmutable
    {
        return $this->lastLogoutAt;
    }

    public function getDisabledAt(): ?\DateTimeImmutable
    {
        return $this->disabledAt;
    }

    public function getDisabledReason(): ?string
    {
        return $this->disabledReason;
    }

    public function hasDisabledAdmin(): bool
    {
        return $this->disabledAdmin;
    }

    public function isDisabled(): bool
    {
        return null !== $this->disabledAt;
    }

    public function signedIn(string $organisation, ?string $tenant, string $orgRole, \DateTimeImmutable $now): void
    {
        $this->organisation = $organisation;
        $this->tenant = $tenant;
        $this->orgRole = $orgRole;
        $this->lastLoginAt = $now;
    }

    /** Ends every session of the person: they began in an earlier epoch. */
    public function loggedOut(\DateTimeImmutable $now): void
    {
        ++$this->epoch;
        $this->lastLogoutAt = $now;
    }

    /**
     * @param bool $adminSwitchedOff whether this switched the administrator off (it was on)
     */
    public function disable(string $reason, \DateTimeImmutable $now, bool $adminSwitchedOff = false): void
    {
        ++$this->epoch;
        $this->lastLogoutAt = $now;
        $this->disabledAt = $now;
        $this->disabledReason = mb_substr($reason, 0, 64);
        $this->disabledAdmin = $adminSwitchedOff;
    }

    /**
     * Lifts the bundle's own switch. Returns whether the administrator was
     * switched off by it and may be switched on again.
     */
    public function reenable(): bool
    {
        $adminSwitchedOff = $this->disabledAdmin;
        $this->disabledAt = null;
        $this->disabledReason = null;
        $this->disabledAdmin = false;

        return $adminSwitchedOff;
    }
}
