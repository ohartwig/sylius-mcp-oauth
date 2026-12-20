<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use Sylius\Component\Core\Model\AdminUserInterface;

/**
 * The administrator account of a portal person, created just in time.
 *
 * Found by (issuer, subject) in app_portal_sso_identity and nothing else:
 * never by e-mail or name, so a portal person never lands in an existing
 * local account, and an existing local account never becomes theirs (owner
 * decision 2026-12-08, 4). A new account is called `portal-<12 hex>` (a hash
 * of issuer and subject), carries an address under `.invalid` (RFC 2606) that
 * no mail reaches and no reset form finds, and a password no hash matches.
 *
 * On every sign-in: the roles are set to what the portal role maps to (plus
 * ROLE_ADMINISTRATION_ACCESS), the name follows the portal, and the person's
 * MCP portal link is created if they have none (owner decision 2026-12-08, 2).
 * A change of roles or of the portal role is audited as roles_changed.
 *
 * The portal's platform team without a membership in the organisation
 * ({@see PortalPerson::$operator}, portal owner decision 2026-12-19; the
 * Sylius admin behaves like the TYPO3 backend, owner decision 2026-12-20)
 * gets the same kind of account, tied to their portal subject, with
 * {@see PortalPerson::OPERATOR_ROLES} (full admin access) set on every
 * sign-in like a member's mapped roles, org_role `operator` in the identity
 * row, and no MCP portal link. Every such sign-in is audited as
 * operator_login. The same subject signing in later as a member goes back to
 * the member's roles.
 *
 * An account this bundle switched off (see disable()) comes back with the
 * next sign-in the portal allows: the portal is the authority on membership.
 * An account an administrator switched off in the admin stays off.
 */
final class JitProvisioner
{
    /** Prefix of the unusable password a portal account carries. */
    public const PASSWORD_MARKER = '!portal-sso!';

    public const EMAIL_DOMAIN = 'portal-sso.invalid';

    /** revoked_by of a link ended by this bundle rather than a person. */
    public const SYSTEM_ACTOR = 0;

    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly AdminAccounts $accounts,
        private readonly PortalSsoIdentities $identities,
        private readonly PortalSsoAudit $audit,
        private readonly ?PortalLinkService $links = null,
        private readonly ?PortalAccountCredentials $credentials = null,
    ) {
    }

    /**
     * @throws PortalSsoRefused account_missing or account_disabled
     */
    public function provision(PortalPerson $person, int $now): AdminUserInterface
    {
        $at = PortalLinkService::at($now);
        $identity = $this->identities->bySubject($person->issuer, $person->subject);
        if (null === $identity) {
            $admin = $this->create($person);
            $adminId = (int) $admin->getId();
            $identity = new PortalSsoIdentity($person->issuer, $person->subject, $adminId, $person->organisation, $person->tenant, $person->orgRole, $at);
            $identity->signedIn($person->organisation, $person->tenant, $person->orgRole, $at);
            $this->identities->save($identity);
            $this->audit->record('jit_created', [
                'admin_user_id' => $adminId,
                'portal_subject' => $person->subject,
                'organisation' => $person->organisation,
                'org_role' => $person->orgRole,
                'roles' => $admin->getRoles(),
            ]);
        } else {
            $admin = $this->accounts->find($identity->getAdminUserId());
            if (null === $admin) {
                throw new PortalSsoRefused('account_missing');
            }
            if ($identity->isDisabled()) {
                // Only what this bundle switched off comes back on. An
                // administrator who was already off when the bundle disabled
                // the identity stays off, and the next check refuses.
                if ($identity->reenable()) {
                    $admin->setEnabled(true);
                }
                $this->identities->save($identity);
                $this->audit->record('reenabled', ['admin_user_id' => $admin->getId(), 'portal_subject' => $person->subject]);
            }
            if (!$admin->isEnabled()) {
                // Switched off in the admin by a person: that stays.
                throw new PortalSsoRefused('account_disabled');
            }
            $this->applyRoles($admin, $person, $identity->getOrgRole());
            self::applyName($admin, $person->name);
            if (!str_starts_with((string) $admin->getPassword(), self::PASSWORD_MARKER)) {
                $admin->setPassword(self::unusablePassword());
            }
            $this->accounts->save($admin);
            $identity->signedIn($person->organisation, $person->tenant, $person->orgRole, $at);
            $this->identities->save($identity);
        }

        if ($person->operator) {
            // A full-admin sign-in by the platform team: always its own record.
            $this->audit->record('operator_login', [
                'admin_user_id' => $admin->getId(),
                'portal_subject' => $person->subject,
                'organisation' => $person->organisation,
                'tenant' => $person->tenant,
                'roles' => $admin->getRoles(),
            ]);
        } else {
            $this->link($person, $admin, $now);
        }

        return $admin;
    }

    /**
     * Switch a portal account off: the portal said the person may not have
     * one here. Ends its sessions (epoch) and its MCP portal links.
     */
    public function disable(PortalSsoIdentity $identity, string $reason, int $now): void
    {
        $admin = $this->accounts->find($identity->getAdminUserId());
        $switchedOff = null !== $admin && $admin->isEnabled();
        $identity->disable($reason, PortalLinkService::at($now), $switchedOff);
        if (null !== $admin && $switchedOff) {
            $admin->setEnabled(false);
            $this->accounts->save($admin);
        }
        $this->identities->save($identity);
        $revoked = $this->credentials?->revokeAll($identity->getAdminUserId(), 'portal_sso_disabled', $now);
        $ended = $revoked['portal_links'] ?? $this->links?->revokeAllOf($identity->getSubject(), $identity->getOrganisation(), self::SYSTEM_ACTOR, 'portal_sso_disabled', $now) ?? 0;
        $this->audit->record('disabled', [
            'admin_user_id' => $identity->getAdminUserId(),
            'portal_subject' => $identity->getSubject(),
            'reason' => $reason,
            'links_ended' => $ended,
            'revoked' => $revoked,
        ]);
    }

    public static function usernameOf(string $issuer, string $subject): string
    {
        return 'portal-'.substr(hash('sha256', $issuer."\0".$subject), 0, 12);
    }

    private function create(PortalPerson $person): AdminUserInterface
    {
        $username = self::usernameOf($person->issuer, $person->subject);
        $admin = $this->accounts->create();
        $admin->setUsername($username);
        // Already canonical (lower-case hex); set here as well as by Sylius's
        // canonicalizer listener, because the passport names the account by it
        // before anything else touches the entity.
        $admin->setUsernameCanonical($username);
        $admin->setEmail($username.'@'.self::EMAIL_DOMAIN);
        $admin->setEmailCanonical($username.'@'.self::EMAIL_DOMAIN);
        $admin->setLocaleCode($this->configuration->localeCode);
        $admin->setEnabled(true);
        $admin->setPassword(self::unusablePassword());
        self::replaceRoles($admin, self::rolesOf($person));
        self::applyName($admin, $person->name);
        $this->accounts->save($admin);

        return $admin;
    }

    private function applyRoles(AdminUserInterface $admin, PortalPerson $person, string $orgRoleBefore): void
    {
        $before = self::sorted($admin->getRoles());
        $after = self::rolesOf($person);
        if ($before === $after && $orgRoleBefore === $person->orgRole) {
            return;
        }
        self::replaceRoles($admin, $after);
        $this->audit->record('roles_changed', [
            'admin_user_id' => $admin->getId(),
            'portal_subject' => $person->subject,
            'org_role_from' => $orgRoleBefore,
            'org_role' => $person->orgRole,
            'from' => $before,
            'to' => $after,
        ]);
    }

    private function link(PortalPerson $person, AdminUserInterface $admin, int $now): void
    {
        if (!$this->configuration->autoLink || null === $this->links) {
            return;
        }
        try {
            $this->links->linkForPortalLogin(
                $person->subject,
                $person->organisation,
                $person->name,
                (int) $admin->getId(),
                $admin,
                $this->configuration->linkScopes,
                $now,
            );
        } catch (PortalTokenRefused $refused) {
            // The sign-in stands; only the link did not happen.
            $this->audit->refused('link_'.$refused->reason, ['admin_user_id' => $admin->getId(), 'portal_subject' => $person->subject]);
        }
    }

    /**
     * @return list<string>
     */
    private static function rolesOf(PortalPerson $person): array
    {
        return self::sorted(array_merge([AdminUserInterface::DEFAULT_ADMIN_ROLE], $person->roles));
    }

    /**
     * @param array<mixed> $roles
     *
     * @return list<string>
     */
    private static function sorted(array $roles): array
    {
        $roles = array_values(array_unique(array_filter($roles, \is_string(...))));
        sort($roles);

        return $roles;
    }

    /**
     * @param list<string> $roles
     */
    private static function replaceRoles(AdminUserInterface $admin, array $roles): void
    {
        foreach ($admin->getRoles() as $role) {
            if (!\in_array($role, $roles, true)) {
                $admin->removeRole($role);
            }
        }
        foreach ($roles as $role) {
            if (!$admin->hasRole($role)) {
                $admin->addRole($role);
            }
        }
    }

    private static function applyName(AdminUserInterface $admin, string $name): void
    {
        if ('' === $name) {
            return;
        }
        $parts = preg_split('/\s+/u', $name);
        if (false === $parts || \count($parts) < 2) {
            $admin->setFirstName($name);
            $admin->setLastName(null);

            return;
        }
        $last = array_pop($parts);
        $admin->setFirstName(implode(' ', $parts));
        $admin->setLastName($last);
    }

    private static function unusablePassword(): string
    {
        return self::PASSWORD_MARKER.bin2hex(random_bytes(24));
    }
}
