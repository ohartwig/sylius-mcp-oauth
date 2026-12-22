<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

/**
 * Who a verified id_token says signed in, and the Sylius roles their portal
 * role maps to.
 *
 * $operator: the portal's platform team, admitted as such (`operator: true`,
 * no `org_role`, a passkey in `amr`; portal owner decision 2026-12-19, the
 * Sylius admin behaves like the TYPO3 backend, owner decision 2026-12-20).
 * Their orgRole is OPERATOR_ROLE and their roles are OPERATOR_ROLES, the
 * full admin access an owner gets by default, independent of the role map.
 * An operator who is a member of the organisation comes with that member's
 * `org_role` and is a member here, not an operator.
 */
final class PortalPerson
{
    /** The org_role recorded for the platform team (in the identity row and the audit). */
    public const OPERATOR_ROLE = 'operator';

    /** The Sylius roles of the platform team: full admin access. */
    public const OPERATOR_ROLES = ['ROLE_ADMIN_FULL'];

    /**
     * @param list<string> $roles
     */
    public function __construct(
        public readonly string $issuer,
        public readonly string $subject,
        public readonly string $organisation,
        public readonly ?string $tenant,
        public readonly string $orgRole,
        public readonly array $roles,
        public readonly string $name,
        public readonly ?string $sessionId,
        public readonly bool $operator = false,
        /** When the person last confirmed who they are at the portal (auth_time). */
        public readonly ?int $authTime = null,
    ) {
    }
}
