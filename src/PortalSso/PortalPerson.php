<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

/**
 * Who a verified id_token says signed in, and the Sylius roles their portal
 * role maps to.
 */
final class PortalPerson
{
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
    ) {
    }
}
