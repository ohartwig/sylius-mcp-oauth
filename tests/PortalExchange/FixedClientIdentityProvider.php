<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider;
use Symfony\Component\HttpFoundation\Request;

/** A transport that attests a fixed identity, or none. */
final class FixedClientIdentityProvider implements VerifiedClientIdentityProvider
{
    public function __construct(
        private readonly ?string $spiffeId,
    ) {
    }

    public function verifiedSpiffeId(Request $request): ?string
    {
        return $this->spiffeId;
    }
}
