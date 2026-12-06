<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Security\ClientIdentity;

use Symfony\Component\HttpFoundation\Request;

/**
 * The identity of the TLS client that sent this request, as established by
 * whatever terminated mutual TLS in front of PHP — never as claimed by the
 * request itself.
 *
 * PHP does not see the client certificate on the platform: TLS ends in a
 * proxy before it. An implementation therefore has to rely on something the
 * proxy proves and a caller on the public route cannot produce. The default
 * is {@see ProxyAttestedClientIdentityProvider}; an application with a
 * different transport aliases this interface to its own service.
 *
 * Used for client authentication of the token-exchange grant only
 * (THR-PMG-029). Nothing else in the bundle reads it.
 */
interface VerifiedClientIdentityProvider
{
    /**
     * The verified SPIFFE ID (the certificate's single URI SAN), or null when
     * the request carries no verified client identity.
     */
    public function verifiedSpiffeId(Request $request): ?string;
}
