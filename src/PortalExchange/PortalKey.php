<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * One public key of the portal, pinned to the one algorithm it verifies.
 *
 * The algorithm comes from the key (its curve, or RSA), never from a token.
 */
final class PortalKey
{
    /**
     * @param string $algorithm ES256, ES384 or RS256
     * @param string $pem       the public key as a PEM SubjectPublicKeyInfo
     */
    public function __construct(
        public readonly string $algorithm,
        public readonly string $pem,
    ) {
    }
}
