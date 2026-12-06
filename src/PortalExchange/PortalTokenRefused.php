<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * A portal token (subject token or link request) or an exchange was refused.
 *
 * $error is the OAuth error code the caller answers with (RFC 6749 §5.2,
 * RFC 8693 §2.2.2); $reason is a fixed, machine-readable word for the audit
 * record. Neither carries anything from the token itself, and the response
 * carries only $error: which check failed is the operator's business, not the
 * caller's.
 */
final class PortalTokenRefused extends \RuntimeException
{
    public function __construct(
        public readonly string $error,
        public readonly string $reason,
    ) {
        parent::__construct($error.': '.$reason);
    }

    public static function grant(string $reason): self
    {
        return new self('invalid_grant', $reason);
    }
}
