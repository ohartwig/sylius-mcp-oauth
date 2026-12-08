<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * A portal sign-in was refused. $reason is a fixed, machine-readable word for
 * the audit record (`portal_sso.refused`); the person sees one generic
 * message, whichever check failed.
 *
 * $subject is set only where the id_token's signature and issuer have been
 * verified and the portal itself said the person may not have an account
 * here (no mapped role): the one refusal that may switch an existing portal
 * account off.
 */
final class PortalSsoRefused extends AuthenticationException
{
    public function __construct(
        public readonly string $reason,
        public readonly ?string $subject = null,
    ) {
        parent::__construct('Portal sign-in refused: '.$reason);
    }

    public function getMessageKey(): string
    {
        return 'koh_mcp_oauth.portal_sso.refused';
    }
}
