<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;

/**
 * Verifies the id_token of a portal sign-in (OpenID Connect Core §3.1.3.7)
 * and turns it into a {@see PortalPerson}.
 *
 * Through {@see PortalJwtVerifier::verifyPortalToken()}: the portal's keys,
 * `typ` JWT, `iss` = MCP_PORTAL_ISSUER, `aud` exactly the client id, `exp`,
 * `iat` and a total lifetime of at most MAX_LIFETIME. Then, here: `azp` =
 * client id, `nonce` = the one this browser's sign-in started with, `org`
 * and `tenant` present and equal to MCP_PORTAL_ORGANISATION / _TENANT where
 * those are set, and `org_role` mapped to at least one Sylius role. Any
 * failure is a {@see PortalSsoRefused} with the reason for the audit.
 */
final class IdTokenValidator
{
    /** The portal issues id_tokens valid for five minutes; some room for the round trip. */
    public const MAX_LIFETIME = 600;

    private const ORG_ROLE_PATTERN = '/^[A-Za-z0-9._:-]{1,64}$/D';

    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
        private readonly PortalJwtVerifier $verifier,
    ) {
    }

    /**
     * @throws PortalSsoRefused
     */
    public function validate(string $idToken, string $expectedNonce, int $now): PortalPerson
    {
        $clientId = $this->configuration->clientId;
        try {
            $claims = $this->verifier->verifyPortalToken(
                $idToken,
                PortalJwtVerifier::TYPE_ID_TOKEN,
                $clientId,
                self::MAX_LIFETIME,
                $now,
                requireJti: false,
            );
        } catch (PortalTokenRefused $refused) {
            throw new PortalSsoRefused('id_token_'.$refused->reason);
        }

        if (($claims['azp'] ?? null) !== $clientId) {
            throw new PortalSsoRefused('id_token_wrong_azp');
        }
        $nonce = $claims['nonce'] ?? null;
        if ('' === $expectedNonce || !\is_string($nonce) || !hash_equals($expectedNonce, $nonce)) {
            throw new PortalSsoRefused('id_token_wrong_nonce');
        }
        if (!\is_string($claims['tenant'] ?? null)) {
            throw new PortalSsoRefused('id_token_wrong_tenant');
        }
        $binding = $this->trust->bindingRefusal($claims);
        if (null !== $binding) {
            throw new PortalSsoRefused('id_token_'.$binding);
        }
        $orgRole = $claims['org_role'] ?? null;
        if (!\is_string($orgRole) || 1 !== preg_match(self::ORG_ROLE_PATTERN, $orgRole)) {
            throw new PortalSsoRefused('role_missing', (string) $claims['sub']);
        }
        $roles = $this->configuration->rolesFor($orgRole);
        if (null === $roles) {
            throw new PortalSsoRefused('role_not_mapped', (string) $claims['sub']);
        }
        $sid = $claims['sid'] ?? null;

        return new PortalPerson(
            issuer: (string) $claims['iss'],
            subject: (string) $claims['sub'],
            organisation: (string) $claims['org'],
            tenant: $claims['tenant'],
            orgRole: $orgRole,
            roles: $roles,
            name: self::nameOf($claims['name'] ?? null),
            sessionId: \is_string($sid) && 1 === preg_match(PortalJwtVerifier::JTI_PATTERN, $sid) ? $sid : null,
        );
    }

    private static function nameOf(mixed $name): string
    {
        if (!\is_string($name)) {
            return '';
        }

        return mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]/u', '', $name)), 0, 255);
    }
}
