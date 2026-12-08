<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use Psr\Log\AbstractLogger;

/**
 * The portal's side of the sign-in, for tests: configuration, id_tokens and
 * logout tokens shaped as the contract says, and a recording audit logger.
 */
final class Sso
{
    public const CLIENT_ID = 'example-tenant:sylius-admin';

    public const AUTHORIZE_URL = 'https://portal.example.org/oidc/authorize';

    public const TOKEN_URL = 'https://portal.example.org/oidc/token';

    public const SUBJECT = 'person-42';

    /**
     * @param array<string, mixed> $override constructor arguments by name
     */
    public static function configuration(array $override = []): PortalSsoConfiguration
    {
        return new PortalSsoConfiguration(...$override + [
            'enabled' => true,
            'clientId' => self::CLIENT_ID,
            'issuer' => PortalKeys::ISSUER,
            'authorizeUrl' => self::AUTHORIZE_URL,
            'tokenUrl' => self::TOKEN_URL,
            'redirectUri' => 'https://shop.example.com/admin/sso/callback',
        ]);
    }

    /** The portal trust (MCP_PORTAL_*), with organisation and tenant. */
    public static function trust(): PortalExchangeConfiguration
    {
        return PortalKeys::configuration(tenant: PortalKeys::TENANT);
    }

    /**
     * @param array<string, mixed> $override claims; null removes one
     * @param array<string, mixed> $header
     */
    public static function idToken(array $override = [], ?int $now = null, string $nonce = 'nonce-1', array $header = []): string
    {
        $now ??= time();
        $claims = [
            'iss' => PortalKeys::ISSUER,
            'sub' => self::SUBJECT,
            'aud' => self::CLIENT_ID,
            'azp' => self::CLIENT_ID,
            'exp' => $now + 300,
            'iat' => $now,
            'auth_time' => $now - 60,
            'nonce' => $nonce,
            'sid' => 'portal-session-0001',
            'amr' => ['hwk'],
            'org' => PortalKeys::ORGANISATION,
            'tenant' => PortalKeys::TENANT,
            'org_role' => 'owner',
            'name' => 'Erika Mustermann',
            'email' => 'erika@example.com',
        ];

        return PortalKeys::sign(self::merge($claims, $override), PortalKeys::key('portal-2026-11'), $header + ['typ' => PortalJwtVerifier::TYPE_ID_TOKEN, 'kid' => 'portal-2026-11']);
    }

    /**
     * @param array<string, mixed> $override
     * @param array<string, mixed> $header
     */
    public static function logoutToken(array $override = [], ?int $now = null, array $header = []): string
    {
        $now ??= time();
        $claims = [
            'iss' => PortalKeys::ISSUER,
            'sub' => self::SUBJECT,
            'aud' => self::CLIENT_ID,
            'iat' => $now,
            'exp' => $now + 120,
            'jti' => bin2hex(random_bytes(16)),
            'sid' => 'portal-session-0001',
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => new \stdClass()],
        ];

        return PortalKeys::sign(self::merge($claims, $override), PortalKeys::key('portal-2026-11'), $header + ['typ' => PortalJwtVerifier::TYPE_LOGOUT_TOKEN, 'kid' => 'portal-2026-11']);
    }

    /**
     * @param list<array{level: mixed, message: string, context: array<mixed>}> $records
     */
    public static function logger(array &$records): AbstractLogger
    {
        return new class($records) extends AbstractLogger {
            /** @param list<array{level: mixed, message: string, context: array<mixed>}> $records */
            public function __construct(private array &$records)
            {
            }

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->records[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
            }
        };
    }

    /**
     * @param list<array{level: mixed, message: string, context: array<mixed>}> $records
     *
     * @return list<string> event names, refusals as refused:<reason>
     */
    public static function events(array $records): array
    {
        return array_map(
            static fn (array $record): string => 'portal_sso.refused' === $record['message']
                ? 'refused:'.$record['context']['reason']
                : (string) preg_replace('/^portal_sso\./', '', $record['message']),
            array_values(array_filter($records, static fn (array $record): bool => str_starts_with($record['message'], 'portal_sso.'))),
        );
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $override
     *
     * @return array<string, mixed>
     */
    private static function merge(array $claims, array $override): array
    {
        foreach ($override as $name => $value) {
            if (null === $value) {
                unset($claims[$name]);
            } else {
                $claims[$name] = $value;
            }
        }

        return $claims;
    }
}
