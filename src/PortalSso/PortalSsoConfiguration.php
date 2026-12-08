<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\ExchangeScope;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;

/**
 * Sign-in to the Sylius admin through the customer portal (OpenID Connect
 * authorization code flow, PKCE S256 and nonce, private_key_jwt).
 *
 * The portal's trust is the token exchange's: issuer, keys, organisation and
 * tenant come from {@see PortalExchangeConfiguration} (MCP_PORTAL_*), so a
 * portal key rotation is one change for both. What is SSO's own: the switch,
 * the client id, the two portal endpoints, the client key, the role map and
 * the session limits.
 *
 * The platform sets PORTAL_SSO_* (see ENVIRONMENT); a variable that is set and
 * not empty wins over the bundle configuration. Off unless the switch is on
 * AND everything it needs is there: a half-configured sign-in is no sign-in.
 */
final class PortalSsoConfiguration
{
    /** Environment variable => configuration key. */
    public const ENVIRONMENT = [
        'PORTAL_SSO_ENABLED' => 'enabled',
        'PORTAL_SSO_CLIENT_ID' => 'client_id',
        'PORTAL_SSO_ISSUER' => 'issuer',
        'PORTAL_SSO_AUTHORIZE_URL' => 'authorize_url',
        'PORTAL_SSO_TOKEN_URL' => 'token_url',
        'PORTAL_SSO_CLIENT_KEY_FILE' => 'client_key_file',
        'PORTAL_SSO_CLIENT_CERT_FILE' => 'client_cert_file',
        'PORTAL_SSO_REDIRECT_URI' => 'redirect_uri',
    ];

    /** The app's tenant pod certificate (charts/tenant-webapp, volume `tls`). */
    public const DEFAULT_CLIENT_KEY_FILE = '/run/tls/app.key';

    public const DEFAULT_CLIENT_CERT_FILE = '/run/tls/app.crt';

    /** Owner decision 2026-12-08, 3: owner and editor get full access for now. */
    public const DEFAULT_ROLE_MAP = [
        'owner' => ['ROLE_ADMIN_FULL'],
        'editor' => ['ROLE_ADMIN_FULL'],
    ];

    public const DEFAULT_SESSION_MAX_LIFETIME = 28800;

    public const DEFAULT_SESSION_IDLE_TIMEOUT = 3600;

    /**
     * @param array<string, list<string>> $roleMap       portal org_role => Sylius roles
     * @param list<string>                $linkScopes    ceiling of the MCP link a sign-in creates
     * @param string                      $redirectUri   fixed callback URL, or '' to derive it from the route
     * @param string                      $providerName  the portal's name on the login button
     */
    public function __construct(
        public readonly bool $enabled = false,
        public readonly string $clientId = '',
        public readonly string $issuer = '',
        public readonly string $authorizeUrl = '',
        public readonly string $tokenUrl = '',
        public readonly string $clientKeyFile = self::DEFAULT_CLIENT_KEY_FILE,
        public readonly string $clientCertFile = self::DEFAULT_CLIENT_CERT_FILE,
        public readonly array $roleMap = self::DEFAULT_ROLE_MAP,
        public readonly array $linkScopes = [ExchangeScope::READ, ExchangeScope::WRITE],
        public readonly bool $autoLink = true,
        public readonly string $localeCode = 'de_DE',
        public readonly int $sessionMaxLifetime = self::DEFAULT_SESSION_MAX_LIFETIME,
        public readonly int $sessionIdleTimeout = self::DEFAULT_SESSION_IDLE_TIMEOUT,
        public readonly string $redirectUri = '',
        public readonly string $providerName = 'findready.ai',
    ) {
    }

    /**
     * @param array<string, mixed>                    $settings    koh_mcp_oauth.portal_sso
     * @param (\Closure(string): (string|false))|null $environment reads one variable
     */
    public static function fromSettings(array $settings, ?\Closure $environment = null): self
    {
        $environment ??= PortalExchangeConfiguration::environment(...);
        $fromEnvironment = [];
        foreach (self::ENVIRONMENT as $name => $key) {
            $value = $environment($name);
            if (\is_string($value) && '' !== trim($value)) {
                $fromEnvironment[$key] = trim($value);
            }
        }
        $read = static function (string $key, string $default = '') use ($fromEnvironment, $settings): string {
            if (isset($fromEnvironment[$key])) {
                return $fromEnvironment[$key];
            }
            $value = $settings[$key] ?? null;
            if (\is_bool($value)) {
                return $value ? '1' : '0';
            }

            return \is_scalar($value) && '' !== trim((string) $value) ? trim((string) $value) : $default;
        };

        $roleMap = self::roleMapOf($settings['role_map'] ?? null);
        $linkScopes = \is_array($settings['link_scopes'] ?? null)
            ? array_values(array_filter($settings['link_scopes'], \is_string(...)))
            : [ExchangeScope::READ, ExchangeScope::WRITE];

        return new self(
            enabled: self::isTrue($read('enabled')),
            clientId: $read('client_id'),
            issuer: $read('issuer'),
            authorizeUrl: $read('authorize_url'),
            tokenUrl: $read('token_url'),
            clientKeyFile: $read('client_key_file', self::DEFAULT_CLIENT_KEY_FILE),
            clientCertFile: $read('client_cert_file', self::DEFAULT_CLIENT_CERT_FILE),
            roleMap: $roleMap,
            linkScopes: $linkScopes,
            autoLink: !\array_key_exists('auto_link', $settings) || (bool) $settings['auto_link'],
            localeCode: $read('locale_code', 'de_DE'),
            sessionMaxLifetime: max(300, (int) $read('session_max_lifetime', (string) self::DEFAULT_SESSION_MAX_LIFETIME)),
            sessionIdleTimeout: max(60, (int) $read('session_idle_timeout', (string) self::DEFAULT_SESSION_IDLE_TIMEOUT)),
            redirectUri: $read('redirect_uri'),
            providerName: $read('provider_name', 'findready.ai'),
        );
    }

    /**
     * Whether the sign-in is offered at all. $trust is the portal trust of
     * the token exchange; PORTAL_SSO_ISSUER, when set, has to name the same
     * issuer (it is documented as = MCP_PORTAL_ISSUER, and two issuers would
     * be two trusts).
     */
    public function isEnabled(PortalExchangeConfiguration $trust): bool
    {
        return $this->enabled
            && 1 === preg_match('/^[A-Za-z0-9._:@\/+=-]{1,255}$/D', $this->clientId)
            && self::isHttpsUrl($this->authorizeUrl)
            && self::isHttpsUrl($this->tokenUrl)
            && $trust->isTrustConfigured()
            && ('' === $this->issuer || $this->issuer === $trust->issuer)
            && [] !== $this->roleMap;
    }

    /**
     * The Sylius roles a portal role maps to, or null when it maps to none
     * (Buchhaltung, anything unknown).
     *
     * @return list<string>|null
     */
    public function rolesFor(string $orgRole): ?array
    {
        $roles = $this->roleMap[$orgRole] ?? null;

        return null === $roles || [] === $roles ? null : $roles;
    }

    private static function isTrue(string $value): bool
    {
        return \in_array(strtolower($value), ['1', 'true', 'yes', 'on'], true);
    }

    private static function isHttpsUrl(string $url): bool
    {
        $parts = parse_url($url);

        return \is_array($parts)
            && 'https' === strtolower($parts['scheme'] ?? '')
            && '' !== ($parts['host'] ?? '')
            && !isset($parts['user'])
            && !isset($parts['pass'])
            && !isset($parts['fragment']);
    }

    /**
     * @return array<string, list<string>>
     */
    private static function roleMapOf(mixed $configured): array
    {
        if (!\is_array($configured)) {
            return self::DEFAULT_ROLE_MAP;
        }
        $map = [];
        foreach ($configured as $orgRole => $roles) {
            if (!\is_string($orgRole) || '' === $orgRole) {
                continue;
            }
            $roles = \is_string($roles) ? [$roles] : $roles;
            if (!\is_array($roles)) {
                continue;
            }
            $clean = array_values(array_unique(array_filter(
                $roles,
                static fn (mixed $role): bool => \is_string($role) && 1 === preg_match('/^ROLE_[A-Z0-9_]+$/D', $role),
            )));
            if ([] !== $clean) {
                $map[$orgRole] = $clean;
            }
        }

        return $map;
    }
}
