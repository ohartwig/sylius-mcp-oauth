<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalExchange;

/**
 * The one external issuer this shop trusts for RFC 8693 token exchange: the
 * customer portal's MCP gateway. The protocol is the TYPO3 target's
 * (typo3-mcp-server, Documentation/Architecture/PortalTokenExchange.md); only
 * the paths differ (`/mcp/oauth/token`, `/_mcp`).
 *
 * Installation-level, from `koh_mcp_oauth.portal_exchange`, because trusting
 * an issuer is an operator decision. Everything is off unless every required
 * value is set: an issuer without keys, an audience, an organisation or
 * tenant, or the client identity the gateway has to present, is not a
 * partially working exchange but none at all (THR-PMG-027). Removing the
 * configuration switches the grant off, hides it from the metadata and ends
 * every token already exchanged at its next use.
 *
 * The platform sets the same values as environment variables (MCP_PORTAL_*,
 * see ENVIRONMENT). A variable that is set and not empty wins over the bundle
 * configuration: the GitOps repository is the source of truth for whom this
 * shop trusts.
 */
final class PortalExchangeConfiguration
{
    /**
     * Environment variable => configuration key. Set and not empty, the
     * variable wins over the bundle configuration. Same names as TYPO3.
     */
    public const ENVIRONMENT = [
        'MCP_PORTAL_ISSUER' => 'issuer',
        'MCP_PORTAL_JWKS_URI' => 'jwks_uri',
        'MCP_PORTAL_JWKS' => 'jwks',
        'MCP_PORTAL_AUDIENCE' => 'audience',
        'MCP_PORTAL_ORGANISATION' => 'organisation',
        'MCP_PORTAL_TENANT' => 'tenant',
        'MCP_PORTAL_CLIENT_SPIFFE_ID' => 'client_spiffe_id',
    ];

    public const DEFAULT_IDENTITY_HEADER = 'X-Koh-Client-Spiffe-Id';

    public const DEFAULT_PROOF_ENV = 'MCP_PORTAL_CLIENT_IDENTITY_PROOF';

    /**
     * @param string $issuer                 the portal's issuer id, compared exactly with `iss`
     * @param string $jwksUri                https URL of the portal's JWKS, or ''
     * @param string $pinnedJwks             a JWKS document (JSON), or ''; wins over $jwksUri
     * @param string $audience               this shop's base URL, compared with `aud`; its
     *                                       resource path is the only resource an exchanged
     *                                       token is bound to
     * @param string $organisation           the portal organisation this shop belongs to, or ''
     * @param string $clientSpiffeId         the SPIFFE ID the gateway's client certificate carries
     * @param string $tenant                 the platform tenant key, or '' to not check it
     * @param string $resourcePath           the MCP endpoint path (koh_mcp_oauth.resource_path)
     * @param string $clientIdentityHeader   header in which the mTLS proxy passes the SPIFFE ID
     * @param string $clientIdentityProofEnv environment variable holding the proxy's proof secret
     */
    public function __construct(
        public readonly string $issuer = '',
        public readonly string $jwksUri = '',
        public readonly string $pinnedJwks = '',
        public readonly string $audience = '',
        public readonly string $organisation = '',
        public readonly string $clientSpiffeId = '',
        public readonly string $tenant = '',
        public readonly string $resourcePath = '/_mcp',
        public readonly string $clientIdentityHeader = self::DEFAULT_IDENTITY_HEADER,
        public readonly string $clientIdentityProofEnv = self::DEFAULT_PROOF_ENV,
    ) {
    }

    /**
     * @param array<string, mixed>                    $settings    koh_mcp_oauth.portal_exchange
     * @param (\Closure(string): (string|false))|null $environment reads one variable; defaults to {@see self::environment()}
     */
    public static function fromSettings(array $settings, string $resourcePath = '/_mcp', ?\Closure $environment = null): self
    {
        $environment ??= self::environment(...);
        $fromEnvironment = [];
        foreach (self::ENVIRONMENT as $name => $key) {
            $value = $environment($name);
            if (\is_string($value) && '' !== trim($value)) {
                $fromEnvironment[$key] = trim($value);
            }
        }
        $read = static fn (string $key): string => $fromEnvironment[$key]
            ?? (\is_string($settings[$key] ?? null) ? trim($settings[$key]) : '');

        $header = $read('client_identity_header');
        $proofEnv = $read('client_identity_proof_env');

        return new self(
            $read('issuer'),
            $read('jwks_uri'),
            $read('jwks'),
            rtrim($read('audience'), '/'),
            $read('organisation'),
            $read('client_spiffe_id'),
            $read('tenant'),
            '/'.ltrim($resourcePath, '/'),
            '' !== $header ? $header : self::DEFAULT_IDENTITY_HEADER,
            '' !== $proofEnv ? $proofEnv : self::DEFAULT_PROOF_ENV,
        );
    }

    /**
     * One environment variable, as Symfony's Dotenv or the container runtime
     * set it: $_SERVER and $_ENV first (Dotenv does not putenv() by
     * default), then getenv().
     */
    public static function environment(string $name): string|false
    {
        foreach ([$_SERVER[$name] ?? null, $_ENV[$name] ?? null] as $value) {
            if (\is_string($value)) {
                return $value;
            }
        }

        return getenv($name);
    }

    /**
     * Whether the exchange grant, the link screen and exchanged tokens are
     * available at all.
     */
    public function isEnabled(): bool
    {
        return $this->isTrustConfigured()
            && $this->isUsableAudience()
            && SpiffeId::isValid($this->clientSpiffeId);
    }

    /**
     * Whether the portal is trusted at all: its issuer, its keys, and the
     * organisation or tenant this installation belongs to. What the portal's
     * admin sign-in (src/PortalSso) needs from this configuration; the token
     * exchange needs the audience and the gateway identity on top.
     */
    public function isTrustConfigured(): bool
    {
        return '' !== $this->issuer
            && ('' !== $this->pinnedJwks || $this->isUsableJwksUri())
            && ('' !== $this->organisation || '' !== $this->tenant);
    }

    /**
     * The one resource an exchanged token may be bound to.
     */
    public function resource(): string
    {
        return $this->audience.$this->resourcePath;
    }

    /**
     * Whether the organisation and tenant claims of a verified token are this
     * shop's: each one that is configured must match exactly. Returns the
     * refusal reason, or null when the token belongs here.
     *
     * @param array<string, mixed> $claims
     */
    public function bindingRefusal(array $claims): ?string
    {
        if ('' !== $this->organisation && ($claims['org'] ?? null) !== $this->organisation) {
            return 'wrong_organisation';
        }
        if ('' !== $this->tenant && ($claims['tenant'] ?? null) !== $this->tenant) {
            return 'wrong_tenant';
        }

        return null;
    }

    private function isUsableJwksUri(): bool
    {
        $parts = parse_url($this->jwksUri);

        return \is_array($parts)
            && 'https' === strtolower($parts['scheme'] ?? '')
            && '' !== ($parts['host'] ?? '')
            && !isset($parts['user'])
            && !isset($parts['pass']);
    }

    /**
     * The audience is the shop's base URL: scheme and host, an optional port,
     * nothing else.
     */
    private function isUsableAudience(): bool
    {
        $parts = parse_url($this->audience);
        if (!\is_array($parts) || '' === ($parts['host'] ?? '')) {
            return false;
        }
        if (!\in_array(strtolower($parts['scheme'] ?? ''), ['https', 'http'], true)) {
            return false;
        }

        return !isset($parts['path']) && !isset($parts['query']) && !isset($parts['fragment']) && !isset($parts['user']);
    }
}
