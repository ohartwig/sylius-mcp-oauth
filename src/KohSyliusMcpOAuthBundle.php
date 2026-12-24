<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth;

use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use Koh\SyliusMcpOAuth\OAuth\OAuthException;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use Koh\SyliusMcpOAuth\DependencyInjection\McpUserCheckerPass;
use Koh\SyliusMcpOAuth\DependencyInjection\PortalSsoPasskeyPass;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * OAuth 2.1 authorization server for MCP clients.
 */
final class KohSyliusMcpOAuthBundle extends AbstractBundle
{
    /** End of the grace for access tokens without audience (see McpAccessTokenAuthenticator). */
    public const DEFAULT_UNBOUND_TOKENS_ACCEPTED_UNTIL = '2027-02-01';

    protected string $extensionAlias = 'koh_mcp_oauth';

    /** Tags Sylius's EnabledUserChecker for the `mcp` firewall (AUD-011-F01). */
    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $container->addCompilerPass(new McpUserCheckerPass());
        $container->addCompilerPass(new PortalSsoPasskeyPass());
    }

    /** config/ sits at the package root, not under src/. */
    public function getPath(): string
    {
        return \dirname(__DIR__);
    }

    /**
     * Registers the entity mapping so the application needs no doctrine.yaml edit.
     *
     * The entities carry explicit #[ORM\Table] names (app_mcp_access_token,
     * app_mcp_authorization_code, app_mcp_oauth_client). They moved here from an
     * application namespace, and keeping the table names verbatim is what makes
     * that a pure code move: no schema change, no migration, and existing rows —
     * live tokens included — keep working. `doctrine:schema:validate --skip-sync`
     * is the check that this still holds.
     */
    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        // From 3.0 the bundle ships its own migrations (audience, refresh
        // tokens, token addresses). The three original tables came from the
        // consuming application's migrations and stay there.
        if ($builder->hasExtension('doctrine_migrations')) {
            $builder->prependExtensionConfig('doctrine_migrations', [
                'migrations_paths' => [
                    'Koh\\SyliusMcpOAuth\\Migrations' => \dirname(__DIR__).'/migrations',
                ],
            ]);
        }

        // The audit channel of the portal sign-in (src/PortalSso). Declared
        // here so the application only has to route it, not invent it.
        if ($builder->hasExtension('monolog')) {
            $builder->prependExtensionConfig('monolog', ['channels' => [PortalSsoAudit::CHANNEL]]);
        }

        // The portal sign-in button on the admin login page. Rendered only
        // while the sign-in is on (the template asks koh_portal_sso_enabled()).
        if ($builder->hasExtension('sylius_twig_hooks')) {
            $builder->prependExtensionConfig('sylius_twig_hooks', [
                'hooks' => [
                    'sylius_admin.security.login.page.content' => [
                        'koh_portal_sso_login' => [
                            'template' => '@KohSyliusMcpOAuth/admin/sso/_login_button.html.twig',
                            // Below the form (0), above koh/sylius-passkey's button (-100).
                            'priority' => -50,
                        ],
                    ],
                ],
            ]);
        }

        $builder->prependExtensionConfig('doctrine', [
            'orm' => [
                'mappings' => [
                    'KohSyliusMcpOAuth' => [
                        'type' => 'attribute',
                        'is_bundle' => false,
                        'dir' => \dirname(__DIR__).'/src/Entity',
                        'prefix' => 'Koh\\SyliusMcpOAuth\\Entity',
                        'alias' => 'KohMcpOAuth',
                    ],
                ],
            ],
        ]);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('resource_path')
                    ->defaultValue('/_mcp')
                    ->info('Path of the protected MCP endpoint, as advertised in the RFC 9728 metadata.')
                ->end()
                ->arrayNode('authorization_server')
                    ->info('For a shop whose admin has a host of its own: one authorization server, on that host, for the MCP endpoints of all hosts named here. Off unless both keys are set; every host is then its own authorization server.')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->scalarNode('host')->defaultValue('')->info('Host name of the admin (admin.shop.example), where administrators sign in and consent. koh_agent.request_hosts must name it too.')
                            ->validate()
                                ->ifTrue(static fn (mixed $v): bool => \is_string($v) && !AuthorizationServer::areHostNames($v))
                                ->thenInvalid('%s names something other than host names; write shop.example, without scheme or path.')
                            ->end()
                        ->end()
                        ->scalarNode('resource_hosts')->defaultValue('')->info('Host names, separated by commas or spaces, whose MCP endpoint this server issues tokens for besides its own: the channel host names.')
                            ->validate()
                                ->ifTrue(static fn (mixed $v): bool => \is_string($v) && !AuthorizationServer::areHostNames($v))
                                ->thenInvalid('%s names something other than host names; write shop.example, without scheme or path.')
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->enumNode('root_protected_resource')
                    ->values(['auto', 'serve', 'yield'])
                    ->defaultValue('auto')
                    ->info('Who answers the bare /.well-known/oauth-protected-resource. The MCP endpoint is always described at the path-inserted /.well-known/oauth-protected-resource/{resource_path} (RFC 9728 §3.1), which the 401 challenge names. auto: this bundle, unless koh/sylius-poppy is installed, whose Personal Agents read the bare document for the domain\'s issuer (Poppy 1.0, 3.2). serve: always this bundle. yield: never.')
                ->end()
                ->integerNode('access_token_ttl')
                    ->defaultValue(3600)
                    ->min(60)
                    ->info('Lifetime in seconds of access tokens issued through the OAuth flow.')
                ->end()
                ->integerNode('refresh_token_ttl')
                    ->defaultValue(1209600)
                    ->min(0)
                    ->info('Lifetime in seconds of a refresh token (default 14 days). Each refresh spends it and issues a new one; a spent one presented again revokes the whole authorization. 0 issues no refresh tokens.')
                ->end()
                ->integerNode('refresh_family_ttl')
                    ->defaultValue(7776000)
                    ->min(0)
                    ->info('How long in seconds one consent can be renewed by refreshing (default 90 days, as a CLI token). Afterwards the client runs the authorization flow again. 0: no end.')
                ->end()
                ->arrayNode('default_scopes')
                    ->info('Scopes granted when the client requests none. "mcp" is read and write, "mcp:read" read only.')
                    ->scalarPrototype()
                        ->validate()
                            ->ifNotInArray(OAuthServer::SUPPORTED_SCOPES)
                            ->thenInvalid('%s is not a supported scope.')
                        ->end()
                    ->end()
                    ->requiresAtLeastOneElement()
                    ->defaultValue(['mcp'])
                ->end()
                ->arrayNode('client_id_metadata_documents')
                    ->addDefaultsIfNotSet()
                    ->info('Clients whose client_id is an https URL to their metadata document (MCP authorization 2026-07-28). Their redirect URIs must still be on allowed_redirect_uris.')
                    ->children()
                        ->booleanNode('enabled')->defaultTrue()->info('Off: URL client ids are refused and client_id_metadata_document_supported is not advertised.')->end()
                        ->arrayNode('allowed_hosts')
                            ->info('Host names whose documents are trusted. Empty: any host that resolves to public addresses only.')
                            ->scalarPrototype()->cannotBeEmpty()->end()
                            ->defaultValue([])
                        ->end()
                    ->end()
                ->end()
                ->scalarNode('unbound_tokens_accepted_until')
                    ->defaultValue(self::DEFAULT_UNBOUND_TOKENS_ACCEPTED_UNTIL)
                    ->info('Until when /_mcp still accepts access tokens that carry no audience (issued before 3.0, or by mcp:token:create before 3.8); each use is logged. A date (Y-m-d, UTC) or null to refuse them now.')
                    ->validate()
                        ->ifTrue(static fn (mixed $v): bool => null !== $v && (!\is_string($v) || false === \DateTimeImmutable::createFromFormat('!Y-m-d', $v, new \DateTimeZone('UTC'))))
                        ->thenInvalid('%s is not a date in the form Y-m-d.')
                    ->end()
                ->end()
                ->arrayNode('cors_allowed_origins')
                    ->info('Browser origins allowed to call the token, registration and revocation endpoints. Server-side clients send no Origin and need none.')
                    ->scalarPrototype()->cannotBeEmpty()->end()
                    ->defaultValue([])
                ->end()
                ->arrayNode('admin')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('menu')->defaultTrue()->info('Add "MCP tokens" to the admin sidebar under Configuration.')->end()
                        ->scalarNode('overview_role')->defaultNull()->info('Role that sees and revokes every administrator\'s MCP tokens. null: each administrator manages only their own.')->end()
                    ->end()
                ->end()
                ->arrayNode('agent_registration')
                    ->info('auth.md agent registration (anonymous, service_auth) with an administrator claim ceremony. Needs the bundle migration Version20261105120000.')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('enabled')->defaultTrue()->info('Off: no identity endpoint, nothing declared in agent_auth but the skill.')->end()
                        ->integerNode('claim_ttl')->defaultValue(3600)->min(600)->max(86400)->info('Seconds an administrator has to claim a registration.')->end()
                        ->integerNode('assertion_ttl')->defaultValue(86400)->min(600)->max(2592000)->info('Lifetime in seconds of the post-claim identity assertion, the agent\'s means to mint new access tokens.')->end()
                    ->end()
                ->end()
                ->arrayNode('rate_limits')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->arrayNode('identity')
                            ->info('Agent registrations and claim attempts per client address.')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('limit')->min(0)->defaultValue(10)->info('0 disables the limit.')->end()
                                ->scalarNode('interval')->defaultValue('1 hour')->end()
                            ->end()
                        ->end()
                        ->arrayNode('register')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('limit')->min(0)->defaultValue(10)->info('0 disables the limit.')->end()
                                ->scalarNode('interval')->defaultValue('1 hour')->end()
                            ->end()
                        ->end()
                        ->arrayNode('token')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('limit')->min(0)->defaultValue(30)->info('0 disables the limit.')->end()
                                ->scalarNode('interval')->defaultValue('1 minute')->end()
                            ->end()
                        ->end()
                        ->arrayNode('exchange')
                            ->info('RFC 8693 portal token exchanges per client address. Every exchange arrives from the mTLS proxy\'s address, so this is the budget of the whole portal gateway, apart from the other clients\' token bucket.')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('limit')->min(0)->defaultValue(300)->info('0 disables the limit.')->end()
                                ->scalarNode('interval')->defaultValue('1 minute')->end()
                            ->end()
                        ->end()
                        ->arrayNode('mcp')
                            ->info('Requests to the MCP endpoint per credential: per authorisation (all tokens of one consent share it) or per CLI token. Not per address.')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('limit')->min(0)->defaultValue(300)->info('0 disables the limit.')->end()
                                ->scalarNode('interval')->defaultValue('1 minute')->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('portal_exchange')
                    ->info('RFC 8693 token exchange for the customer portal\'s MCP gateway, and the admin screen for account links. Off unless issuer, jwks or jwks_uri, audience, organisation or tenant, and client_spiffe_id are all set. A non-empty MCP_PORTAL_* environment variable wins over each key (same names as the TYPO3 target). Needs the bundle migration Version20261206120000.')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->scalarNode('issuer')->defaultValue('')->info('The portal\'s issuer id, compared exactly with `iss`. Env: MCP_PORTAL_ISSUER.')->end()
                        ->scalarNode('jwks_uri')->defaultValue('')->info('https URL of the portal\'s JWKS: no redirects, 3 s timeout, 64 KiB cap, cached 10 minutes. Env: MCP_PORTAL_JWKS_URI.')->end()
                        ->scalarNode('jwks')->defaultValue('')->info('The JWKS as a pinned JSON document instead of fetching it; wins over jwks_uri. Env: MCP_PORTAL_JWKS.')->end()
                        ->scalarNode('audience')->defaultValue('')->info('This shop\'s base URL (https://shop.example), compared with `aud`. Exchanged tokens are bound to <audience><resource_path>. Env: MCP_PORTAL_AUDIENCE.')->end()
                        ->scalarNode('organisation')->defaultValue('')->info('The portal organisation this shop belongs to, compared with `org`. Optional when tenant is set. Env: MCP_PORTAL_ORGANISATION.')->end()
                        ->scalarNode('tenant')->defaultValue('')->info('The platform tenant key, compared with `tenant`. Optional when organisation is set. Env: MCP_PORTAL_TENANT.')->end()
                        ->scalarNode('client_spiffe_id')->defaultValue('')->info('The exact SPIFFE ID of the gateway\'s client certificate. Env: MCP_PORTAL_CLIENT_SPIFFE_ID.')->end()
                        ->scalarNode('client_identity_header')->defaultValue('X-Koh-Client-Spiffe-Id')->info('Header in which the mTLS proxy passes the SPIFFE ID.')->end()
                        ->scalarNode('client_identity_proof_env')->defaultValue('MCP_PORTAL_CLIENT_IDENTITY_PROOF')->info('Environment variable holding the proxy\'s proof secret (32+ characters), compared with X-Koh-Client-Identity-Proof.')->end()
                    ->end()
                ->end()
                ->arrayNode('portal_sso')
                    ->info('Sign-in to the admin through the customer portal (OpenID Connect, PKCE, private_key_jwt). Off unless enabled, client_id, authorize_url and token_url are set AND the portal trust of portal_exchange (issuer, keys, organisation or tenant) is. A non-empty PORTAL_SSO_* environment variable wins over each key. Wire PortalSsoAuthenticator into the admin firewall and open /admin/sso/ to PUBLIC_ACCESS (README, "Portal sign-in"). Needs the bundle migration Version20261208120000.')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->booleanNode('enabled')->defaultFalse()->info('Env: PORTAL_SSO_ENABLED.')->end()
                        ->scalarNode('client_id')->defaultValue('')->info('This installation\'s client id at the portal, e.g. <tenant>:sylius-admin. Env: PORTAL_SSO_CLIENT_ID.')->end()
                        ->scalarNode('issuer')->defaultValue('')->info('Must equal portal_exchange.issuer when set. Env: PORTAL_SSO_ISSUER.')->end()
                        ->scalarNode('authorize_url')->defaultValue('')->info('https URL of the portal\'s authorize endpoint. Env: PORTAL_SSO_AUTHORIZE_URL.')->end()
                        ->scalarNode('token_url')->defaultValue('')->info('https URL of the portal\'s token endpoint; also the audience of the client assertion. Env: PORTAL_SSO_TOKEN_URL.')->end()
                        ->scalarNode('client_key_file')->defaultValue(PortalSsoConfiguration::DEFAULT_CLIENT_KEY_FILE)->info('Private key of the app\'s pod certificate (signs the client assertion). Env: PORTAL_SSO_CLIENT_KEY_FILE.')->end()
                        ->scalarNode('client_cert_file')->defaultValue(PortalSsoConfiguration::DEFAULT_CLIENT_CERT_FILE)->info('Certificate chain of the app\'s pod certificate, leaf first (sent as x5c). Env: PORTAL_SSO_CLIENT_CERT_FILE.')->end()
                        ->scalarNode('redirect_uri')->defaultValue('')->info('The callback URL as registered at the portal. Empty: the route koh_portal_sso_callback as an absolute URL. Env: PORTAL_SSO_REDIRECT_URI.')->end()
                        ->scalarNode('provider_name')->defaultValue('findready.ai')->info('The portal\'s name on the login button.')->end()
                        ->scalarNode('locale_code')->defaultValue('de_DE')->info('Admin locale of a newly created portal account.')->end()
                        ->arrayNode('role_map')
                            ->info('Portal org_role => Sylius roles, re-applied on every sign-in. A role not listed is refused. Default: owner and editor => ROLE_ADMIN_FULL. The platform team (operator: true, no org_role, on a passkey) gets ROLE_ADMIN_FULL regardless.')
                            ->useAttributeAsKey('org_role')
                            ->arrayPrototype()->scalarPrototype()->end()->end()
                            ->defaultValue(PortalSsoConfiguration::DEFAULT_ROLE_MAP)
                        ->end()
                        ->booleanNode('auto_link')->defaultTrue()->info('Create the person\'s MCP portal link on sign-in (needs the token exchange configured).')->end()
                        ->arrayNode('link_scopes')
                            ->info('Ceiling of the MCP portal link a sign-in creates.')
                            ->scalarPrototype()->end()
                            ->defaultValue(['mcp:read', 'mcp:write'])
                        ->end()
                        ->integerNode('session_max_lifetime')->defaultValue(PortalSsoConfiguration::DEFAULT_SESSION_MAX_LIFETIME)->min(300)->info('Seconds a portal sign-in\'s session lasts at most.')->end()
                        ->integerNode('session_idle_timeout')->defaultValue(PortalSsoConfiguration::DEFAULT_SESSION_IDLE_TIMEOUT)->min(60)->info('Seconds without a request after which it ends.')->end()
                        ->scalarNode('firewall')->defaultValue('admin')->info('The firewall whose sessions the limits apply to.')->end()
                    ->end()
                ->end()
                ->arrayNode('allowed_redirect_uris')
                    ->info('Redirect URIs a client may register, compared as exact strings. For http on 127.0.0.1, [::1] or localhost the port is ignored (RFC 8252 §7.3). Empty allows no client to register.')
                    ->scalarPrototype()
                        ->validate()
                            ->ifTrue(static function (mixed $uri): bool {
                                if (!\is_string($uri)) {
                                    return true;
                                }
                                try {
                                    RedirectUriPolicy::assertWellFormed($uri);
                                } catch (OAuthException) {
                                    return true;
                                }

                                return false;
                            })
                            ->thenInvalid('%s is not a usable redirect URI: use https, http on a loopback host, or a private-use scheme, without a fragment.')
                        ->end()
                    ->end()
                    ->defaultValue([])
                ->end()
            ->end();
    }

    /**
     * @param array<mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $builder->setParameter('koh_mcp_oauth.resource_path', (string) ($config['resource_path'] ?? '/_mcp'));
        $builder->setParameter('koh_mcp_oauth.authorization_server.host', (string) ($config['authorization_server']['host'] ?? ''));
        $builder->setParameter('koh_mcp_oauth.authorization_server.resource_hosts', (string) ($config['authorization_server']['resource_hosts'] ?? ''));
        $bundles = $builder->hasParameter('kernel.bundles') ? $builder->getParameter('kernel.bundles') : [];
        $builder->setParameter('koh_mcp_oauth.serves_root_protected_resource', RootProtectedResourceCondition::decide(
            (string) ($config['root_protected_resource'] ?? 'auto'),
            \is_array($bundles) ? $bundles : [],
        ));
        $builder->setParameter('koh_mcp_oauth.access_token_ttl', (int) ($config['access_token_ttl'] ?? 3600));
        $builder->setParameter('koh_mcp_oauth.allowed_redirect_uris', $config['allowed_redirect_uris'] ?? []);
        $builder->setParameter('koh_mcp_oauth.refresh_token_ttl', (int) ($config['refresh_token_ttl'] ?? 1209600));
        $builder->setParameter('koh_mcp_oauth.refresh_family_ttl', (int) ($config['refresh_family_ttl'] ?? 7776000));
        $builder->setParameter('koh_mcp_oauth.refresh_tokens_enabled', (int) ($config['refresh_token_ttl'] ?? 1209600) > 0);
        $builder->setParameter('koh_mcp_oauth.default_scopes', array_values($config['default_scopes'] ?? ['mcp']));
        $builder->setParameter('koh_mcp_oauth.client_id_metadata_documents.enabled', (bool) ($config['client_id_metadata_documents']['enabled'] ?? true));
        $builder->setParameter('koh_mcp_oauth.client_id_metadata_documents.allowed_hosts', array_values(array_map('strtolower', $config['client_id_metadata_documents']['allowed_hosts'] ?? [])));
        $builder->setParameter('koh_mcp_oauth.unbound_tokens_accepted_until', \array_key_exists('unbound_tokens_accepted_until', $config) ? $config['unbound_tokens_accepted_until'] : self::DEFAULT_UNBOUND_TOKENS_ACCEPTED_UNTIL);
        $builder->setParameter('koh_mcp_oauth.cors_allowed_origins', array_values($config['cors_allowed_origins'] ?? []));
        $builder->setParameter('koh_mcp_oauth.rate_limits', $config['rate_limits'] ?? []);
        $builder->setParameter('koh_mcp_oauth.admin.menu', (bool) ($config['admin']['menu'] ?? true));
        // The configuration tree supplies every default.
        foreach (['enabled', 'claim_ttl', 'assertion_ttl'] as $key) {
            $builder->setParameter('koh_mcp_oauth.agent_registration.'.$key, $config['agent_registration'][$key]);
        }
        $builder->setParameter('koh_mcp_oauth.admin.overview_role', $config['admin']['overview_role'] ?? null);
        $builder->setParameter('koh_mcp_oauth.portal_exchange', $config['portal_exchange'] ?? []);
        $builder->setParameter('koh_mcp_oauth.portal_sso', $config['portal_sso'] ?? []);
        $builder->setParameter('koh_mcp_oauth.portal_sso.firewall', (string) ($config['portal_sso']['firewall'] ?? 'admin'));

        $container->import('../config/services.php');
    }
}
