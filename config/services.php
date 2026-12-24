<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

use Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface;
use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusAgentContracts\Registry\AuthMethodRegistry;
use Koh\SyliusMcpOAuth\Admin\AdminMenuListener;
use Koh\SyliusMcpOAuth\Admin\PortalLinkAdminController;
use Koh\SyliusMcpOAuth\Admin\TokenAdminController;
use Koh\SyliusMcpOAuth\Controller\AgentClaimController;
use Koh\SyliusMcpOAuth\Controller\AgentIdentityController;
use Koh\SyliusMcpOAuth\Agent\AgentRegistrationManager;
use Koh\SyliusMcpOAuth\Agent\IdentityAssertionSigner;
use Koh\SyliusMcpOAuth\Agent\OAuthAuthMethodDescriptor;
use Koh\SyliusMcpOAuth\Agent\OAuthEndpointProvider;
use Koh\SyliusMcpOAuth\Command\CreateMcpTokenCommand;
use Koh\SyliusMcpOAuth\Controller\AuthorizeController;
use Koh\SyliusMcpOAuth\Controller\MetadataController;
use Koh\SyliusMcpOAuth\Controller\RegisterController;
use Koh\SyliusMcpOAuth\Controller\RevokeController;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\Http\CorsPolicy;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiter;
use Koh\SyliusMcpOAuth\Http\EndpointRateLimiterFactory;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\ClientMetadataDocuments;
use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use Koh\SyliusMcpOAuth\OAuth\RefreshTokenManager;
use Koh\SyliusMcpOAuth\OAuth\ResourceIndicator;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenExchange;
use Koh\SyliusMcpOAuth\PortalSso\AdminAccounts;
use Koh\SyliusMcpOAuth\PortalSso\BackchannelLogoutController;
use Koh\SyliusMcpOAuth\PortalSso\ClientAssertionSigner;
use Koh\SyliusMcpOAuth\PortalSso\IdTokenValidator;
use Koh\SyliusMcpOAuth\PortalSso\JitProvisioner;
use Koh\SyliusMcpOAuth\PortalSso\PasswordResetGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountCredentials;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountPolicy;
use Koh\SyliusMcpOAuth\PortalSso\PasswordResetRequestFilter;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAuthenticator;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoController;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoSessionGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoTwigExtension;
use Koh\SyliusMcpOAuth\PortalSso\PortalStepUp;
use Koh\SyliusMcpOAuth\PortalSso\PortalTokenClient;
use Koh\SyliusMcpOAuth\PortalSso\SyliusAdminAccounts;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\ProxyAttestedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider;
use Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition;
use Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator;
use Sylius\Bundle\UiBundle\Menu\Event\MenuBuilderEvent;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return static function (ContainerConfigurator $container): void {
    $services = $container->services()
        ->defaults()
        ->autowire()
        ->autoconfigure();

    $services->set(RedirectUriPolicy::class)
        ->args([param('koh_mcp_oauth.allowed_redirect_uris')]);

    $services->set(ClientMetadataDocuments::class)
        ->args([
            service('http_client')->nullOnInvalid(),
            service('cache.app')->nullOnInvalid(),
            param('koh_mcp_oauth.client_id_metadata_documents.enabled'),
            param('koh_mcp_oauth.client_id_metadata_documents.allowed_hosts'),
            service('logger')->nullOnInvalid(),
        ]);

    $services->set(OAuthServer::class)
        ->arg('$metadataDocuments', service(ClientMetadataDocuments::class))
        ->public();
    $services->set(AccessTokenManager::class)->public();
    $services->set(RefreshTokenManager::class)
        ->arg('$familyTtl', param('koh_mcp_oauth.refresh_family_ttl'))
        ->public();

    $services->set(AuthorizationServer::class)
        ->args([
            param('koh_mcp_oauth.authorization_server.host'),
            param('koh_mcp_oauth.authorization_server.resource_hosts'),
            param('koh_mcp_oauth.resource_path'),
            service('logger')->nullOnInvalid(),
        ]);

    $services->set(ResourceIndicator::class)
        ->args([
            service(AgentContextFactoryInterface::class)->nullOnInvalid(),
            param('koh_mcp_oauth.resource_path'),
            service(AuthorizationServer::class),
        ]);

    $services->set(CorsPolicy::class)
        ->args([param('koh_mcp_oauth.cors_allowed_origins')]);

    // One limiter per endpoint (register, token, mcp), on the application cache. Built here rather
    // than through framework.rate_limiter so the application needs no
    // configuration for it.
    $services->set(EndpointRateLimiter::class)
        ->factory([EndpointRateLimiterFactory::class, 'create'])
        ->args([
            param('koh_mcp_oauth.rate_limits'),
            service('cache.app'),
        ]);

    // Runs Sylius's EnabledUserChecker (when Sylius is there) on the token's
    // administrator, for the bearer firewall and the token endpoint alike.
    // ...and, for an account a portal sign-in created, whether the person was
    // logged out since the credential in use was issued (PortalAccountPolicy).
    $services->set(AccountStatusGuard::class)
        ->args([service('sylius.user_checker.enabled')->nullOnInvalid(), service(PortalAccountPolicy::class)]);

    $services->set(PortalAccountPolicy::class)
        ->args([service(PortalSsoIdentities::class)]);

    // Portal token exchange (RFC 8693). The configuration object reads the
    // MCP_PORTAL_* environment at runtime and switches everything off unless
    // it is complete, so the services exist in every application.
    $services->set(PortalExchangeConfiguration::class)
        ->factory([PortalExchangeConfiguration::class, 'fromSettings'])
        ->args([param('koh_mcp_oauth.portal_exchange'), param('koh_mcp_oauth.resource_path')]);

    $services->set(ProxyAttestedClientIdentityProvider::class)
        ->args([service(PortalExchangeConfiguration::class)]);
    // An application with another mTLS transport aliases this to its own provider.
    $services->alias(VerifiedClientIdentityProvider::class, ProxyAttestedClientIdentityProvider::class);

    $services->set(PortalKeySet::class)
        ->args([
            service(PortalExchangeConfiguration::class),
            service('http_client')->nullOnInvalid(),
            service('cache.app')->nullOnInvalid(),
        ]);

    $services->set(PortalJwtVerifier::class)
        ->args([service(PortalExchangeConfiguration::class), service(PortalKeySet::class)]);

    $services->set(PortalReplayGuard::class)
        ->args([service('doctrine.dbal.default_connection')]);

    $services->set(PortalLinkService::class)
        ->args([
            service(PortalExchangeConfiguration::class),
            service(PortalJwtVerifier::class),
            service(PortalReplayGuard::class),
            service('doctrine.orm.entity_manager'),
            service(AccessTokenManager::class),
            service(AccountStatusGuard::class),
            service('logger')->nullOnInvalid(),
        ])
        ->public();

    $services->set(PortalTokenExchange::class)
        ->args([
            service(PortalExchangeConfiguration::class),
            service(VerifiedClientIdentityProvider::class),
            service(PortalJwtVerifier::class),
            service(PortalReplayGuard::class),
            service(PortalLinkService::class),
            service(AccessTokenManager::class),
            service('sylius.repository.admin_user'),
            service(AccountStatusGuard::class),
            service(ResourceIndicator::class),
            service('logger')->nullOnInvalid(),
        ])
        ->public();

    // Portal sign-in to the admin (OpenID Connect). Like the exchange, the
    // configuration reads PORTAL_SSO_* at runtime and switches itself off
    // unless complete, so the services exist in every application.
    $services->set(PortalSsoConfiguration::class)
        ->factory([PortalSsoConfiguration::class, 'fromSettings'])
        ->args([param('koh_mcp_oauth.portal_sso')]);

    $services->set(PortalSsoAudit::class)
        ->args([service('monolog.logger.'.PortalSsoAudit::CHANNEL)->nullOnInvalid()]);

    $services->set(PortalSsoIdentities::class)
        ->args([service('doctrine.orm.entity_manager')]);

    $services->set(SyliusAdminAccounts::class)
        ->args([
            service('sylius.factory.admin_user'),
            service('sylius.repository.admin_user'),
            service('doctrine.orm.entity_manager'),
        ]);
    $services->alias(AdminAccounts::class, SyliusAdminAccounts::class);

    $services->set(ClientAssertionSigner::class)
        ->args([service(PortalSsoConfiguration::class)]);

    $services->set(PortalTokenClient::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(ClientAssertionSigner::class),
            service('http_client')->nullOnInvalid(),
        ]);

    $services->set(IdTokenValidator::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalExchangeConfiguration::class),
            service(PortalJwtVerifier::class),
        ]);

    $services->set(PortalSsoFlow::class)
        ->args([service(PortalSsoConfiguration::class), service('router')]);

    $services->set(PortalAccountCredentials::class)
        ->args([service('doctrine.orm.entity_manager'), service(PortalLinkService::class)]);

    $services->set(JitProvisioner::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(AdminAccounts::class),
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
            service(PortalLinkService::class),
            service(PortalAccountCredentials::class),
        ]);

    // Referenced by name in the admin firewall's custom_authenticators.
    $services->set(PortalSsoAuthenticator::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalExchangeConfiguration::class),
            service(PortalSsoFlow::class),
            service(PortalTokenClient::class),
            service(IdTokenValidator::class),
            service(JitProvisioner::class),
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
            service('router'),
            param('koh_mcp_oauth.portal_sso.firewall'),
        ])
        ->public();

    // For a package or application that wants one action confirmed afresh.
    $services->set(PortalStepUp::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalExchangeConfiguration::class),
            service(PortalSsoFlow::class),
            service(PortalTokenClient::class),
            service(IdTokenValidator::class),
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
        ])
        ->public();

    $services->set(PortalSsoSessionGuard::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalSsoIdentities::class),
            service('security.token_storage'),
            service('router'),
            service(PortalSsoAudit::class),
            service('security.helper')->nullOnInvalid(),
            param('koh_mcp_oauth.portal_sso.firewall'),
        ])
        ->tag('kernel.event_subscriber');

    $services->set(PortalAccountGuard::class)
        ->args([
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
            service('security.token_storage'),
        ])
        ->tag('kernel.event_subscriber');

    $services->set(PasswordResetGuard::class)
        ->args([service(PortalSsoIdentities::class), service(PortalSsoAudit::class)])
        ->tag('doctrine.event_listener', ['event' => 'preUpdate']);

    // Answers a "forgotten password" request for a portal account like one
    // for an unknown address (no token, no mail, no 500). Decorates Sylius's
    // handler, which keeps its messenger tag on the decorator; absent in an
    // application without Sylius's admin account commands.
    $services->set(PasswordResetRequestFilter::class)
        ->decorate(PasswordResetRequestFilter::SYLIUS_HANDLER, null, 0, ContainerInterface::IGNORE_ON_INVALID_REFERENCE)
        ->args([
            service('.inner'),
            service('sylius.repository.admin_user'),
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
        ]);

    $services->set(PortalSsoController::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalExchangeConfiguration::class),
            service(PortalSsoFlow::class),
            service(PortalSsoAudit::class),
            null,
            service(PortalStepUp::class),
        ])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(BackchannelLogoutController::class)
        ->args([
            service(PortalSsoConfiguration::class),
            service(PortalExchangeConfiguration::class),
            service(VerifiedClientIdentityProvider::class),
            service(PortalJwtVerifier::class),
            service(PortalReplayGuard::class),
            service(PortalSsoIdentities::class),
            service(PortalSsoAudit::class),
            service(PortalAccountCredentials::class),
        ])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(PortalSsoTwigExtension::class)
        ->args([service(PortalSsoConfiguration::class), service(PortalExchangeConfiguration::class)])
        ->tag('twig.extension');

    // Referenced by name in the application's security.yaml.
    $services->set(McpAccessTokenAuthenticator::class)
        ->arg('$resource', service(ResourceIndicator::class))
        ->arg('$rateLimiter', service(EndpointRateLimiter::class))
        ->arg('$accountStatus', service(AccountStatusGuard::class))
        ->arg('$portalLinks', service(PortalLinkService::class))
        ->arg('$challengeScopes', param('koh_mcp_oauth.default_scopes'))
        ->arg('$unboundTokensAcceptedUntil', param('koh_mcp_oauth.unbound_tokens_accepted_until'))
        ->arg('$logger', service('logger')->nullOnInvalid())
        ->public();

    $services->set(CreateMcpTokenCommand::class)->tag('console.command');

    // auth.md agent registration. The assertion key derives from the
    // application secret, so there is nothing to configure.
    $services->set(IdentityAssertionSigner::class)
        ->args([param('kernel.secret')]);

    $services->set(AgentRegistrationManager::class)
        ->args([
            service('doctrine.orm.entity_manager'),
            service(IdentityAssertionSigner::class),
            param('koh_mcp_oauth.default_scopes'),
            param('koh_mcp_oauth.agent_registration.claim_ttl'),
            param('koh_mcp_oauth.agent_registration.assertion_ttl'),
        ])
        ->public();

    $services->set(AgentIdentityController::class)
        ->args([
            service(AgentRegistrationManager::class),
            service(AgentContextFactoryInterface::class),
            service(EndpointRateLimiter::class),
            service(CorsPolicy::class),
            param('koh_mcp_oauth.agent_registration.enabled'),
            service(AuthorizationServer::class),
            param('koh_mcp_oauth.resource_path'),
        ])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(AgentClaimController::class)
        ->args([service(AgentRegistrationManager::class), param('koh_mcp_oauth.agent_registration.enabled')])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(MetadataController::class)
        ->args([
            service(AgentContextFactoryInterface::class),
            service(AuthMethodRegistry::class),
            service(AgentJsonResponder::class),
            param('koh_mcp_oauth.resource_path'),
            param('koh_mcp_oauth.refresh_tokens_enabled'),
            param('koh_mcp_oauth.agent_registration.enabled'),
            service(PortalExchangeConfiguration::class),
            service(OAuthServer::class),
            service(AuthorizationServer::class),
        ])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(TokenController::class)
        ->arg('$accessTokenTtl', param('koh_mcp_oauth.access_token_ttl'))
        ->arg('$refreshTokenTtl', param('koh_mcp_oauth.refresh_token_ttl'))
        ->arg('$refreshTokens', service(RefreshTokenManager::class))
        ->arg('$resource', service(ResourceIndicator::class))
        ->arg('$rateLimiter', service(EndpointRateLimiter::class))
        ->arg('$corsPolicy', service(CorsPolicy::class))
        ->arg('$adminUsers', service('sylius.repository.admin_user'))
        ->arg('$accountStatus', service(AccountStatusGuard::class))
        ->arg('$agentRegistrations', service(AgentRegistrationManager::class))
        ->arg('$agentRegistrationEnabled', param('koh_mcp_oauth.agent_registration.enabled'))
        ->arg('$contextFactory', service(AgentContextFactoryInterface::class)->nullOnInvalid())
        ->arg('$portalExchange', service(PortalTokenExchange::class))
        ->arg('$authorizationServer', service(AuthorizationServer::class))
        ->arg('$resourcePath', param('koh_mcp_oauth.resource_path'))
        ->public()
        ->tag('controller.service_arguments');

    $services->set(AuthorizeController::class)
        ->arg('$resource', service(ResourceIndicator::class))
        ->arg('$defaultScopes', param('koh_mcp_oauth.default_scopes'))
        ->arg('$contextFactory', service(AgentContextFactoryInterface::class)->nullOnInvalid())
        ->public()
        ->tag('controller.service_arguments');

    $services->set(RegisterController::class)
        ->arg('$rateLimiter', service(EndpointRateLimiter::class))
        ->arg('$corsPolicy', service(CorsPolicy::class))
        ->public()
        ->tag('controller.service_arguments');

    $services->set(RevokeController::class)
        ->arg('$refreshTokens', service(RefreshTokenManager::class))
        ->arg('$corsPolicy', service(CorsPolicy::class))
        ->public()
        ->tag('controller.service_arguments');

    $services->set(TokenAdminController::class)
        ->args([
            service(AccessTokenManager::class),
            service(OAuthServer::class),
            service('sylius.repository.admin_user'),
            service(RefreshTokenManager::class),
            param('koh_mcp_oauth.admin.overview_role'),
            service(AgentRegistrationManager::class),
        ])
        ->public()
        ->tag('controller.service_arguments');

    $services->set(PortalLinkAdminController::class)
        ->args([
            service(PortalLinkService::class),
            service('sylius.repository.admin_user'),
        ])
        ->public()
        ->tag('controller.service_arguments');

    if (class_exists(MenuBuilderEvent::class)) {
        $services->set(AdminMenuListener::class)
            ->args([param('koh_mcp_oauth.admin.menu'), service(PortalExchangeConfiguration::class)])
            ->tag('kernel.event_listener', ['event' => 'sylius.menu.admin.main']);
    }

    $services->set(OAuthAuthMethodDescriptor::class)
        ->args([
            param('koh_mcp_oauth.rate_limits'),
            param('koh_mcp_oauth.resource_path'),
            param('koh_mcp_oauth.agent_registration.enabled'),
            param('koh_mcp_oauth.default_scopes'),
            param('koh_mcp_oauth.agent_registration.claim_ttl'),
            service(AuthorizationServer::class),
        ])
        ->tag('koh_agent.auth_method');

    $services->set(RootProtectedResourceCondition::class)
        ->args([param('koh_mcp_oauth.serves_root_protected_resource')])
        ->tag('routing.condition_service', ['alias' => RootProtectedResourceCondition::ALIAS]);

    $services->set(OAuthEndpointProvider::class)
        ->args([param('koh_mcp_oauth.resource_path')])
        ->tag('koh_agent.endpoint')
        ->tag('koh_agent.api_catalog_entry');
};
