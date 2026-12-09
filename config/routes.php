<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

use Koh\SyliusMcpOAuth\Admin\PortalLinkAdminController;
use Koh\SyliusMcpOAuth\Admin\TokenAdminController;
use Koh\SyliusMcpOAuth\Controller\AgentClaimController;
use Koh\SyliusMcpOAuth\Controller\AgentIdentityController;
use Koh\SyliusMcpOAuth\Controller\AuthorizeController;
use Koh\SyliusMcpOAuth\Controller\MetadataController;
use Koh\SyliusMcpOAuth\Controller\RegisterController;
use Koh\SyliusMcpOAuth\Controller\RevokeController;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\PortalSso\BackchannelLogoutController;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoController;
use Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * Route names are kept verbatim from the application this was extracted from.
 * Redirect URIs already issued to registered clients resolve through them, and
 * any generate() call elsewhere keeps working.
 *
 * /authorize deliberately sits under /admin so the admin firewall covers it:
 * consent requires a signed-in administrator. Everything else is public — a
 * client cannot authenticate before it has registered.
 */
return static function (RoutingConfigurator $routes): void {
    $routes->add('mcp_oauth_metadata_authorization_server', '/.well-known/oauth-authorization-server')
        ->controller([MetadataController::class, 'authorizationServer'])
        ->methods(['GET', 'HEAD']);

    // The bare URI describes the origin, not /_mcp (RFC 9728 §3.1). It is
    // answered here only while nothing else speaks for the domain; with
    // koh/sylius-poppy installed the Poppy route behind this one answers it
    // (see RootProtectedResourceCondition and the root_protected_resource
    // setting).
    $routes->add('mcp_oauth_metadata_protected_resource', '/.well-known/oauth-protected-resource')
        ->controller([MetadataController::class, 'protectedResource'])
        ->condition(sprintf("service('%s').servesRoot()", RootProtectedResourceCondition::ALIAS))
        ->methods(['GET', 'HEAD']);

    // RFC 9728 §3.1: a client that knows the resource URL inserts its path
    // after the well-known prefix, so /_mcp is described at
    // /.well-known/oauth-protected-resource/_mcp. The suffix is matched
    // generically and checked against resource_path in the controller; any
    // other path is 404, because the shop pages are not a protected resource.
    $routes->add('mcp_oauth_metadata_protected_resource_path', '/.well-known/oauth-protected-resource/{resource}')
        ->controller([MetadataController::class, 'protectedResourceAtPath'])
        ->requirements(['resource' => '.+'])
        ->methods(['GET', 'HEAD']);

    $routes->add('mcp_oauth_register', '/mcp/oauth/register')
        ->controller(RegisterController::class)
        ->methods(['POST']);

    $routes->add('mcp_oauth_token', '/mcp/oauth/token')
        ->controller(TokenController::class)
        ->methods(['POST']);

    $routes->add('mcp_oauth_revoke', '/mcp/oauth/revoke')
        ->controller(RevokeController::class)
        ->methods(['POST']);

    // auth.md agent registration: identity_endpoint and claim_endpoint.
    $routes->add('mcp_oauth_agent_identity', AgentIdentityController::IDENTITY_PATH)
        ->controller([AgentIdentityController::class, 'identity'])
        ->methods(['POST']);

    $routes->add('mcp_oauth_agent_identity_claim', AgentIdentityController::CLAIM_PATH)
        ->controller([AgentIdentityController::class, 'claim'])
        ->methods(['POST']);

    // The verification_uri of the claim ceremony; under /admin like
    // /authorize, so only a signed-in administrator can claim.
    $routes->add('mcp_oauth_agent_claim', AgentIdentityController::VERIFICATION_PATH)
        ->controller(AgentClaimController::class)
        ->methods(['GET', 'POST']);

    // NOTE: /admin is the default Sylius admin path. If
    // SYLIUS_ADMIN_ROUTING_PATH_NAME is customised, override this route in the
    // application so it stays behind the admin firewall.
    // Token overview and revocation, behind the admin firewall like /authorize.
    // Not /admin/mcp/tokens: applications that built their own page before
    // this one (commerce did) have it there.
    $routes->add('mcp_oauth_admin_tokens', '/admin/mcp/access-tokens')
        ->controller([TokenAdminController::class, 'index'])
        ->methods(['GET']);

    $routes->add('mcp_oauth_admin_token_revoke', '/admin/mcp/access-tokens/{id}/revoke')
        ->controller([TokenAdminController::class, 'revoke'])
        ->requirements(['id' => '\d+'])
        ->methods(['POST']);

    // Portal account links (token exchange), behind the admin firewall. The
    // portal deep-links to the first with ?portalLinkRequest=<code>.
    $routes->add('mcp_oauth_admin_portal_links', '/admin/mcp/portal-links')
        ->controller([PortalLinkAdminController::class, 'index'])
        ->methods(['GET']);

    $routes->add('mcp_oauth_admin_portal_link_check', '/admin/mcp/portal-links/check')
        ->controller([PortalLinkAdminController::class, 'check'])
        ->methods(['POST']);

    $routes->add('mcp_oauth_admin_portal_link_create', '/admin/mcp/portal-links/link')
        ->controller([PortalLinkAdminController::class, 'link'])
        ->methods(['POST']);

    $routes->add('mcp_oauth_admin_portal_link_revoke', '/admin/mcp/portal-links/{id}/revoke')
        ->controller([PortalLinkAdminController::class, 'revoke'])
        ->requirements(['id' => '\d+'])
        ->methods(['POST']);

    // Portal sign-in (src/PortalSso). Under /admin so the admin firewall's
    // session carries the state; the application opens ^/admin/sso/ to
    // PUBLIC_ACCESS ahead of its admin catch-all. The callback is answered by
    // PortalSsoAuthenticator in that firewall.
    $routes->add('koh_portal_sso_start', '/admin/sso/start')
        ->controller([PortalSsoController::class, 'start'])
        ->methods(['GET']);

    $routes->add('koh_portal_sso_callback', '/admin/sso/callback')
        ->controller([PortalSsoController::class, 'callback'])
        ->methods(['GET']);

    // Back-channel logout from the portal, over the internal mTLS listener.
    // No session: the application keeps the path out of its stateful
    // firewalls (security: false).
    $routes->add('koh_portal_sso_backchannel_logout', '/_portal/backchannel-logout')
        ->controller(BackchannelLogoutController::class)
        ->methods(['POST']);

    $routes->add('mcp_oauth_authorize', '/admin/mcp/authorize')
        ->controller(AuthorizeController::class)
        ->methods(['GET', 'POST']);
};
