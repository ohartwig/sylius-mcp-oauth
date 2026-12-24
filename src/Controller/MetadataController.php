<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Controller;

use Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface;
use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusAgentContracts\Registry\AuthMethodRegistry;
use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenExchange;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * OAuth discovery documents, fetched unauthenticated by MCP clients:
 *  - RFC 8414 Authorization Server Metadata (/.well-known/oauth-authorization-server)
 *  - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource,
 *    and path-inserted at /.well-known/oauth-protected-resource/_mcp)
 *
 * URLs come from the AgentContext rather than the request. TLS commonly
 * terminates at an ingress, and without framework.trusted_proxies the request
 * reports the internal host — which in an issuer is not cosmetic: a client that
 * compares the issuer against the one it discovered rejects the token.
 */
final class MetadataController
{
    public function __construct(
        private readonly AgentContextFactoryInterface $contextFactory,
        private readonly AuthMethodRegistry $authMethods,
        private readonly AgentJsonResponder $responder,
        private readonly string $resourcePath = '/_mcp',
        private readonly bool $refreshTokens = false,
        private readonly bool $agentRegistration = false,
        private readonly ?PortalExchangeConfiguration $portalExchange = null,
        private readonly ?OAuthServer $server = null,
        private readonly AuthorizationServer $authorizationServer = new AuthorizationServer(),
    ) {
    }

    public function authorizationServer(Request $request): Response
    {
        $context = $this->contextFactory->create();
        // One authorization server for every host it answers for: a client
        // that reads this document at the shop instead of following the RFC
        // 9728 metadata still gets one issuer with matching endpoints.
        $server = $this->authorizationServer->contextFor($context, $this->resourcePath);

        $metadata = [
            'issuer' => $server->baseUrl,
            'authorization_endpoint' => $server->url('/admin/mcp/authorize'),
            'token_endpoint' => $server->url('/mcp/oauth/token'),
            'registration_endpoint' => $server->url('/mcp/oauth/register'),
            'revocation_endpoint' => $server->url('/mcp/oauth/revoke'),
            'response_types_supported' => ['code'],
            'grant_types_supported' => $this->grantTypes(),
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none'],
            'scopes_supported' => OAuthServer::SUPPORTED_SCOPES,
            // RFC 9207 §3: every authorization response carries `iss`.
            'authorization_response_iss_parameter_supported' => true,
        ];

        // MCP authorization 2026-07-28 prefers Client ID Metadata Documents
        // over registration; a client checks this flag before falling back.
        if (null !== $this->server && $this->server->supportsClientMetadataDocuments()) {
            $metadata['client_id_metadata_document_supported'] = true;
        }

        // Aggregated across every installed auth method, so a shop offering
        // OAuth and, say, Web Bot Auth advertises both without this bundle
        // knowing the other exists.
        $agentAuth = $this->authMethods->toAgentAuth($context);
        if ([] !== $agentAuth) {
            $metadata['agent_auth'] = $agentAuth;
        }

        return $this->responder->respond($metadata, maxAge: 300, request: $request);
    }

    /** @return list<string> */
    private function grantTypes(): array
    {
        $types = ['authorization_code'];
        if ($this->refreshTokens) {
            $types[] = 'refresh_token';
        }
        // auth.md: jwt-bearer exchanges the identity assertion, the claim
        // grant is how an agent polls for the end of the claim ceremony.
        if ($this->agentRegistration) {
            $types[] = TokenController::GRANT_JWT_BEARER;
            $types[] = TokenController::GRANT_AGENT_CLAIM;
        }
        // RFC 8693 for the portal gateway, only where it is configured
        // (THR-PMG-027): a shop that does not trust a portal does not say it
        // speaks the grant.
        if (null !== $this->portalExchange && $this->portalExchange->isEnabled()) {
            $types[] = PortalTokenExchange::GRANT_TYPE;
        }

        return $types;
    }

    /**
     * The path-inserted location of RFC 9728 §3.1, for the one resource this
     * server guards.
     *
     * Only the configured resource path answers. Anything else is a 404 rather
     * than a fallback to the same document: metadata served under
     * /.well-known/oauth-protected-resource/de_DE/ would claim, per §3.3, that
     * the storefront page is a protected resource, and a client validating the
     * `resource` member against the URL it asked for rejects it anyway.
     */
    public function protectedResourceAtPath(Request $request, string $resource): Response
    {
        if ('/'.ltrim($resource, '/') !== '/'.ltrim($this->resourcePath, '/')) {
            throw new NotFoundHttpException('No protected resource is described at this path.');
        }

        return $this->protectedResource($request);
    }

    public function protectedResource(Request $request): Response
    {
        $context = $this->contextFactory->create();

        return $this->responder->respond([
            'resource' => $context->url($this->resourcePath),
            'authorization_servers' => [$this->authorizationServer->contextFor($context, $this->resourcePath)->baseUrl],
            'scopes_supported' => OAuthServer::SUPPORTED_SCOPES,
            'bearer_methods_supported' => ['header'],
            'resource_documentation' => $context->url('/auth.md'),
        ], maxAge: 300, request: $request);
    }
}
