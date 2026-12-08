<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Redeems an authorization code at the portal's token endpoint
 * (PORTAL_SSO_TOKEN_URL) and returns the id_token, unverified.
 *
 * The request carries the PKCE verifier, the exact redirect URI of the
 * authorization request and a private_key_jwt client assertion
 * ({@see ClientAssertionSigner}). The portal issues no access token the shop
 * would use and no refresh token; only `id_token` is read.
 *
 * https only, no redirects, a few seconds at most, a capped body: the URL is
 * the operator's configuration, the answer comes from the network.
 */
final class PortalTokenClient
{
    private const MAX_RESPONSE_BYTES = 65536;

    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly ClientAssertionSigner $assertions,
        private readonly ?HttpClientInterface $httpClient = null,
    ) {
    }

    /**
     * @throws PortalSsoRefused token_endpoint_unreachable, token_endpoint_error or token_response_invalid
     */
    public function redeem(string $code, string $codeVerifier, string $redirectUri, int $now): string
    {
        if (null === $this->httpClient) {
            throw new PortalSsoRefused('token_endpoint_unreachable');
        }
        $tokenUrl = $this->configuration->tokenUrl;
        $assertion = $this->assertions->assertion($tokenUrl, $now);

        try {
            $response = $this->httpClient->request('POST', $tokenUrl, [
                'max_redirects' => 0,
                'timeout' => 5,
                'max_duration' => 10,
                'headers' => ['Accept' => 'application/json'],
                'body' => [
                    'grant_type' => 'authorization_code',
                    'code' => $code,
                    'redirect_uri' => $redirectUri,
                    'client_id' => $this->configuration->clientId,
                    'code_verifier' => $codeVerifier,
                    'client_assertion_type' => ClientAssertionSigner::TYPE,
                    'client_assertion' => $assertion,
                ],
            ]);
            $status = $response->getStatusCode();
            $body = '';
            foreach ($this->httpClient->stream($response) as $chunk) {
                $body .= $chunk->getContent();
                if (\strlen($body) > self::MAX_RESPONSE_BYTES) {
                    $response->cancel();

                    throw new PortalSsoRefused('token_response_invalid');
                }
            }
        } catch (PortalSsoRefused $refused) {
            throw $refused;
        } catch (\Throwable) {
            throw new PortalSsoRefused('token_endpoint_unreachable');
        }

        if (200 !== $status) {
            throw new PortalSsoRefused('token_endpoint_error');
        }
        try {
            $decoded = json_decode($body, true, 8, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new PortalSsoRefused('token_response_invalid');
        }
        $idToken = \is_array($decoded) ? ($decoded['id_token'] ?? null) : null;
        if (!\is_string($idToken) || '' === $idToken) {
            throw new PortalSsoRefused('token_response_invalid');
        }

        return $idToken;
    }
}
