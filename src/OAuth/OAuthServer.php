<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Koh\SyliusMcpOAuth\Entity\McpAuthorizationCode;
use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\ClientMetadataDocuments;
use Psr\Log\LoggerInterface;

/**
 * OAuth 2.1 authorization-server logic for the MCP endpoint: clients by
 * Client ID Metadata Document ({@see ClientMetadataDocuments}) or by Dynamic
 * Client Registration (RFC 7591, deprecated by MCP 2026-07-28 but kept),
 * authorization-code issuance/consumption with
 * mandatory PKCE S256 (RFC 7636). Access-token minting is delegated to
 * {@see AccessTokenManager}. Endpoints (controllers) stay thin over this.
 */
final class OAuthServer
{
    /** Authorization codes are short-lived (seconds). */
    private const CODE_TTL = 300;

    /** A client registers one or two redirect URIs; the row must not grow with what an anonymous caller sends. */
    public const MAX_REDIRECT_URIS = 10;

    /**
     * `mcp:read` covers the read tools, `mcp:write` the write tools (and
     * reading). `mcp` is what every token meant before the split — both —
     * and stays supported so existing clients and tokens keep working. The
     * MCP server (koh/sylius-mcp) enforces them; this server only issues them.
     */
    public const SUPPORTED_SCOPES = ['mcp', 'mcp:read', 'mcp:write'];

    /** @var EntityRepository<McpOAuthClient> */
    private EntityRepository $clients;

    /** @var EntityRepository<McpAuthorizationCode> */
    private EntityRepository $codes;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly ?LoggerInterface $logger = null,
        private readonly RedirectUriPolicy $redirectUris = new RedirectUriPolicy(),
        private readonly ?ClientMetadataDocuments $metadataDocuments = null,
    ) {
        $this->clients = $entityManager->getRepository(McpOAuthClient::class);
        $this->codes = $entityManager->getRepository(McpAuthorizationCode::class);
    }

    /**
     * Register a public client (RFC 7591). Only PKCE public clients are allowed,
     * and every redirect URI must be on the operator's allow-list
     * ({@see RedirectUriPolicy}); one refused URI refuses the registration.
     * Duplicates are stored once, a list over MAX_REDIRECT_URIS is refused.
     *
     * @param list<string> $redirectUris
     */
    public function registerClient(string $clientName, array $redirectUris): McpOAuthClient
    {
        if ($redirectUris === []) {
            throw new OAuthException('invalid_client_metadata', 'At least one redirect_uri is required.');
        }
        if (\count($redirectUris) > self::MAX_REDIRECT_URIS) {
            throw new OAuthException('invalid_client_metadata', \sprintf('At most %d redirect_uris are accepted.', self::MAX_REDIRECT_URIS));
        }
        $redirectUris = array_values(array_unique($redirectUris));
        foreach ($redirectUris as $uri) {
            $this->redirectUris->assertRegistrable($uri);
        }

        $client = new McpOAuthClient(
            clientId: 'mcpc_' . bin2hex(random_bytes(16)),
            clientName: $clientName !== '' ? mb_substr($clientName, 0, 191) : 'MCP Client',
            redirectUris: $redirectUris,
        );

        $this->entityManager->persist($client);
        $this->entityManager->flush();

        return $client;
    }

    /**
     * Re-checked at /authorize, not only at registration: a client registered
     * before the allow-list was enforced, or before an entry was removed from
     * it, must not keep receiving codes at a URI the operator no longer allows.
     */
    public function isRedirectUriAllowed(string $uri): bool
    {
        return $this->redirectUris->isAllowed($uri);
    }

    /**
     * The client behind a client_id: an https URL is a Client ID Metadata
     * Document (fetched, validated and cached), anything else a registered
     * client. A URL never falls back to the registration table.
     */
    public function findClient(string $clientId): ?McpOAuthClient
    {
        if (ClientMetadataDocuments::isUrlClientId($clientId)) {
            return $this->metadataDocuments?->find($clientId);
        }

        return $this->findRegisteredClient($clientId);
    }

    /** A registered (RFC 7591) client only; never fetches anything. */
    public function findRegisteredClient(string $clientId): ?McpOAuthClient
    {
        if (ClientMetadataDocuments::isUrlClientId($clientId)) {
            return null;
        }

        return $this->clients->findOneBy(['clientId' => $clientId]);
    }

    public function supportsClientMetadataDocuments(): bool
    {
        return null !== $this->metadataDocuments && $this->metadataDocuments->isEnabled();
    }

    /**
     * Issue an authorization code after the admin user consents. Returns the RAW
     * code (only its hash is stored).
     *
     * @param list<string> $scopes
     */
    public function issueCode(
        McpOAuthClient $client,
        int $adminUserId,
        string $redirectUri,
        array $scopes,
        string $codeChallenge,
        string $codeChallengeMethod,
        ?string $resource = null,
    ): string {
        $raw = bin2hex(random_bytes(32));

        $code = new McpAuthorizationCode(
            codeHash: hash('sha256', $raw),
            clientId: $client->getClientId(),
            adminUserId: $adminUserId,
            redirectUri: $redirectUri,
            scopes: $scopes,
            codeChallenge: $codeChallenge,
            codeChallengeMethod: $codeChallengeMethod,
            expiresAt: (new \DateTimeImmutable())->modify(sprintf('+%d seconds', self::CODE_TTL)),
            resource: $resource,
        );

        $this->entityManager->persist($code);
        $this->entityManager->flush();

        return $raw;
    }

    /**
     * Validate + consume an authorization code at the token endpoint. Verifies
     * the code is usable, bound to this client + redirect URI, and that the PKCE
     * verifier matches. Marks the code used. Returns the code payload.
     *
     * @return array{admin_user_id: int, scopes: list<string>, client: McpOAuthClient, resource: string|null}
     */
    public function consumeCode(
        string $rawCode,
        string $clientId,
        string $redirectUri,
        string $codeVerifier,
    ): array {
        $code = $this->codes->findOneBy(['codeHash' => hash('sha256', $rawCode)]);
        if (!$code instanceof McpAuthorizationCode || !$code->isUsable()) {
            throw new OAuthException('invalid_grant', 'Authorization code is invalid, expired or already used.');
        }
        if (!hash_equals($code->getClientId(), $clientId)) {
            throw new OAuthException('invalid_grant', 'Authorization code was issued to a different client.');
        }
        if (!hash_equals($code->getRedirectUri(), $redirectUri)) {
            throw new OAuthException('invalid_grant', 'redirect_uri does not match the authorization request.');
        }
        if (!$this->verifyPkce($codeVerifier, $code->getCodeChallenge())) {
            throw new OAuthException('invalid_grant', 'PKCE verification failed.');
        }

        $client = $this->findClient($clientId);
        if (!$client instanceof McpOAuthClient) {
            throw new OAuthException('invalid_client', 'Unknown client.');
        }

        // Burn the code in a single conditional UPDATE rather than
        // read-then-write. isUsable() above is a read, and two token requests
        // carrying the same code can both pass it before either writes — which
        // would mint two access tokens from one authorization. Letting the
        // database decide the winner closes that window without a lock.
        $burned = $this->entityManager->createQuery(
            \sprintf('UPDATE %s c SET c.used = true WHERE c.codeHash = :hash AND c.used = false', McpAuthorizationCode::class),
        )->setParameter('hash', hash('sha256', $rawCode))->execute();

        if (1 !== $burned) {
            // Reaching here means the code was valid a moment ago and is now
            // spent — someone else redeemed it in between. With PKCE S256
            // mandatory an intercepted code is useless without the verifier, so
            // this is far more likely a client retrying than an attack. It is
            // still the one signal that would distinguish the two, and it was
            // previously invisible.
            //
            // OAuth 2.1 also says a server SHOULD revoke tokens already issued
            // from a replayed code. That needs a token-to-code link the schema
            // does not have. If this ever fires in production, that is the
            // evidence to add it — until then it would be a migration bought on
            // suspicion.
            $this->logger?->warning('MCP OAuth: authorization code redeemed twice', [
                'client_id' => $clientId,
                // Prefix only: the full hash is the lookup key for a live code.
                'code_hash_prefix' => substr(hash('sha256', $rawCode), 0, 12),
            ]);

            throw new OAuthException('invalid_grant', 'Authorization code is invalid, expired or already used.');
        }

        // The UPDATE bypassed the identity map, so the in-memory entity still
        // says unused. Leaving it that way would let a second consumeCode() in
        // the same request pass isUsable().
        $code->markUsed();

        return ['admin_user_id' => $code->getAdminUserId(), 'scopes' => $code->getScopes(), 'client' => $client, 'resource' => $code->getResource()];
    }

    /** PKCE S256 (RFC 7636): base64url(sha256(verifier)) == stored challenge. */
    private function verifyPkce(string $verifier, string $challenge): bool
    {
        if ($verifier === '') {
            return false;
        }

        $computed = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        return hash_equals($challenge, $computed);
    }
}
