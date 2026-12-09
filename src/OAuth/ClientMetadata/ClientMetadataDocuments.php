<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth\ClientMetadata;

use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\OAuthException;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document-00;
 * MCP authorization 2026-07-28, "Client ID Metadata Documents"): a client
 * whose `client_id` is an https URL is described by the JSON document at that
 * URL instead of by a registration.
 *
 * What the authorization server must do, and how it is done here:
 *
 *  - **The URL.** https, a host name (no IP literal), a path other than `/`,
 *    no user info, no fragment, no `.`/`..` segments, at most
 *    {@see self::MAX_CLIENT_ID_LENGTH} characters (the width of the client_id
 *    columns). An `allowed_hosts` list, when set, is the trust policy.
 *  - **The fetch is a server-side request to a host the client chose (SSRF).**
 *    The host is resolved first and every address must be public
 *    ({@see PublicAddress}). Without a proxy setting the connection is then
 *    pinned to the checked address, so a DNS answer that changes in between
 *    (rebinding) cannot redirect it, and no proxy from the environment is
 *    used. With KOH_MCP_METADATA_PROXY ({@see MetadataFetchProxy}) it is a
 *    CONNECT through that proxy for every host (NO_PROXY ignored), never
 *    through HTTPS_PROXY; the pin cannot survive a proxy, so that proxy port
 *    is expected to refuse non-public destination addresses itself, on the
 *    address it dials. No redirects, 3 s connect/idle timeout, 5 s overall,
 *    at most {@see self::MAX_DOCUMENT_BYTES} bytes.
 *  - **The document** must be a JSON object whose `client_id` equals the URL
 *    exactly, with a `client_name` and a non-empty list of well-formed
 *    `redirect_uris`. Only public clients: `token_endpoint_auth_method` absent
 *    or `none`, no `client_secret`. `grant_types`/`response_types`, if given,
 *    must include `authorization_code`/`code`.
 *  - **Caching** follows the response's Cache-Control (`no-store`/`no-cache`/
 *    `max-age=0`: not cached; `max-age`: at most a day), five minutes
 *    without one. A failed fetch is remembered for a minute so a broken or
 *    hostile URL is not fetched on every attempt.
 *
 * The redirect URI of an authorization request is then checked against the
 * document's `redirect_uris` AND, as for every client, the operator's
 * `allowed_redirect_uris` — the document proves control of a domain, not of
 * a loopback port, and the allow-list stays the boundary (THR-AGENT-014).
 */
final class ClientMetadataDocuments
{
    public const MAX_CLIENT_ID_LENGTH = 191;

    public const MAX_DOCUMENT_BYTES = 16384;

    private const DEFAULT_TTL = 300;

    private const MAX_TTL = 86400;

    private const FAILURE_TTL = 60;

    /**
     * @param list<string>                         $allowedHosts exact host names; empty admits any public host
     * @param (\Closure(string): list<string>)|null $resolver    host → IP addresses; DNS by default
     * @param string|null                          $proxy       null: read KOH_MCP_METADATA_PROXY; '': no proxy, whatever the environment says
     */
    public function __construct(
        private readonly ?HttpClientInterface $httpClient = null,
        private readonly ?CacheItemPoolInterface $cache = null,
        private readonly bool $enabled = true,
        private readonly array $allowedHosts = [],
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Closure $resolver = null,
        private readonly ?string $proxy = null,
    ) {
    }

    /** Whether URL client_ids are accepted at all — and so advertised. */
    public function isEnabled(): bool
    {
        return $this->enabled && null !== $this->httpClient;
    }

    /** A client_id in URL form, whether or not it is valid; any other is a registered client's. */
    public static function isUrlClientId(string $clientId): bool
    {
        return str_starts_with(strtolower($clientId), 'https://') || str_starts_with(strtolower($clientId), 'http://');
    }

    /**
     * The client the document at $clientId describes, or null when it cannot
     * be used (the reason is logged, never shown to the caller).
     */
    public function find(string $clientId): ?McpOAuthClient
    {
        if (!$this->isEnabled()) {
            return null;
        }

        try {
            $host = $this->assertClientIdUrl($clientId);
        } catch (OAuthException $e) {
            $this->logger?->info('MCP OAuth: client_id {client_id} refused: {reason}', ['client_id' => substr($clientId, 0, 200), 'reason' => $e->getMessage()]);

            return null;
        }

        $cached = $this->readCache($clientId);
        if (\is_array($cached)) {
            return '' === $cached['name'] ? null : new McpOAuthClient($clientId, $cached['name'], $cached['redirect_uris']);
        }

        try {
            [$document, $ttl] = $this->fetch($clientId, $host);
            $client = $this->validate($clientId, $document);
        } catch (OAuthException $e) {
            $this->logger?->warning('MCP OAuth: client metadata document {client_id} unusable: {reason}', ['client_id' => $clientId, 'reason' => $e->getMessage()]);
            $this->writeCache($clientId, ['name' => '', 'redirect_uris' => []], self::FAILURE_TTL);

            return null;
        }

        if ($ttl > 0) {
            $this->writeCache($clientId, ['name' => $client->getClientName(), 'redirect_uris' => $client->getRedirectUris()], $ttl);
        }

        return $client;
    }

    /**
     * @return string the host
     *
     * @throws OAuthException
     */
    public function assertClientIdUrl(string $clientId): string
    {
        if (\strlen($clientId) > self::MAX_CLIENT_ID_LENGTH) {
            throw new OAuthException('invalid_client', 'client_id URL is too long.');
        }
        $parts = parse_url($clientId);
        if (false === $parts || 'https' !== ($parts['scheme'] ?? null)) {
            throw new OAuthException('invalid_client', 'client_id URL must use https.');
        }
        $host = strtolower($parts['host'] ?? '');
        if ('' === $host || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new OAuthException('invalid_client', 'client_id URL must name a host and carry no user info or fragment.');
        }
        if (str_starts_with($host, '[') || false !== filter_var($host, \FILTER_VALIDATE_IP) || !str_contains($host, '.')) {
            throw new OAuthException('invalid_client', 'client_id URL must name a public host, not an address.');
        }
        $path = $parts['path'] ?? '';
        if (\strlen($path) < 2 || 1 === preg_match('#(^|/)\.{1,2}(/|$)#', $path) || 1 === preg_match('/[\x00-\x20\x7F]/', $clientId)) {
            throw new OAuthException('invalid_client', 'client_id URL needs a path without dot segments.');
        }
        if ([] !== $this->allowedHosts && !\in_array($host, $this->allowedHosts, true)) {
            throw new OAuthException('invalid_client', 'client_id host is not trusted by this server.');
        }

        return $host;
    }

    /**
     * @return array{0: string, 1: int} the body and how long it may be cached
     *
     * @throws OAuthException
     */
    private function fetch(string $url, string $host): array
    {
        \assert(null !== $this->httpClient);

        $addresses = $this->resolve($host);
        if ([] === $addresses) {
            throw new OAuthException('invalid_client', 'client_id host does not resolve.');
        }
        foreach ($addresses as $address) {
            if (!PublicAddress::isPublic($address)) {
                throw new OAuthException('invalid_client', 'client_id host resolves to a non-public address.');
            }
        }

        try {
            $proxy = null === $this->proxy ? MetadataFetchProxy::fromEnvironment() : MetadataFetchProxy::from($this->proxy);
        } catch (\InvalidArgumentException $e) {
            // Fail closed: a broken setting must not turn into a direct fetch.
            throw new OAuthException('invalid_client', $e->getMessage());
        }

        try {
            $response = $this->httpClient->request('GET', $url, [
                'max_redirects' => 0,
                'timeout' => 3,
                'max_duration' => 5,
                'headers' => ['Accept' => 'application/json'],
            ] + self::transportOptions($host, $addresses[0], $proxy));
            if (200 !== $response->getStatusCode()) {
                throw new OAuthException('invalid_client', \sprintf('client metadata document answered %d.', $response->getStatusCode()));
            }
            $body = '';
            foreach ($this->httpClient->stream($response) as $chunk) {
                $body .= $chunk->getContent();
                if (\strlen($body) > self::MAX_DOCUMENT_BYTES) {
                    $response->cancel();

                    throw new OAuthException('invalid_client', 'client metadata document is too large.');
                }
            }
            $cacheControl = implode(', ', $response->getHeaders(false)['cache-control'] ?? []);
        } catch (OAuthException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new OAuthException('invalid_client', 'client metadata document could not be fetched: '.$e::class);
        }

        return [$body, self::ttl($cacheControl)];
    }

    /**
     * Direct and pinned, or through the metadata proxy for every host.
     *
     * @return array<string, mixed>
     */
    public static function transportOptions(string $host, string $checkedAddress, ?string $proxy): array
    {
        if (null === $proxy) {
            return [
                // Connect to the address that was checked, not to whatever
                // the name resolves to a moment later, and past any proxy the
                // environment names (HTTPS_PROXY would unpin it).
                'resolve' => [$host => $checkedAddress],
                'no_proxy' => '*',
            ];
        }

        return [
            'proxy' => $proxy,
            // An empty list, not the environment's NO_PROXY, which could send
            // the fetch direct and unpinned.
            'no_proxy' => '',
        ];
    }

    /** @return list<string> */
    private function resolve(string $host): array
    {
        if (null !== $this->resolver) {
            return ($this->resolver)($host);
        }

        $addresses = [];
        foreach ([\DNS_A, \DNS_AAAA] as $type) {
            $records = @dns_get_record($host, $type);
            foreach (\is_array($records) ? $records : [] as $record) {
                $address = $record['ip'] ?? $record['ipv6'] ?? null;
                if (\is_string($address)) {
                    $addresses[] = $address;
                }
            }
        }

        return $addresses;
    }

    /** @throws OAuthException */
    public function validate(string $clientId, string $body): McpOAuthClient
    {
        try {
            $document = json_decode($body, true, 16, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new OAuthException('invalid_client_metadata', 'client metadata document is not JSON.');
        }
        if (!\is_array($document) || array_is_list($document)) {
            throw new OAuthException('invalid_client_metadata', 'client metadata document is not a JSON object.');
        }
        if (($document['client_id'] ?? null) !== $clientId) {
            throw new OAuthException('invalid_client_metadata', 'client_id in the document does not match its URL.');
        }
        $name = $document['client_name'] ?? null;
        if (!\is_string($name) || '' === trim($name)) {
            throw new OAuthException('invalid_client_metadata', 'client_name is required.');
        }
        if (isset($document['client_secret']) || isset($document['client_secret_expires_at'])) {
            throw new OAuthException('invalid_client_metadata', 'a client metadata document must not carry a client secret.');
        }
        $authMethod = $document['token_endpoint_auth_method'] ?? 'none';
        if ('none' !== $authMethod) {
            throw new OAuthException('invalid_client_metadata', 'only public clients (token_endpoint_auth_method none) are supported.');
        }
        if (isset($document['grant_types']) && (!\is_array($document['grant_types']) || !\in_array('authorization_code', $document['grant_types'], true))) {
            throw new OAuthException('invalid_client_metadata', 'grant_types must include authorization_code.');
        }
        if (isset($document['response_types']) && (!\is_array($document['response_types']) || !\in_array('code', $document['response_types'], true))) {
            throw new OAuthException('invalid_client_metadata', 'response_types must include code.');
        }

        $redirectUris = $document['redirect_uris'] ?? null;
        if (!\is_array($redirectUris) || [] === $redirectUris || !array_is_list($redirectUris) || \count($redirectUris) > 20) {
            throw new OAuthException('invalid_client_metadata', 'redirect_uris must be a non-empty list.');
        }
        foreach ($redirectUris as $uri) {
            if (!\is_string($uri)) {
                throw new OAuthException('invalid_client_metadata', 'redirect_uris must be strings.');
            }
            RedirectUriPolicy::assertWellFormed($uri);
        }

        /** @var list<string> $redirectUris */
        return new McpOAuthClient($clientId, mb_substr(trim($name), 0, 191), $redirectUris);
    }

    /** Seconds the document may be cached per its Cache-Control. */
    public static function ttl(string $cacheControl): int
    {
        $directives = array_map(static fn (string $d): string => strtolower(trim($d)), explode(',', $cacheControl));
        if ('' === trim($cacheControl)) {
            return self::DEFAULT_TTL;
        }
        if (\in_array('no-store', $directives, true) || \in_array('no-cache', $directives, true)) {
            return 0;
        }
        foreach ($directives as $directive) {
            if (1 === preg_match('/^max-age\s*=\s*"?(\d{1,10})"?$/', $directive, $m)) {
                return min((int) $m[1], self::MAX_TTL);
            }
        }

        return self::DEFAULT_TTL;
    }

    /** @return array{name: string, redirect_uris: list<string>}|null */
    private function readCache(string $clientId): ?array
    {
        if (null === $this->cache) {
            return null;
        }
        try {
            $entry = $this->cache->getItem($this->cacheKey($clientId))->get();
        } catch (\Throwable) {
            return null;
        }
        if (!\is_array($entry) || !\is_string($entry['name'] ?? null) || !\is_array($entry['redirect_uris'] ?? null)) {
            return null;
        }

        return ['name' => $entry['name'], 'redirect_uris' => array_values(array_filter($entry['redirect_uris'], 'is_string'))];
    }

    /** @param array{name: string, redirect_uris: list<string>} $entry */
    private function writeCache(string $clientId, array $entry, int $ttl): void
    {
        if (null === $this->cache) {
            return;
        }
        try {
            $item = $this->cache->getItem($this->cacheKey($clientId));
            $item->set($entry);
            $item->expiresAfter($ttl);
            $this->cache->save($item);
        } catch (\Throwable) {
            // Uncached: the next request fetches again.
        }
    }

    private function cacheKey(string $clientId): string
    {
        return 'koh_mcp_oauth.cimd.'.hash('sha256', $clientId);
    }
}
