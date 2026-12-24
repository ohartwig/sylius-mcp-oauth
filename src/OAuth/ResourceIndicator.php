<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth;

use Koh\SyliusAgentContracts\Context\AgentContextFactoryInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * The protected resource of this server — the MCP endpoint URL — for RFC 8707
 * audience binding.
 *
 * A token is bound to the resource it was requested for, and accepted only
 * there. The MCP authorization specification asks for exactly this: a token
 * issued for one MCP server must not be usable at another, or a malicious
 * server the user also connected could replay the tokens it was given.
 *
 * The canonical URL comes from the AgentContext, the same source as the RFC
 * 9728 metadata's `resource`, so what a client discovers and what it is
 * checked against cannot drift apart. Comparison ignores a trailing slash and
 * the case of scheme and host (RFC 3986 §6.2.2.1), nothing else.
 *
 * An authorization server that serves several MCP endpoints
 * ({@see AuthorizationServer}) binds a grant that names none to all of them.
 * Such an audience is stored as a list separated by spaces, which no URI
 * contains; every other audience is a single URL.
 */
final class ResourceIndicator
{
    public const WELL_KNOWN = '/.well-known/oauth-protected-resource';

    public function __construct(
        private readonly ?AgentContextFactoryInterface $contextFactory = null,
        private readonly string $resourcePath = '/_mcp',
        private readonly AuthorizationServer $authorizationServer = new AuthorizationServer(),
    ) {
    }

    public function canonical(?Request $request = null): ?string
    {
        if (null !== $this->contextFactory) {
            try {
                return $this->contextFactory->create()->url($this->resourcePath);
            } catch (\Throwable) {
                // No channel resolvable (CLI, misconfigured host): fall back
                // to the request, if there is one.
            }
        }

        return null !== $request ? $request->getSchemeAndHttpHost().$this->resourcePath : null;
    }

    /**
     * Where this resource's RFC 9728 metadata lives: the resource path
     * inserted after the well-known prefix (§3.1), e.g.
     * https://shop.example/.well-known/oauth-protected-resource/_mcp. The bare
     * URI describes the origin, which is not what an MCP client asked about.
     */
    public function metadataUrl(?Request $request = null): ?string
    {
        $canonical = $this->canonical($request);
        if (null === $canonical) {
            return null;
        }

        return self::insertWellKnown($canonical);
    }

    /** RFC 9728 §3.1 for a resource URL; the query part is not part of the location. */
    public static function insertWellKnown(string $resource): string
    {
        $parts = parse_url($resource);
        if (false === $parts || !isset($parts['scheme'], $parts['host'])) {
            return $resource;
        }

        return $parts['scheme'].'://'.$parts['host']
            .(isset($parts['port']) ? ':'.$parts['port'] : '')
            .self::WELL_KNOWN
            .rtrim($parts['path'] ?? '', '/');
    }

    public function matches(string $candidate, ?Request $request = null): bool
    {
        $canonical = $this->canonical($request);

        return null !== $canonical && self::normalise($candidate) === self::normalise($canonical);
    }

    /**
     * The audience of a new grant: the resource the client asked for, or the
     * default when it named none.
     *
     * RFC 8707 §2.1 leaves a request without `resource` to the server: refuse
     * it or use a predefined default. The default is the server's own
     * endpoint, and with a separate authorization server all endpoints it
     * serves: at that point nothing says which one the client came from, and
     * a token for the wrong one would send it back to the sign-in for ever.
     * All of them are endpoints of this shop, so the token is still useless
     * at anyone else's.
     *
     * @return string|null null only when this server cannot tell its own URL
     *
     * @throws OAuthException invalid_target for a resource it does not serve
     */
    public function audienceFor(string $requested, ?Request $request = null): ?string
    {
        $canonical = $this->canonical($request);
        $served = null !== $canonical && $this->authorizationServer->serves($canonical)
            ? $this->authorizationServer->resources()
            : (null !== $canonical ? [$canonical] : []);

        if ('' === $requested) {
            return [] === $served ? null : implode(' ', $served);
        }

        foreach ($served as $resource) {
            if (self::same($resource, $requested)) {
                return $requested;
            }
        }

        throw new OAuthException('invalid_target', 'This server issues no tokens for the requested resource.');
    }

    /** Whether a token with this audience is meant for the endpoint of this host. */
    public function accepts(string $audience, ?Request $request = null): bool
    {
        foreach (self::audiences($audience) as $resource) {
            if ($this->matches($resource, $request)) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> the endpoints of a stored audience */
    public static function audiences(string $audience): array
    {
        return explode(' ', $audience);
    }

    public static function same(string $one, string $other): bool
    {
        return self::normalise($one) === self::normalise($other);
    }

    private static function normalise(string $uri): string
    {
        $parts = parse_url($uri);
        // RFC 8707 §2: no fragment. User information is never part of a
        // resource either; both stay as written, so they match nothing.
        if (false === $parts || !isset($parts['scheme'], $parts['host']) || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            return $uri;
        }

        return strtolower($parts['scheme']).'://'.strtolower($parts['host'])
            .(isset($parts['port']) ? ':'.$parts['port'] : '')
            .rtrim($parts['path'] ?? '', '/')
            .(isset($parts['query']) ? '?'.$parts['query'] : '');
    }
}
