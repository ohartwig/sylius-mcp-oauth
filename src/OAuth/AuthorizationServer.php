<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth;

use Koh\SyliusAgentContracts\Context\AgentContext;
use Psr\Log\LoggerInterface;

/**
 * Which host speaks as the OAuth authorization server, and for which MCP
 * endpoints it issues tokens (`koh_mcp_oauth.authorization_server`).
 *
 * Without configuration every host is its own authorization server. A shop
 * whose admin has a host of its own cannot stay that way: the administrator
 * signs in and consents on the admin host only, while clients keep the shop's
 * /_mcp as their server URL. With `host` and `resource_hosts` set, the
 * endpoints of all named hosts point to the one authorization server on
 * `host` (RFC 9728 `authorization_servers`), and that server issues tokens for
 * exactly these endpoints (RFC 8707).
 *
 * Both lists come from the configuration alone. A host that is not listed
 * keeps describing itself, and nothing a request says adds a resource.
 */
final readonly class AuthorizationServer
{
    private const HOST_PATTERN = '/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/D';

    private string $issuer;

    /** @var list<string> */
    private array $resources;

    /**
     * @param string $host          host name of the authorization server; empty: every host is its own
     * @param string $resourceHosts host names (commas or spaces) whose MCP endpoint it serves besides its own
     *
     * A value that cannot be used switches the setting off and is logged as an
     * error: the values usually come from environment variables, which the
     * container build does not see.
     */
    public function __construct(string $host = '', string $resourceHosts = '', string $resourcePath = '/_mcp', ?LoggerInterface $logger = null)
    {
        $own = self::hosts($host);
        $others = array_values(array_diff(self::hosts($resourceHosts), $own));

        if ([] === $own) {
            // No admin host: the normal case, whatever the list says.
            $this->issuer = '';
            $this->resources = [];

            return;
        }

        $problem = self::problem($own, $others);
        if (null !== $problem) {
            $logger?->error('koh_mcp_oauth.authorization_server is off: {problem}. Every host is its own authorization server.', [
                'problem' => $problem,
                'host' => $host,
                'resource_hosts' => $resourceHosts,
            ]);
            $this->issuer = '';
            $this->resources = [];

            return;
        }

        // RFC 9207 §2 and RFC 8414 §2: an issuer is an https URL.
        $this->issuer = 'https://'.$own[0];
        $this->resources = array_map(
            static fn (string $name): string => 'https://'.$name.'/'.ltrim($resourcePath, '/'),
            [...$others, $own[0]],
        );
    }

    /** Whether a configured list holds host names only; the empty list does. */
    public static function areHostNames(string $names): bool
    {
        return null === self::firstUnusable(self::hosts($names));
    }

    /** @param list<string> $hosts */
    private static function firstUnusable(array $hosts): ?string
    {
        foreach ($hosts as $host) {
            if (1 !== preg_match(self::HOST_PATTERN, $host)) {
                return $host;
            }
        }

        return null;
    }

    /** @return list<string> the MCP endpoints this server issues tokens for; empty without a separate host */
    public function resources(): array
    {
        return $this->resources;
    }

    public function serves(string $resource): bool
    {
        foreach ($this->resources as $served) {
            if (ResourceIndicator::same($served, $resource)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The context to build authorization server URLs from: the same one, or a
     * copy on the authorization server's host when that host answers for the
     * MCP endpoint of this context.
     */
    public function contextFor(AgentContext $context, string $resourcePath = '/_mcp'): AgentContext
    {
        if (!$this->serves($context->url($resourcePath))) {
            return $context;
        }

        return new AgentContext(
            channel: $context->channel,
            baseUrl: $this->issuer,
            localeCode: $context->localeCode,
            localeCodes: $context->localeCodes,
            request: $context->request,
        );
    }

    /** @return list<string> */
    private static function hosts(string $names): array
    {
        $hosts = preg_split('/[\s,]+/', strtolower($names), -1, \PREG_SPLIT_NO_EMPTY);

        return array_values(array_unique(false === $hosts ? [] : $hosts));
    }

    /**
     * @param list<string> $own
     * @param list<string> $others
     */
    private static function problem(array $own, array $others): ?string
    {
        if (\count($own) > 1) {
            return 'host takes one host name';
        }
        if ([] === $others) {
            return 'resource_hosts names no host besides host';
        }
        $unusable = self::firstUnusable([...$own, ...$others]);

        return null !== $unusable ? \sprintf('"%s" is not a host name', $unusable) : null;
    }
}
