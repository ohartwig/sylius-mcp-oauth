<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\OAuth\ClientMetadata;

/**
 * Which proxy, if any, the client metadata document fetch goes through.
 *
 * KOH_MCP_METADATA_PROXY, and nothing else. Deliberately NOT HTTPS_PROXY: on
 * a platform with a per-tenant egress proxy that variable points at the port
 * that admits only a list of known hosts, and a client's metadata host is
 * whatever the client names. The own setting points at a port that admits
 * any host but refuses non-public destination addresses itself, which also
 * closes DNS rebinding between this server's address check and the proxy's
 * own lookup. The same contract as hn/typo3-mcp-server, so one platform
 * setting serves both.
 *
 * Unset or empty: no proxy, the fetch connects directly and pinned to the
 * checked address. Anything other than an http:// or https:// URL is refused
 * rather than ignored, so a typo cannot silently send the fetch direct.
 */
final class MetadataFetchProxy
{
    public const SETTING = 'KOH_MCP_METADATA_PROXY';

    public static function fromEnvironment(): ?string
    {
        $value = $_SERVER[self::SETTING] ?? $_ENV[self::SETTING] ?? getenv(self::SETTING);

        return self::from(\is_string($value) ? $value : null);
    }

    /**
     * @throws \InvalidArgumentException when the value is set but not a proxy URL
     */
    public static function from(?string $value): ?string
    {
        if (null === $value || '' === trim($value)) {
            return null;
        }
        $value = trim($value);
        $scheme = parse_url($value, \PHP_URL_SCHEME);
        $host = parse_url($value, \PHP_URL_HOST);
        if (!\in_array($scheme, ['http', 'https'], true) || !\is_string($host) || '' === $host) {
            throw new \InvalidArgumentException(self::SETTING.' must be an http:// or https:// URL.');
        }

        return $value;
    }
}
