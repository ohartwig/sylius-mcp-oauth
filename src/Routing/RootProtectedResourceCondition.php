<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Routing;

/**
 * Whether this bundle answers the bare `/.well-known/oauth-protected-resource`.
 *
 * RFC 9728 §3.1 inserts the resource's path after the well-known prefix, so
 * the bare URI describes the resource `https://{host}` and the MCP endpoint
 * `https://{host}/_mcp` is described at
 * `/.well-known/oauth-protected-resource/_mcp`. MCP clients reach that one
 * through `resource_metadata` in the 401 challenge (MCP authorization
 * 2026-07-28). The bare document belongs to whoever speaks for the domain: a
 * Personal Agent reads it to find the Company's issuer (Poppy 1.0, 3.2), and
 * with koh/sylius-poppy installed that is its route, not this one.
 *
 * Used as a route condition (routing.condition_service), because Symfony
 * stops at the first matching route: a 404 from this bundle's controller
 * would never reach the Poppy route behind it.
 */
final readonly class RootProtectedResourceCondition
{
    public const ALIAS = 'koh_mcp_oauth_root_metadata';

    public const POPPY_BUNDLE = 'KohSyliusPoppyBundle';

    public function __construct(private bool $servesRoot = true)
    {
    }

    /**
     * @param string                $mode    auto, serve or yield
     * @param array<string, string>  $bundles kernel.bundles
     */
    public static function decide(string $mode, array $bundles): bool
    {
        return match ($mode) {
            'serve' => true,
            'yield' => false,
            default => !\array_key_exists(self::POPPY_BUNDLE, $bundles),
        };
    }

    public function servesRoot(): bool
    {
        return $this->servesRoot;
    }
}
