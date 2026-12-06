<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Admin;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Sylius\Bundle\UiBundle\Menu\Event\MenuBuilderEvent;

/**
 * Puts "MCP tokens" into the admin sidebar, under Configuration, and
 * "Portal account links" beside it where the portal token exchange is
 * configured.
 */
final class AdminMenuListener
{
    public function __construct(
        private readonly bool $enabled = true,
        private readonly ?PortalExchangeConfiguration $portalExchange = null,
    ) {
    }

    public function __invoke(MenuBuilderEvent $event): void
    {
        if (!$this->enabled) {
            return;
        }

        $parent = $event->getMenu()->getChild('configuration') ?? $event->getMenu();

        $parent
            ->addChild('koh_mcp_tokens', ['route' => 'mcp_oauth_admin_tokens'])
            ->setLabel('koh_mcp_oauth.admin.tokens.menu')
            ->setLabelAttribute('icon', 'tabler:key');

        if (null !== $this->portalExchange && $this->portalExchange->isEnabled()) {
            $parent
                ->addChild('koh_mcp_portal_links', ['route' => 'mcp_oauth_admin_portal_links'])
                ->setLabel('koh_mcp_oauth.admin.portal_links.menu')
                ->setLabelAttribute('icon', 'tabler:link');
        }
    }
}
