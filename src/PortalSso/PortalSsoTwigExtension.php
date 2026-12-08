<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * `koh_portal_sso_enabled()`: whether the login page shows the portal button;
 * `koh_portal_sso_provider_name()`: the portal's name on it.
 */
final class PortalSsoTwigExtension extends AbstractExtension
{
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
    ) {
    }

    public function getFunctions(): array
    {
        return [
            new TwigFunction('koh_portal_sso_enabled', $this->isEnabled(...)),
            new TwigFunction('koh_portal_sso_provider_name', fn (): string => $this->configuration->providerName),
        ];
    }

    public function isEnabled(): bool
    {
        return $this->configuration->isEnabled($this->trust);
    }
}
