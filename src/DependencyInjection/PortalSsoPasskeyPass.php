<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\DependencyInjection;

use Koh\SyliusMcpOAuth\PortalSso\PortalAccountGuard;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Hands koh/sylius-passkey's enrolment paths to {@see PortalAccountGuard},
 * so a portal account is refused at whatever paths the application gave
 * them. Without koh/sylius-passkey the guard keeps the package defaults.
 */
final class PortalSsoPasskeyPass implements CompilerPassInterface
{
    public const PASSKEY_ENROLMENT_PARAMETER = 'koh_sylius_passkey.enrolment';

    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasDefinition(PortalAccountGuard::class) || !$container->hasParameter(self::PASSKEY_ENROLMENT_PARAMETER)) {
            return;
        }
        $enrolment = $container->getParameter(self::PASSKEY_ENROLMENT_PARAMETER);
        if (!\is_array($enrolment)) {
            return;
        }
        $paths = [];
        foreach (['options_path', 'result_path'] as $key) {
            $path = $enrolment[$key] ?? null;
            if (\is_string($path) && '' !== $path) {
                $paths[] = rtrim($path, '/');
            }
        }
        if ([] !== $paths) {
            $container->getDefinition(PortalAccountGuard::class)->setArgument('$passkeyEnrolmentPaths', $paths);
        }
    }
}
