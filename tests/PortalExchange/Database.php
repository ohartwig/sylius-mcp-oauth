<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\ORMSetup;
use Doctrine\ORM\Tools\SchemaTool;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Entity\McpAgentRegistration;
use Koh\SyliusMcpOAuth\Entity\McpPortalJti;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\Entity\McpRefreshToken;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;

/**
 * A real Doctrine entity manager over in-memory SQLite with the tables of
 * the portal exchange and the portal sign-in: the replay guard depends on a
 * unique key, the links on DQL, and neither is worth faking.
 */
final class Database
{
    public static function entityManager(): EntityManagerInterface
    {
        $config = ORMSetup::createAttributeMetadataConfig([\dirname(__DIR__, 2).'/src/Entity'], true);
        if (\PHP_VERSION_ID >= 80400 && method_exists($config, 'enableNativeLazyObjects')) {
            $config->enableNativeLazyObjects(true);
        } else {
            // PHP 8.3 (the floor) has no native lazy objects: ORM falls back
            // to generated proxies, which need a directory.
            $config->setProxyDir(sys_get_temp_dir().'/koh-sylius-mcp-oauth-proxies');
            $config->setProxyNamespace('KohSyliusMcpOAuthTestProxies');
            $config->setAutoGenerateProxyClasses(true);
        }
        $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true], $config);
        $entityManager = new EntityManager($connection, $config);

        $metadata = array_map(
            static fn (string $class) => $entityManager->getClassMetadata($class),
            [McpAccessToken::class, McpPortalLink::class, McpPortalJti::class, PortalSsoIdentity::class, McpRefreshToken::class, McpAgentRegistration::class],
        );
        (new SchemaTool($entityManager))->createSchema($metadata);

        return $entityManager;
    }
}
