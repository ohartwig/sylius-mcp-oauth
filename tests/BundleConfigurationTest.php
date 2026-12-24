<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests;

use Koh\SyliusMcpOAuth\OAuth\AuthorizationServer;
use Koh\SyliusMcpOAuth\Controller\TokenController;
use Koh\SyliusMcpOAuth\Agent\AgentRegistrationManager;
use Koh\SyliusMcpOAuth\KohSyliusMcpOAuthBundle;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\Compiler\MergeExtensionConfigurationPass;
use Symfony\Component\DependencyInjection\Compiler\ValidateEnvPlaceholdersPass;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\ExtensionInterface;

/**
 * THR-AGENT-014 and -020 were both configuration that was accepted and then
 * ignored. These tests pin that each setting reaches the service that must
 * act on it, and that an unusable value fails the container build instead of
 * being carried silently.
 */
#[CoversClass(KohSyliusMcpOAuthBundle::class)]
final class BundleConfigurationTest extends TestCase
{
    public function testDefaultsAreTheDocumentedOnes(): void
    {
        $config = $this->process([]);

        self::assertSame(3600, $config['access_token_ttl']);
        self::assertSame([], $config['allowed_redirect_uris']);
        self::assertSame(1209600, $config['refresh_token_ttl']);
        self::assertSame(7776000, $config['refresh_family_ttl'], 'one consent ends after 90 days');
        self::assertSame(['mcp'], $config['default_scopes']);
        self::assertSame([], $config['cors_allowed_origins'], 'no browser origin is trusted by default');
        self::assertSame(['limit' => 10, 'interval' => '1 hour'], $config['rate_limits']['register']);
        self::assertSame(['limit' => 30, 'interval' => '1 minute'], $config['rate_limits']['token']);
        self::assertSame(['limit' => 300, 'interval' => '1 minute'], $config['rate_limits']['mcp'], 'the MCP endpoint is limited per credential out of the box');
        self::assertSame(['limit' => 10, 'interval' => '1 hour'], $config['rate_limits']['identity']);
        self::assertSame(['enabled' => true, 'claim_ttl' => 3600, 'assertion_ttl' => 86400], $config['agent_registration']);
        self::assertSame(['limit' => 300, 'interval' => '1 minute'], $config['rate_limits']['exchange'], 'the portal exchange has a bucket of its own');
        self::assertSame('', $config['portal_exchange']['issuer'], 'the portal exchange is off by default');
        self::assertSame('X-Koh-Client-Spiffe-Id', $config['portal_exchange']['client_identity_header']);
        self::assertSame('MCP_PORTAL_CLIENT_IDENTITY_PROOF', $config['portal_exchange']['client_identity_proof_env']);
        self::assertFalse($config['portal_sso']['enabled'], 'the portal sign-in is off by default');
        self::assertSame(['owner' => ['ROLE_ADMIN_FULL'], 'editor' => ['ROLE_ADMIN_FULL']], $config['portal_sso']['role_map']);
        self::assertSame('/run/tls/app.key', $config['portal_sso']['client_key_file']);
        self::assertSame(28800, $config['portal_sso']['session_max_lifetime']);
        self::assertSame(3600, $config['portal_sso']['session_idle_timeout']);
        self::assertSame('admin', $config['portal_sso']['firewall']);
        self::assertSame(['enabled' => true, 'allowed_hosts' => []], $config['client_id_metadata_documents']);
        self::assertSame('2027-02-01', $config['unbound_tokens_accepted_until'], 'tokens without audience get a bounded grace');
    }

    public function testTheFamilyLifetimeReachesTheRefreshTokens(): void
    {
        foreach ([[[], 7776000], [['refresh_family_ttl' => 0], 0], [['refresh_family_ttl' => 86400], 86400]] as [$config, $expected]) {
            $container = new ContainerBuilder();
            $container->setParameter('kernel.environment', 'test');
            $container->setParameter('kernel.build_dir', sys_get_temp_dir());
            $this->extension()->load([$config], $container);

            self::assertSame($expected, $container->getParameter('koh_mcp_oauth.refresh_family_ttl'));
        }

        $this->expectException(InvalidConfigurationException::class);
        $this->process(['refresh_family_ttl' => -1]);
    }

    public function testTheUnboundTokenGraceCanBeEndedOrMoved(): void
    {
        self::assertNull($this->process(['unbound_tokens_accepted_until' => null])['unbound_tokens_accepted_until']);
        self::assertSame('2026-12-31', $this->process(['unbound_tokens_accepted_until' => '2026-12-31'])['unbound_tokens_accepted_until']);
    }

    public function testAnUnparseableGraceEndFailsTheBuild(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('is not a date');

        $this->process(['unbound_tokens_accepted_until' => 'next spring']);
    }

    public function testTheGraceEndReachesTheAuthenticator(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $this->extension()->load([['unbound_tokens_accepted_until' => '2026-12-24']], $container);

        self::assertSame('2026-12-24', $container->getParameterBag()->resolveValue(
            $container->getDefinition(\Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator::class)->getArgument('$unboundTokensAcceptedUntil'),
        ));
    }

    /** @return iterable<string, array{array<string, string>, array<string, mixed>, bool}> */
    public static function rootProtectedResource(): iterable
    {
        $poppy = ['KohSyliusPoppyBundle' => 'Koh\\SyliusPoppy\\KohSyliusPoppyBundle'];

        yield 'auto, without Poppy' => [[], [], true];
        yield 'auto, with Poppy' => [$poppy, [], false];
        yield 'serve, with Poppy' => [$poppy, ['root_protected_resource' => 'serve'], true];
        yield 'yield, without Poppy' => [[], ['root_protected_resource' => 'yield'], false];
    }

    /**
     * @param array<string, string> $bundles
     * @param array<string, mixed>  $config
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('rootProtectedResource')]
    public function testTheBareProtectedResourceUriIsLeftToPoppyWhenItIsRegistered(array $bundles, array $config, bool $servesRoot): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $container->setParameter('kernel.bundles', $bundles);
        $this->extension()->load([$config], $container);

        $definition = $container->getDefinition(\Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition::class);
        self::assertSame($servesRoot, $container->getParameterBag()->resolveValue($definition->getArgument(0)));
        self::assertSame(
            [['alias' => \Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition::ALIAS]],
            $definition->getTag('routing.condition_service'),
        );
    }

    public function testAnUnknownRootModeFailsTheBuild(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->process(['root_protected_resource' => 'sometimes']);
    }

    public function testTheClientMetadataDocumentSettingsReachTheirService(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $this->extension()->load([['client_id_metadata_documents' => ['enabled' => false, 'allowed_hosts' => ['Claude.AI']]]], $container);

        $definition = $container->getDefinition(\Koh\SyliusMcpOAuth\OAuth\ClientMetadata\ClientMetadataDocuments::class);
        self::assertFalse($container->getParameterBag()->resolveValue($definition->getArgument(2)));
        self::assertSame(['claude.ai'], $container->getParameterBag()->resolveValue($definition->getArgument(3)));
    }

    public function testThePortalRoleMapIsTheApplicationsWhenGiven(): void
    {
        $config = $this->process(['portal_sso' => ['role_map' => ['owner' => ['ROLE_ADMIN_FULL'], 'editor' => ['ROLE_ORDER_MANAGEMENT']]]]);

        self::assertSame(['owner' => ['ROLE_ADMIN_FULL'], 'editor' => ['ROLE_ORDER_MANAGEMENT']], $config['portal_sso']['role_map']);
    }

    /** THR-PMG-027: the portal exchange is wired, and switched on only by a complete configuration. */
    public function testThePortalExchangeSettingsReachTheirServices(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $settings = [
            'issuer' => 'https://portal.example.org',
            'jwks_uri' => 'https://portal.example.org/jwks.json',
            'audience' => 'https://shop.example.com',
            'organisation' => 'org-4711',
            'client_spiffe_id' => 'spiffe://platform.example/ns/portal/sa/portal-app',
        ];
        $this->extension()->load([['portal_exchange' => $settings]], $container);

        $parameters = $container->getParameterBag();
        $definition = $container->getDefinition(\Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration::class);
        $resolved = $parameters->resolveValue($definition->getArguments());
        $configuration = \Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration::fromSettings($resolved[0], $resolved[1], static fn (): false => false);
        self::assertTrue($configuration->isEnabled());
        self::assertSame('https://shop.example.com/_mcp', $configuration->resource());
        self::assertTrue($container->hasDefinition(\Koh\SyliusMcpOAuth\Admin\PortalLinkAdminController::class));
        self::assertTrue($container->hasAlias(\Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider::class));
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function outOfRange(): iterable
    {
        yield 'claim window beyond a day' => [['agent_registration' => ['claim_ttl' => 86401]]];
        yield 'claim window under ten minutes' => [['agent_registration' => ['claim_ttl' => 599]]];
        yield 'assertion beyond thirty days' => [['agent_registration' => ['assertion_ttl' => 2592001]]];
        yield 'assertion under ten minutes' => [['agent_registration' => ['assertion_ttl' => 599]]];
        yield 'negative identity limit' => [['rate_limits' => ['identity' => ['limit' => -1]]]];
    }

    /** @param array<string, mixed> $config */
    #[\PHPUnit\Framework\Attributes\DataProvider('outOfRange')]
    public function testAgentRegistrationBoundsAreEnforced(array $config): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->process($config);
    }

    public function testTheBoundsThemselvesAreAccepted(): void
    {
        $low = $this->process(['agent_registration' => ['claim_ttl' => 600, 'assertion_ttl' => 600], 'rate_limits' => ['identity' => ['limit' => 0]]]);
        $high = $this->process(['agent_registration' => ['claim_ttl' => 86400, 'assertion_ttl' => 2592000]]);

        self::assertSame([600, 600, 0], [$low['agent_registration']['claim_ttl'], $low['agent_registration']['assertion_ttl'], $low['rate_limits']['identity']['limit']]);
        self::assertSame([86400, 2592000], [$high['agent_registration']['claim_ttl'], $high['agent_registration']['assertion_ttl']]);
    }

    public function testAgentRegistrationIsOnByDefault(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $this->extension()->load([[]], $container);

        self::assertTrue($container->getParameter('koh_mcp_oauth.agent_registration.enabled'));
        self::assertSame(3600, $container->getParameter('koh_mcp_oauth.agent_registration.claim_ttl'));
        self::assertSame(86400, $container->getParameter('koh_mcp_oauth.agent_registration.assertion_ttl'));
    }

    public function testTheAgentRegistrationSettingsReachTheirServices(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $this->extension()->load([['agent_registration' => ['enabled' => false, 'claim_ttl' => 900, 'assertion_ttl' => 7200]]], $container);

        self::assertFalse($container->getParameter('koh_mcp_oauth.agent_registration.enabled'));
        self::assertSame(900, $container->getParameter('koh_mcp_oauth.agent_registration.claim_ttl'));
        self::assertSame(7200, $container->getParameter('koh_mcp_oauth.agent_registration.assertion_ttl'));
        $parameters = $container->getParameterBag();
        self::assertFalse($parameters->resolveValue($container->getDefinition(TokenController::class)->getArgument('$agentRegistrationEnabled')));
        self::assertSame([900, 7200], [
            $parameters->resolveValue($container->getDefinition(AgentRegistrationManager::class)->getArgument(3)),
            $parameters->resolveValue($container->getDefinition(AgentRegistrationManager::class)->getArgument(4)),
        ]);
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function unusableHosts(): iterable
    {
        yield 'a URL as host' => [['host' => 'https://admin.shop.example', 'resource_hosts' => 'shop.example']];
        yield 'a path in the list' => [['host' => 'admin.shop.example', 'resource_hosts' => 'shop.example second.example/_mcp']];
    }

    /** @param array<string, string> $server */
    #[DataProvider('unusableHosts')]
    public function testAnAuthorizationServerThatIsNoHostNameFailsTheBuild(array $server): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('host names');

        $this->process(['authorization_server' => $server]);
    }

    public function testTheAuthorizationServerReachesItsServiceAlsoFromTheEnvironment(): void
    {
        $container = new ContainerBuilder(new EnvPlaceholderParameterBag(['kernel.environment' => 'test', 'kernel.build_dir' => sys_get_temp_dir()]));
        $container->registerExtension($this->extension());
        $host = $container->getParameterBag()->resolveValue('%env(string:default::TEST_ADMIN_HOST)%');
        $container->loadFromExtension('koh_mcp_oauth', ['authorization_server' => ['host' => $host, 'resource_hosts' => 'shop.example']]);
        (new MergeExtensionConfigurationPass())->process($container);
        (new ValidateEnvPlaceholdersPass())->process($container);

        $_ENV['TEST_ADMIN_HOST'] = 'admin.shop.example';
        try {
            self::assertSame(
                ['admin.shop.example', 'shop.example', '/_mcp'],
                \array_slice($container->resolveEnvPlaceholders($container->getParameterBag()->resolveValue($container->getDefinition(AuthorizationServer::class)->getArguments()), true), 0, 3),
            );
        } finally {
            unset($_ENV['TEST_ADMIN_HOST']);
        }
    }

    public function testAnUnknownDefaultScopeFailsTheBuild(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->process(['default_scopes' => ['admin']]);
    }

    /** The bundle's own migrations are found without a doctrine_migrations.yaml edit. */
    public function testTheMigrationsPathIsPrepended(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $container->registerExtension(new class extends \Symfony\Component\DependencyInjection\Extension\Extension {
            public function load(array $configs, ContainerBuilder $container): void
            {
            }

            public function getAlias(): string
            {
                return 'doctrine_migrations';
            }
        });
        $container->registerExtension(new class extends \Symfony\Component\DependencyInjection\Extension\Extension {
            public function load(array $configs, ContainerBuilder $container): void
            {
            }

            public function getAlias(): string
            {
                return 'doctrine';
            }
        });
        $extension = $this->extension();
        self::assertInstanceOf(\Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface::class, $extension);
        $extension->prepend($container);

        $paths = $container->getExtensionConfig('doctrine_migrations')[0]['migrations_paths'] ?? [];
        self::assertArrayHasKey('Koh\\SyliusMcpOAuth\\Migrations', $paths);
        self::assertDirectoryExists($paths['Koh\\SyliusMcpOAuth\\Migrations']);
    }

    public function testATtlBelowAMinuteIsRefused(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->process(['access_token_ttl' => 0]);
    }

    public function testAnUnusableAllowListEntryFailsTheBuild(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('is not a usable redirect URI');

        $this->process(['allowed_redirect_uris' => ['https://client.example/cb', 'http://attacker.example/cb']]);
    }

    public function testUsableAllowListEntriesAreKeptVerbatim(): void
    {
        $uris = ['https://claude.ai/api/mcp/auth_callback', 'http://127.0.0.1/callback', 'com.example.app:/cb'];

        self::assertSame($uris, $this->process(['allowed_redirect_uris' => $uris])['allowed_redirect_uris']);
    }

    public function testTheSettingsReachTheServicesThatEnforceThem(): void
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.environment', 'test');
        $container->setParameter('kernel.build_dir', sys_get_temp_dir());
        $this->extension()->load([[
            'access_token_ttl' => 900,
            'allowed_redirect_uris' => ['https://client.example/cb'],
        ]], $container);

        self::assertSame(900, $container->getParameter('koh_mcp_oauth.access_token_ttl'));
        self::assertSame(['https://client.example/cb'], $container->getParameter('koh_mcp_oauth.allowed_redirect_uris'));

        $parameters = $container->getParameterBag();
        self::assertSame(
            900,
            $parameters->resolveValue($container->getDefinition(TokenController::class)->getArgument('$accessTokenTtl')),
        );
        self::assertSame(
            ['https://client.example/cb'],
            $parameters->resolveValue($container->getDefinition(RedirectUriPolicy::class)->getArgument(0)),
        );
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private function process(array $config): array
    {
        $extension = $this->extension();
        self::assertInstanceOf(\Symfony\Component\DependencyInjection\Extension\ConfigurationExtensionInterface::class, $extension);
        $configuration = $extension->getConfiguration([], new ContainerBuilder());
        self::assertInstanceOf(ConfigurationInterface::class, $configuration);

        return (new Processor())->processConfiguration($configuration, [$config]);
    }

    private function extension(): ExtensionInterface
    {
        $extension = (new KohSyliusMcpOAuthBundle())->getContainerExtension();
        self::assertNotNull($extension);

        return $extension;
    }
}
