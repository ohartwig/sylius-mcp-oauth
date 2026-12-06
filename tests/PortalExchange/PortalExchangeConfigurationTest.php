<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use PHPUnit\Framework\TestCase;

/**
 * THR-PMG-027: the exchange exists only when it is configured completely;
 * the platform's MCP_PORTAL_* variables win over the bundle configuration.
 */
final class PortalExchangeConfigurationTest extends TestCase
{
    /** @return array<string, string> */
    private static function complete(): array
    {
        return [
            'issuer' => PortalKeys::ISSUER,
            'jwks' => '{"keys":[]}',
            'audience' => PortalKeys::AUDIENCE.'/',
            'organisation' => PortalKeys::ORGANISATION,
            'client_spiffe_id' => PortalKeys::CLIENT_SPIFFE_ID,
        ];
    }

    public function testTheBundleConfigurationAloneWorks(): void
    {
        $configuration = PortalExchangeConfiguration::fromSettings(self::complete(), '/_mcp', static fn (): false => false);

        self::assertTrue($configuration->isEnabled());
        self::assertSame(PortalKeys::AUDIENCE.'/_mcp', $configuration->resource(), 'the trailing slash of the audience is dropped');
    }

    public function testTheEnvironmentAloneConfiguresEverything(): void
    {
        $environment = [
            'MCP_PORTAL_ISSUER' => PortalKeys::ISSUER,
            'MCP_PORTAL_JWKS_URI' => 'https://portal.example.org/jwks.json',
            'MCP_PORTAL_AUDIENCE' => PortalKeys::AUDIENCE,
            'MCP_PORTAL_TENANT' => PortalKeys::TENANT,
            'MCP_PORTAL_CLIENT_SPIFFE_ID' => PortalKeys::CLIENT_SPIFFE_ID,
        ];
        $configuration = PortalExchangeConfiguration::fromSettings([], '/_mcp', static fn (string $name): string|false => $environment[$name] ?? false);

        self::assertTrue($configuration->isEnabled());
        self::assertSame(PortalKeys::TENANT, $configuration->tenant);
    }

    public function testASetVariableWinsAndAnEmptyOneDoesNot(): void
    {
        $environment = ['MCP_PORTAL_ISSUER' => 'https://other-portal.example', 'MCP_PORTAL_ORGANISATION' => '  '];
        $configuration = PortalExchangeConfiguration::fromSettings(self::complete(), '/_mcp', static fn (string $name): string|false => $environment[$name] ?? false);

        self::assertSame('https://other-portal.example', $configuration->issuer);
        self::assertSame(PortalKeys::ORGANISATION, $configuration->organisation);
    }

    /** Every required value, removed in turn, switches the exchange off. */
    public function testTheExchangeIsOffUnlessEverythingIsConfigured(): void
    {
        self::assertFalse(PortalExchangeConfiguration::fromSettings([], '/_mcp', static fn (): false => false)->isEnabled());

        foreach (['issuer', 'jwks', 'audience', 'organisation', 'client_spiffe_id'] as $missing) {
            $settings = self::complete();
            unset($settings[$missing]);
            self::assertFalse(PortalExchangeConfiguration::fromSettings($settings, '/_mcp', static fn (): false => false)->isEnabled(), $missing);
        }

        foreach ([
            'jwks_uri over http' => ['jwks' => '', 'jwks_uri' => 'http://portal.example.org/jwks'],
            'audience with a path' => ['audience' => PortalKeys::AUDIENCE.'/shop'],
            'audience without scheme' => ['audience' => 'shop.example.com'],
            'not a SPIFFE ID' => ['client_spiffe_id' => 'portal-app'],
        ] as $case => $override) {
            self::assertFalse(PortalExchangeConfiguration::fromSettings($override + self::complete(), '/_mcp', static fn (): false => false)->isEnabled(), $case);
        }
    }

    public function testOrganisationOrTenantIsRequiredAndEveryConfiguredBindingMustMatch(): void
    {
        $tenantOnly = PortalExchangeConfiguration::fromSettings(['organisation' => '', 'tenant' => PortalKeys::TENANT] + self::complete(), '/_mcp', static fn (): false => false);
        self::assertTrue($tenantOnly->isEnabled());
        self::assertNull($tenantOnly->bindingRefusal(['org' => 'any', 'tenant' => PortalKeys::TENANT]));
        self::assertSame('wrong_tenant', $tenantOnly->bindingRefusal(['org' => 'any']));

        $both = PortalExchangeConfiguration::fromSettings(['tenant' => PortalKeys::TENANT] + self::complete(), '/_mcp', static fn (): false => false);
        self::assertSame('wrong_organisation', $both->bindingRefusal(['org' => 'other', 'tenant' => PortalKeys::TENANT]));
        self::assertSame('wrong_tenant', $both->bindingRefusal(['org' => PortalKeys::ORGANISATION, 'tenant' => 'other']));
        self::assertNull($both->bindingRefusal(['org' => PortalKeys::ORGANISATION, 'tenant' => PortalKeys::TENANT]));
    }
}
