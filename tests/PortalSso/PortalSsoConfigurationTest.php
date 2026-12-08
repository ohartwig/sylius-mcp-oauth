<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(PortalSsoConfiguration::class)]
final class PortalSsoConfigurationTest extends TestCase
{
    public function testOffByDefault(): void
    {
        $configuration = PortalSsoConfiguration::fromSettings([], static fn (string $name): false => false);

        self::assertFalse($configuration->isEnabled(Sso::trust()));
        self::assertSame('/run/tls/app.key', $configuration->clientKeyFile);
        self::assertSame('/run/tls/app.crt', $configuration->clientCertFile);
        self::assertSame(['ROLE_ADMIN_FULL'], $configuration->rolesFor('owner'));
        self::assertSame(['ROLE_ADMIN_FULL'], $configuration->rolesFor('editor'));
        self::assertNull($configuration->rolesFor('accounting'));
        self::assertSame(28800, $configuration->sessionMaxLifetime);
        self::assertSame(3600, $configuration->sessionIdleTimeout);
    }

    public function testTheEnvironmentWinsOverTheSettings(): void
    {
        $environment = [
            'PORTAL_SSO_ENABLED' => '1',
            'PORTAL_SSO_CLIENT_ID' => Sso::CLIENT_ID,
            'PORTAL_SSO_ISSUER' => Sso::trust()->issuer,
            'PORTAL_SSO_AUTHORIZE_URL' => Sso::AUTHORIZE_URL,
            'PORTAL_SSO_TOKEN_URL' => ' '.Sso::TOKEN_URL.' ',
        ];
        $configuration = PortalSsoConfiguration::fromSettings(
            ['enabled' => false, 'client_id' => 'other', 'token_url' => 'https://elsewhere.example/token'],
            static fn (string $name): string|false => $environment[$name] ?? false,
        );

        self::assertTrue($configuration->enabled);
        self::assertSame(Sso::CLIENT_ID, $configuration->clientId);
        self::assertSame(Sso::TOKEN_URL, $configuration->tokenUrl);
        self::assertTrue($configuration->isEnabled(Sso::trust()));
    }

    public function testSettingsAloneSwitchItOn(): void
    {
        $configuration = PortalSsoConfiguration::fromSettings([
            'enabled' => true,
            'client_id' => Sso::CLIENT_ID,
            'authorize_url' => Sso::AUTHORIZE_URL,
            'token_url' => Sso::TOKEN_URL,
            'role_map' => ['owner' => ['ROLE_ADMIN_FULL', 'not a role'], 'editor' => 'ROLE_ORDER_MANAGEMENT', 'empty' => [], 7 => ['ROLE_X'], 'bad' => 5],
            'link_scopes' => ['mcp:read'],
            'auto_link' => false,
            'session_max_lifetime' => 10,
        ], static fn (string $name): false => false);

        self::assertTrue($configuration->isEnabled(Sso::trust()));
        self::assertSame(['owner' => ['ROLE_ADMIN_FULL'], 'editor' => ['ROLE_ORDER_MANAGEMENT']], $configuration->roleMap);
        self::assertSame(['mcp:read'], $configuration->linkScopes);
        self::assertFalse($configuration->autoLink);
        self::assertSame(300, $configuration->sessionMaxLifetime, 'a session limit has a floor');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function incomplete(): iterable
    {
        yield 'switch off' => [['enabled' => false]];
        yield 'no client id' => [['clientId' => '']];
        yield 'client id with spaces' => [['clientId' => 'a b']];
        yield 'http authorize' => [['authorizeUrl' => 'http://portal.example.org/oidc/authorize']];
        yield 'token url with user info' => [['tokenUrl' => 'https://user:pw@portal.example.org/oidc/token']];
        yield 'token url with fragment' => [['tokenUrl' => 'https://portal.example.org/oidc/token#x']];
        yield 'no token url' => [['tokenUrl' => '']];
        yield 'a second issuer' => [['issuer' => 'https://other-portal.example.org']];
        yield 'no role mapped' => [['roleMap' => []]];
    }

    /**
     * @param array<string, mixed> $override
     */
    #[DataProvider('incomplete')]
    public function testIncompleteIsOff(array $override): void
    {
        self::assertFalse(Sso::configuration($override)->isEnabled(Sso::trust()));
    }

    public function testWithoutThePortalTrustItIsOff(): void
    {
        self::assertFalse(Sso::configuration()->isEnabled(new PortalExchangeConfiguration()));
        self::assertTrue(Sso::configuration(['issuer' => ''])->isEnabled(Sso::trust()), 'PORTAL_SSO_ISSUER may be left out');
    }
}
