<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\Routing;

use Koh\SyliusMcpOAuth\Routing\RootProtectedResourceCondition;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Routing\Loader\PhpFileLoader;
use Symfony\Component\Routing\Matcher\ExpressionLanguageProvider;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;

/**
 * The routes in the order the commerce application loads them: this bundle
 * first, koh/sylius-poppy after it. Symfony stops at the first route that
 * matches, so whether Poppy is reachable at the bare URI is decided here, by
 * the condition on this bundle's route — not by any controller.
 */
#[CoversClass(RootProtectedResourceCondition::class)]
final class RootProtectedResourceRoutingTest extends TestCase
{
    public function testWithPoppyInstalledTheBareUriReachesThePoppyRoute(): void
    {
        self::assertSame('koh_poppy_resource_metadata', $this->match('/.well-known/oauth-protected-resource', servesRoot: false));
    }

    public function testWithoutPoppyThisBundleStillAnswersTheBareUri(): void
    {
        self::assertSame('mcp_oauth_metadata_protected_resource', $this->match('/.well-known/oauth-protected-resource', servesRoot: true));
    }

    /** RFC 9728 §3.1: the MCP endpoint's own document stays, whoever has the bare URI. */
    #[DataProvider('modes')]
    public function testThePathInsertedDocumentIsAlwaysThisBundles(bool $servesRoot): void
    {
        self::assertSame('mcp_oauth_metadata_protected_resource_path', $this->match('/.well-known/oauth-protected-resource/_mcp', $servesRoot));
    }

    /** @return iterable<string, array{bool}> */
    public static function modes(): iterable
    {
        yield 'serving the bare URI' => [true];
        yield 'yielding the bare URI' => [false];
    }

    public function testAutoYieldsExactlyWhenThePoppyBundleIsRegistered(): void
    {
        self::assertFalse(RootProtectedResourceCondition::decide('auto', ['KohSyliusPoppyBundle' => 'Koh\\SyliusPoppy\\KohSyliusPoppyBundle']));
        self::assertTrue(RootProtectedResourceCondition::decide('auto', ['FrameworkBundle' => 'Symfony\\Bundle\\FrameworkBundle\\FrameworkBundle']));
        self::assertTrue(RootProtectedResourceCondition::decide('auto', []));
    }

    public function testAnExplicitModeOverridesTheDetection(): void
    {
        $withPoppy = ['KohSyliusPoppyBundle' => 'Koh\\SyliusPoppy\\KohSyliusPoppyBundle'];

        self::assertTrue(RootProtectedResourceCondition::decide('serve', $withPoppy));
        self::assertFalse(RootProtectedResourceCondition::decide('yield', []));
    }

    private function match(string $path, bool $servesRoot): string
    {
        $routes = (new PhpFileLoader(new FileLocator(\dirname(__DIR__, 2).'/config')))->load('routes.php');
        // What koh/sylius-poppy registers, loaded after this bundle.
        $routes->add('koh_poppy_resource_metadata', (new Route('/.well-known/oauth-protected-resource'))->setMethods(['GET', 'HEAD']));

        // FrameworkBundle's wiring of service() in route conditions: a
        // function that looks the alias up among routing.condition_service.
        $conditions = new ServiceLocator([
            RootProtectedResourceCondition::ALIAS => static fn (): RootProtectedResourceCondition => new RootProtectedResourceCondition($servesRoot),
        ]);
        $functions = new ExpressionLanguageProvider(new ServiceLocator([
            'service' => static fn (): \Closure => $conditions->get(...),
        ]));
        $context = new RequestContext(method: 'GET');
        $context->setParameter('_functions', $functions);

        $matcher = new UrlMatcher($routes, $context);
        $matcher->addExpressionLanguageProvider($functions);

        $route = $matcher->match($path)['_route'] ?? null;
        self::assertIsString($route);

        return $route;
    }
}
