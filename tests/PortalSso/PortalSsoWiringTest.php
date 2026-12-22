<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\DependencyInjection\PortalSsoPasskeyPass;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalAccountGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoController;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoTwigExtension;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Bridge\Twig\Extension\TranslationExtension;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Translation\Loader\YamlFileLoader;
use Symfony\Component\Translation\Translator;
use Twig\Environment;
use Twig\Loader\FilesystemLoader;
use Twig\TwigFunction;

#[CoversClass(PortalSsoController::class)]
#[CoversClass(PortalSsoTwigExtension::class)]
#[CoversClass(PortalSsoPasskeyPass::class)]
final class PortalSsoWiringTest extends TestCase
{
    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    private function controller(bool $enabled = true): PortalSsoController
    {
        $configuration = Sso::configuration(['enabled' => $enabled]);

        return new PortalSsoController($configuration, Sso::trust(), new PortalSsoFlow($configuration), new PortalSsoAudit(Sso::logger($this->records)), static fn (): int => 1000);
    }

    public function testStartSendsTheBrowserToThePortal(): void
    {
        $request = new Request();
        $request->setSession($session = new Session(new MockArraySessionStorage()));

        $response = $this->controller()->start($request);

        self::assertSame(303, $response->getStatusCode());
        self::assertStringStartsWith(Sso::AUTHORIZE_URL.'?response_type=code', (string) $response->headers->get('Location'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertCount(1, (array) $session->get(PortalSsoFlow::PENDING_KEY));
    }

    public function testStartIsNotFoundWhileOff(): void
    {
        $request = new Request();
        $request->setSession(new Session(new MockArraySessionStorage()));

        $this->expectException(NotFoundHttpException::class);
        $this->controller(false)->start($request);
    }

    public function testTheCallbackControllerMeansTheFirewallIsMissingTheAuthenticator(): void
    {
        try {
            $this->controller()->callback(new Request());
            self::fail('answered');
        } catch (NotFoundHttpException) {
        }
        self::assertSame(['refused:authenticator_not_configured'], Sso::events($this->records));
    }

    private function render(bool $enabled, string $locale): string
    {
        $translator = new Translator($locale);
        $translator->addLoader('yaml', new YamlFileLoader());
        foreach (['de', 'en'] as $language) {
            $translator->addResource('yaml', __DIR__.'/../../translations/messages.'.$language.'.yaml', $language);
        }
        $twig = new Environment(new FilesystemLoader(['admin' => __DIR__.'/../../templates/admin']), ['strict_variables' => true]);
        $twig->addExtension(new TranslationExtension($translator));
        $twig->addExtension(new PortalSsoTwigExtension(Sso::configuration(['enabled' => $enabled]), Sso::trust()));
        $twig->addFunction(new TwigFunction('path', static fn (string $route): string => '/admin/sso/start'));

        return $twig->render('sso/_login_button.html.twig', ['app' => ['request' => ['locale' => $locale]]]);
    }

    public function testTheLoginButtonShowsOnlyWhileOn(): void
    {
        self::assertStringContainsString('Mit findready.ai anmelden', $this->render(true, 'de'));
        self::assertStringContainsString('<form method="get" action="/admin/sso/start">', $this->render(true, 'de'));
        self::assertStringContainsString('Sign in with findready.ai', $this->render(true, 'en'));
        self::assertSame('', trim($this->render(false, 'de')));
    }

    public function testTheTwigFunctionsFollowTheConfiguration(): void
    {
        $extension = new PortalSsoTwigExtension(Sso::configuration(['providerName' => 'Portal X']), new PortalExchangeConfiguration());
        $functions = [];
        foreach ($extension->getFunctions() as $function) {
            $functions[$function->getName()] = $function->getCallable();
        }

        self::assertFalse($extension->isEnabled(), 'no portal trust, no button');
        self::assertIsCallable($functions['koh_portal_sso_provider_name']);
        self::assertSame('Portal X', $functions['koh_portal_sso_provider_name']());
    }

    public function testThePasskeyEnrolmentPathsOfTheApplicationReachTheGuard(): void
    {
        $container = new ContainerBuilder();
        $container->setDefinition(PortalAccountGuard::class, new Definition(PortalAccountGuard::class));
        $container->setParameter('koh_sylius_passkey.enrolment', ['options_path' => '/admin/me/passkey/options/', 'result_path' => '/admin/me/passkey', 'other' => 1]);

        (new PortalSsoPasskeyPass())->process($container);

        self::assertSame(['/admin/me/passkey/options', '/admin/me/passkey'], $container->getDefinition(PortalAccountGuard::class)->getArgument('$passkeyEnrolmentPaths'));
    }

    public function testWithoutThePasskeyBundleTheDefaultsStay(): void
    {
        $container = new ContainerBuilder();
        $container->setDefinition(PortalAccountGuard::class, new Definition(PortalAccountGuard::class));
        (new PortalSsoPasskeyPass())->process($container);
        $container->setParameter('koh_sylius_passkey.enrolment', 'nonsense');
        (new PortalSsoPasskeyPass())->process($container);
        $container->setParameter('koh_sylius_passkey.enrolment', ['options_path' => '']);
        (new PortalSsoPasskeyPass())->process($container);

        self::assertSame([], $container->getDefinition(PortalAccountGuard::class)->getArguments());
        self::assertSame('koh_portal_sso', PortalSsoAudit::CHANNEL);
    }
}
