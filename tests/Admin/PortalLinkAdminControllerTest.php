<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\Admin;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Admin\PortalLinkAdminController;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Sylius\Component\Core\Model\AdminUser;
use Symfony\Bridge\Twig\Extension\TranslationExtension;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Translation\Loader\YamlFileLoader;
use Symfony\Component\Translation\Translator;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Loader\ChainLoader;
use Twig\Loader\FilesystemLoader;
use Twig\TwigFunction;

/**
 * The link screen in the Sylius admin, rendered with real Twig over a real
 * database (THR-PMG-017): only the signed-in administrator links, only by a
 * POST with CSRF, never while impersonating; a deep link prefills and checks
 * but links nothing. Mirrors the TYPO3 target's PortalLinkModuleTest.
 */
final class PortalLinkAdminControllerTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    private const ADMIN = 7;

    private const OTHER_ADMIN = 8;

    private EntityManagerInterface $entityManager;

    /** @var array<int, AdminUser> */
    private array $admins = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        foreach ([self::ADMIN, self::OTHER_ADMIN] as $id) {
            $admin = new AdminUser();
            $admin->setEnabled(true);
            $admin->setEmail('admin'.$id.'@example.test');
            (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $id);
            $this->admins[$id] = $admin;
        }
    }

    public function testTheSignedInAdministratorChecksAndLinksTheirPortalIdentity(): void
    {
        $code = PortalKeys::linkRequest();

        $checked = $this->controller()->check($this->post(['link_request' => $code]));
        self::assertSame(200, $checked->getStatusCode());
        self::assertStringContainsString('Erika Mustermann', (string) $checked->getContent());
        self::assertStringContainsString('name="link_request" value="'.$code.'"', (string) $checked->getContent());
        self::assertSame([], $this->linkRows(), 'checking links nothing');

        $linked = $this->controller()->link($this->post(['link_request' => $code, 'allow_write' => '1']));
        self::assertSame(303, $linked->getStatusCode());
        $rows = $this->linkRows();
        self::assertCount(1, $rows);
        self::assertSame(self::ADMIN, $rows[0]->getAdminUserId());
        self::assertSame(['mcp:read', 'mcp:write'], $rows[0]->getCeilingScopes());
        self::assertSame('Erika Mustermann', $rows[0]->getLabel());
    }

    public function testWriteIsOnlyGrantedWhenTicked(): void
    {
        $this->controller()->link($this->post(['link_request' => PortalKeys::linkRequest()]));

        self::assertSame(['mcp:read'], $this->linkRows()[0]->getCeilingScopes());
    }

    /** Owner decision: order managers link too; they see their own links only. */
    public function testAnOrderManagerLinksAndSeesOnlyTheirOwnLinks(): void
    {
        $this->service()->link(PortalKeys::linkRequest(['sub' => 'person-99']), self::OTHER_ADMIN, $this->admins[self::OTHER_ADMIN], ['mcp:read'], time());
        $orderManager = ['ROLE_ADMINISTRATION_ACCESS' => true];

        $this->controller(roles: $orderManager)->link($this->post(['link_request' => PortalKeys::linkRequest()]));
        $html = (string) $this->controller(roles: $orderManager)->index(new Request())->getContent();

        self::assertCount(2, $this->linkRows());
        self::assertStringContainsString('person-42', $html);
        self::assertStringNotContainsString('person-99', $html, 'someone else\'s link');
    }

    public function testAFullAdministratorSeesEveryLink(): void
    {
        $this->service()->link(PortalKeys::linkRequest(['sub' => 'person-99']), self::OTHER_ADMIN, $this->admins[self::OTHER_ADMIN], ['mcp:read'], time());

        $html = (string) $this->controller()->index(new Request())->getContent();

        self::assertStringContainsString('person-99', $html);
        self::assertStringContainsString('admin8@example.test', $html);
    }

    public function testWithoutASessionNothingIsLinked(): void
    {
        try {
            $this->controller(roles: [])->link($this->post(['link_request' => PortalKeys::linkRequest()]));
            self::fail('Linked without an administrator');
        } catch (AccessDeniedException) {
        }
        try {
            $this->controller(currentAdmin: null)->link($this->post(['link_request' => PortalKeys::linkRequest()]));
            self::fail('Linked without an administrator');
        } catch (AccessDeniedException) {
        }
        self::assertSame([], $this->linkRows());
    }

    /** Nobody links for someone else: not an administrator acting as them through switch_user. */
    public function testAnAdministratorActingAsAnotherCannotLinkForThem(): void
    {
        $impersonating = ['ROLE_ADMINISTRATION_ACCESS' => true, 'ROLE_ADMIN_FULL' => true, 'IS_IMPERSONATOR' => true];

        $response = $this->controller(roles: $impersonating)->link($this->post(['link_request' => PortalKeys::linkRequest(), 'allow_write' => '1']));
        self::assertSame(403, $response->getStatusCode());
        self::assertStringContainsString('Only the account holder can link', (string) $response->getContent());

        $deepLink = (string) $this->controller(roles: $impersonating)->index(new Request([PortalLinkAdminController::PREFILL_PARAMETER => PortalKeys::linkRequest()]))->getContent();
        self::assertStringNotContainsString('Erika Mustermann', $deepLink, 'not even checked');
        self::assertStringNotContainsString('id="portal-link-request"', $deepLink);
        self::assertSame([], $this->linkRows());
    }

    public function testAForgedOrForeignLinkCodeLinksNothing(): void
    {
        $forged = PortalKeys::sign(['iss' => PortalKeys::ISSUER, 'aud' => PortalKeys::AUDIENCE, 'sub' => 'person-42', 'org' => PortalKeys::ORGANISATION, 'jti' => str_repeat('f', 32), 'iat' => time(), 'exp' => time() + 600], PortalKeys::key('forger'), ['typ' => PortalJwtVerifier::TYPE_LINK_REQUEST, 'kid' => 'portal-2026-11']);

        foreach ([$forged, PortalKeys::linkRequest(['org' => 'org-0815']), PortalKeys::linkRequest(['aud' => 'https://other.example.com']), PortalKeys::subjectToken()] as $code) {
            $response = $this->controller()->link($this->post(['link_request' => $code]));
            self::assertSame(400, $response->getStatusCode());
            self::assertStringContainsString('This link code is not valid for this shop.', (string) $response->getContent());
        }
        self::assertSame([], $this->linkRows());
    }

    public function testAUsedOrExpiredCodeSaysSo(): void
    {
        $code = PortalKeys::linkRequest();
        $this->controller()->link($this->post(['link_request' => $code]));

        self::assertStringContainsString('has been used already', (string) $this->controller()->link($this->post(['link_request' => $code]))->getContent());
        self::assertStringContainsString('has expired', (string) $this->controller()->check($this->post(['link_request' => PortalKeys::linkRequest(['iat' => time() - 900, 'exp' => time() - 300])]))->getContent());
    }

    public function testOnlyPostLinks(): void
    {
        $get = new Request(request: ['link_request' => PortalKeys::linkRequest(), '_token' => 'valid']);
        foreach (['link', 'check'] as $action) {
            try {
                $this->controller()->{$action}($get);
                self::fail($action.' answered a GET');
            } catch (MethodNotAllowedHttpException) {
            }
        }

        $this->expectException(AccessDeniedException::class);
        try {
            $this->controller(csrfValid: false)->link($this->post(['link_request' => PortalKeys::linkRequest()]));
        } finally {
            self::assertSame([], $this->linkRows());
        }
    }

    public function testAnAdministratorCannotRemoveSomeoneElsesLinkButAFullAdministratorCan(): void
    {
        $link = $this->service()->link(PortalKeys::linkRequest(), self::OTHER_ADMIN, $this->admins[self::OTHER_ADMIN], ['mcp:read'], time());
        $id = (int) $link->getId();

        try {
            $this->controller(roles: ['ROLE_ADMINISTRATION_ACCESS' => true])->revoke($id, $this->post(['_token' => 'valid']));
            self::fail('Removed someone else\'s link');
        } catch (NotFoundHttpException) {
        }
        self::assertNull($link->getRevokedAt());

        $response = $this->controller()->revoke($id, $this->post(['_token' => 'valid']));
        self::assertSame(303, $response->getStatusCode());
        self::assertNotNull($link->getRevokedAt());
    }

    public function testAnAdministratorRemovesTheirOwnLink(): void
    {
        $link = $this->service()->link(PortalKeys::linkRequest(), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read'], time());

        $this->controller(roles: ['ROLE_ADMINISTRATION_ACCESS' => true])->revoke((int) $link->getId(), $this->post(['_token' => 'valid']));

        self::assertSame('revoked', $link->getRevokeReason());
    }

    /** The portal deep-links with the code in the query; the screen checks it, and links nothing by opening it. */
    public function testAPortalDeepLinkPrefillsAndChecksTheLinkCode(): void
    {
        $code = PortalKeys::linkRequest();

        $response = $this->controller()->index(new Request([PortalLinkAdminController::PREFILL_PARAMETER => $code]));
        $html = (string) $response->getContent();

        self::assertStringContainsString('Erika Mustermann', $html);
        self::assertStringContainsString('name="link_request" value="'.$code.'"', $html);
        self::assertSame('no-referrer', $response->headers->get('Referrer-Policy'));
        self::assertSame([], $this->linkRows(), 'opening the deep link links nothing');
    }

    public function testALinkCodeOfTheMaximumLengthIsPrefilled(): void
    {
        $code = str_repeat('a', 4096);

        $html = (string) $this->controller()->index(new Request([PortalLinkAdminController::PREFILL_PARAMETER => ' '.$code.' ']))->getContent();

        self::assertSame($code, $this->prefilledCode($html), 'surrounding whitespace is trimmed');
    }

    /** @return iterable<string, array{mixed}> */
    public static function refusedPrefills(): iterable
    {
        yield 'markup' => ['<script>alert(1)</script>'];
        yield 'attribute break-out' => ['a" autofocus onfocus="alert(1)'];
        yield 'whitespace inside' => ['eyJh bGci.x.y'];
        yield 'base64 padding and plus' => ['eyJh+bGci=.x.y'];
        yield 'non-ASCII' => ['eyJhbGci.x.ÿ'];
        yield 'too long' => [str_repeat('a', 4097)];
        yield 'empty' => [''];
        yield 'array' => [['eyJhbGci.x.y']];
    }

    #[DataProvider('refusedPrefills')]
    public function testAnythingThatIsNotACompactJwsIsNotPrefilled(mixed $value): void
    {
        $html = (string) $this->controller()->index(new Request([PortalLinkAdminController::PREFILL_PARAMETER => $value]))->getContent();

        self::assertSame('', $this->prefilledCode($html));
        self::assertStringNotContainsString('alert(1)', $html);
    }

    public function testNothingIsPrefilledWhenTheExchangeIsNotEnabled(): void
    {
        $code = PortalKeys::linkRequest();

        $html = (string) $this->controller(configuration: new PortalExchangeConfiguration())->index(new Request([PortalLinkAdminController::PREFILL_PARAMETER => $code]))->getContent();

        self::assertStringNotContainsString($code, $html);
        self::assertStringNotContainsString('id="portal-link-request"', $html);
        self::assertStringContainsString('not enabled in this shop', $html);
    }

    public function testTheGermanCatalogueIsComplete(): void
    {
        $this->service()->link(PortalKeys::linkRequest(), self::ADMIN, $this->admins[self::ADMIN], ['mcp:read', 'mcp:write'], time());

        foreach ([new Request(), new Request([PortalLinkAdminController::PREFILL_PARAMETER => PortalKeys::linkRequest(['sub' => 'person-43'])])] as $request) {
            $html = (string) $this->controller(locale: 'de')->index($request)->getContent();

            self::assertStringContainsString('Portal-Verknüpfungen', $html);
            self::assertStringNotContainsString('admin.portal_links.', $html, 'no untranslated key');
        }
    }

    // ------------------------------------------------------------- plumbing

    private function prefilledCode(string $html): string
    {
        self::assertSame(1, preg_match('#<textarea id="portal-link-request"[^>]*>(.*?)</textarea>#s', $html, $match), 'the link form is shown');

        return $match[1];
    }

    /** @return list<McpPortalLink> */
    private function linkRows(): array
    {
        /** @var list<McpPortalLink> $rows */
        $rows = $this->entityManager->getRepository(McpPortalLink::class)->findBy([], ['id' => 'ASC']);

        return $rows;
    }

    /** @param array<string, string> $body */
    private function post(array $body): Request
    {
        $request = new Request(request: $body + ['_token' => 'valid']);
        $request->setMethod('POST');

        return $request;
    }

    private function service(?PortalExchangeConfiguration $configuration = null): PortalLinkService
    {
        $configuration ??= PortalKeys::configuration();
        $verifier = new PortalJwtVerifier($configuration, new PortalKeySet($configuration));

        return new PortalLinkService($configuration, $verifier, new PortalReplayGuard($this->entityManager->getConnection()), $this->entityManager, new AccessTokenManager($this->entityManager));
    }

    /**
     * @param array<string, bool> $roles granted attributes; ROLE_ADMIN_FULL implies access
     */
    private function controller(
        array $roles = ['ROLE_ADMINISTRATION_ACCESS' => true, 'ROLE_ADMIN_FULL' => true],
        ?int $currentAdmin = self::ADMIN,
        bool $csrfValid = true,
        ?PortalExchangeConfiguration $configuration = null,
        string $locale = 'en',
    ): PortalLinkAdminController {
        $admins = $this->createStub(ObjectRepository::class);
        $admins->method('find')->willReturnCallback(fn (mixed $id): ?AdminUser => $this->admins[(int) $id] ?? null);

        $controller = new PortalLinkAdminController($this->service($configuration), $admins);
        $controller->setContainer($this->container($roles, $currentAdmin, $csrfValid, $locale));

        return $controller;
    }

    /** @param array<string, bool> $roles */
    private function container(array $roles, ?int $currentAdmin, bool $csrfValid, string $locale): ContainerInterface
    {
        $securityToken = $this->createStub(TokenInterface::class);
        $securityToken->method('getUser')->willReturn(null === $currentAdmin ? null : $this->admins[$currentAdmin]);
        $storage = $this->createStub(TokenStorageInterface::class);
        $storage->method('getToken')->willReturn($securityToken);

        $checker = $this->createStub(AuthorizationCheckerInterface::class);
        $checker->method('isGranted')->willReturnCallback(static fn (mixed $attribute): bool => \is_string($attribute) && ($roles[$attribute] ?? false));
        $csrf = $this->createStub(CsrfTokenManagerInterface::class);
        $csrf->method('isTokenValid')->willReturn($csrfValid);
        $router = $this->createStub(UrlGeneratorInterface::class);
        $router->method('generate')->willReturn('/admin/mcp/portal-links');
        $requests = new RequestStack();
        $request = new Request();
        $request->setSession(new Session(new MockArraySessionStorage()));
        $requests->push($request);

        $services = [
            'security.authorization_checker' => $checker,
            'security.csrf.token_manager' => $csrf,
            'twig' => $this->twig($locale),
            'router' => $router,
            'request_stack' => $requests,
            'security.token_storage' => $storage,
        ];

        return new class($services) implements ContainerInterface {
            /** @param array<string, object> $services */
            public function __construct(private readonly array $services)
            {
            }

            public function get(string $id): object
            {
                return $this->services[$id] ?? throw new \RuntimeException('Service not stubbed: '.$id);
            }

            public function has(string $id): bool
            {
                return isset($this->services[$id]);
            }
        };
    }

    private function twig(string $locale): Environment
    {
        $translator = new Translator($locale);
        $translator->addLoader('yaml', new YamlFileLoader());
        foreach (['en', 'de'] as $catalogue) {
            $translator->addResource('yaml', self::ROOT."/translations/koh_mcp_oauth.{$catalogue}.yaml", $catalogue, 'koh_mcp_oauth');
        }

        $files = new FilesystemLoader();
        $files->addPath(self::ROOT.'/templates', 'KohSyliusMcpOAuth');
        $loader = new ChainLoader([
            new ArrayLoader(['@SyliusAdmin/shared/layout/base.html.twig' => '<title>{% block title %}Sylius{% endblock %}</title>{% block body %}{% endblock %}']),
            $files,
        ]);

        $twig = new Environment($loader, ['strict_variables' => true]);
        $twig->addExtension(new TranslationExtension($translator));
        $twig->addFunction(new TwigFunction('path', static fn (string $route, array $params = []): string => '/admin/'.$route.(isset($params['id']) ? '/'.$params['id'] : '')));
        $twig->addFunction(new TwigFunction('csrf_token', static fn (string $id): string => 'csrf-for-'.$id));
        $twig->addGlobal('app', new class {
            /** @return list<string> */
            public function flashes(string $type): array
            {
                return [];
            }
        });

        return $twig;
    }
}
