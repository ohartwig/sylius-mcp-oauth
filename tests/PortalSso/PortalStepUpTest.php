<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalSso\ClientAssertionSigner;
use Koh\SyliusMcpOAuth\PortalSso\IdTokenValidator;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoController;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoFlow;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoSessionGuard;
use Koh\SyliusMcpOAuth\PortalSso\PortalStepUp;
use Koh\SyliusMcpOAuth\PortalSso\PortalTokenClient;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

#[CoversClass(PortalStepUp::class)]
#[CoversClass(PortalSsoController::class)]
#[CoversClass(PortalSsoFlow::class)]
final class PortalStepUpTest extends TestCase
{
    private const PAGE = '/admin/pos-import/3f0c';

    private EntityManagerInterface $entityManager;

    private Session $session;

    private int $now;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    private string $idToken = '';

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->session = new Session(new MockArraySessionStorage());
        $this->now = time();
        $this->signedIn();
    }

    private function signedIn(string $subject = Sso::SUBJECT): PortalSsoIdentity
    {
        $identity = new PortalSsoIdentity(PortalKeys::ISSUER, $subject, 7, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', new \DateTimeImmutable('@'.$this->now));
        $this->entityManager->persist($identity);
        $this->entityManager->flush();
        $this->session->set(PortalSsoSessionGuard::MARKER_KEY, [
            'identity_id' => $identity->getId(), 'admin_id' => 7, 'epoch' => $identity->getEpoch(),
            'started_at' => $this->now, 'last_seen' => $this->now,
        ]);

        return $identity;
    }

    /** @param array<string, mixed> $configuration */
    private function stepUp(array $configuration = []): PortalStepUp
    {
        [$keyFile, $certFile] = ClientKeyFiles::files();
        $configuration = Sso::configuration($configuration + ['clientKeyFile' => $keyFile, 'clientCertFile' => $certFile]);
        $trust = Sso::trust();
        $http = new MockHttpClient(fn (): MockResponse => new MockResponse((string) json_encode(['id_token' => $this->idToken])));

        return new PortalStepUp(
            $configuration,
            $trust,
            new PortalSsoFlow($configuration),
            new PortalTokenClient($configuration, new ClientAssertionSigner($configuration), $http),
            new IdTokenValidator($configuration, $trust, new PortalJwtVerifier($trust, new PortalKeySet($trust))),
            new PortalSsoIdentities($this->entityManager),
            new PortalSsoAudit(Sso::logger($this->records)),
            fn (): int => $this->now,
        );
    }

    private static function binding(string $of = 'file A'): string
    {
        return hash('sha256', $of);
    }

    /**
     * Start a step-up and let the portal answer it.
     *
     * @param array<string, mixed> $claims
     * @param array<string, string> $query
     */
    private function answer(array $claims = [], array $query = [], string $binding = ''): Request
    {
        $url = $this->stepUp()->begin($this->session, '' !== $binding ? $binding : self::binding(), self::PAGE);
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $sent);
        self::assertSame('login', $sent['prompt'] ?? null);
        $this->idToken = Sso::idToken($claims + ['auth_time' => $this->now], $this->now, (string) $sent['nonce']);
        $request = new Request($query + ['code' => 'c', 'state' => (string) $sent['state'], 'iss' => PortalKeys::ISSUER]);
        $request->setSession($this->session);

        return $request;
    }

    public function testAConfirmationCountsOnceForWhatWasConfirmed(): void
    {
        $request = $this->answer();
        self::assertTrue($this->stepUp()->handles($request));
        self::assertSame(['path' => self::PAGE, 'confirmed' => true], $this->stepUp()->finish($request));
        self::assertTrue($this->stepUp()->isConfirmed($this->session, self::binding()));
        self::assertTrue($this->stepUp()->consume($this->session, self::binding()));
        self::assertFalse($this->stepUp()->consume($this->session, self::binding()));
        self::assertSame(['step_up'], Sso::events($this->records));
    }

    public function testAnotherFileOrAChangedOneIsNotConfirmed(): void
    {
        $this->stepUp()->finish($this->answer());
        self::assertFalse($this->stepUp()->consume($this->session, self::binding('file B')));
        self::assertFalse($this->stepUp()->consume($this->session, self::binding()), 'a wrong try spends it');
    }

    public function testStartingAnotherOneDropsTheWaitingConfirmation(): void
    {
        $this->stepUp()->finish($this->answer());
        $this->stepUp()->begin($this->session, self::binding('file B'), self::PAGE);
        self::assertFalse($this->stepUp()->isConfirmed($this->session, self::binding()));
    }

    public function testItExpiresFiveMinutesAfterTheConfirmation(): void
    {
        $this->stepUp()->finish($this->answer());
        $this->now += PortalStepUp::WINDOW;
        self::assertTrue($this->stepUp()->isConfirmed($this->session, self::binding()));
        ++$this->now;
        self::assertFalse($this->stepUp()->consume($this->session, self::binding()));
    }

    public function testTheStateIsSpent(): void
    {
        $request = $this->answer();
        $this->stepUp()->finish($request);
        self::assertFalse($this->stepUp()->handles($request));
        $this->expectException(PortalSsoRefused::class);
        $this->stepUp()->finish($request);
    }

    /**
     * @param array<string, mixed>  $claims
     * @param array<string, string> $query
     */
    #[DataProvider('refusals')]
    public function testRefusals(string $reason, array $claims = [], array $query = [], ?int $authTimeOffset = null): void
    {
        if (null !== $authTimeOffset) {
            $claims['auth_time'] = $this->now + $authTimeOffset;
        }
        $request = $this->answer($claims, $query);
        self::assertSame(['path' => self::PAGE, 'confirmed' => false], $this->stepUp()->finish($request));
        self::assertFalse($this->stepUp()->isConfirmed($this->session, self::binding()));
        self::assertSame(['refused:step_up_'.$reason], Sso::events($this->records));
    }

    /** @return iterable<string, array{0: string, 1?: array<string, mixed>, 2?: array<string, string>, 3?: int}> */
    public static function refusals(): iterable
    {
        yield 'somebody else at the portal' => ['other_person', ['sub' => 'person-43']];
        yield 'an older confirmation' => ['not_fresh', [], [], -6];
        yield 'no auth_time' => ['not_fresh', ['auth_time' => null]];
        yield 'auth_time as a string' => ['not_fresh', ['auth_time' => '1798000000']];
        yield 'from the future' => ['not_fresh', [], [], 6];
        yield 'another issuer' => ['wrong_issuer_parameter', [], ['iss' => 'https://evil.example']];
        yield 'the portal says no' => ['portal_error', [], ['error' => 'access_denied']];
        yield 'no code' => ['missing_code', [], ['code' => '']];
        yield 'platform team without a passkey' => ['operator_not_passkey', ['org_role' => null, 'operator' => true, 'amr' => ['email']]];
    }

    public function testAMemberMayConfirmByMail(): void
    {
        self::assertTrue($this->stepUp()->finish($this->answer(['amr' => ['email']]))['confirmed']);
    }

    public function testASmallClockDifferenceIsFine(): void
    {
        self::assertTrue($this->stepUp()->finish($this->answer(['auth_time' => $this->now - 5]))['confirmed']);
    }

    public function testASignInIsNeverAConfirmation(): void
    {
        $flow = new PortalSsoFlow(Sso::configuration());
        parse_str((string) parse_url($flow->begin($this->session, $this->now), \PHP_URL_QUERY), $sent);
        self::assertArrayNotHasKey('prompt', $sent);
        $request = new Request(['code' => 'c', 'state' => (string) $sent['state'], 'iss' => PortalKeys::ISSUER]);
        $request->setSession($this->session);
        self::assertFalse($this->stepUp()->handles($request));
    }

    public function testItNeedsAPortalSessionThatIsStillGood(): void
    {
        self::assertTrue($this->stepUp()->isAvailable($this->session));
        self::assertFalse($this->stepUp(['enabled' => false])->isAvailable($this->session));

        $request = $this->answer();
        $identity = $this->entityManager->getRepository(PortalSsoIdentity::class)->findOneBy(['subject' => Sso::SUBJECT]);
        self::assertInstanceOf(PortalSsoIdentity::class, $identity);
        $identity->loggedOut(new \DateTimeImmutable('@'.$this->now));
        $this->entityManager->flush();
        self::assertFalse($this->stepUp()->finish($request)['confirmed']);
        self::assertSame(['refused:step_up_other_person'], Sso::events($this->records));

        $this->expectException(PortalSsoRefused::class);
        $this->stepUp()->begin($this->session, self::binding(), self::PAGE);
    }

    public function testAPasswordSessionCannotConfirm(): void
    {
        $this->session->remove(PortalSsoSessionGuard::MARKER_KEY);
        self::assertFalse($this->stepUp()->isAvailable($this->session));
        $this->expectException(PortalSsoRefused::class);
        $this->stepUp()->begin($this->session, self::binding(), self::PAGE);
    }

    #[DataProvider('foreignPaths')]
    public function testItReturnsToALocalPathOnly(string $path): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->stepUp()->begin($this->session, self::binding(), $path);
    }

    /** @return iterable<string, array{string}> */
    public static function foreignPaths(): iterable
    {
        yield 'absolute' => ['https://evil.example/'];
        yield 'protocol relative' => ['//evil.example/'];
        yield 'backslash' => ['/\\evil.example/'];
        yield 'line break' => ["/admin\r\nX: y"];
        yield 'empty' => [''];
    }

    public function testTheBindingIsAHash(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->stepUp()->begin($this->session, 'file A', self::PAGE);
    }

    public function testTheCallbackGoesBackToThePageAndKeepsTheSession(): void
    {
        $before = $this->session->get(PortalSsoSessionGuard::MARKER_KEY);
        $request = $this->answer();
        $response = $this->controller()->callback($request);
        self::assertSame(303, $response->getStatusCode());
        self::assertSame(self::PAGE, $response->headers->get('Location'));
        self::assertSame($before, $this->session->get(PortalSsoSessionGuard::MARKER_KEY));
        self::assertSame([], $this->session->getFlashBag()->peekAll());

        $this->controller()->callback($this->answer(['sub' => 'person-43']));
        self::assertSame(['error' => ['koh_mcp_oauth.portal_sso.step_up_refused']], $this->session->getFlashBag()->peekAll());
    }

    public function testAnyOtherCallbackStillEndsInANotFound(): void
    {
        $request = new Request(['state' => 'unknown']);
        $request->setSession($this->session);
        $this->expectException(NotFoundHttpException::class);
        $this->controller()->callback($request);
    }

    private function controller(): PortalSsoController
    {
        $configuration = Sso::configuration();

        return new PortalSsoController($configuration, Sso::trust(), new PortalSsoFlow($configuration), new PortalSsoAudit(Sso::logger($this->records)), fn (): int => $this->now, $this->stepUp());
    }
}
