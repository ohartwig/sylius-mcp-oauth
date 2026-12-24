<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\OAuth;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\Query;
use Koh\SyliusMcpOAuth\Entity\McpRefreshToken;
use Koh\SyliusMcpOAuth\OAuth\OAuthException;
use Koh\SyliusMcpOAuth\OAuth\RefreshTokenManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

/**
 * A refresh token works once. The second use is the signal that someone else
 * holds it, and ends the whole authorization.
 */
final class RefreshTokenManagerTest extends TestCase
{
    private const RAW = 'tbmcpr_0123456789abcdef';

    /** @var list<string> */
    private array $queries = [];

    public function testAFreshTokenIsSpentAndReturned(): void
    {
        $token = $this->token();

        $spent = $this->manager($token, updated: 1)->rotate(self::RAW, 'mcpc_a');

        self::assertSame($token, $spent);
        self::assertNotNull($spent->getUsedAt());
        self::assertCount(1, $this->queries, 'only the spend, no revocation');
    }

    /**
     * The conditional UPDATE found the token already spent: one of the two
     * holders is not the client. Family revoked — refresh tokens and access
     * tokens — and the replay is logged.
     */
    public function testASpentTokenRevokesTheFamily(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
            }
        };

        try {
            $this->manager($this->token(), updated: 0, logger: $logger)->rotate(self::RAW, 'mcpc_a');
            self::fail('A reused refresh token must not be accepted.');
        } catch (OAuthException $e) {
            self::assertSame('invalid_grant', $e->error);
        }

        self::assertCount(3, $this->queries);
        self::assertStringContainsString('r.family = :family', $this->queries[1]);
        self::assertStringContainsString('a.refreshFamily = :family', $this->queries[2]);
        self::assertStringContainsString('reused', $logger->messages[0] ?? '');
    }

    public function testATokenOfAnotherClientIsRefused(): void
    {
        $this->expectException(OAuthException::class);

        $this->manager($this->token(), updated: 1)->rotate(self::RAW, 'mcpc_other');
    }

    public function testExpiredRevokedAndUnknownTokensAreRefused(): void
    {
        $expired = new McpRefreshToken(hash('sha256', self::RAW), 'fam', 7, 'mcpc_a', ['mcp'], null, new \DateTimeImmutable('-1 second'));
        $revoked = $this->token();
        $revoked->revoke();

        foreach ([$expired, $revoked, null] as $token) {
            try {
                $this->manager($token, updated: 1)->rotate(self::RAW, 'mcpc_a');
                self::fail('Refused token accepted.');
            } catch (OAuthException $e) {
                self::assertSame('invalid_grant', $e->error);
            }
        }
    }

    /** Rotation renews the token, not the consent behind it. */
    public function testAFamilyOlderThanItsLifetimeIsRefusedUnspent(): void
    {
        try {
            $this->manager($this->token(new \DateTimeImmutable('-91 days')), updated: 1, familyTtl: 90 * 86400)->rotate(self::RAW, 'mcpc_a');
            self::fail('An ended authorization must not be renewed.');
        } catch (OAuthException $e) {
            self::assertSame('invalid_grant', $e->error);
        }
        self::assertSame([], $this->queries);
    }

    /**
     * An authorization from before the column exists has no start. It counts
     * from its current refresh token, so an upgrade ends none at once: that
     * token is at most refresh_token_ttl old.
     */
    public function testAnAuthorizationWithoutAStartCountsFromItsCurrentToken(): void
    {
        $token = $this->token();
        $created = new \DateTimeImmutable('-13 days');
        (new \ReflectionProperty(McpRefreshToken::class, 'createdAt'))->setValue($token, $created);
        (new \ReflectionProperty(McpRefreshToken::class, 'familyStartedAt'))->setValue($token, null);

        $manager = $this->manager($token, updated: 1, familyTtl: 90 * 86400);
        self::assertSame($created, $manager->rotate(self::RAW, 'mcpc_a')->getFamilyStartedAt());
    }

    public function testAYoungerFamilyStillRotates(): void
    {
        $started = new \DateTimeImmutable('-89 days');

        $spent = $this->manager($this->token($started), updated: 1, familyTtl: 90 * 86400)->rotate(self::RAW, 'mcpc_a');

        self::assertSame($started, $spent->getFamilyStartedAt());
    }

    public function testWithoutAFamilyLifetimeAnAuthorizationHasNoEnd(): void
    {
        $spent = $this->manager($this->token(new \DateTimeImmutable('-900 days')), updated: 1)->rotate(self::RAW, 'mcpc_a');

        self::assertNotNull($spent->getUsedAt());
    }

    public function testASuccessorKeepsTheStartAndNeverOutlivesTheFamily(): void
    {
        $started = new \DateTimeImmutable('-89 days');
        $manager = $this->manager(null, updated: 1, familyTtl: 90 * 86400);

        $successor = $manager->issue('family-1', 7, 'mcpc_a', ['mcp'], null, 14 * 86400, $started)['entity'];
        self::assertSame($started, $successor->getFamilyStartedAt());
        self::assertSame($started->getTimestamp() + 90 * 86400, $successor->getExpiresAt()->getTimestamp());

        $first = $manager->issue('family-2', 7, 'mcpc_a', ['mcp'], null, 14 * 86400)['entity'];
        self::assertGreaterThanOrEqual(time() - 5, $first->getFamilyStartedAt()->getTimestamp());
        self::assertGreaterThan(time() + 13 * 86400, $first->getExpiresAt()->getTimestamp());
    }

    private function token(?\DateTimeImmutable $familyStartedAt = null): McpRefreshToken
    {
        return new McpRefreshToken(hash('sha256', self::RAW), 'family-1', 7, 'mcpc_a', ['mcp:write'], 'https://shop.example/_mcp', new \DateTimeImmutable('+1 day'), $familyStartedAt);
    }

    private function manager(?McpRefreshToken $token, int $updated, ?AbstractLogger $logger = null, int $familyTtl = 0): RefreshTokenManager
    {
        $this->queries = [];
        $repository = $this->createStub(EntityRepository::class);
        $repository->method('findOneBy')->willReturn($token);

        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('getRepository')->willReturn($repository);
        $entityManager->method('createQuery')->willReturnCallback(function (string $dql) use ($updated): Query {
            $this->queries[] = $dql;
            $query = $this->createStub(Query::class);
            $query->method('setParameter')->willReturnSelf();
            $query->method('execute')->willReturn(str_contains($dql, 'usedAt = :now') ? $updated : 1);

            return $query;
        });

        return new RefreshTokenManager($entityManager, $logger, $familyTtl);
    }
}
