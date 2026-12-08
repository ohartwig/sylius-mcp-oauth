<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\OAuth;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityRepository;
use Koh\SyliusMcpOAuth\Entity\McpOAuthClient;
use Koh\SyliusMcpOAuth\OAuth\ClientMetadata\ClientMetadataDocuments;
use Koh\SyliusMcpOAuth\OAuth\OAuthServer;
use Koh\SyliusMcpOAuth\OAuth\RedirectUriPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * How OAuthServer tells a URL client_id from a registered one.
 */
#[CoversClass(OAuthServer::class)]
final class ClientMetadataClientTest extends TestCase
{
    private const URL = 'https://client.example/oauth/metadata.json';

    public function testAUrlClientIdIsResolvedFromItsDocumentNotFromTheTable(): void
    {
        $repository = $this->createMock(EntityRepository::class);
        $repository->expects(self::never())->method('findOneBy');

        $client = $this->server($repository, $this->documents())->findClient(self::URL);

        self::assertInstanceOf(McpOAuthClient::class, $client);
        self::assertSame('Example', $client->getClientName());
    }

    public function testWithoutDocumentSupportAUrlClientIdIsUnknown(): void
    {
        $repository = $this->createMock(EntityRepository::class);
        $repository->expects(self::never())->method('findOneBy');

        $server = $this->server($repository, null);

        self::assertNull($server->findClient(self::URL));
        self::assertFalse($server->supportsClientMetadataDocuments());
    }

    public function testARegisteredClientIdStillComesFromTheTable(): void
    {
        $registered = new McpOAuthClient('mcpc_abc', 'Registered', ['https://client.example/cb']);
        $repository = $this->createStub(EntityRepository::class);
        $repository->method('findOneBy')->willReturn($registered);

        $server = $this->server($repository, $this->documents());

        self::assertSame($registered, $server->findClient('mcpc_abc'));
        self::assertSame($registered, $server->findRegisteredClient('mcpc_abc'));
        self::assertTrue($server->supportsClientMetadataDocuments());
    }

    /** The admin overview must not trigger outbound requests. */
    public function testFindRegisteredClientNeverFetches(): void
    {
        $http = new MockHttpClient(static function (): MockResponse {
            throw new \LogicException('no fetch expected');
        });
        $server = $this->server($this->createStub(EntityRepository::class), new ClientMetadataDocuments($http, null, true, [], null, static fn (): array => ['93.184.216.34']));

        self::assertNull($server->findRegisteredClient(self::URL));
    }

    /** @param EntityRepository<McpOAuthClient> $repository */
    private function server(EntityRepository $repository, ?ClientMetadataDocuments $documents): OAuthServer
    {
        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('getRepository')->willReturn($repository);

        return new OAuthServer($entityManager, null, new RedirectUriPolicy(), $documents);
    }

    private function documents(): ClientMetadataDocuments
    {
        $body = (string) json_encode(['client_id' => self::URL, 'client_name' => 'Example', 'redirect_uris' => ['https://client.example/cb']]);

        return new ClientMetadataDocuments(new MockHttpClient(new MockResponse($body)), null, true, [], null, static fn (): array => ['93.184.216.34']);
    }
}
