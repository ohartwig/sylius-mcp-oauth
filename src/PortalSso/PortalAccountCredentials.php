<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\McpAccessToken;
use Koh\SyliusMcpOAuth\Entity\McpAgentRegistration;
use Koh\SyliusMcpOAuth\Entity\McpRefreshToken;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;

/**
 * Ends every MCP credential of a portal account: on each back-channel
 * logout (removal, role change, sign-out everywhere: the token does not say
 * which) and when the bundle switches the account off.
 *
 * A session is not all a portal account holds. Signed in, it can authorise an
 * MCP client at /admin/mcp/authorize (an access token and a self-renewing
 * refresh token), claim an agent registration, and it has the portal link
 * its sign-in created; each of those would otherwise outlive the session
 * with the roles of the moment. All of them go: access and refresh tokens,
 * claimed agent registrations, portal links (and the tokens exchanged
 * through them). The next portal sign-in creates the link again; any MCP
 * client has to be authorised again.
 *
 * Bulk UPDATEs rather than entity by entity: a person may have many tokens,
 * and the bearer firewall reads `revoked` from the database on every request.
 * {@see PortalAccountPolicy} refuses whatever was issued before the logout
 * in any case.
 */
final class PortalAccountCredentials
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly ?PortalLinkService $links = null,
    ) {
    }

    /**
     * @return array{access_tokens: int, refresh_tokens: int, agent_registrations: int, portal_links: int}
     */
    public function revokeAll(int $adminUserId, string $reason, int $now): array
    {
        $links = $this->links?->revokeAllForAdmin($adminUserId, JitProvisioner::SYSTEM_ACTOR, $reason, $now) ?? 0;
        $update = fn (string $entity): int => (int) $this->entityManager->createQuery(\sprintf(
            'UPDATE %s t SET t.revoked = true WHERE t.adminUserId = :admin AND t.revoked = false',
            $entity,
        ))->setParameter('admin', $adminUserId)->execute();

        return [
            'access_tokens' => $update(McpAccessToken::class),
            'refresh_tokens' => $update(McpRefreshToken::class),
            'agent_registrations' => $update(McpAgentRegistration::class),
            'portal_links' => $links,
        ];
    }
}
