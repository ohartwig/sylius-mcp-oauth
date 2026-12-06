<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Admin;

use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\PortalExchange\ExchangeScope;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Portal account links in the Sylius admin (/admin/mcp/portal-links): the
 * shop side of the link ceremony of the portal token exchange (THR-PMG-017).
 *
 * The portal deep-links here with `?portalLinkRequest=<code>`. The screen
 * checks the code on arrival (nothing is stored), shows the name and
 * organisation it names, and links only when the administrator clicks
 * "Link" (POST, CSRF), with a ceiling of `mcp:read` and, if ticked,
 * `mcp:write`. The link lasts twelve months; linking the same portal identity
 * again replaces the previous link.
 *
 * Every administrator with ROLE_ADMINISTRATION_ACCESS may link their own
 * account — order managers included (owner decision 2026-12-06): what the
 * exchanged token may do is limited by that administrator's own roles, as for
 * a directly connected token. ROLE_ADMIN_FULL sees and revokes every link.
 * Nobody links for someone else: an administrator acting as another through
 * switch_user is refused.
 *
 * Under /admin, so the admin firewall covers it. An application that gates
 * /admin by role in access_control needs an entry for this path ahead of its
 * catch-all (README, "Portal token exchange").
 */
final class PortalLinkAdminController extends AbstractController
{
    public const TEMPLATE = '@KohSyliusMcpOAuth/admin/portal_links.html.twig';

    public const PREFILL_PARAMETER = 'portalLinkRequest';

    public const ACCESS_ROLE = 'ROLE_ADMINISTRATION_ACCESS';

    public const OVERVIEW_ROLE = 'ROLE_ADMIN_FULL';

    private const CSRF_LINK = 'mcp_portal_link';

    private const MAX_CODE_LENGTH = 4096;

    /**
     * @param ObjectRepository<AdminUserInterface>|null $adminUsers for owner names in the overview
     * @param \Closure(): int|null                      $clock
     */
    public function __construct(
        private readonly PortalLinkService $links,
        private readonly ?ObjectRepository $adminUsers = null,
        private readonly ?\Closure $clock = null,
    ) {
    }

    public function index(Request $request): Response
    {
        $this->denyAccessUnlessGranted(self::ACCESS_ROLE);

        $code = $this->links->isEnabled() ? self::acceptableCode($request->query->all()[self::PREFILL_PARAMETER] ?? null) : '';
        $preview = null;
        $error = null;
        // A deep link is checked on arrival: verifying spends nothing and
        // stores nothing, and the person sees at once whom they would link.
        if ('' !== $code && !$this->isImpersonating()) {
            [$preview, $error] = $this->preview($code);
        }

        return $this->page($code, $preview, $error);
    }

    public function check(Request $request): Response
    {
        $refused = $this->refuseLinking($request);
        if (null !== $refused) {
            return $refused;
        }
        $code = self::acceptableCode($request->request->all()['link_request'] ?? null);
        if ('' === $code) {
            return $this->page('', null, 'invalid', Response::HTTP_BAD_REQUEST);
        }
        [$preview, $error] = $this->preview($code);

        return $this->page($code, $preview, $error, null === $error ? Response::HTTP_OK : Response::HTTP_BAD_REQUEST);
    }

    public function link(Request $request): Response
    {
        $refused = $this->refuseLinking($request);
        if (null !== $refused) {
            return $refused;
        }
        $code = self::acceptableCode($request->request->all()['link_request'] ?? null);
        if ('' === $code) {
            return $this->page('', null, 'invalid', Response::HTTP_BAD_REQUEST);
        }
        $ceiling = [ExchangeScope::READ];
        if ('1' === ($request->request->all()['allow_write'] ?? null)) {
            $ceiling[] = ExchangeScope::WRITE;
        }

        $admin = $this->getUser();
        if (!$admin instanceof UserInterface) {
            throw $this->createAccessDeniedException();
        }
        try {
            $this->links->link($code, $this->currentAdminId(), $admin, $ceiling, $this->now());
        } catch (PortalTokenRefused $refusal) {
            return $this->page($code, null, self::messageFor($refusal), Response::HTTP_BAD_REQUEST);
        }

        $this->addFlash('success', 'admin.portal_links.linked');

        return $this->redirectToRoute('mcp_oauth_admin_portal_links', [], Response::HTTP_SEE_OTHER);
    }

    public function revoke(int $id, Request $request): Response
    {
        $this->denyAccessUnlessGranted(self::ACCESS_ROLE);
        if (!$request->isMethod('POST')) {
            throw new MethodNotAllowedHttpException(['POST']);
        }
        if (!$this->isCsrfTokenValid('mcp_portal_link_revoke_'.$id, self::stringField($request, '_token'))) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }

        // Someone else's link reads like no link, unless the overview role
        // allows managing all of them.
        if (!$this->links->revoke($id, $this->currentAdminId(), $this->seesAll(), $this->now())) {
            throw $this->createNotFoundException();
        }
        $this->addFlash('success', 'admin.portal_links.revoked');

        return $this->redirectToRoute('mcp_oauth_admin_portal_links', [], Response::HTTP_SEE_OTHER);
    }

    /**
     * The link code from a deep link or the form, or '' for anything that
     * cannot be a compact JWS. It comes from a URL anyone can build, so it is
     * only ever shown in the input and checked; linking still needs the
     * administrator's click.
     */
    public static function acceptableCode(mixed $value): string
    {
        if (!\is_string($value)) {
            return '';
        }
        $value = trim($value);
        if ('' === $value || \strlen($value) > self::MAX_CODE_LENGTH) {
            return '';
        }

        return 1 === preg_match('/^[A-Za-z0-9._-]+$/D', $value) ? $value : '';
    }

    private static function stringField(Request $request, string $name): string
    {
        $value = $request->request->all()[$name] ?? null;

        return \is_string($value) ? $value : '';
    }

    private function refuseLinking(Request $request): ?Response
    {
        $this->denyAccessUnlessGranted(self::ACCESS_ROLE);
        if (!$request->isMethod('POST')) {
            throw new MethodNotAllowedHttpException(['POST']);
        }
        if (!$this->isCsrfTokenValid(self::CSRF_LINK, self::stringField($request, '_token'))) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }
        if ($this->isImpersonating()) {
            return $this->page('', null, 'impersonating', Response::HTTP_FORBIDDEN);
        }

        return null;
    }

    /**
     * @return array{0: array{subject: string, organisation: string, label: string, request_expires: int}|null, 1: string|null}
     */
    private function preview(string $code): array
    {
        try {
            return [$this->links->preview($code, $this->now()), null];
        } catch (PortalTokenRefused $refusal) {
            return [null, self::messageFor($refusal)];
        }
    }

    /**
     * One message per situation the person can act on; every verification
     * failure reads the same. Which check failed is in the log, and telling
     * them apart helps nobody but a forger.
     */
    private static function messageFor(PortalTokenRefused $refusal): string
    {
        return match ($refusal->reason) {
            'exchange_disabled' => 'disabled',
            'replayed' => 'replayed',
            'expired' => 'expired',
            'user_inactive' => 'user_inactive',
            default => 'invalid',
        };
    }

    /**
     * @param array{subject: string, organisation: string, label: string, request_expires: int}|null $preview
     */
    private function page(string $code, ?array $preview, ?string $error, int $status = Response::HTTP_OK): Response
    {
        $enabled = $this->links->isEnabled();
        $now = PortalLinkService::at($this->now());
        $own = $enabled ? $this->links->linksOf($this->currentAdminId()) : [];
        $all = $enabled && $this->seesAll() ? $this->links->allLinks() : [];

        $response = $this->render(self::TEMPLATE, [
            'enabled' => $enabled,
            'impersonating' => $this->isImpersonating(),
            'code' => $code,
            'preview' => $preview,
            'error' => $error,
            'own_links' => array_map(fn (McpPortalLink $link): array => $this->row($link, $now), $own),
            'all_links' => array_map(fn (McpPortalLink $link): array => $this->row($link, $now), $all),
            'sees_all' => $this->seesAll(),
            'translation_domain' => 'koh_mcp_oauth',
        ]);
        $response->setStatusCode($status);
        $response->headers->set('Cache-Control', 'no-store');
        // The code is in the query of a deep link; keep it out of referrers.
        $response->headers->set('Referrer-Policy', 'no-referrer');

        return $response;
    }

    /**
     * @return array{link: McpPortalLink, status: string, can_write: bool, owner: string}
     */
    private function row(McpPortalLink $link, \DateTimeImmutable $now): array
    {
        return [
            'link' => $link,
            'status' => $link->status($now),
            'can_write' => \in_array(ExchangeScope::WRITE, $link->getCeilingScopes(), true),
            'owner' => $this->ownerLabel($link->getAdminUserId()),
        ];
    }

    private function ownerLabel(int $adminUserId): string
    {
        $admin = $this->adminUsers?->find($adminUserId);

        return $admin instanceof AdminUserInterface ? ($admin->getEmail() ?? $admin->getUserIdentifier()) : '#'.$adminUserId;
    }

    private function seesAll(): bool
    {
        return $this->isGranted(self::OVERVIEW_ROLE);
    }

    private function isImpersonating(): bool
    {
        return $this->isGranted('IS_IMPERSONATOR');
    }

    private function currentAdminId(): int
    {
        $user = $this->getUser();
        if (!\is_object($user) || !method_exists($user, 'getId') || !is_numeric($user->getId())) {
            throw $this->createAccessDeniedException();
        }

        return (int) $user->getId();
    }

    private function now(): int
    {
        return null !== $this->clock ? ($this->clock)() : time();
    }
}
