<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * GET /admin/sso/start sends the browser to the portal's authorize endpoint
 * ({@see PortalSsoFlow::begin()}); 404 while the sign-in is off.
 *
 * GET /admin/sso/callback is answered by {@see PortalSsoAuthenticator} in the
 * admin firewall. Two callbacks reach the controller: the answer to a step-up
 * ({@see PortalStepUp}), which goes back to the page that asked for it, and
 * any callback when the firewall does not list the authenticator: 404, and an
 * audit record saying so.
 */
final class PortalSsoController
{
    /**
     * @param \Closure(): int|null $clock
     */
    public function __construct(
        private readonly PortalSsoConfiguration $configuration,
        private readonly PortalExchangeConfiguration $trust,
        private readonly PortalSsoFlow $flow,
        private readonly PortalSsoAudit $audit,
        private readonly ?\Closure $clock = null,
        private readonly ?PortalStepUp $stepUp = null,
    ) {
    }

    public function start(Request $request): Response
    {
        if (!$this->configuration->isEnabled($this->trust) || !$request->hasSession()) {
            throw new NotFoundHttpException();
        }
        $url = $this->flow->begin($request->getSession(), null !== $this->clock ? ($this->clock)() : time());

        $response = new RedirectResponse($url, Response::HTTP_SEE_OTHER);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }

    public function callback(Request $request): Response
    {
        if (null !== $this->stepUp && $this->stepUp->handles($request)) {
            $result = $this->stepUp->finish($request);
            $session = $request->getSession();
            if (!$result['confirmed'] && $session instanceof FlashBagAwareSessionInterface) {
                $session->getFlashBag()->add('error', 'koh_mcp_oauth.portal_sso.step_up_refused');
            }
            $response = new RedirectResponse($result['path'], Response::HTTP_SEE_OTHER);
            $response->headers->set('Cache-Control', 'no-store');

            return $response;
        }
        $this->audit->refused('authenticator_not_configured');

        throw new NotFoundHttpException();
    }
}
