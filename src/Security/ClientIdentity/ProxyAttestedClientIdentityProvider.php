<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Security\ClientIdentity;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\SpiffeId;
use Symfony\Component\HttpFoundation\Request;

/**
 * The client identity a mutual-TLS proxy in front of PHP attests in two
 * request headers: the verified SPIFFE ID, and a proof that it was the proxy
 * that set it. Same headers and environment variable as the TYPO3 target.
 *
 * The proxy (caddy-proxy's internal MCP listener) requires and verifies the
 * client certificate, copies its single URI SAN into the identity header
 * (`X-Koh-Client-Spiffe-Id` by default) and adds the proof header
 * (`X-Koh-Client-Identity-Proof`) with a secret it shares with this shop.
 * Its public listener removes both headers from every request.
 *
 * Only safe in production once the proxy's PUBLIC site removes both headers.
 * The proof secret is a second line, not a substitute: it keeps a pod inside
 * the tenant's namespace that reaches PHP without passing the proxy from
 * forging an identity, but a public route that forwards caller-supplied
 * headers would turn any leak of the secret into a forged gateway identity
 * from the internet.
 *
 * Without a configured secret (32+ characters) this provider attests
 * nothing, so the exchange grant answers invalid_client — an identity header
 * on its own is never believed.
 */
final class ProxyAttestedClientIdentityProvider implements VerifiedClientIdentityProvider
{
    public const PROOF_HEADER = 'X-Koh-Client-Identity-Proof';

    private const MIN_SECRET_LENGTH = 32;

    /**
     * @param (\Closure(string): (string|false))|null $environment reads one variable; defaults to {@see PortalExchangeConfiguration::environment()}
     */
    public function __construct(
        private readonly PortalExchangeConfiguration $configuration,
        private readonly ?\Closure $environment = null,
    ) {
    }

    public function verifiedSpiffeId(Request $request): ?string
    {
        $secret = $this->secret();
        if (null === $secret) {
            return null;
        }

        // Exactly one value of each: a proxy that appended instead of setting,
        // or a caller that added its own copy, is not an attestation.
        $proofs = $request->headers->all(strtolower(self::PROOF_HEADER));
        if (1 !== \count($proofs) || !\is_string($proofs[0]) || !hash_equals($secret, $proofs[0])) {
            return null;
        }
        $identities = $request->headers->all(strtolower($this->identityHeader()));
        if (1 !== \count($identities) || !\is_string($identities[0])) {
            return null;
        }
        $identity = trim($identities[0]);

        return SpiffeId::isValid($identity) ? $identity : null;
    }

    private function secret(): ?string
    {
        $name = $this->configuration->clientIdentityProofEnv;
        if (1 !== preg_match('/^[A-Z_][A-Z0-9_]*$/D', $name)) {
            return null;
        }
        $secret = null !== $this->environment ? ($this->environment)($name) : PortalExchangeConfiguration::environment($name);
        if (!\is_string($secret) || \strlen($secret) < self::MIN_SECRET_LENGTH) {
            return null;
        }

        return $secret;
    }

    private function identityHeader(): string
    {
        $header = $this->configuration->clientIdentityHeader;

        return 1 === preg_match('/^[A-Za-z0-9-]{1,64}$/D', $header) ? $header : PortalExchangeConfiguration::DEFAULT_IDENTITY_HEADER;
    }
}
