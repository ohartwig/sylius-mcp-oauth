<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\PortalExchange\PortalExchangeConfiguration;
use Koh\SyliusMcpOAuth\PortalExchange\SpiffeId;
use Koh\SyliusMcpOAuth\Security\ClientIdentity\ProxyAttestedClientIdentityProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * THR-PMG-029: the client of the exchange is the gateway only when the mTLS
 * proxy says so, and the proxy is believed only with the shared proof.
 */
final class ClientIdentityTest extends TestCase
{
    private const SECRET = 'a-proof-secret-of-at-least-thirty-two-characters';

    public function testTheIdentityIsBelievedOnlyWithTheProxysProof(): void
    {
        $provider = $this->provider(self::SECRET);

        self::assertSame(PortalKeys::CLIENT_SPIFFE_ID, $provider->verifiedSpiffeId($this->request(['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID, 'X-Koh-Client-Identity-Proof' => self::SECRET])));
        self::assertNull($provider->verifiedSpiffeId($this->request(['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID])), 'no proof');
        self::assertNull($provider->verifiedSpiffeId($this->request(['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID, 'X-Koh-Client-Identity-Proof' => 'wrong'])), 'wrong proof');
        self::assertNull($provider->verifiedSpiffeId($this->request(['X-Koh-Client-Identity-Proof' => self::SECRET])), 'no identity');
        self::assertNull($provider->verifiedSpiffeId($this->request(['X-Koh-Client-Spiffe-Id' => 'not-a-spiffe-id', 'X-Koh-Client-Identity-Proof' => self::SECRET])), 'not a SPIFFE ID');
    }

    public function testTwoValuesOfAHeaderAreNoAttestation(): void
    {
        $request = $this->request(['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID]);
        $request->headers->set('X-Koh-Client-Identity-Proof', [self::SECRET, self::SECRET]);
        self::assertNull($this->provider(self::SECRET)->verifiedSpiffeId($request));

        $request = $this->request(['X-Koh-Client-Identity-Proof' => self::SECRET]);
        $request->headers->set('X-Koh-Client-Spiffe-Id', [PortalKeys::CLIENT_SPIFFE_ID, 'spiffe://evil.example/x']);
        self::assertNull($this->provider(self::SECRET)->verifiedSpiffeId($request));
    }

    public function testWithoutAConfiguredSecretNothingIsBelieved(): void
    {
        $headers = ['X-Koh-Client-Spiffe-Id' => PortalKeys::CLIENT_SPIFFE_ID, 'X-Koh-Client-Identity-Proof' => ''];

        self::assertNull($this->provider(false)->verifiedSpiffeId($this->request($headers)));
        self::assertNull($this->provider('short')->verifiedSpiffeId($this->request(['X-Koh-Client-Identity-Proof' => 'short'] + $headers)), 'a secret under 32 characters');
    }

    public function testTheHeaderAndTheProofVariableAreConfigurable(): void
    {
        $configuration = new PortalExchangeConfiguration(clientIdentityHeader: 'X-Client-Id', clientIdentityProofEnv: 'OTHER_PROOF');
        $provider = new ProxyAttestedClientIdentityProvider($configuration, static fn (string $name): string|false => 'OTHER_PROOF' === $name ? self::SECRET : false);

        self::assertSame(PortalKeys::CLIENT_SPIFFE_ID, $provider->verifiedSpiffeId($this->request(['X-Client-Id' => PortalKeys::CLIENT_SPIFFE_ID, 'X-Koh-Client-Identity-Proof' => self::SECRET])));
    }

    public function testSpiffeIdShape(): void
    {
        self::assertTrue(SpiffeId::isValid(PortalKeys::CLIENT_SPIFFE_ID));
        self::assertFalse(SpiffeId::isValid('spiffe://platform.example'), 'no path');
        self::assertFalse(SpiffeId::isValid('spiffe://platform.example/ns/../sa'), 'dot segments');
        self::assertFalse(SpiffeId::isValid('spiffe://Platform.example/ns'), 'upper-case trust domain');
        self::assertFalse(SpiffeId::isValid('spiffe://platform.example/ns?x=1'), 'query');
        self::assertFalse(SpiffeId::isValid("spiffe://platform.example/ns\n"), 'trailing newline');
        self::assertFalse(SpiffeId::isValid('https://platform.example/ns'));
    }

    private function provider(string|false $secret): ProxyAttestedClientIdentityProvider
    {
        return new ProxyAttestedClientIdentityProvider(
            new PortalExchangeConfiguration(),
            static fn (string $name): string|false => PortalExchangeConfiguration::DEFAULT_PROOF_ENV === $name ? $secret : false,
        );
    }

    /** @param array<string, string> $headers */
    private function request(array $headers): Request
    {
        $request = new Request();
        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return $request;
    }
}
