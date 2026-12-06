<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalExchange;

use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use PHPUnit\Framework\TestCase;

/**
 * The verifier on its own, with openssl and nothing else: one algorithm per
 * key, raw ECDSA signatures, the header rules and the claim rules of the
 * TYPO3 contract (THR-PMG-015, -016).
 */
final class PortalJwtVerifierTest extends TestCase
{
    private const NOW = 1_800_000_000;

    public function testAnEs256SubjectTokenVerifies(): void
    {
        $claims = $this->verifier()->verify(PortalKeys::subjectToken([], self::NOW), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);

        self::assertSame('person-42', $claims['sub']);
        self::assertSame(PortalKeys::ORGANISATION, $claims['org']);
    }

    public function testAnEs384TokenCarriesTheRaw96ByteSignatureAndVerifies(): void
    {
        $jwks = PortalKeys::jwks([PortalKeys::key('p384-1', 'ES384')]);
        $jwt = PortalKeys::subjectToken([], self::NOW, 'p384-1', 'ES384');
        $signature = base64_decode(strtr(explode('.', $jwt)[2], '-_', '+/'), true);

        self::assertSame(96, \strlen((string) $signature), 'ES384 carries the raw 96-byte r || s');
        self::assertSame('person-42', $this->verifier($jwks)->verify($jwt, PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW)['sub']);
    }

    public function testAnRs256TokenVerifies(): void
    {
        $jwks = PortalKeys::jwks([PortalKeys::key('rsa-1', 'RS256')]);

        self::assertSame('person-42', $this->verifier($jwks)->verify(PortalKeys::subjectToken([], self::NOW, 'rsa-1', 'RS256'), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW)['sub']);
    }

    /** The P-256 -> P-384 rotation: both keys published, each verifies its own tokens. */
    public function testDuringAP256ToP384RotationBothKeysVerifyTheirOwnTokens(): void
    {
        $jwks = PortalKeys::jwks([PortalKeys::key('p384-1', 'ES384'), PortalKeys::key('portal-2026-11')]);

        $this->verifier($jwks)->verify(PortalKeys::subjectToken([], self::NOW, 'p384-1', 'ES384'), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);
        $this->verifier($jwks)->verify(PortalKeys::subjectToken([], self::NOW, 'portal-2026-11'), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);
        $this->addToAssertionCount(2);
    }

    /** The header's alg never picks the key type. */
    public function testAnAlgorithmThatDoesNotMatchTheCurveOfTheKidIsRefused(): void
    {
        $jwks = PortalKeys::jwks([PortalKeys::key('p384-1', 'ES384'), PortalKeys::key('portal-2026-11')]);
        $claims = $this->claims();

        $es384OnP256Kid = PortalKeys::sign($claims, PortalKeys::key('other-384', 'ES384'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']);
        $this->assertRefused('algorithm_not_allowed', $es384OnP256Kid, $jwks);

        $es256OnP384Kid = PortalKeys::sign($claims, PortalKeys::key('other-256'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'p384-1']);
        $this->assertRefused('algorithm_not_allowed', $es256OnP384Kid, $jwks);
    }

    public function testAnEs384TokenSignedByAnotherP384KeyIsRefused(): void
    {
        $jwks = PortalKeys::jwks([PortalKeys::key('p384-1', 'ES384')]);
        $jwt = PortalKeys::sign($this->claims(), PortalKeys::key('impostor-384', 'ES384'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'p384-1']);

        $this->assertRefused('bad_signature', $jwt, $jwks);
    }

    public function testNoneAndHmacAreRefusedBeforeAnyKeyIsLookedUp(): void
    {
        $none = PortalKeys::b64((string) json_encode(['alg' => 'none', 'typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']))
            .'.'.PortalKeys::b64((string) json_encode($this->claims())).'.';
        $this->assertRefused('algorithm_not_allowed', $none);

        // HS256 with the public key as the secret: the classic confusion.
        $hmac = PortalKeys::hmac($this->claims(), (string) json_encode(PortalKeys::key('portal-2026-11')['jwk']), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']);
        $this->assertRefused('algorithm_not_allowed', $hmac);
    }

    public function testAnRs256TokenAgainstAnEcKeyOfTheSameKidIsRefused(): void
    {
        $jwt = PortalKeys::sign($this->claims(), PortalKeys::key('portal-2026-11', 'RS256'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']);

        $this->assertRefused('algorithm_not_allowed', $jwt);
    }

    public function testATokenSignedByAnotherKeyIsRefused(): void
    {
        $jwt = PortalKeys::sign($this->claims(), PortalKeys::key('impostor'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 'kid' => 'portal-2026-11']);

        $this->assertRefused('bad_signature', $jwt);
    }

    /** A DER signature where the raw r || s belongs is not accepted either. */
    public function testASignatureOfTheWrongLengthIsBad(): void
    {
        $parts = explode('.', PortalKeys::subjectToken([], self::NOW));
        $raw = (string) base64_decode(strtr($parts[2], '-_', '+/'), true);

        $this->assertRefused('bad_signature', $parts[0].'.'.$parts[1].'.'.PortalKeys::b64($raw.'x'));
        $this->assertRefused('bad_signature', $parts[0].'.'.$parts[1].'.'.PortalKeys::b64(substr($raw, 1)));
    }

    /** THR-PMG-016: after a rotation the old kid is gone, and its tokens with it. */
    public function testAfterRotationATokenOfTheRetiredKidIsRefused(): void
    {
        $rotated = PortalKeys::jwks([PortalKeys::key('portal-2026-12')]);

        $this->assertRefused('unknown_key', PortalKeys::subjectToken([], self::NOW, 'portal-2026-11'), $rotated);
        $this->verifier($rotated)->verify(PortalKeys::subjectToken([], self::NOW, 'portal-2026-12'), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);
        $this->addToAssertionCount(1);
    }

    public function testClaimRefusals(): void
    {
        $this->assertRefused('wrong_issuer', PortalKeys::subjectToken(['iss' => 'https://evil.example'], self::NOW));
        $this->assertRefused('wrong_audience', PortalKeys::subjectToken(['aud' => 'https://other.example.com'], self::NOW));
        $this->assertRefused('wrong_audience', PortalKeys::subjectToken(['aud' => [PortalKeys::AUDIENCE, 'https://other.example.com']], self::NOW));
        $this->assertRefused('expired', PortalKeys::subjectToken([], self::NOW - 200));
        $this->assertRefused('lifetime_too_long', PortalKeys::subjectToken(['exp' => self::NOW + 3600], self::NOW));
        $this->assertRefused('not_yet_valid', PortalKeys::subjectToken([], self::NOW + 120));
        $this->assertRefused('malformed', PortalKeys::subjectToken(['jti' => null], self::NOW));
        $this->assertRefused('malformed', PortalKeys::subjectToken(['jti' => 'short'], self::NOW));
        $this->assertRefused('malformed', PortalKeys::subjectToken(['org' => null], self::NOW));
        $this->assertRefused('malformed', PortalKeys::subjectToken(['exp' => null], self::NOW));
        $this->assertRefused('malformed', PortalKeys::subjectToken(['sub' => 'a person'], self::NOW));
    }

    public function testTheAudienceMayBeAOneElementList(): void
    {
        $claims = $this->verifier()->verify(PortalKeys::subjectToken(['aud' => [PortalKeys::AUDIENCE.'/']], self::NOW), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);

        self::assertSame('person-42', $claims['sub']);
    }

    public function testTheClockSkewIsTolerated(): void
    {
        // Issued 20 s in the future by the portal's clock.
        $this->verifier()->verify(PortalKeys::subjectToken([], self::NOW + 20), PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 60, self::NOW);
        $this->addToAssertionCount(1);
    }

    public function testALinkRequestIsNotASubjectTokenAndTheOtherWayRound(): void
    {
        $this->assertRefused('wrong_token_type', PortalKeys::linkRequest([], self::NOW));
        $this->assertRefused('wrong_token_type', PortalKeys::subjectToken([], self::NOW), null, PortalJwtVerifier::TYPE_LINK_REQUEST);
    }

    public function testHeadersThatNameTheirOwnKeysAreRefused(): void
    {
        foreach (['jku' => 'https://evil.example/jwks', 'x5u' => 'https://evil.example/cert', 'jwk' => ['kty' => 'EC'], 'crit' => ['exp']] as $name => $value) {
            $this->assertRefused('unsupported_header', PortalKeys::subjectToken([], self::NOW, headerOverride: [$name => $value]));
        }
    }

    public function testATokenWithoutKidIsAnUnknownKey(): void
    {
        $jwt = PortalKeys::sign($this->claims(), PortalKeys::key('portal-2026-11'), ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN]);

        $this->assertRefused('unknown_key', $jwt);
    }

    public function testGarbageIsMalformed(): void
    {
        $this->assertRefused('malformed', 'not-a-jwt');
        $this->assertRefused('malformed', str_repeat('a', 9000));
        $this->assertRefused('malformed', 'a.b.c');
        $this->assertRefused('malformed', '%%%.e30.e30');
    }

    /** @return array<string, mixed> */
    private function claims(): array
    {
        return ['iss' => PortalKeys::ISSUER, 'aud' => PortalKeys::AUDIENCE, 'sub' => 'person-42', 'org' => PortalKeys::ORGANISATION, 'jti' => str_repeat('a', 32), 'iat' => self::NOW, 'exp' => self::NOW + 60];
    }

    private function verifier(?string $jwks = null): PortalJwtVerifier
    {
        $configuration = PortalKeys::configuration($jwks);

        return new PortalJwtVerifier($configuration, new PortalKeySet($configuration));
    }

    private function assertRefused(string $reason, string $jwt, ?string $jwks = null, string $type = PortalJwtVerifier::TYPE_SUBJECT_TOKEN): void
    {
        try {
            $this->verifier($jwks)->verify($jwt, $type, 60, self::NOW);
            self::fail('Accepted a token that should be refused with '.$reason);
        } catch (PortalTokenRefused $refusal) {
            self::assertSame('invalid_grant', $refusal->error);
            self::assertSame($reason, $refusal->reason);
        }
    }
}
