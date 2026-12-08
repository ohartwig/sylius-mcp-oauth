<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalTokenRefused;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * The verifier's second door, for the portal sign-in: `typ` JWT and an
 * audience of the caller's choosing, without loosening the MCP subject-token
 * check.
 */
#[CoversClass(PortalJwtVerifier::class)]
final class PortalJwtVerifierSsoTest extends TestCase
{
    private function verifier(): PortalJwtVerifier
    {
        $trust = Sso::trust();

        return new PortalJwtVerifier($trust, new PortalKeySet($trust));
    }

    public function testAnIdTokenVerifiesForTheClientId(): void
    {
        $claims = $this->verifier()->verifyPortalToken(Sso::idToken(), PortalJwtVerifier::TYPE_ID_TOKEN, Sso::CLIENT_ID, 600, time(), requireJti: false);

        self::assertSame(Sso::SUBJECT, $claims['sub']);
        self::assertSame('owner', $claims['org_role']);
    }

    public function testASubjectTokenStillNeedsItsOwnType(): void
    {
        // An id_token (typ JWT) addressed to the shop's MCP audience is not a subject token.
        $token = Sso::idToken(['aud' => PortalKeys::AUDIENCE, 'jti' => bin2hex(random_bytes(16))]);

        $this->expectExceptionObject(PortalTokenRefused::grant('wrong_token_type'));
        $this->verifier()->verify($token, PortalJwtVerifier::TYPE_SUBJECT_TOKEN, 600, time());
    }

    public function testASubjectTokenIsNoIdToken(): void
    {
        $token = PortalKeys::subjectToken(['aud' => Sso::CLIENT_ID]);

        $this->expectExceptionObject(PortalTokenRefused::grant('wrong_token_type'));
        $this->verifier()->verifyPortalToken($token, PortalJwtVerifier::TYPE_ID_TOKEN, Sso::CLIENT_ID, 600, time(), requireJti: false);
    }

    public function testTheMcpAudienceIsNotTheClientId(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('wrong_audience'));
        $this->verifier()->verifyPortalToken(Sso::idToken(['aud' => PortalKeys::AUDIENCE]), PortalJwtVerifier::TYPE_ID_TOKEN, Sso::CLIENT_ID, 600, time(), requireJti: false);
    }

    public function testAnEmptyAudienceMatchesNothing(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('wrong_audience'));
        $this->verifier()->verifyPortalToken(Sso::idToken(['aud' => '']), PortalJwtVerifier::TYPE_ID_TOKEN, '', 600, time(), requireJti: false);
    }

    public function testAJtiIsRequiredUnlessWaived(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('malformed'));
        $this->verifier()->verifyPortalToken(Sso::idToken(), PortalJwtVerifier::TYPE_ID_TOKEN, Sso::CLIENT_ID, 600, time());
    }

    public function testAWaivedJtiStillHasItsShapeWhenPresent(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('malformed'));
        $this->verifier()->verifyPortalToken(Sso::idToken(['jti' => 'short']), PortalJwtVerifier::TYPE_ID_TOKEN, Sso::CLIENT_ID, 600, time(), requireJti: false);
    }

    public function testALogoutTokenNeedNotNameTheOrganisation(): void
    {
        $claims = $this->verifier()->verifyPortalToken(Sso::logoutToken(), PortalJwtVerifier::TYPE_LOGOUT_TOKEN, Sso::CLIENT_ID, 600, time(), requireOrganisation: false);

        self::assertArrayNotHasKey('org', $claims);
    }

    public function testAnOrganisationIsRequiredUnlessWaived(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('malformed'));
        $this->verifier()->verifyPortalToken(Sso::logoutToken(), PortalJwtVerifier::TYPE_LOGOUT_TOKEN, Sso::CLIENT_ID, 600, time());
    }

    public function testAWaivedOrganisationStillHasItsShapeWhenPresent(): void
    {
        $this->expectExceptionObject(PortalTokenRefused::grant('malformed'));
        $this->verifier()->verifyPortalToken(Sso::logoutToken(['org' => 'no spaces']), PortalJwtVerifier::TYPE_LOGOUT_TOKEN, Sso::CLIENT_ID, 600, time(), requireOrganisation: false);
    }
}
