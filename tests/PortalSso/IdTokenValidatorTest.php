<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalSso\IdTokenValidator;
use Koh\SyliusMcpOAuth\PortalSso\PortalPerson;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Every check of OpenID Connect Core §3.1.3.7 the contract asks for, one refusal each. */
#[CoversClass(IdTokenValidator::class)]
final class IdTokenValidatorTest extends TestCase
{
    private function validator(): IdTokenValidator
    {
        $trust = Sso::trust();

        return new IdTokenValidator(Sso::configuration(), $trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)));
    }

    public function testAValidIdTokenNamesThePersonAndTheirRoles(): void
    {
        $person = $this->validator()->validate(Sso::idToken(['name' => "Erika\x07 Mustermann"]), 'nonce-1', time());

        self::assertSame(PortalKeys::ISSUER, $person->issuer);
        self::assertSame(Sso::SUBJECT, $person->subject);
        self::assertSame(PortalKeys::ORGANISATION, $person->organisation);
        self::assertSame(PortalKeys::TENANT, $person->tenant);
        self::assertSame('owner', $person->orgRole);
        self::assertSame(['ROLE_ADMIN_FULL'], $person->roles);
        self::assertSame('Erika Mustermann', $person->name, 'control characters are dropped');
        self::assertSame('portal-session-0001', $person->sessionId);
    }

    public function testAnEditorGetsFullAccessForNow(): void
    {
        self::assertSame(['ROLE_ADMIN_FULL'], $this->validator()->validate(Sso::idToken(['org_role' => 'editor']), 'nonce-1', time())->roles);
    }

    public function testAnAudienceListWithOnlyTheClientIdIsAccepted(): void
    {
        self::assertSame(Sso::SUBJECT, $this->validator()->validate(Sso::idToken(['aud' => [Sso::CLIENT_ID]]), 'nonce-1', time())->subject);
    }

    public function testThePlatformTeamOnAPasskeyIsAnOperatorWithFullAccess(): void
    {
        $person = $this->validator()->validate(Sso::idToken(['org_role' => null, 'operator' => true, 'amr' => ['hwk', 'user']]), 'nonce-1', time());

        self::assertTrue($person->operator);
        self::assertSame(PortalPerson::OPERATOR_ROLE, $person->orgRole);
        self::assertSame(['ROLE_ADMIN_FULL'], $person->roles);
        self::assertSame(Sso::SUBJECT, $person->subject);
    }

    public function testTheOperatorRolesDoNotDependOnTheRoleMap(): void
    {
        $trust = Sso::trust();
        $validator = new IdTokenValidator(Sso::configuration(['roleMap' => ['editor' => ['ROLE_ORDER_MANAGEMENT']]]), $trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)));

        self::assertSame(['ROLE_ADMIN_FULL'], $validator->validate(Sso::idToken(['org_role' => null, 'operator' => true]), 'nonce-1', time())->roles);
    }

    public function testAnOperatorWhoIsAMemberSignsInAsTheMember(): void
    {
        $person = $this->validator()->validate(Sso::idToken(['org_role' => 'editor', 'operator' => true]), 'nonce-1', time());

        self::assertFalse($person->operator);
        self::assertSame('editor', $person->orgRole);
        self::assertFalse($this->validator()->validate(Sso::idToken(), 'nonce-1', time())->operator);
    }

    public function testAnOperatorWithoutAPasskeyIsRefusedByName(): void
    {
        try {
            $this->validator()->validate(Sso::idToken(['org_role' => null, 'operator' => true, 'amr' => ['otp']]), 'nonce-1', time());
            self::fail('accepted');
        } catch (PortalSsoRefused $refused) {
            self::assertSame('operator_not_passkey', $refused->reason);
            self::assertSame(Sso::SUBJECT, $refused->subject);
        }
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function refusals(): iterable
    {
        $now = time();
        yield 'wrong issuer' => [Sso::idToken(['iss' => 'https://evil.example']), 'nonce-1', 'id_token_wrong_issuer'];
        yield 'wrong audience' => [Sso::idToken(['aud' => 'other-tenant:sylius-admin']), 'nonce-1', 'id_token_wrong_audience'];
        yield 'audience shared with another client' => [Sso::idToken(['aud' => [Sso::CLIENT_ID, 'other']]), 'nonce-1', 'id_token_wrong_audience'];
        yield 'the MCP audience' => [Sso::idToken(['aud' => PortalKeys::AUDIENCE]), 'nonce-1', 'id_token_wrong_audience'];
        yield 'azp missing' => [Sso::idToken(['azp' => null]), 'nonce-1', 'id_token_wrong_azp'];
        yield 'azp of another client' => [Sso::idToken(['azp' => 'other-tenant:sylius-admin']), 'nonce-1', 'id_token_wrong_azp'];
        yield 'nonce missing' => [Sso::idToken(['nonce' => null]), 'nonce-1', 'id_token_wrong_nonce'];
        yield 'nonce of another sign-in' => [Sso::idToken(['nonce' => 'nonce-2']), 'nonce-1', 'id_token_wrong_nonce'];
        yield 'no nonce expected' => [Sso::idToken(['nonce' => '']), '', 'id_token_wrong_nonce'];
        yield 'expired' => [Sso::idToken([], $now - 700), 'nonce-1', 'id_token_expired'];
        yield 'too long-lived' => [Sso::idToken(['exp' => $now + 3600]), 'nonce-1', 'id_token_lifetime_too_long'];
        yield 'from the future' => [Sso::idToken([], $now + 600), 'nonce-1', 'id_token_not_yet_valid'];
        yield 'wrong type' => [Sso::idToken([], null, 'nonce-1', ['typ' => PortalJwtVerifier::TYPE_SUBJECT_TOKEN]), 'nonce-1', 'id_token_wrong_token_type'];
        yield 'logout token type' => [Sso::idToken([], null, 'nonce-1', ['typ' => PortalJwtVerifier::TYPE_LOGOUT_TOKEN]), 'nonce-1', 'id_token_wrong_token_type'];
        yield 'unknown key' => [Sso::idToken([], null, 'nonce-1', ['kid' => 'nope']), 'nonce-1', 'id_token_unknown_key'];
        yield 'bad signature' => [substr(Sso::idToken(), 0, -6).'AAAAAA', 'nonce-1', 'id_token_bad_signature'];
        yield 'not a JWT' => ['garbage', 'nonce-1', 'id_token_malformed'];
        yield 'no organisation' => [Sso::idToken(['org' => null]), 'nonce-1', 'id_token_malformed'];
        yield 'another organisation' => [Sso::idToken(['org' => 'org-0815']), 'nonce-1', 'id_token_wrong_organisation'];
        yield 'no tenant' => [Sso::idToken(['tenant' => null]), 'nonce-1', 'id_token_wrong_tenant'];
        yield 'another tenant' => [Sso::idToken(['tenant' => 'other-tenant']), 'nonce-1', 'id_token_wrong_tenant'];
        yield 'no role' => [Sso::idToken(['org_role' => null]), 'nonce-1', 'role_missing'];
        yield 'role of the wrong shape' => [Sso::idToken(['org_role' => ['owner']]), 'nonce-1', 'role_missing'];
        yield 'accounting' => [Sso::idToken(['org_role' => 'accounting']), 'nonce-1', 'role_not_mapped'];
        yield 'operator' => [Sso::idToken(['org_role' => 'operator']), 'nonce-1', 'role_not_mapped'];
        yield 'operator without amr' => [Sso::idToken(['org_role' => null, 'operator' => true, 'amr' => null]), 'nonce-1', 'operator_not_passkey'];
        yield 'operator with amr of the wrong shape' => [Sso::idToken(['org_role' => null, 'operator' => true, 'amr' => 'hwk']), 'nonce-1', 'operator_not_passkey'];
        yield 'operator as a string' => [Sso::idToken(['org_role' => null, 'operator' => 'true']), 'nonce-1', 'role_missing'];
        yield 'operator false' => [Sso::idToken(['org_role' => null, 'operator' => false]), 'nonce-1', 'role_missing'];
    }

    #[DataProvider('refusals')]
    public function testRefused(string $idToken, string $nonce, string $reason): void
    {
        try {
            $this->validator()->validate($idToken, $nonce, time());
            self::fail('accepted');
        } catch (PortalSsoRefused $refused) {
            self::assertSame($reason, $refused->reason);
        }
    }

    public function testOnlyARoleRefusalNamesThePerson(): void
    {
        try {
            $this->validator()->validate(Sso::idToken(['org_role' => 'accounting']), 'nonce-1', time());
            self::fail('accepted');
        } catch (PortalSsoRefused $refused) {
            self::assertSame(Sso::SUBJECT, $refused->subject, 'the portal said this person has no role here');
        }
        try {
            $this->validator()->validate(Sso::idToken(['org' => 'org-0815', 'org_role' => 'accounting']), 'nonce-1', time());
            self::fail('accepted');
        } catch (PortalSsoRefused $refused) {
            self::assertNull($refused->subject, 'a token for another organisation says nothing about membership here');
        }
    }
}
