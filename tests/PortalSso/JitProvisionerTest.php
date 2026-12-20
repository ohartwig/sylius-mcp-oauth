<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\ORM\EntityManagerInterface;
use Koh\SyliusMcpOAuth\Entity\McpPortalLink;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\OAuth\AccessTokenManager;
use Koh\SyliusMcpOAuth\PortalExchange\PortalJwtVerifier;
use Koh\SyliusMcpOAuth\PortalExchange\PortalKeySet;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalExchange\PortalReplayGuard;
use Koh\SyliusMcpOAuth\PortalSso\JitProvisioner;
use Koh\SyliusMcpOAuth\PortalSso\PortalPerson;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoConfiguration;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoRefused;
use Koh\SyliusMcpOAuth\Security\AccountStatusGuard;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(JitProvisioner::class)]
#[CoversClass(PortalSsoIdentities::class)]
#[CoversClass(PortalSsoIdentity::class)]
final class JitProvisionerTest extends TestCase
{
    private EntityManagerInterface $entityManager;

    private InMemoryAdminAccounts $accounts;

    private PortalSsoIdentities $identities;

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    protected function setUp(): void
    {
        $this->entityManager = Database::entityManager();
        $this->accounts = new InMemoryAdminAccounts();
        $this->identities = new PortalSsoIdentities($this->entityManager);
    }

    private function links(): PortalLinkService
    {
        $trust = PortalKeys::configuration(tenant: PortalKeys::TENANT);

        return new PortalLinkService($trust, new PortalJwtVerifier($trust, new PortalKeySet($trust)), new PortalReplayGuard($this->entityManager->getConnection()), $this->entityManager, new AccessTokenManager($this->entityManager), new AccountStatusGuard());
    }

    private function provisioner(?PortalSsoConfiguration $configuration = null, ?PortalLinkService $links = null): JitProvisioner
    {
        return new JitProvisioner($configuration ?? Sso::configuration(), $this->accounts, $this->identities, new PortalSsoAudit(Sso::logger($this->records)), $links ?? $this->links());
    }

    /**
     * @param list<string> $roles
     */
    private static function person(string $orgRole = 'owner', array $roles = ['ROLE_ADMIN_FULL'], string $name = 'Erika Mustermann'): PortalPerson
    {
        return new PortalPerson(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, PortalKeys::TENANT, $orgRole, $roles, $name, 'sid-1');
    }

    /** @return list<McpPortalLink> */
    private function portalLinks(): array
    {
        /** @var list<McpPortalLink> $links */
        $links = $this->entityManager->getRepository(McpPortalLink::class)->findAll();

        return $links;
    }

    public function testTheFirstSignInCreatesAnAccountOfItsOwn(): void
    {
        $admin = $this->provisioner()->provision(self::person(), 1_800_000_000);

        $username = JitProvisioner::usernameOf(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertMatchesRegularExpression('/^portal-[0-9a-f]{12}$/', $username);
        self::assertSame($username, $admin->getUsername());
        self::assertSame($username.'@portal-sso.invalid', $admin->getEmail(), 'never the person\'s address');
        self::assertSame('Erika', $admin->getFirstName());
        self::assertSame('Mustermann', $admin->getLastName());
        self::assertSame('de_DE', $admin->getLocaleCode());
        self::assertTrue($admin->isEnabled());
        self::assertStringStartsWith(JitProvisioner::PASSWORD_MARKER, (string) $admin->getPassword());
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL'], $admin->getRoles());

        $identity = $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertNotNull($identity);
        self::assertSame($admin->getId(), $identity->getAdminUserId());
        self::assertSame('owner', $identity->getOrgRole());
        self::assertSame(PortalKeys::TENANT, $identity->getTenant());
        self::assertSame(0, $identity->getEpoch());
        self::assertNotNull($identity->getLastLoginAt());
        self::assertTrue($this->identities->isPortalAccount($admin->getId()));
        self::assertSame(['jit_created'], Sso::events($this->records));
    }

    public function testTheMcpPortalLinkIsCreatedWithTheAccount(): void
    {
        $admin = $this->provisioner()->provision(self::person(), time());

        $links = $this->portalLinks();
        self::assertCount(1, $links);
        self::assertSame($admin->getId(), $links[0]->getAdminUserId());
        self::assertSame(Sso::SUBJECT, $links[0]->getSubject());
        self::assertSame(['mcp:read', 'mcp:write'], $links[0]->getCeilingScopes());
        self::assertSame('Erika Mustermann', $links[0]->getLabel());
        self::assertSame(PortalLinkService::PORTAL_LOGIN_MARKER, $links[0]->getLinkRequestJti());

        $this->provisioner()->provision(self::person(), time() + 60);
        self::assertCount(1, $this->portalLinks(), 'a second sign-in keeps the link');
    }

    public function testNoLinkWhenSwitchedOff(): void
    {
        $this->provisioner(Sso::configuration(['autoLink' => false]))->provision(self::person(), time());

        self::assertSame([], $this->portalLinks());
    }

    public function testALinkToAnotherAccountIsLeftAlone(): void
    {
        $local = $this->accounts->local('erika@example.com');
        $now = time();
        $existing = new McpPortalLink(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, (int) $local->getId(), ['mcp:read'], 'Erika', 'jti-of-a-link-request', PortalLinkService::at($now), PortalLinkService::at($now)->modify('+1 month'));
        $this->entityManager->persist($existing);
        $this->entityManager->flush();

        $admin = $this->provisioner()->provision(self::person(), $now);

        self::assertNotSame($local->getId(), $admin->getId());
        $links = $this->portalLinks();
        self::assertCount(1, $links);
        self::assertSame($local->getId(), $links[0]->getAdminUserId());
        self::assertNull($links[0]->getRevokedAt());
    }

    public function testALinkThatCannotBeMadeDoesNotStopTheSignIn(): void
    {
        $admin = $this->provisioner(Sso::configuration(['linkScopes' => ['mcp:everything']]))->provision(self::person(), time());

        self::assertNotNull($admin->getId());
        self::assertSame(['jit_created', 'refused:link_unknown_scope'], Sso::events($this->records));
    }

    public function testAnExistingAccountWithThePersonsAddressIsNeverUsed(): void
    {
        $local = $this->accounts->local('erika@example.com');

        $admin = $this->provisioner()->provision(new PortalPerson(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, PortalKeys::TENANT, 'owner', ['ROLE_ADMIN_FULL'], 'erika@example.com', null), time());

        self::assertNotSame($local->getId(), $admin->getId());
        self::assertFalse($this->identities->isPortalAccount($local->getId()));
    }

    public function testRolesAreReappliedOnEverySignIn(): void
    {
        $provisioner = $this->provisioner(Sso::configuration(['roleMap' => ['owner' => ['ROLE_ADMIN_FULL'], 'editor' => ['ROLE_ORDER_MANAGEMENT']]]));
        $admin = $provisioner->provision(self::person(), time());
        $admin->addRole('ROLE_SOMETHING_ADDED_IN_THE_ADMIN');

        $again = $provisioner->provision(self::person('editor', ['ROLE_ORDER_MANAGEMENT'], 'Erika Musterfrau'), time() + 60);

        self::assertSame($admin->getId(), $again->getId());
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ORDER_MANAGEMENT'], $again->getRoles());
        self::assertSame('Musterfrau', $again->getLastName());
        self::assertSame('editor', $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getOrgRole());
        self::assertSame(['jit_created', 'roles_changed'], Sso::events($this->records));
        $changed = $this->records[1]['context'];
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL', 'ROLE_SOMETHING_ADDED_IN_THE_ADMIN'], $changed['from']);
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ORDER_MANAGEMENT'], $changed['to']);
    }

    public function testThePlatformTeamGetsFullAccessNoLinkAndARecordOnEverySignIn(): void
    {
        $operator = new PortalPerson(PortalKeys::ISSUER, Sso::SUBJECT, PortalKeys::ORGANISATION, PortalKeys::TENANT, PortalPerson::OPERATOR_ROLE, PortalPerson::OPERATOR_ROLES, 'Ops Person', 'sid-1', operator: true);
        $provisioner = $this->provisioner();

        $admin = $provisioner->provision($operator, time());
        $again = $provisioner->provision($operator, time() + 60);

        self::assertSame($admin->getId(), $again->getId());
        self::assertSame(['ROLE_ADMINISTRATION_ACCESS', 'ROLE_ADMIN_FULL'], $again->getRoles());
        self::assertSame(PortalPerson::OPERATOR_ROLE, $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT)?->getOrgRole());
        self::assertSame([], $this->portalLinks());
        self::assertSame(['jit_created', 'operator_login', 'operator_login'], Sso::events($this->records));
        self::assertSame(PortalPerson::OPERATOR_ROLE, $this->records[0]['context']['org_role']);
    }

    public function testAChangedPortalRoleIsReportedEvenWithTheSameRoles(): void
    {
        $provisioner = $this->provisioner();
        $provisioner->provision(self::person(), time());
        $provisioner->provision(self::person('editor'), time() + 60);

        self::assertSame(['jit_created', 'roles_changed'], Sso::events($this->records));
        self::assertSame('owner', $this->records[1]['context']['org_role_from']);
        self::assertSame('editor', $this->records[1]['context']['org_role']);
    }

    public function testUnchangedRolesAreNotReported(): void
    {
        $provisioner = $this->provisioner();
        $provisioner->provision(self::person(), time());
        $provisioner->provision(self::person(), time() + 60);

        self::assertSame(['jit_created'], Sso::events($this->records));
    }

    public function testAPasswordSetInTheAdminIsTakenAwayAgain(): void
    {
        $provisioner = $this->provisioner();
        $admin = $provisioner->provision(self::person(), time());
        $admin->setPassword('$argon2i$v=19$m=65536,t=4,p=1$set-by-someone');

        self::assertStringStartsWith(JitProvisioner::PASSWORD_MARKER, (string) $provisioner->provision(self::person(), time() + 60)->getPassword());
    }

    public function testAnAccountSwitchedOffInTheAdminStaysOff(): void
    {
        $provisioner = $this->provisioner();
        $admin = $provisioner->provision(self::person(), time());
        $admin->setEnabled(false);

        $this->expectExceptionObject(new PortalSsoRefused('account_disabled'));
        $provisioner->provision(self::person(), time() + 60);
    }

    public function testAnAccountWhoseAdministratorIsGoneIsRefused(): void
    {
        $provisioner = $this->provisioner();
        $admin = $provisioner->provision(self::person(), time());
        unset($this->accounts->admins[(int) $admin->getId()]);

        $this->expectExceptionObject(new PortalSsoRefused('account_missing'));
        $provisioner->provision(self::person(), time() + 60);
    }

    public function testDisablingEndsSessionsAndLinksAndTheNextAllowedSignInRestoresIt(): void
    {
        $provisioner = $this->provisioner();
        $admin = $provisioner->provision(self::person(), time());
        $identity = $this->identities->bySubject(PortalKeys::ISSUER, Sso::SUBJECT);
        self::assertNotNull($identity);

        $provisioner->disable($identity, 'role_not_mapped', time() + 10);

        self::assertFalse($admin->isEnabled());
        self::assertTrue($identity->isDisabled());
        self::assertSame('role_not_mapped', $identity->getDisabledReason());
        self::assertSame(1, $identity->getEpoch(), 'every session ends');
        self::assertNotNull($this->portalLinks()[0]->getRevokedAt());
        self::assertSame('portal_sso_disabled', $this->portalLinks()[0]->getRevokeReason());

        $again = $provisioner->provision(self::person(), time() + 20);
        self::assertTrue($again->isEnabled());
        self::assertFalse($identity->isDisabled());
        self::assertNull($identity->getDisabledReason());
        self::assertSame(['jit_created', 'disabled', 'reenabled'], Sso::events($this->records));
        self::assertCount(2, $this->portalLinks(), 'a fresh link replaces the ended one');
    }

    public function testASingleNameIsTheFirstName(): void
    {
        $admin = $this->provisioner()->provision(self::person(name: 'Erika'), time());

        self::assertSame('Erika', $admin->getFirstName());
        self::assertNull($admin->getLastName());
    }

    public function testNoNameLeavesTheNameAlone(): void
    {
        $admin = $this->provisioner()->provision(self::person(name: ''), time());

        self::assertNull($admin->getFirstName());
    }

    public function testTheLogoutCounterMoves(): void
    {
        $identity = new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 7, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(1000));
        $identity->loggedOut(PortalLinkService::at(2000));

        self::assertSame(1, $identity->getEpoch());
        self::assertSame(2000, $identity->getLastLogoutAt()?->getTimestamp());
        self::assertSame(1000, $identity->getCreatedAt()->getTimestamp());
        self::assertNull($identity->getId());
        self::assertFalse($this->identities->isPortalAccount(null));
        self::assertNull($this->identities->byId(999));
    }
}
