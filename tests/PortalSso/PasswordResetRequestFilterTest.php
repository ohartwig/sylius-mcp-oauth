<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

use Doctrine\Persistence\ObjectRepository;
use Koh\SyliusMcpOAuth\Entity\PortalSsoIdentity;
use Koh\SyliusMcpOAuth\PortalExchange\PortalLinkService;
use Koh\SyliusMcpOAuth\PortalSso\PasswordResetRequestFilter;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoAudit;
use Koh\SyliusMcpOAuth\PortalSso\PortalSsoIdentities;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\Database;
use Koh\SyliusMcpOAuth\Tests\PortalExchange\PortalKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Sylius\Bundle\CoreBundle\Command\Admin\Account\RequestResetPasswordEmail;
use Sylius\Component\Core\Model\AdminUser;
use Sylius\Component\Core\Model\AdminUserInterface;
use Symfony\Component\DependencyInjection\Compiler\DecoratorServicePass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;

/**
 * "Forgotten password" for a portal account answers like an unknown
 * address: Sylius's handler is never reached, so no token, no mail and no
 * 500 from a mail rendered without a token.
 */
#[CoversClass(PasswordResetRequestFilter::class)]
final class PasswordResetRequestFilterTest extends TestCase
{
    /** @var list<string> */
    private array $handled = [];

    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    private array $records = [];

    /** @var array<string, AdminUserInterface> by canonical e-mail */
    private array $admins = [];

    private PortalSsoIdentities $identities;

    protected function setUp(): void
    {
        $this->identities = new PortalSsoIdentities(Database::entityManager());
        $this->admins['local@example.com'] = self::admin(7, 'local@example.com');
        $this->admins['renamed@example.com'] = self::admin(100, 'renamed@example.com');
        $this->identities->save(new PortalSsoIdentity(PortalKeys::ISSUER, Sso::SUBJECT, 100, PortalKeys::ORGANISATION, null, 'owner', PortalLinkService::at(time())));
    }

    private static function admin(int $id, string $email): AdminUser
    {
        $admin = new AdminUser();
        (new \ReflectionProperty(AdminUser::class, 'id'))->setValue($admin, $id);
        $admin->setEmail($email);
        $admin->setEmailCanonical($email);

        return $admin;
    }

    private function filter(): PasswordResetRequestFilter
    {
        $repository = $this->createStub(ObjectRepository::class);
        $repository->method('findOneBy')->willReturnCallback(fn (array $criteria): ?AdminUserInterface => $this->admins[$criteria['emailCanonical']] ?? null);

        return new PasswordResetRequestFilter(
            function (RequestResetPasswordEmail $message): void {
                $this->handled[] = $message->email;
            },
            $repository,
            $this->identities,
            new PortalSsoAudit(Sso::logger($this->records)),
        );
    }

    public function testAPortalAddressNeverReachesSylius(): void
    {
        ($this->filter())(new RequestResetPasswordEmail(' Portal-0123456789AB@Portal-SSO.invalid '));

        self::assertSame([], $this->handled);
        self::assertSame(['refused:password_reset_request'], Sso::events($this->records));
    }

    public function testAPortalAccountWithAnotherAddressNeverReachesSylius(): void
    {
        ($this->filter())(new RequestResetPasswordEmail('Renamed@example.com'));

        self::assertSame([], $this->handled);
        self::assertSame(100, $this->records[0]['context']['admin_user_id']);
    }

    public function testEveryoneElseGoesOnToSylius(): void
    {
        ($this->filter())(new RequestResetPasswordEmail('local@example.com'));
        ($this->filter())(new RequestResetPasswordEmail('nobody@example.com'));

        self::assertSame(['local@example.com', 'nobody@example.com'], $this->handled);
        self::assertSame([], $this->records);
    }

    public function testTheDecoratorTakesOverTheHandlersMessengerTag(): void
    {
        $container = new ContainerBuilder();
        $container->setDefinition(PasswordResetRequestFilter::SYLIUS_HANDLER, (new Definition(\stdClass::class))->addTag('messenger.message_handler', ['bus' => 'sylius.command_bus']));
        $container->setDefinition(PasswordResetRequestFilter::class, (new Definition(PasswordResetRequestFilter::class))
            ->setDecoratedService(PasswordResetRequestFilter::SYLIUS_HANDLER, null, 0, ContainerInterface::IGNORE_ON_INVALID_REFERENCE)
            ->setArguments([new Reference('.inner')]));

        (new DecoratorServicePass())->process($container);

        $handler = $container->findDefinition(PasswordResetRequestFilter::SYLIUS_HANDLER);
        self::assertSame(PasswordResetRequestFilter::class, $handler->getClass());
        self::assertSame([['bus' => 'sylius.command_bus']], $handler->getTag('messenger.message_handler'));
    }

    public function testWithoutSyliussHandlerThereIsNothingToDecorate(): void
    {
        $container = new ContainerBuilder();
        $container->setDefinition(PasswordResetRequestFilter::class, (new Definition(PasswordResetRequestFilter::class))
            ->setDecoratedService(PasswordResetRequestFilter::SYLIUS_HANDLER, null, 0, ContainerInterface::IGNORE_ON_INVALID_REFERENCE));

        (new DecoratorServicePass())->process($container);

        self::assertFalse($container->hasDefinition(PasswordResetRequestFilter::class));
    }
}
