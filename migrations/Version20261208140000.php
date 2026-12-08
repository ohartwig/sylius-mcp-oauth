<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * koh/sylius-mcp-oauth 3.5.x: app_portal_sso_identity.disabled_admin records
 * whether the bundle switched the administrator off when it disabled the
 * identity, so a later sign-in switches back on only what the bundle itself
 * switched off.
 */
final class Version20261208140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'koh/sylius-mcp-oauth: app_portal_sso_identity.disabled_admin';
    }

    public function up(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_portal_sso_identity ADD disabled_admin TINYINT(1) DEFAULT 0 NOT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_portal_sso_identity DROP disabled_admin');
    }
}
