<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * koh/sylius-mcp-oauth 3.5: portal sign-in to the admin.
 *
 * app_portal_sso_identity: the administrator account a portal person was
 * given just in time, keyed by (issuer, subject); one row per account. No
 * foreign key to sylius_admin_user, like the other tables of the bundle.
 */
final class Version20261208120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'koh/sylius-mcp-oauth: portal sign-in identities (app_portal_sso_identity)';
    }

    public function up(Schema $schema): void
    {
        $this->addSql(<<<'SQL'
            CREATE TABLE app_portal_sso_identity (
                id INT AUTO_INCREMENT NOT NULL,
                issuer VARCHAR(255) NOT NULL,
                subject VARCHAR(255) NOT NULL,
                admin_user_id INT NOT NULL,
                organisation VARCHAR(255) NOT NULL,
                tenant VARCHAR(255) DEFAULT NULL,
                org_role VARCHAR(64) NOT NULL,
                epoch INT NOT NULL,
                created_at DATETIME NOT NULL COMMENT '(DC2Type:datetime_immutable)',
                last_login_at DATETIME DEFAULT NULL COMMENT '(DC2Type:datetime_immutable)',
                last_logout_at DATETIME DEFAULT NULL COMMENT '(DC2Type:datetime_immutable)',
                disabled_at DATETIME DEFAULT NULL COMMENT '(DC2Type:datetime_immutable)',
                disabled_reason VARCHAR(64) DEFAULT NULL,
                UNIQUE INDEX UNIQ_portal_sso_identity_subject (issuer, subject),
                UNIQUE INDEX UNIQ_portal_sso_identity_admin (admin_user_id),
                PRIMARY KEY(id)
            ) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_unicode_ci` ENGINE = InnoDB
        SQL);
    }

    public function down(Schema $schema): void
    {
        $this->addSql('DROP TABLE app_portal_sso_identity');
    }
}
