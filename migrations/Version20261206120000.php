<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * koh/sylius-mcp-oauth 3.4: portal token exchange (RFC 8693).
 *
 * - app_mcp_portal_link: account links an administrator created from a
 *   portal link request.
 * - app_mcp_portal_jti: spent `jti`s of subject tokens and link requests;
 *   the unique key is the replay guard.
 * - app_mcp_access_token: the link, exchange id and actor of an exchanged
 *   token. All nullable; existing tokens are untouched.
 *
 * No foreign keys to sylius_admin_user, like the other tables of the bundle:
 * the token endpoint and the authenticator re-check the account on every use.
 */
final class Version20261206120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'koh/sylius-mcp-oauth: portal token exchange (account links, jti replay guard, exchanged-token columns)';
    }

    public function up(Schema $schema): void
    {
        $this->addSql(<<<'SQL'
            CREATE TABLE app_mcp_portal_link (
                id INT AUTO_INCREMENT NOT NULL,
                issuer VARCHAR(255) NOT NULL,
                subject VARCHAR(255) NOT NULL,
                organisation VARCHAR(255) NOT NULL,
                admin_user_id INT NOT NULL,
                ceiling_scopes JSON NOT NULL,
                label VARCHAR(255) NOT NULL,
                link_request_jti VARCHAR(128) NOT NULL,
                created_at DATETIME NOT NULL COMMENT '(DC2Type:datetime_immutable)',
                expires_at DATETIME NOT NULL COMMENT '(DC2Type:datetime_immutable)',
                revoked_at DATETIME DEFAULT NULL COMMENT '(DC2Type:datetime_immutable)',
                revoked_by INT DEFAULT NULL,
                revoke_reason VARCHAR(32) DEFAULT NULL,
                last_used_at DATETIME DEFAULT NULL COMMENT '(DC2Type:datetime_immutable)',
                INDEX idx_mcp_portal_link_admin (admin_user_id),
                INDEX idx_mcp_portal_link_subject (subject),
                PRIMARY KEY(id)
            ) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_unicode_ci` ENGINE = InnoDB
        SQL);
        $this->addSql(<<<'SQL'
            CREATE TABLE app_mcp_portal_jti (
                id INT AUTO_INCREMENT NOT NULL,
                issuer_hash VARCHAR(64) NOT NULL,
                kind VARCHAR(16) NOT NULL,
                jti VARCHAR(128) NOT NULL,
                expires_at INT NOT NULL,
                created_at INT NOT NULL,
                UNIQUE INDEX UNIQ_app_mcp_portal_jti (issuer_hash, kind, jti),
                INDEX idx_mcp_portal_jti_expires (expires_at),
                PRIMARY KEY(id)
            ) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_unicode_ci` ENGINE = InnoDB
        SQL);
        $this->addSql(<<<'SQL'
            ALTER TABLE app_mcp_access_token
                ADD portal_link_id INT DEFAULT NULL,
                ADD exchange_id VARCHAR(128) DEFAULT NULL,
                ADD act JSON DEFAULT NULL,
                ADD INDEX idx_mcp_token_portal_link (portal_link_id)
        SQL);
    }

    public function down(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_mcp_access_token DROP INDEX idx_mcp_token_portal_link, DROP portal_link_id, DROP exchange_id, DROP act');
        $this->addSql('DROP TABLE app_mcp_portal_jti');
        $this->addSql('DROP TABLE app_mcp_portal_link');
    }
}
