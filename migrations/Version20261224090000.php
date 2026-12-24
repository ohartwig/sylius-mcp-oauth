<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * koh/sylius-mcp-oauth: app_mcp_refresh_token.family_started_at records when
 * the administrator consented, so that refreshing can end (refresh_family_ttl).
 * Nullable: existing rows count from their own creation.
 */
final class Version20261224090000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'koh/sylius-mcp-oauth: app_mcp_refresh_token.family_started_at';
    }

    public function up(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_mcp_refresh_token ADD family_started_at DATETIME DEFAULT NULL COMMENT \'(DC2Type:datetime_immutable)\'');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_mcp_refresh_token DROP family_started_at');
    }
}
