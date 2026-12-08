<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * koh/sylius-mcp-oauth: an authorization code's client_id can be a Client ID
 * Metadata Document URL (up to 191 characters, the width the access and
 * refresh token tables already have).
 */
final class Version20261208160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'koh/sylius-mcp-oauth: app_mcp_authorization_code.client_id widened to 191 for URL client ids';
    }

    public function up(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_mcp_authorization_code MODIFY client_id VARCHAR(191) NOT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('ALTER TABLE app_mcp_authorization_code MODIFY client_id VARCHAR(64) NOT NULL');
    }
}
