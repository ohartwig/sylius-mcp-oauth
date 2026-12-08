<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\PortalSso;

/**
 * A logout token's jti was spent by a concurrent delivery while this one was
 * being processed; rolls this delivery's transaction back.
 *
 * @internal
 */
final class LogoutAlreadyDone extends \RuntimeException
{
}
