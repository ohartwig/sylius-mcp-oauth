<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusMcpOAuth\Tests\PortalSso;

/** A self-signed P-384 pod certificate and its key in temporary files, once per process. */
final class ClientKeyFiles
{
    /** @var array{string, string}|null */
    private static ?array $files = null;

    /**
     * @return array{string, string} key file, certificate file
     */
    public static function files(): array
    {
        if (null !== self::$files) {
            return self::$files;
        }
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        \assert(false !== $key);
        $csr = openssl_csr_new(['commonName' => 'app'], $key, ['digest_alg' => 'sha384']);
        \assert(false !== $csr && true !== $csr);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha384']);
        \assert(false !== $certificate);
        openssl_x509_export($certificate, $certPem);
        openssl_pkey_export($key, $keyPem);
        $keyFile = (string) tempnam(sys_get_temp_dir(), 'koh-sso-key');
        $certFile = (string) tempnam(sys_get_temp_dir(), 'koh-sso-crt');
        file_put_contents($keyFile, $keyPem);
        file_put_contents($certFile, $certPem);
        register_shutdown_function(static function () use ($keyFile, $certFile): void {
            @unlink($keyFile);
            @unlink($certFile);
        });

        return self::$files = [$keyFile, $certFile];
    }
}
