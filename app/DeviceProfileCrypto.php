<?php

final class DeviceProfileCrypto
{
    /** Native public recipients: the hybrid ML-KEM-768 + X25519 one (age1pq1…),
     * which age 1.4+ and Prizrak-Box generate by default, and classic X25519
     * (age1…). Mihomo and Prizrak-Core decrypt both. age itself verifies the
     * Bech32 checksum. */
    public const RECIPIENT = 'age1(?:pq1[023456789acdefghjklmnpqrstuvwxyz]{1952}|[023456789acdefghjklmnpqrstuvwxyz]{58})';

    public static function recipient(string $value): bool
    {
        return preg_match('~^' . self::RECIPIENT . '$~D', $value) === 1;
    }

    public static function encrypt(string $plaintext, string $recipient): string
    {
        if (!self::recipient($recipient)) throw new InvalidArgumentException('Invalid age recipient');
        // Only ciphertext reaches this temporary descriptor. Redirecting stdout avoids
        // the stdin/stdout pipe deadlock with configurations larger than a pipe buffer.
        $out = tmpfile();
        if (!$out) throw new RuntimeException('Cannot allocate age output');
        try {
            $proc = proc_open(['age', '--armor', '--recipient', $recipient],
                [0 => ['pipe', 'r'], 1 => $out, 2 => ['file', '/dev/null', 'w']], $pipes);
            if (!is_resource($proc)) throw new RuntimeException('age unavailable');
            $sent = 0;
            try {
                while ($sent < strlen($plaintext)) {
                    $n = @fwrite($pipes[0], substr($plaintext, $sent, 16384));
                    if (!$n) break;
                    $sent += $n;
                }
            } finally {
                fclose($pipes[0]);
                $status = proc_close($proc);
            }
            rewind($out);
            $ciphertext = stream_get_contents($out);
            if ($status !== 0 || $sent !== strlen($plaintext) || !is_string($ciphertext)
                || !str_starts_with($ciphertext, "-----BEGIN AGE ENCRYPTED FILE-----\n")
                || !str_ends_with(rtrim($ciphertext), '-----END AGE ENCRYPTED FILE-----')) {
                throw new RuntimeException('age encryption failed');
            }
            return $ciphertext;
        } finally { fclose($out); }
    }

    /** Offline RSA-4096 v4 used by the Happ client (Remnawave SDK happ_crypt.py).
     * Happ's legacy documentation also contains the different v3 public key.
     */
    public static function happLocal(string $url): string
    {
        if (!str_starts_with($url, 'https://') || strlen($url) > 501) throw new InvalidArgumentException('Invalid Happ URL');
        $public = openssl_pkey_get_public('file://' . __DIR__ . '/happ-crypt4-public.pem');
        if (!$public || !openssl_public_encrypt($url, $sealed, $public, OPENSSL_PKCS1_PADDING)) {
            throw new RuntimeException('Happ encryption failed');
        }
        return 'happ://crypt4/' . base64_encode($sealed);
    }
}
