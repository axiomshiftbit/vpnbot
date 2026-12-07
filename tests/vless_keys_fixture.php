<?php
// Согласованная тестовая пара VLESS Encryption, как у xray vlessenc: бот
// сверяет половины пары (VlessEncryption::halvesMatch), случайные не подходят.
function vlessTestKeys(string $auth): array
{
    $b64 = static fn(string $raw) => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    if ($auth === 'mlkem768') {
        // Настоящий ключ клиента из seed (OpenSSL 3.5+, как в образе php). Без
        // ML-KEM в OpenSSL бот сверяет только rho = SHA3-512(d‖3)[:32] — тогда
        // и фикстура строит ключ с верным rho.
        $seed = random_bytes(64);
        $key = @openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode(
            hex2bin('3054020100300b0609608648016503040402044280') . "\x40" . $seed), 64, "\n") . "-----END PRIVATE KEY-----\n");
        $spki = $key === false ? '' : (string) base64_decode(preg_replace('~-----[^-]+-----|\s~', '', (string) (openssl_pkey_get_details($key)['key'] ?? '')));
        $public = strlen($spki) > 1184 ? substr($spki, -1184)
            : random_bytes(1152) . substr(hash('sha3-512', substr($seed, 0, 32) . "\x03", true), 0, 32);
        return [$b64($seed), $b64($public)];
    }
    $secret = random_bytes(32);
    if (function_exists('sodium_crypto_scalarmult_base')) return [$b64($secret), $b64(sodium_crypto_scalarmult_base($secret))];
    $key = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . base64_encode(hex2bin('302e020100300506032b656e04220420') . $secret) . "\n-----END PRIVATE KEY-----\n");
    return [$b64($secret), $b64(openssl_pkey_get_details($key)['x25519']['pub_key'])];
}
