<?php
// Согласованная тестовая пара VLESS Encryption, как у xray vlessenc: бот
// сверяет половины пары (VlessEncryption::halvesMatch), случайные не подходят.
function vlessTestKeys(string $auth): array
{
    $b64 = static fn(string $raw) => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    if ($auth === 'mlkem768') {
        // Ключ клиента заканчивается на rho = SHA3-512(d‖3)[:32]; остальное не сверяется.
        $seed = random_bytes(64);
        return [$b64($seed), $b64(random_bytes(1152) . substr(hash('sha3-512', substr($seed, 0, 32) . "\x03", true), 0, 32))];
    }
    $secret = random_bytes(32);
    if (function_exists('sodium_crypto_scalarmult_base')) return [$b64($secret), $b64(sodium_crypto_scalarmult_base($secret))];
    $key = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . base64_encode(hex2bin('302e020100300506032b656e04220420') . $secret) . "\n-----END PRIVATE KEY-----\n");
    return [$b64($secret), $b64(openssl_pkey_get_details($key)['x25519']['pub_key'])];
}
