<?php

// Парные пресеты xray vlessenc. REALITY-ключи сюда не входят.
final class VlessEncryption
{
    public const MODES = ['native', 'xorpub', 'random'];
    public const KEY_BYTES = ['x25519' => [32, 32], 'mlkem768' => [64, 1184]];

    public static function parseOutput(string $output): array
    {
        $result = [];
        preg_match_all('~^Authentication: (X25519|ML-KEM-768)[^\r\n]*\R'
            . '"decryption": "([^"\r\n]+)"\R"encryption": "([^"\r\n]+)"~m', $output, $matches, PREG_SET_ORDER);
        foreach ($matches as $match) {
            $auth = $match[1] === 'X25519' ? 'x25519' : 'mlkem768';
            $settings = ['auth' => $auth, 'mode' => 'native', 'decryption' => $match[2], 'encryption' => $match[3]];
            if (self::pair($settings) !== null) {
                $result[$auth] = $settings;
            }
        }
        return $result;
    }

    // $halves=false — только синтаксис и длины: сервер работает со своей
    // половиной, и несогласованная пара не должна блокировать каждый
    // перезапуск Xray. Выдача клиентам и повторное включение сверяют обе.
    public static function pair(array $settings, bool $halves = true): ?array
    {
        $auth = $settings['auth'] ?? '';
        $mode = $settings['mode'] ?? 'native';
        if (!is_string($auth) || !isset(self::KEY_BYTES[$auth]) || !in_array($mode, self::MODES, true)) {
            return null;
        }
        $pair = $raw = [];
        foreach (['decryption' => '600s', 'encryption' => '0rtt'] as $field => $time) {
            $value = $settings[$field] ?? null;
            if (!is_string($value) || !preg_match('~^mlkem768x25519plus\.native\.' . $time . '\.([A-Za-z0-9_-]+)$~D', $value, $match)) {
                return null;
            }
            $key = base64_decode(strtr($match[1], '-_', '+/'), true);
            $length = self::KEY_BYTES[$auth][$field === 'decryption' ? 0 : 1];
            if ($key === false || strlen($key) !== $length
                || rtrim(strtr(base64_encode($key), '+/', '-_'), '=') !== $match[1]) {
                return null;
            }
            $pair[$field] = str_replace('.native.', '.' . $mode . '.', $value);
            $raw[$field] = $key;
        }
        return $halves && self::halvesMatch($auth, $raw['decryption'], $raw['encryption']) === false ? null : $pair;
    }

    // Половины из разных пар проходили проверку длины и синтаксиса, а клиенты
    // теряли связь (аудит 07.12.2026, E03). X25519: открытый ключ выводится из
    // закрытого через openssl (sodium в образе php нет). ML-KEM-768: весь
    // ключ клиента выводится из seed тем же openssl. null — нечем проверить.
    public static function halvesMatch(string $auth, string $secret, string $public): ?bool
    {
        if ($auth === 'mlkem768') {
            // Полный ключ клиента (1184 байта) выводит из seed OpenSSL 3.5+:
            // PKCS#8 ML-KEM-768 в форме «только seed» (IETF LAMPS). Сверено с
            // `xray mlkem768 -i` на стенде. Старый OpenSSL ML-KEM не знает —
            // тогда сверяем хотя бы rho: SHA3-512(d‖k=3)[:32] = хвост ключа.
            $der = hex2bin('3054020100300b0609608648016503040402044280') . "\x40" . $secret;
            $key = strlen($secret) === 64 && function_exists('openssl_pkey_get_private') ? @openssl_pkey_get_private(
                "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n") : false;
            if ($key === false) while (openssl_error_string() !== false); // OpenSSL без ML-KEM: не оставлять ошибки в очереди
            $spki = $key === false ? '' : (string) base64_decode(preg_replace('~-----[^-]+-----|\s~', '', (string) (openssl_pkey_get_details($key)['key'] ?? '')));
            if (strlen($spki) > 1184) {
                return hash_equals(substr($spki, -1184), $public);
            }
            return hash_equals(substr(hash('sha3-512', substr($secret, 0, 32) . "\x03", true), 0, 32), substr($public, -32));
        }
        $key = function_exists('openssl_pkey_get_private') ? @openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n"
            . base64_encode(hex2bin('302e020100300506032b656e04220420') . $secret) . "\n-----END PRIVATE KEY-----\n") : false;
        $details = $key === false ? [] : (openssl_pkey_get_details($key) ?: []);
        $derived = $details['x25519']['pub_key'] ?? null;
        // Поле x25519 появилось в PHP 8.4; раньше ключ есть только в SPKI
        // (PEM 'key', 44 байта: заголовок и 32 байта открытого ключа).
        if (!is_string($derived)) {
            $spki = (string) base64_decode(preg_replace('~-----[^-]+-----|\s~', '', (string) ($details['key'] ?? '')));
            $derived = strlen($spki) === 44 ? substr($spki, -32) : null;
        }
        return is_string($derived) ? hash_equals($derived, $public) : null;
    }

    public static function applyServer(array &$config, array $pac): bool
    {
        if (($config['inbounds'][0]['protocol'] ?? '') !== 'vless') {
            unset($config['inbounds'][0]['settings']['decryption']);
            return true;
        }
        if (!isset($pac['vless_encryption'])) {
            // Старые установки и вручную импортированный decryption сохраняем.
            $config['inbounds'][0]['settings']['decryption'] ??= 'none';
            return true;
        }
        $settings = $pac['vless_encryption'];
        if (!is_array($settings)) {
            return false;
        }
        $decryption = 'none';
        if (!empty($settings['enabled'])) {
            $pair = self::pair($settings, false);
            if ($pair === null || !empty($config['inbounds'][0]['settings']['fallbacks'])) {
                return false;
            }
            // Даже пустой fallbacks несовместим с Encryption в Build() Xray.
            unset($config['inbounds'][0]['settings']['fallbacks']);
            $decryption = $pair['decryption'];
        }
        $config['inbounds'][0]['settings']['decryption'] = $decryption;
        return true;
    }

    // null означает рассинхронизацию: выдавать encryption=none в этом случае нельзя.
    public static function client(array $config, array $pac): ?string
    {
        if (($config['inbounds'][0]['protocol'] ?? 'vless') !== 'vless') {
            return 'none';
        }
        $decryption = $config['inbounds'][0]['settings']['decryption'] ?? 'none';
        if ($decryption === 'none') {
            return empty($pac['vless_encryption']['enabled']) ? 'none' : null;
        }
        $settings = $pac['vless_encryption'] ?? [];
        $pair = is_array($settings) ? self::pair($settings) : null;
        return $pair !== null && !empty($settings['enabled']) && $pair['decryption'] === $decryption
            ? $pair['encryption'] : null;
    }
}
