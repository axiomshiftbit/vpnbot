<?php

// Встроенная страница подписки, страница 404 и порядок лимитера — через
// настоящий HTTP: проверяются заголовки, разметка и файл счётчиков.
require_once __DIR__ . '/../app/bot.php';

if (getenv('VPNBOT_PAGE_TEST_DIR') !== false) {
    class PageHttpBot extends Bot
    {
        public function getPacConf() { return ['transport' => 'Websocket', 'hwid_limit_enabled' => isset($_GET['hwid']), 'subtoken_strict' => 1] + self::PAC_DEFAULTS; }
        public function getXray() { return ['inbounds' => [['settings' => ['clients' => [['id' => 'page-credential', 'subtoken' => 'page-token', 'time' => time() + 90000,
            'email' => "Имя \"><script>alert(1)</script>' onx=1", 'traffic' => 10 << 30]]]]]]; }
        public function getXrayStats() { return ['users' => [['global' => ['download' => 1 << 30, 'upload' => 0], 'session' => ['download' => 0, 'upload' => 0]]]]; }
        public function xrayProtocolUsage(array $client): array { return ['upload' => 0, 'download' => 0]; }
        public function getDomain($cdn = false) { return 'vpn.example.test'; }
        public function nginxGetTypeCert() { return 'letsencrypt'; }
        public function getHashBot($notset = false) { return 'testhash'; }
        public function recordSubClient(array $client): void {}
        public function subRateFile(): string { return getenv('VPNBOT_PAGE_TEST_DIR') . '/rate.json'; }
        protected function subscriptionPageTemplate(): string { return __DIR__ . '/absent-subscription-template'; }
    }
    $bot = (new ReflectionClass(PageHttpBot::class))->newInstanceWithoutConstructor();
    $bot->language = 'ru';
    if (isset($_GET['s'])) $bot->subVless(); else $bot->sub();
    exit;
}

$checks = 0;
$check = static function (bool $ok, string $label) use (&$checks): void {
    $checks++;
    if (!$ok) throw new RuntimeException($label);
};
$dir = sys_get_temp_dir() . '/sub-page-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$probe = stream_socket_server('tcp://127.0.0.1:0');
$address = stream_socket_get_name($probe, false);
fclose($probe);
$server = proc_open([PHP_BINARY, '-d', 'error_reporting=32767', '-S', $address, __FILE__], [['file', '/dev/null', 'r'], ['file', "$dir/log", 'a'], ['file', "$dir/log", 'a']], $pipes,
    null, ['VPNBOT_PAGE_TEST_DIR' => $dir, 'PATH' => getenv('PATH')]);
$get = static function (string $query, array $headers = ['User-Agent: Mozilla/5.0 (Windows NT 10.0)']) use ($address): array {
    $ch = curl_init("http://$address/pactesthash/sub?$query");
    $seen = [];
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => 20,
        CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$seen) {
            if (str_contains($line, ':')) { [$k, $v] = explode(':', $line, 2); $seen[strtolower($k)] = trim($v); }
            return strlen($line);
        }]);
    $body = (string) curl_exec($ch);
    return [curl_getinfo($ch, CURLINFO_HTTP_CODE), $seen, $body];
};
try {
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', (int) substr($address, strrpos($address, ':') + 1)); $i++) usleep(50000);
    [$code, $h, $html] = $get('id=page-token');
    $check($code === 200 && preg_match("~^default-src 'none'; script-src 'nonce-([A-Za-z0-9+/=]{24})'; style-src 'nonce-\\1'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'$~D", $h['content-security-policy'], $m) === 1, 'CSP: только одноразовый nonce, без внешних адресов');
    $check($h['cache-control'] === 'no-store, no-cache, must-revalidate' && $h['referrer-policy'] === 'no-referrer' && $h['x-content-type-options'] === 'nosniff', 'Защитные заголовки подписки на месте');
    $check(substr_count($html, 'nonce="' . $m[1] . '"') === 2 && substr_count($html, '<script') === 1 && substr_count($html, '<style') === 1, 'Скрипт и стиль — по одному, оба с nonce');
    $check($get('id=page-token')[1]['content-security-policy'] !== $h['content-security-policy'], 'Nonce меняется на каждый запрос');
    $check(!str_contains($html, '<script>alert') && !preg_match('~<[^>]*\son\w+=|<[^>]*\sstyle=|javascript:~i', $html), 'Имя клиента экранировано, встроенных обработчиков и стилей нет');
    $check(!str_contains($html, 'page-credential') && !preg_match('~(?:vless|trojan|vmess|ss)://|privateKey|publicKey|uuid~i', $html), 'Ключей и готовых профилей на странице нет');
    preg_match_all('~\b(?:href|src)="([^"]+)"~', $html, $urls);
    $foreign = array_filter($urls[1], static fn($u) => !str_starts_with($u, 'https://vpn.example.test/pactesthash?') && !str_starts_with($u, 'data:image/png;base64,'));
    $check(count($urls[1]) > 12 && !$foreign, 'Все ссылки ведут на свой домен');
    $check(preg_match('~id="windows" checked~', $html) === 1 && preg_match_all('~ checked~', $html) === 1, 'Система выбрана по браузеру');
    foreach (['v', 'sr', 'si', 'st', 'h', 'happ', 'happjson', 'pb', 'k', 'c', 'rh', 'incy'] as $app) $check(str_contains($html, "r=$app&amp;s=page-token"), "Импорт $app на странице");
    preg_match_all('~<code>([^<]+)</code>~', $html, $manual);
    $types = array_map(static fn($u) => unserialize(base64_decode(strtr(basename($u), '-_', '+/')), ['allowed_classes' => false]), $manual[1]);
    $check(array_column($types, 't') === ['vl', 's', 'si', 'cl'] && array_unique(array_column($types, 's')) === ['page-token'], 'Адреса для ручной настройки');
    $check(str_contains($html, '1 GB') && str_contains($html, '9 GB') && str_contains($html, 'lang="ru"'), 'Расход, остаток и язык бота');
    if (trim((string) shell_exec('command -v qrencode')) !== '') $check(preg_match('~data:image/png;base64,([^"]+)~', $html, $qr) === 1 && str_starts_with(base64_decode($qr[1]), "\x89PNG"), 'QR-код страницы');
    foreach (['en-US,en;q=0.9' => 'en', 'ru' => 'ru', 'de-DE,ru;q=0.5' => 'ru', '"><script>' => 'ru', 'english' => 'ru'] as $accept => $want) {
        $check(str_contains($get('id=page-token', ['User-Agent: Mozilla/5.0', "Accept-Language: $accept"])[2], "<html lang=\"$want\">"), "Язык для $accept");
    }

    [$code, $h, $html] = $get('id=page-token&hwid=1');
    $check($code === 200 && !str_contains($html, '<code>') && !str_contains($html, 'r=happ') && str_contains($html, '/devices') && str_contains($h['content-security-policy'], "script-src 'nonce-"), 'Лимит устройств: только защищённый вариант');
    $check($get('id=page-token&hwid=1', ['User-Agent: v2rayNG/1.0', 'Accept: */*'])[0] === 429, 'Лимит устройств: приложению без HWID страница не выдаётся');

    [$code, $h] = $get('id=wrong');
    $check($code === 404 && $h['content-security-policy'] === "default-src 'none'; frame-ancestors 'none'", 'Страница 404 с CSP');

    // Случайные sid не заводят записей и не сбрасывают счётчик промахов.
    foreach (['id', 's'] as $param) {
        file_put_contents("$dir/rate.json", '{}');
        $codes = [];
        for ($i = 0; $i < 25; $i++) $codes[] = $get("$param=random$i")[0];
        $check(count(json_decode(file_get_contents("$dir/rate.json"), true)) === 1 && $codes[19] === 404 && $codes[20] === 429, "Перебор $param: одна запись и отказ после 20 промахов");
        $check($param === 's' || $get('id=page-token')[0] === 200, 'Действующая ссылка при этом работает');
    }
    for ($i = 0; $i < 31; $i++) $code = $get('id=page-token')[0];
    $check($code === 429, 'Лимит подписки действует и на страницу');
    $check(!preg_match('~Warning|Deprecated|Fatal|Notice~', file_get_contents("$dir/log")), 'Без предупреждений PHP');
} finally {
    proc_terminate($server);
    array_map('unlink', glob("$dir/*"));
    rmdir($dir);
}
echo "subscription_page_test OK: $checks checks\n";
