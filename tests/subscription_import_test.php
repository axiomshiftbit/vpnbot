<?php

require_once __DIR__ . '/../app/bot.php';

// The real subscription dispatcher runs behind HTTP so Location headers, exits,
// authentication and the browser/HWID boundary are exercised together.
if (getenv('VPNBOT_IMPORT_TEST_SERVER') === '1') {
    class ImportHttpBot extends Bot
    {
        public string $hwidMode;
        public function getPacConf() { return ['hwid_limit_enabled' => $this->hwidMode === 'global',
            'subtoken_strict' => !isset($_GET['legacy']), 'transport' => 'Websocket', 'xray' => '',
            'clashtemplates' => ['mine' => self::bundledTemplate('clash', 'mihomo_cust_warp')],
            'singtemplates' => ['mine' => self::bundledTemplate('sing', '15_direct')],
            'relays' => ['north' => ['address' => 'relay.example.test', 'portmap' => [443 => 8443]]]] + self::PAC_DEFAULTS; }
        public function getXray() {
            return ['inbounds' => [['settings' => ['clients' => [[
                'id' => 'credential', 'subtoken' => 'subscription-token', 'email' => "Тест & # + ' <имя>\r\nX-Injected: yes",
                'off' => !empty($_GET['disabled']),
                'clashtemplate' => base64_encode('mine'), 'singtemplate' => base64_encode('mine'),
            ], [
                'id' => 'personal-uuid', 'subtoken' => 'personal-token', 'email' => 'personal', 'hwid_enabled' => $this->hwidMode === 'personal',
                'age_recipient' => getenv('VPNBOT_TEST_PUBLIC_RECIPIENT'), 'clashtemplate' => base64_encode('mine'),
            ]]]]]];
        }
        public function subDomain(array $pac): string { return 'example.test'; }
        public function nginxGetTypeCert() { return 'letsencrypt'; }
        public function getHashBot($notset = false) { return 'testhash'; }
        public function subTemplate(string $template, string $type, array $pac) {
            if ($template === 'mine') return parent::subTemplate($template, $type, $pac);
            return match ($type) {
                'clash' => ['proxies' => [['name' => '~outbound~', 'type' => 'vless', 'port' => 443]]],
                'v2ray' => ['outbounds' => [['tag' => '~outbound~', 'protocol' => 'vless', 'settings' => ['vnext' => [['port' => 443]]]]]],
                'sing' => ['outbounds' => [['tag' => '~outbound~', 'type' => 'vless', 'server_port' => 443]]],
            };
        }
        public function subRateLimit($sid, $scope = '') {}
        public function subscriptionCompatibilityError(array $xr, array $pac, string $type): string { return $type === 'si' && isset($_GET['enc']) ? 'vless encryption singbox' : ''; }
        public function realityRequiresMlkem(): bool { return isset($_GET['mlkem']); }
        public function linkXray($i, $s = false) { return 'trojan://credential@example.test:443'; }
        public function expandClientExt(array $client): array { return []; }
        public function recordSubClient(array $client): void {}
        public function getHwidDevicesByUser($uid) { return ['blocked' => ['blocked' => true]]; }
        public function hwidRegister(string $uid, string $hwid, int $limit, array $info): bool { return $hwid === 'test-device'; }
    }
    $bot = (new ReflectionClass(ImportHttpBot::class))->newInstanceWithoutConstructor();
    $bot->hwidMode = file_get_contents(getenv('VPNBOT_TEST_HWID_MODE'));
    if (($_GET['t'] ?? '') === 'vl') $bot->subVless();
    else $bot->subscription();
    exit;
}

$failed = 0;
function importAssert(bool $ok, string $message): void
{
    global $failed;
    if (!$ok) { $failed++; echo "FAIL: $message\n"; }
}

function importTarget(CurlHandle $ch, string $base, string $scheme): array
{
    $location = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
    parse_str((string) parse_url($location, PHP_URL_QUERY), $args);
    $url = $scheme === 'rabbithole' ? substr($location, strlen('rabbithole://add/')) : ($args['url'] ?? '');
    importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 302 && parse_url($location, PHP_URL_SCHEME) === $scheme
        && str_starts_with($url, "$base/"), "$scheme: redirect to an HTTPS subscription");
    $target = unserialize(base64_decode(strtr(basename($url), '-_', '+/'), true), ['allowed_classes' => false]);
    importAssert(is_array($target), "$scheme: valid locator");
    return is_array($target) ? $target : [];
}

$bot = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
$name = "🇷🇺 Тест & # + ' \" <имя>\r\n";
$relay = "Москва / 🇷🇺 & # + '";
$base = 'https://example.test/pactesthash';
$formats = ['v' => 's', 'sr' => 'vl', 'si' => 'si', 'st' => 'vl', 'h' => 'vl', 'happ' => 'vl', 'happcrypt' => 'vl', 'pb' => 'cl', 'happjson' => 'hj', 'k' => 'si', 'c' => 'cl', 'rh' => 'cl', 'incy' => 's'];
$schemes = ['v' => 'v2rayng', 'sr' => 'shadowrocket', 'si' => 'sing-box', 'st' => 'streisand',
    'h' => 'hiddify', 'happ' => 'happ', 'happcrypt' => 'happ', 'pb' => 'prizrak-box', 'happjson' => 'happ', 'k' => 'karing', 'c' => 'clash', 'rh' => 'rabbithole', 'incy' => 'incy'];
foreach (['', $relay] as $via) {
    $token = ['h' => 'testhash', 's' => 'subscription-token'];
    if ($via !== '') $token['relay'] = $via;
    foreach ($formats as $code => $format) {
        $link = $bot->subscriptionImportUrl($code, $base, $token, $name);
        importAssert(parse_url($link, PHP_URL_SCHEME) === $schemes[$code], "$code: registered client scheme");
        importAssert(!preg_match('/[\r\n<>"\x00]/', $link), "$code: no header/HTML injection");
        if (in_array($code, ['happ','happcrypt','happjson'], true)) {
            $sealed = str_starts_with($link, 'happ://crypt4/') ? base64_decode(substr($link, strlen('happ://crypt4/')), true) : false;
            importAssert(is_string($sealed) && strlen($sealed) === 512 && !str_contains($link, $base), 'Happ: local RSA-4096 envelope');
            continue;
        }
        parse_str((string) parse_url($link, PHP_URL_QUERY), $query);
        if (in_array($code, ['v', 'si', 'k', 'c', 'pb'], true)) {
            $url = $query['url'] ?? '';
        } elseif ($code === 'sr') {
            $url = base64_decode(explode('?', substr($link, strlen('shadowrocket://add/sub://')))[0], true);
            importAssert(($query['remark'] ?? '') === $name, 'Shadowrocket: subscription title');
        } elseif ($code === 'st') {
            $url = rawurldecode(explode('#', substr($link, strlen('streisand://import/')))[0]);
        } elseif ($code === 'h') {
            $url = explode('#', substr($link, strlen('hiddify://import/')))[0];
        } elseif ($code === 'incy') {
            $url = substr($link, strlen('incy://import/'));
        } else {
            $url = substr($link, strlen('rabbithole://add/'));
        }
        importAssert(str_starts_with($url, "$base/"), "$code: exact subscription origin");
        $segment = substr($url, strlen("$base/"));
        importAssert((bool) preg_match('/^[A-Za-z0-9_-]+$/', $segment), "$code: path survives slash/plus decoding");
        $decoded = unserialize(base64_decode(strtr($segment, '-_', '+/'), true), ['allowed_classes' => false]);
        importAssert($decoded === $token + ['t' => $format], "$code: locator, format and relay preserved");
        importAssert(!str_contains($url, 'credential'), "$code: no VPN credential in subscription locator");
        if (in_array($code, ['v', 'si', 'st'], true)) {
            $fragment = rawurldecode((string) parse_url($link, PHP_URL_FRAGMENT));
            if ($code === 'v') {
                importAssert(!preg_match('/[\s<>"#]/u', $fragment), 'v2rayNG: Android-decoded fragment remains valid in java.net.URI');
                $fragment = rawurldecode($fragment);
            }
            importAssert($fragment === $name, "$code: encoded profile title");
        } elseif ($code === 'h') {
            importAssert(parse_url($link, PHP_URL_FRAGMENT) === null, 'Hiddify: title comes from the UTF-8 Profile-Title header');
        } elseif (in_array($code, ['k', 'c'], true)) {
            importAssert(($query['name'] ?? '') === $name, "$code: name is a separate query parameter");
        }
    }
    $links = $bot->subscriptionImportLinks($base, 'subscription-token', $name, $via);
    importAssert(count($links) === count(array_diff_key($formats, ['happcrypt'=>true])), 'one button per format; legacy crypt4 alias still resolves');
    foreach ($links as $link) {
        preg_match('/href="([^"]+)"/', $link, $match);
        $url = html_entity_decode($match[1] ?? '', ENT_QUOTES, 'UTF-8');
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        importAssert(($query['relay'] ?? '') === $via, 'Telegram HTML: relay is not truncated');
        importAssert(($query['s'] ?? '') === 'subscription-token' && isset($formats[$query['r'] ?? '']), 'Telegram HTML: client and locator intact');
        importAssert(rawurldecode((string) parse_url($url, PHP_URL_FRAGMENT)) === $name, 'Telegram HTML: complex title intact');
    }
}

$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
$address = stream_socket_get_name($listener, false);
fclose($listener);
$log = tempnam(sys_get_temp_dir(), 'vpnbot-import-');
$identity = tempnam(sys_get_temp_dir(), 'vpnbot-import-key-');
$ciphertext = tempnam(sys_get_temp_dir(), 'vpnbot-import-age-');
$modeFile = tempnam(sys_get_temp_dir(), 'vpnbot-import-policy-');
file_put_contents($modeFile, 'personal');
exec('age-keygen > ' . escapeshellarg($identity) . ' 2>/dev/null', $unused, $keyStatus);
$recipient = trim((string) shell_exec('age-keygen -y ' . escapeshellarg($identity)));
importAssert($keyStatus === 0 && DeviceProfileCrypto::recipient($recipient), 'ephemeral recipient for the personal subscription');
$proc = proc_open([PHP_BINARY, '-S', $address, __FILE__], [0 => ['pipe', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes,
    null, array_merge(getenv(), ['VPNBOT_IMPORT_TEST_SERVER' => '1', 'VPNBOT_TEST_PUBLIC_RECIPIENT' => $recipient, 'VPNBOT_TEST_HWID_MODE' => $modeFile]));
try {
    for ($attempt = 0; $attempt < 100; $attempt++) {
        $socket = @stream_socket_client("tcp://$address", $errno, $error, 0.05);
        if ($socket) { fclose($socket); break; }
        usleep(50000);
    }
    foreach (array_keys($formats) as $code) {
        $ch = curl_init("http://$address/?t=s&s=subscription-token&r=$code");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 5]);
        $response = curl_exec($ch);
        importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 302, "$code: browser gets an app redirect before HWID registration");
        importAssert(str_contains((string) $response, 'Location: ' . $schemes[$code] . '://'), "$code: real HTTP Location");
        importAssert(!str_contains((string) $response, 'credential'), "$code: redirect does not expose VPN credentials");
    }
    // Karing: переключатель ML-KEM включает только ядро, которое его требует.
    // VLESS Encryption не закрывает импорт в Hiddify, но закрывает sing-box и Karing.
    foreach ([['k&mlkem=1', 302, true], ['k', 302, false], ['si&mlkem=1', 302, false], ['h&mlkem=1', 302, false],
        ['h&enc=1', 302, false], ['si&enc=1', 404, false], ['k&enc=1', 404, false]] as [$query, $status, $hint]) {
        $ch = curl_init("http://$address/?t=s&s=subscription-token&r=$query");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 5]);
        $response = (string) curl_exec($ch);
        importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === $status, "$query: import availability");
        importAssert(preg_match('~^Location: karing://\S+&support-x25519mlkem768=true\r?$~m', $response) === (int) $hint
            && str_contains($response, 'mlkem768') === $hint, "$query: Karing ML-KEM switch");
    }
    // Follow the actual redirect and download the same profile a manual link would return.
    foreach (['', 'north'] as $via) {
        $relayQuery = $via ? "&relay=$via" : '';
        foreach (['cl' => ['pb', 'c', 'rh'], 'si' => ['si', 'k']] as $type => $apps) {
            $ch = curl_init("http://$address/?t=$type&s=subscription-token$relayQuery");
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
            $manual = curl_exec($ch);
            $node = $type === 'cl' ? yaml_parse($manual)['proxies'][0] : json_decode($manual, true)['outbounds'][0];
            importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200 && str_contains($manual, 'warpSOCKS5')
                && $node['server'] === ($via ? 'relay.example.test' : 'example.test')
                && ($node['port'] ?? $node['server_port']) === ($via ? 8443 : 443), "$type / $via: selected template and endpoint");
            foreach ($apps as $app) {
                curl_setopt($ch, CURLOPT_URL, "http://$address/?t=s&s=subscription-token&r=$app$relayQuery");
                curl_exec($ch);
                $target = importTarget($ch, $base, $schemes[$app]);
                curl_setopt($ch, CURLOPT_URL, "http://$address/?" . http_build_query($target));
                $body = curl_exec($ch);
                importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200 && $body === $manual, "$app / $via: full profile matches manual download");
            }
        }
    }
    foreach ([['t=s&s=subscription-token', 200], ['t=s&s=subscription-token&r=w', 410],
        ['t=s&s=credential&r=sr', 404], ['t=s&s=subscription-token&r=sr&disabled=1', 404],
        ['t=s&s=unknown&r=v', 404]] as [$query, $status]) {
        $ch = curl_init("http://$address/?$query");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
        curl_exec($ch);
        importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === $status, 'HWID and strict/disabled subscription gates remain enforced');
    }
    foreach ([
        ['t=vl&s=personal-uuid', 404], ['t=s&s=personal-uuid&r=sr', 404],
        ['t=vl&s=personal-token', 403], ['t=s&s=personal-token', 403],
        ['t=s&s=personal-token&r=sr', 403],
        ['t=vl&s=credential', 200],
    ] as [$query, $status]) {
        $ch = curl_init("http://$address/?legacy=1&$query");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['X-HWID: test-device'], CURLOPT_TIMEOUT => 5]);
        curl_exec($ch);
        importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === $status, "$query: individual HWID with global and strict modes off");
    }
    $ch = curl_init("http://$address/?legacy=1&t=s&s=personal-token&r=pb");
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
    curl_exec($ch);
    $target = importTarget($ch, $base, 'prizrak-box');
    importAssert(($target['t'] ?? '') === 'cla' && ($target['s'] ?? '') === 'personal-token', 'Prizrak import targets this client’s encrypted subscription');

    $ch = curl_init("http://$address/?legacy=1&t=cla&s=personal-token");
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
    $body = curl_exec($ch);
    importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 429 && $body === '', 'age subscription requires the personal device header');
    curl_setopt($ch, CURLOPT_HTTPHEADER, ['X-HWID: test-device']);
    $body = curl_exec($ch);
    importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200 && str_starts_with((string) $body, '-----BEGIN AGE ENCRYPTED FILE-----'),
        'identified device receives an armored age subscription');
    file_put_contents($ciphertext, (string) $body);
    $yaml = shell_exec('age --decrypt -i ' . escapeshellarg($identity) . ' ' . escapeshellarg($ciphertext) . ' 2>/dev/null');
    $profile = $yaml ? yaml_parse($yaml) : null;
    importAssert(($profile['proxies'][0]['uuid'] ?? '') === 'personal-uuid', 'only the assigned account appears in the decrypted profile');
    foreach (['personal', 'global'] as $mode) {
        file_put_contents($modeFile, $mode);
        $ch = curl_init("http://$address/?t=s&s=personal-token&r=pb&relay=north");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
        curl_exec($ch);
        $target = importTarget($ch, $base, 'prizrak-box');
        importAssert(($target['t'] ?? '') === 'cla' && ($target['relay'] ?? '') === 'north', "$mode: encrypted relay import");
        foreach (['cla', 'cl', 'clj', 'si', 'vl', 's', 'hj'] as $type) {
            $target['t'] = $type;
            curl_setopt($ch, CURLOPT_URL, "http://$address/?" . http_build_query($target));
            foreach ([[], ['X-HWID: unknown'], ['X-HWID: blocked'], ['X-HWID: test-device']] as $headers) {
                curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
                $body = curl_exec($ch);
                $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
                if ($type === 'cla' && $headers === ['X-HWID: test-device']) {
                    importAssert($status === 200 && str_starts_with((string) $body, '-----BEGIN AGE ENCRYPTED FILE-----'),
                        "$mode: registered device gets only age");
                    file_put_contents($ciphertext, $body);
                    $yaml = shell_exec('age --decrypt -i ' . escapeshellarg($identity) . ' ' . escapeshellarg($ciphertext) . ' 2>/dev/null');
                    $node = yaml_parse($yaml)['proxies'][0];
                    importAssert($node['server'] === 'relay.example.test' && $node['port'] === 8443 && $node['uuid'] === 'personal-uuid'
                        && str_contains($yaml, 'warpSOCKS5'), "$mode: encrypted template retains relay and user");
                } else {
                    $expected = !$headers || ($type === 'cla' && $headers === ['X-HWID: unknown']) ? 429 : 403;
                    importAssert($status === $expected && $body === '' && !curl_getinfo($ch, CURLINFO_REDIRECT_URL),
                        "$mode: no protected relay content via $type");
                }
            }
        }
    }
    file_put_contents($modeFile, 'personal');
    $ch = curl_init("http://$address/?t=vl&s=subscription-token");
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
        CURLOPT_HTTPHEADER => ['X-HWID: test-device'], CURLOPT_TIMEOUT => 5]);
    $response = curl_exec($ch);
    importAssert(curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200, 'authorized app downloads the share list');
    preg_match('/^Profile-Title: base64:([^\r\n]+)/m', (string) $response, $header);
    importAssert(base64_decode($header[1] ?? '', true) === "Тест & # + ' <имя>\r\nX-Injected: yes",
        'Hiddify receives the original Unicode title through the response header');
    importAssert(!str_contains((string) $response, "\r\nX-Injected:"), 'title cannot inject a response header');

    // Replay the same, previously working URLs as policy changes. Each client keeps its original token.
    foreach (['off', 'personal', 'global', 'off'] as $mode) {
        file_put_contents($modeFile, $mode);
        foreach (['personal-token', 'subscription-token'] as $sid) {
            $protected = $mode === 'global' || ($mode === 'personal' && $sid === 'personal-token');
            foreach (['s', 'si', 'cl', 'clj', 'hj', 'vl'] as $type) {
                foreach ([[], ['X-HWID: test-device']] as $headers) {
                    $ch = curl_init("http://$address/?t=$type&s=$sid");
                    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5, CURLOPT_HTTPHEADER => $headers]);
                    $body = curl_exec($ch);
                    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
                    $description = "$mode / $sid / $type / " . ($headers ? 'registered HWID' : 'no HWID');
                    if ($protected) {
                        importAssert($status === ($headers ? 403 : 429) && $body === '' && !curl_getinfo($ch, CURLINFO_REDIRECT_URL),
                            "$description: ordinary subscription denied without content or redirect (HTTP $status)");
                    } else {
                        $profile = match ($type) {
                            'vl' => str_starts_with((string) base64_decode((string) $body, true), 'trojan://'),
                            'cl', 'clj' => str_contains((string) $body, 'proxies'),
                            default => str_contains((string) $body, 'outbounds'),
                        };
                        importAssert($status === 200 && $profile, "$description: ordinary subscription still downloads");
                    }
                }
            }
            foreach (array_keys($formats) as $app) {
                $ch = curl_init("http://$address/?t=s&s=$sid&r=$app");
                curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5, CURLOPT_HTTPHEADER => ['X-HWID: test-device']]);
                $body = curl_exec($ch);
                $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
                $location = curl_getinfo($ch, CURLINFO_REDIRECT_URL);
                $encryptedImport = $app === 'pb' && $sid === 'personal-token';
                importAssert($protected && !$encryptedImport ? ($status === 403 && $body === '' && !$location)
                    : ($status === 302 && parse_url((string) $location, PHP_URL_SCHEME) === $schemes[$app]),
                    "$mode / $sid / $app: protected accounts can import only a configured encrypted profile");
            }
        }
    }
} finally {
    proc_terminate($proc);
    proc_close($proc);
    unlink($log);
    unlink($identity);
    unlink($ciphertext);
    unlink($modeFile);
}

if ($failed) { echo "subscription_import_test FAILED: $failed\n"; exit(1); }
echo "subscription_import_test OK\n";
