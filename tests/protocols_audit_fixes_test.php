<?php
// Протоколы VLESS/Trojan: регрессии аудита 07.12.2026 — пул shortId при смене
// транспорта, поле target, согласованность PAC при отказе Xray, проверки ввода
// REALITY, TLS в экспорте Mihomo/sing-box, импорт ссылок узлов (Early Data,
// пустой extra, authority, SNI, пароль Trojan), settings.users, Mux.Cool и
// xPaddingBytes ноды.

require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/i18n.php';
require_once __DIR__ . '/../app/ManagedNodeProfile.php';
require_once __DIR__ . '/../app/ManagedNodeFields.php';

final class ProtocolAuditBot extends Bot
{
    public array $p;
    public array $x;
    public bool $accept = true;
    public array $sent = [];
    public array $answers = [];
    public bool $omitTls = false;
    public int $restarts = 0;

    public function __construct()
    {
        $this->ip = '127.0.0.1';
        $this->language = 'ru';
        $this->i18n = $GLOBALS['i'];
        $this->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => 'fixture', 'username' => 'admin'];
        $b64 = static fn($v) => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        $this->p = array_fill_keys(['includelist', 'blocklist', 'warplist', 'processlist', 'packagelist', 'subnetlist', 'rulessetlist'], [])
            + ['transport' => 'Websocket', 'domain' => 'vpn.example.test', 'outbound' => 'proxy', 'xray' => $b64(random_bytes(32)),
               'reality' => ['domain' => 'mask.example.test', 'destination' => 'mask.example.test:443', 'shortId' => bin2hex(random_bytes(8)), 'privateKey' => $b64(random_bytes(32))]]
            + self::PAC_DEFAULTS;
        $clients = [];
        while (count($clients) < 4) {
            $uuid = self::xrayUuid();
            $clients[hexdec(substr(md5($uuid), 0, 4)) % 4] = ['id' => $uuid, 'email' => 'user-' . count($clients), 'subtoken' => bin2hex(random_bytes(16)), 'time' => 0, 'traffic' => 0];
        }
        ksort($clients);
        $this->x = ['inbounds' => [['tag' => 'main', 'port' => 443, 'protocol' => 'vless',
            'settings' => ['decryption' => 'none', 'clients' => array_values($clients)], 'streamSettings' => ['network' => 'ws']]]];
    }
    public function getPacConf() { return $this->p; }
    public function setPacConf(array $conf) { $this->p = $conf; return true; }
    public function getXray() { return $this->x; }
    public function getXrayStats() { return []; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function restartXray($c, $norestart = false) { $this->restarts++; if ($this->accept) $this->x = $c; return $this->accept; }
    public function getHashBot($notset = false) { return 'abcd1234'; }
    public function getDomain($cdn = false) { return 'vpn.example.test'; }
    public function subDomain(array $p): string { return 'vpn.example.test'; }
    public function xrayCoreStarted(string $core): bool { return true; }
    public function setUpstreamDomain($domain) { return true; }
    public function realityAcksServerName(): bool { return true; }
    public function realityRequiresMlkem(): bool { return false; }
    public function realityMaskProbe(string $target, string $sni): array { return ['checked' => true, 'result' => 'ok', 'ok' => true]; }
    public function realityMaskCheck(bool $fresh = false): ?array { return null; }
    public function flagName(string $name, string|array $hosts, bool $cacheOnly = true): string { return $name; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = (string) $textNotify; }
    public function send($chat, $text, $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false, $disable_web_page_preview = true) { $this->sent[] = (string) $text; return ['ok' => true, 'result' => ['message_id' => 2]]; }
    public function xray($page = 0) {}
    public function dpiMenu() {}
    protected function userXrLocked($i) {}
    public function genRealityKeys(): array
    {
        $b64 = static fn($v) => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        return ['private' => $b64(random_bytes(32)), 'public' => $b64(random_bytes(32)), 'shortId' => bin2hex(random_bytes(8))];
    }
    public function subTemplate(string $template, string $type, array $pac)
    {
        $config = json_decode(file_get_contents(__DIR__ . '/../config/' . $type . '.json'), true, 512, JSON_THROW_ON_ERROR);
        if ($this->omitTls && $type === 'clash') foreach ($config['proxies'] as &$node) { if (($node['name'] ?? '') === '~outbound~') unset($node['tls']); }
        if ($this->omitTls && $type === 'sing') foreach ($config['outbounds'] as &$node) { if (($node['tag'] ?? '') === '~outbound~') unset($node['tls']['enabled'], $node['tls']['reality']['enabled']); }
        return $config;
    }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { throw new RuntimeException('unexpected external service'); }
}

$checks = 0;
$failed = 0;
$check = static function (bool $ok, string $label) use (&$checks, &$failed): void {
    $checks++;
    if (!$ok) { $failed++; echo "FAIL: $label\n"; }
};
$rejects = static function (callable $fn): bool {
    try { $fn(); } catch (InvalidArgumentException $e) { return true; }
    return false;
};
$sids = static function (ProtocolAuditBot $b): array {
    $out = [];
    foreach ($b->x['inbounds'][0]['settings']['clients'] as $i => $client) {
        $out[] = ExitNodeLink::parse($b->linkXray($i))['outbound']['streamSettings']['realitySettings']['shortId'];
    }
    return $out;
};
$rs = static fn(ProtocolAuditBot $b) => $b->x['inbounds'][0]['streamSettings']['realitySettings'] ?? [];

// ── R1: пул shortId переживает REALITY → WS → REALITY ───────────────────
$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
$pool = $rs($b)['shortIds'];
$issued = $sids($b);
$b->changeTransport('Websocket');
$b->changeTransport('Reality');
$check($rs($b)['shortIds'] === $pool, 'R1: тот же пул shortId после возврата на REALITY');
$check(!array_diff($issued, $rs($b)['shortIds']) && $sids($b) === $issued, 'R1: прежние ссылки всех клиентов остаются действительными');
$b->regenRealityXr();
$rotated = $rs($b)['shortIds'];
$b->changeTransport('Websocket');
$b->changeTransport('Reality');
$check($rotated !== $pool && $rs($b)['shortIds'] === $rotated, 'R1: после ротации сохраняется уже новый пул');
$b = new ProtocolAuditBot();
$b->p['reality']['shortIds'] = ['00', 'not-hex'];
$b->changeTransport('Reality');
$check($rs($b)['shortIds'][0] === $b->p['reality']['shortId'] && count($rs($b)['shortIds']) === 4 && !in_array('not-hex', $rs($b)['shortIds'], true), 'R1: испорченный сохранённый пул не используется');

$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
$manual = array_map(static fn($n) => strtoupper(bin2hex(random_bytes(4))), range(1, 20));
$b->x['inbounds'][0]['streamSettings']['realitySettings']['shortIds'] = $manual;
$b->changeTransport('Websocket');
$b->changeTransport('Reality');
$check($rs($b)['shortIds'] === $manual, 'R1: пул из ручного конфига (заглавные hex, больше 16 значений) сохраняется как прежде');

// ── R2: target и dest ───────────────────────────────────────────────────
$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
$settings =& $b->x['inbounds'][0]['streamSettings']['realitySettings'];
$settings['target'] = $settings['dest'];
unset($settings['dest'], $settings);
$b->setFakeDomain('next.example.test');
$check(!isset($rs($b)['target']) && $rs($b)['dest'] === 'next.example.test:443' && $b->realityMaskTarget()[0] === 'next.example.test:443', 'R2: смена сайта при поле target меняет действующее назначение');
$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
$settings =& $b->x['inbounds'][0]['streamSettings']['realitySettings'];
$settings['target'] = 'cover.example.test:443';
unset($settings['dest'], $settings);
$b->p['reality']['destination'] = 'stale.example.test:443';
$b->changeTransport('Websocket');
$check($b->p['reality']['destination'] === 'cover.example.test:443', 'R2: уход с REALITY запоминает адрес из target');
$both = ['target' => '10.10.1.2:443', 'dest' => 'old.example.test:443'];
$b->applyRealityServerExtras($both, ['reality' => ['xver' => 1]]);
$check(!isset($both['target']) && $both['dest'] === '10.10.0.2:443', 'R2: target приводится к dest, штатный сайт следует за xver');

// ── R3: PAC меняется только вместе с принятым конфигом ──────────────────
foreach (['regenRealityXr', 'regenAllXr'] as $action) {
    $b = new ProtocolAuditBot();
    $b->changeTransport('Reality');
    $pac = $b->p;
    $xr = $b->x;
    $b->accept = false;
    $thrown = false;
    try { $b->$action(); } catch (RuntimeException $e) { $thrown = true; }
    $check($thrown && $b->p === $pac && $b->x === $xr, "R3: $action при отказе Xray оставляет прежние ключи в PAC");
    $b->accept = true;
    $b->$action();
    $check($b->p['xray'] !== $pac['xray'] && $b->x['inbounds'][0]['streamSettings']['realitySettings']['privateKey'] === $b->p['reality']['privateKey'], "R3: $action при успехе меняет PAC и сервер вместе");
}
$b = new ProtocolAuditBot();
$b->accept = false;
$before = $b->p;
try { $b->switchXrayTorrent(); } catch (RuntimeException $e) {}
$check($b->p === $before, 'R3: переключатель торрентов не остаётся включённым при отказе Xray');
$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
$b->accept = false;
$before = $b->p;
try { $b->saveDpi('60000', 'r_maxTimeDiff'); } catch (RuntimeException $e) {}
$check($b->p === $before, 'R3: параметр REALITY не сохраняется при отказе Xray');
$b->accept = true;
$b->saveDpi('60000', 'r_maxTimeDiff');
$check(($b->p['reality']['maxTimeDiff'] ?? 0) === 60000 && $rs($b)['maxTimeDiff'] === 60000, 'R3: параметр REALITY применяется при успехе');
$b->saveDpi('1.8.0', 'r_minClientVer');
$b->accept = false;
$before = $b->p;
try { $b->dpiDefault('r_minClientVer'); } catch (RuntimeException $e) {}
$check($b->p === $before && $b->p['reality']['minClientVer'] === '1.8.0', 'R3: сброс параметра REALITY не теряет согласованность при отказе');

// ── R4/R5: ввод REALITY в основном боте ─────────────────────────────────
$b = new ProtocolAuditBot();
$b->changeTransport('Reality');
foreach (['r_minClientVer' => ['256.0.0', '1.2.3.4', 'v1.2.3'], 'r_maxClientVer' => ['1.2.999'], 'r_xver' => ['3', '-1'], 'r_spiderX' => ['/ж', '/' . str_repeat('a', 256)]] as $field => $values) {
    foreach ($values as $value) {
        $b->sent = [];
        $before = $b->p;
        $restarts = $b->restarts;
        $b->saveDpi($value, $field);
        $check($b->p === $before && $b->restarts === $restarts && count($b->sent) === 1, "R4/R5: $field=$value отклоняется с сообщением");
    }
}
$b->saveDpi('1.10', 'r_minClientVer');
$before = $b->p;
$restarts = $b->restarts;
$b->saveDpi('1.9.255', 'r_maxClientVer');
$check($b->p === $before && $b->restarts === $restarts, 'Reject inverted versions before restart');
$b->saveDpi('1.10.0', 'r_maxClientVer');
$check($b->p['reality']['maxClientVer'] === '1.10.0', 'Equal padded versions are valid');
$b->saveDpi('default', 'r_maxClientVer');
foreach (['r_minClientVer' => '255.255.255', 'r_maxClientVer' => '1.8', 'r_xver' => '2', 'r_spiderX' => 'docs/a b'] as $field => $value) {
    if ($field === 'r_maxClientVer') $b->saveDpi('default', 'r_minClientVer');
    $b->sent = [];
    $b->saveDpi($value, $field);
    $key = substr($field, 2);
    $check($b->sent === [] && (string) $b->p['reality'][$key] === ($field === 'r_spiderX' ? '/docs/a b' : $value), "R4/R5: $field=$value принимается");
}
$b->saveDpi('default', 'r_xver');
$check($b->p['reality']['xver'] === 0, 'R5: xver «default» — 0');

$b->changeTransport('Websocket');
$before = $b->p;
$restarts = $b->restarts;
$b->saveDpi('1.9.0', 'r_minClientVer');
$b->dpiDefault('r_maxClientVer');
$b->dpiToggle('mldsa');
$check($b->p === $before && $b->restarts === $restarts, 'Stale REALITY actions must not change WS settings');

// ── W1: TLS в экспорте Mihomo и sing-box не зависит от шаблона ──────────
foreach (['Websocket', 'Reality', 'trojan-grpc'] as $transport) {
    $b = new ProtocolAuditBot();
    $b->omitTls = true;
    $b->changeTransport($transport);
    $source = ManagedProtocol::xraySource($b->x['inbounds'][0]['settings']['clients'][0]);
    $clash = $b->connectionExport($source, 'vless', 'cl')['proxies'][0];
    $sing = $b->connectionExport($source, 'vless', 'si')['outbounds'][0];
    $check(($clash['tls'] ?? false) === true && ($sing['tls']['enabled'] ?? false) === true, "W1: $transport — TLS включён без флага в шаблоне");
    if ($transport === 'Reality') $check(($sing['tls']['reality']['enabled'] ?? false) === true, 'W1: REALITY в sing-box включён без флага в шаблоне');
}

// ── Импорт ссылок узлов выхода ─────────────────────────────────────────
$uuid = Bot::xrayUuid();
$pbk = str_repeat('A', 43);
$vlessTls = "vless://$uuid@node.example.test:443?security=tls&sni=node.example.test&fp=chrome";
$out = ExitNodeLink::parse($vlessTls . '&type=ws&path=' . rawurlencode('/ws?ed=2560'))['outbound'];
$check($out['streamSettings']['wsSettings']['path'] === '/ws?ed=2560', 'W2: путь WebSocket с Early Data принимается');
$check($rejects(fn() => ExitNodeLink::parse($vlessTls . '&type=ws&path=' . rawurlencode('/ws?x=1'))), 'W2: другой query в пути WebSocket отклоняется');
$check($rejects(fn() => ExitNodeLink::parse($vlessTls . '&type=xhttp&path=' . rawurlencode('/x?ed=2560'))), 'W2: Early Data не распространяется на XHTTP');
$out = ExitNodeLink::parse($vlessTls . '&type=xhttp&path=%2Fx&extra=' . rawurlencode('{}'))['outbound'];
$check(!isset($out['streamSettings']['xhttpSettings']['extra']), 'X4: пустой объект extra принимается и не передаётся ядру');
$check($rejects(fn() => ExitNodeLink::parse($vlessTls . '&type=xhttp&path=%2Fx&extra=' . rawurlencode('[]'))), 'X4: список вместо объекта extra отклоняется');
$trojan = 'trojan://' . rawurlencode('password123') . '@node.example.test:443?type=grpc&serviceName=svc&security=tls&fp=chrome&alpn=h2';
$out = ExitNodeLink::parse($trojan . '&sni=node.example.test&authority=service.example.test')['outbound'];
$check(($out['streamSettings']['grpcSettings']['authority'] ?? '') === 'service.example.test', 'T3: authority gRPC сохраняется');
$check($rejects(fn() => ExitNodeLink::parse($trojan . '&sni=node.example.test&authority=' . rawurlencode('a b'))), 'T3: неверный authority отклоняется');
$out = ExitNodeLink::parse($trojan)['outbound'];
$check($out['streamSettings']['tlsSettings']['serverName'] === 'node.example.test', 'T4: без sni TLS берёт имя адреса узла');
$check($rejects(fn() => ExitNodeLink::parse(str_replace('node.example.test', '192.0.2.10', $trojan))), 'T4: без sni и с IP-адресом ссылка отклоняется');
$check($rejects(fn() => ExitNodeLink::parse("vless://$uuid@node.example.test:443?security=reality&pbk=$pbk&sid=ab&fp=chrome")), 'T4: REALITY по-прежнему требует явный sni');
$reality = "vless://$uuid@node.example.test:443?security=reality&sni=mask.example.test&pbk=$pbk&sid=ab&fp=chrome&spx=";
$check(ExitNodeLink::parse($reality . rawurlencode('/' . str_repeat('a', 255)))['outbound']['streamSettings']['realitySettings']['spiderX'] === '/' . str_repeat('a', 255), 'R4: spiderX длиной 256, как у ноды, принимается');
$check($rejects(fn() => ExitNodeLink::parse($reality . rawurlencode('/' . str_repeat('a', 256)))), 'R4: spiderX длиннее 256 отклоняется');
foreach (['A ' . bin2hex(random_bytes(6)) . ' B', 'Ж' . bin2hex(random_bytes(6)), str_repeat('x', 130)] as $password) {
    $link = 'trojan://' . rawurlencode($password) . '@node.example.test:443?type=grpc&serviceName=svc&security=tls&sni=node.example.test';
    $check(ExitNodeLink::parse($link)['outbound']['settings']['servers'][0]['password'] === $password, 'T1: пароль Trojan с пробелом, кириллицей или длинный импортируется');
}
foreach (['short', "line\nbreak1"] as $password) {
    $link = 'trojan://' . rawurlencode($password) . '@node.example.test:443?type=grpc&serviceName=svc&security=tls&sni=node.example.test';
    $check($rejects(fn() => ExitNodeLink::parse($link)), 'T1: короткий пароль или пароль с управляющими символами отклоняется');
}

// ── T1: ручной пароль Trojan в боте совпадает с правилом импорта ───────
$b = new ProtocolAuditBot();
$b->changeTransport('trojan-grpc');
foreach (['Фраза с пробелом' => true, str_repeat('y', 129) => false, "две\nстроки" => false, 'short' => false] as $password => $allowed) {
    $b->sent = [];
    $old = $b->x['inbounds'][0]['settings']['clients'][0]['password'];
    $b->setXrPwd($password, 0);
    $stored = $b->x['inbounds'][0]['settings']['clients'][0]['password'];
    if ($allowed) {
        $parsed = ExitNodeLink::parse($b->linkXray(0))['outbound']['settings']['servers'][0]['password'];
        $check($stored === $password && $parsed === $password, 'T1: допустимый ручной пароль сохраняется и импортируется');
    } else {
        $check($stored === $old && count($b->sent) === 1, 'T1: недопустимый ручной пароль не сохраняется, причина названа');
    }
}

// ── V1: settings.users вместо settings.clients ──────────────────────────
$users = ['inbounds' => [['protocol' => 'vless', 'settings' => ['users' => [['id' => $uuid]], 'decryption' => 'none']]]];
$norm = Bot::xrayClientsField($users);
$check(($norm['inbounds'][0]['settings']['clients'][0]['id'] ?? '') === $uuid && !isset($norm['inbounds'][0]['settings']['users']), 'V1: users приводится к clients');
$both = $users;
$both['inbounds'][0]['settings']['clients'] = [['id' => 'kept']];
$check(Bot::xrayClientsField($both) === $both, 'V1: при наличии clients конфиг не меняется');
$dokodemo = ['inbounds' => [['protocol' => 'dokodemo-door', 'settings' => ['users' => []]]]];
$check(Bot::xrayClientsField($dokodemo) === $dokodemo, 'V1: чужие входы не трогаются');
$dir = sys_get_temp_dir() . '/protocols-audit-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$reader = new class extends Bot { public function __construct() {} };
$reader->xrayConf = "$dir/xray.json";
file_put_contents("$dir/xray.json", json_encode($users));
$check(($reader->getXray()['inbounds'][0]['settings']['clients'][0]['id'] ?? '') === $uuid, 'V1: getXray отдаёт clients для конфига с users');
unlink("$dir/xray.json");
rmdir($dir);
$start = file_get_contents(__DIR__ . '/../scripts/start_xray.sh');
// Фильтр запуска (аудит 07.12.2026, K02): по наличию входов, а не клиентов —
// users и Trojan без id запускают ядро, как и вход без клиентов (wg-in, api).
$check(preg_match("~inbounds=\\$\\(jq -e '([^']+)'~", $start, $filter) === 1, 'V1: фильтр запуска найден');
if (trim((string) shell_exec('command -v jq 2>/dev/null')) !== '') {
    $run = static function ($cfg) use ($filter): bool {
        $proc = proc_open(['jq', '-e', $filter[1]], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        fwrite($pipes[0], is_string($cfg) ? $cfg : json_encode($cfg)); fclose($pipes[0]);
        return proc_close($proc) === 0;
    };
    $check($run($users), 'V1: стартовый фильтр видит users');
    $check($run(['inbounds' => [['settings' => ['clients' => [['password' => 'pw-only']]]]]]), 'V1: стартовый фильтр видит клиента Trojan без id');
    $check($run(['inbounds' => [['protocol' => 'dokodemo-door', 'settings' => ['address' => '127.0.0.1']]]]), 'V1: вход без клиентов тоже запускает ядро (K02)');
    $check(!$run(['inbounds' => []]) && !$run('{broken'), 'V1: без входов и на битом конфиге ядро не запускается');
}

// ── X1/X3: профиль ноды после RPC ───────────────────────────────────────
$profileLink = "vless://$uuid@node.example.test:443?type=xhttp&security=tls&sni=node.example.test&fp=chrome&path=%2Fx&mode=auto";
$mux = ['concurrency' => 8, 'enabled' => true, 'xudpConcurrency' => 16, 'xudpProxyUDP443' => 'allow'];
$profile = ['link' => $profileLink, 'outbound' => ['protocol' => 'vless', 'mux' => $mux]];
$parsed = ManagedNodeProfile::parse($profile, 'fork');
$check(($parsed['managed_outbound']['mux'] ?? null) === ['enabled' => true, 'concurrency' => 8, 'xudpConcurrency' => 16, 'xudpProxyUDP443' => 'allow'], 'X1: Mux.Cool с отсортированными ключами принимается');
$bad = $profile;
$bad['outbound']['mux']['concurrency'] = 9;
$check($rejects(fn() => ManagedNodeProfile::parse($bad, 'fork')), 'X1: другое значение Mux.Cool по-прежнему отклоняется');
$check($rejects(fn() => ManagedNodeProfile::parse($profile, 'origin')), 'X1: Mux.Cool без форка отклоняется');
$withExtra = static fn(string $padding) => ['link' => $profileLink . '&extra=' . rawurlencode(json_encode(['xPaddingBytes' => $padding])), 'outbound' => ['protocol' => 'vless']];
$check($rejects(fn() => ManagedNodeProfile::parse($withExtra('0-100'), 'fork')), 'X3: xPaddingBytes 0-100 отклоняется, как у ядра');
foreach (['1-100', '0', '0-0', '100-1000'] as $padding) {
    ManagedNodeProfile::parse($withExtra($padding), 'fork');
    $check(true, "X3: xPaddingBytes $padding принимается");
}

// ── X2: SMUX и Mux.Cool не включаются вместе ────────────────────────────
$options = ['transport' => 'xhttp', 'core' => 'fork', 'xray' => ['smux' => ['enabled' => false], 'xhttp' => ['mux' => true]]];
$options = ManagedNodeFields::change($options, 'xray.smux.enabled', true);
$check($options['xray']['smux']['enabled'] === true && $options['xray']['xhttp']['mux'] === false, 'X2: включение SMUX выключает Mux.Cool');
$options = ManagedNodeFields::change($options, 'xray.xhttp.mux', true);
$check($options['xray']['xhttp']['mux'] === true && $options['xray']['smux']['enabled'] === false, 'X2: включение Mux.Cool выключает SMUX');

// ── T2: перенос исправления Trojan-клиента в сборку 26.7.28 ─────────────
$build = file_get_contents(__DIR__ . '/../dockerfile/build-xray.sh');
$dockerfile = file_get_contents(__DIR__ . '/../dockerfile/xray.dockerfile');
$patch = file_get_contents(__DIR__ . '/../dockerfile/xray-buffered-writer.patch');
$check(str_contains($patch, 'err != ErrBufferFull') && str_contains($build, 'xray-buffered-writer.patch') && str_contains($dockerfile, 'dockerfile/xray-buffered-writer.patch'), 'T2: патч #6723 копируется в сборку и применяется');

echo "protocols_audit_fixes_test: " . ($checks - $failed) . " OK" . ($failed ? ", $failed FAIL" : '') . "\n";
exit($failed ? 1 : 0);
