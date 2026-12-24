<?php
// Выходы Xray, которые бот отдаёт клиентам: ядро 26.12.22 не загружает
// settings.vnext и settings.servers и не читает прежний блок mux.
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/i18n.php';
require_once __DIR__ . '/vless_keys_fixture.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

$checks = 0;
$check = static function (bool $ok, string $message) use (&$checks): void {
    if (!$ok) throw new RuntimeException('xray_outbound_test: ' . $message);
    $checks++;
};

// --- Преобразование одного выхода ------------------------------------------
$server = ['address' => 'a.test', 'port' => 443];
$user = ['id' => 'u', 'encryption' => 'none', 'flow' => 'xtls-rprx-vision', 'level' => 0];
$cases = [
    'vless' => [['vnext' => [$server + ['users' => [$user + ['alterId' => 0]]]]], $server + $user],
    'vmess' => [['vnext' => [$server + ['users' => [['id' => 'u', 'alterId' => 0, 'security' => 'auto']]]]], $server + ['id' => 'u', 'security' => 'auto']],
    'trojan' => [['servers' => [$server + ['password' => 'p']]], $server + ['password' => 'p']],
    'shadowsocks' => [['servers' => [$server + ['method' => 'm', 'password' => 'p']]], $server + ['method' => 'm', 'password' => 'p']],
    'socks' => [['servers' => [$server]], $server],
    'http' => [['servers' => [$server + ['users' => [['user' => 'n', 'pass' => 'p']]]], 'headers' => ['X' => 'y']], ['headers' => ['X' => 'y']] + $server + ['user' => 'n', 'pass' => 'p']],
];
foreach ($cases as $protocol => [$old, $new]) {
    $flat = XrayOutbound::flat(['tag' => 't', 'protocol' => $protocol, 'settings' => $old, 'streamSettings' => ['network' => 'tcp']]);
    $check($flat === ['tag' => 't', 'protocol' => $protocol, 'settings' => $new, 'streamSettings' => ['network' => 'tcp']], "$protocol: поля сервера и пользователя в settings");
    $check(XrayOutbound::flat($flat) === $flat, "$protocol: повтор ничего не меняет");
}
$check(XrayOutbound::flat(['protocol' => 'VLESS', 'settings' => $cases['vless'][0]])['settings'] === $cases['vless'][1], 'имя протокола в любом регистре, как у ядра');
$mixed = XrayOutbound::flat(['protocol' => 'vless', 'settings' => ['address' => 'own.test', 'id' => 'own'] + $cases['vless'][0]])['settings'];
$check($mixed['address'] === 'own.test' && $mixed['id'] === 'own' && !isset($mixed['vnext']), 'поле самого settings важнее вложенного');
foreach ([
    'два сервера' => ['protocol' => 'trojan', 'settings' => ['servers' => [$server, $server]]],
    'два пользователя' => ['protocol' => 'vless', 'settings' => ['vnext' => [$server + ['users' => [$user, $user]]]]],
    'пустой список' => ['protocol' => 'vless', 'settings' => ['vnext' => []]],
    'чужой протокол' => ['protocol' => 'dns', 'settings' => ['servers' => [$server]]],
    'без settings' => ['protocol' => 'freedom'],
    'без протокола' => ['settings' => ['vnext' => [$server]]],
] as $name => $same) $check(XrayOutbound::client($same) === $same, "$name: выход не меняется");

// --- Mux.Cool в обоих видах -------------------------------------------------
$mux = static fn(array $m, string $protocol = 'vless', array $settings = ['id' => 'u']): mixed => XrayOutbound::multiplex(['protocol' => $protocol, 'settings' => $settings, 'mux' => $m])['settings']['multiplex'] ?? null;
$check($mux(['enabled' => true, 'concurrency' => 8, 'xudpConcurrency' => 16, 'xudpProxyUDP443' => 'allow']) === ['maxInnerConns' => 8, 'xudpMaxInnerConns' => 16, 'xudpProxyUDP443' => 'allow'], 'mux переносится в multiplex');
$check($mux(['enabled' => true]) === ['maxInnerConns' => 8, 'xudpMaxInnerConns' => 0], 'mux без чисел: прежнее значение ядра');
$check($mux(['enabled' => true, 'concurrency' => -1, 'xudpConcurrency' => 16]) === ['maxInnerConns' => 0, 'xudpMaxInnerConns' => 16], 'только UDP: отрицательных чисел новое ядро не принимает');
$check($mux(['enabled' => true, 'concurrency' => -1]) === null && $mux(['enabled' => false, 'concurrency' => 8]) === null && $mux([]) === null, 'выключенный mux не появляется');
$check($mux(['enabled' => true], 'trojan') === null, 'multiplex есть только у VLESS и VMess');
$check($mux(['enabled' => true], 'vless', ['multiplex' => ['maxInnerConns' => 3]]) === ['maxInnerConns' => 3], 'свой multiplex шаблона не меняется');

// --- Подписка: каждый транспорт с каждым видом шаблона ----------------------
class XrayOutboundBot extends Bot
{
    public array $p = []; public array $x = []; public string $core = 'origin';
    public function __construct() { $this->ip = '127.0.0.1'; $this->language = 'ru'; }
    public function getPacConf() { return $this->p; }
    public function getXray() { return $this->x; }
    public function getDomain($cdn = false) { return 'example.test'; }
    public function getHashBot($notset = false) { return 'test'; }
    public function nginxGetTypeCert() { return 'test'; }
    public function flagName(string $name, string|array $hosts, bool $cacheOnly = true): string { return $name; }
    public function fingerprint() { return 'chrome'; }
    public function xrayCoreProbe(bool $fresh = false): array { return ['ok' => true, 'active' => $this->core, 'running' => $this->core, 'version' => 'Xray 26.12.23-1733']; }
    public array $versions = ['origin' => '26.12.22', 'fork' => '26.12.23-1733'];
    public function xrayCoreInventory(): array { return $this->versions; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { throw new RuntimeException('SSH в тесте не нужен'); }
}
$bundled = json_decode((string) file_get_contents(__DIR__ . '/../config/v2ray.json'), true, flags: JSON_THROW_ON_ERROR);
$check(!str_contains(json_encode($bundled), 'vnext'), 'шаблон репозитория в новом формате');
$node = static function (array $template, array $settings, array $more = []): array {
    foreach ($template['outbounds'] as &$o) if ($o['tag'] === '~outbound~') $o = $more + ['settings' => $settings] + $o;
    return $template;
};
$legacy = $node($bundled, ['vnext' => [['address' => '~domain~', 'port' => 443, 'users' => [['id' => '~uid~', 'alterId' => 0, 'email' => 't@t.tt', 'security' => 'auto', 'encryption' => 'none', 'flow' => 'xtls-rprx-vision']]]]],
    ['mux' => ['enabled' => false, 'concurrency' => -1]]);
$chain = $legacy;
$chain['outbounds'][] = ['tag' => 'own-socks', 'protocol' => 'socks', 'settings' => ['servers' => [$server + ['users' => [['user' => 'n', 'pass' => 'p']]]]]];
$chain['outbounds'][] = ['tag' => 'own-vmess', 'protocol' => 'vmess', 'settings' => ['vnext' => [$server + ['users' => [['id' => 'v', 'security' => 'auto']]]]], 'mux' => ['enabled' => true, 'concurrency' => 4]];
$templates = [
    'из репозитория' => $bundled, 'прежний' => $legacy, 'прежний со своими выходами' => $chain,
    'прежний, порт 8443' => $node($bundled, ['vnext' => [['port' => 8443]]]),
    'плоский' => $node($bundled, ['address' => 'stale.test', 'port' => 8443, 'id' => 'stale', 'encryption' => 'stale', 'flow' => 'xtls-rprx-vision', 'testpre' => 2, 'multiplex' => ['maxInnerConns' => 4]]),
];
$uuid = '11111111-2222-4333-8444-555555555555';
[$private, $public] = vlessTestKeys('x25519');   // без ML-KEM в OpenSSL фикстура mlkem768 ядру не подходит
$encryption = "mlkem768x25519plus.native.0rtt.$public";
$build = static function (string $transport, array $template, array $pac = [], array $get = [], mixed $return = true) use ($uuid, $private, $encryption): array {
    $bot = new XrayOutboundBot();
    $bot->core = $pac['xray_core'] ?? 'origin';
    $bot->p = $pac + ['transport' => $transport, 'domain' => 'example.test', 'outbound' => 'proxy', 'xray' => str_repeat('k', 43), 'reality' => ['domain' => 'mask.test', 'shortId' => 'ab'],
        'v2raytemplates' => ['own' => $template], 'defaultv2raytemplate' => base64_encode('own'), 'includelist' => ['x.test' => 1], 'blocklist' => [], 'warplist' => [], 'processlist' => [], 'packagelist' => [], 'subnetlist' => [],
        'vless_encryption' => ['enabled' => 1, 'auth' => 'x25519', 'decryption' => "mlkem768x25519plus.native.600s.$private", 'encryption' => $encryption], 'relays' => ['r' => ['address' => 'relay.test', 'portmap' => ['443' => '7443']]]] + Bot::PAC_DEFAULTS;
    $network = ['Websocket' => 'ws', 'xhttp' => 'xhttp', 'Reality' => 'tcp', 'trojan-grpc' => 'grpc'][$transport];
    $bot->x = ['inbounds' => [['protocol' => $transport === 'trojan-grpc' ? 'trojan' : 'vless', 'tag' => 'vless', 'settings' => ['clients' => [['id' => $uuid, 'password' => 'secret', 'email' => 'u', 'subtoken' => 'sub']]] + ($transport === 'trojan-grpc' ? [] : ['decryption' => 'none']),
        'streamSettings' => ['network' => $network, 'realitySettings' => ['serverNames' => ['mask.test'], 'shortIds' => ['ab']]]]], 'outbounds' => [['protocol' => 'freedom', 'tag' => 'direct']], 'routing' => ['rules' => []]];
    if ($transport !== 'trojan-grpc' && !VlessEncryption::applyServer($bot->x, $bot->p)) throw new RuntimeException('applyServer');
    $_GET = ['s' => 'sub', 't' => 's'] + $get;
    return json_decode($bot->subscription($return), true, flags: JSON_THROW_ON_ERROR);
};
foreach (['Websocket', 'xhttp', 'Reality', 'trojan-grpc'] as $transport) foreach ($templates as $name => $template) {
    $label = "$transport, шаблон $name";
    foreach (['обычная' => [[], true], 'relay' => [['relay' => 'r'], true], 'одно подключение' => [[], 'connection']] as $kind => [$get, $return]) {
        $profile = $build($transport, $template, [], $get, $return);
        foreach ($profile['outbounds'] as $o) $check(!isset($o['settings']['vnext']) && !isset($o['settings']['servers']), "$label, $kind: прежнего формата нет");
        $byTag = array_column($profile['outbounds'], null, 'tag'); $main = $byTag['proxy'] ?? $profile['outbounds'][0]; $s = $main['settings'];
        $port = $transport !== 'trojan-grpc' && str_contains(json_encode($template), '8443') ? 8443 : 443;
        $check($s['address'] === ($kind === 'relay' ? 'relay.test' : 'example.test') && (int) $s['port'] === ($kind === 'relay' && $port === 443 ? 7443 : $port), "$label, $kind: адрес и порт");
        if ($transport === 'trojan-grpc') { $check($main['protocol'] === 'trojan' && $s['password'] === 'secret' && !isset($s['id']), "$label, $kind: доступ Trojan"); continue; }
        $check($s['id'] === $uuid && $s['encryption'] === $encryption, "$label, $kind: доступ и шифрование — свои, не из шаблона");
        $check(($s['flow'] ?? null) === ($transport === 'Reality' ? 'xtls-rprx-vision' : null), "$label, $kind: Vision только в REALITY");
        $check(!isset($main['mux']) && !isset($s['multiplex']) && !isset($s['email']) && !isset($s['alterId']), "$label, $kind: лишнего из шаблона нет");
        if ($name === 'плоский') $check($s['testpre'] === 2, "$label, $kind: своё поле settings сохранено");
        if ($name === 'прежний со своими выходами' && $kind !== 'одно подключение') $check($byTag['own-socks']['settings'] === $server + ['user' => 'n', 'pass' => 'p']
            && $byTag['own-vmess']['settings'] === $server + ['id' => 'v', 'security' => 'auto', 'multiplex' => ['maxInnerConns' => 4, 'xudpMaxInnerConns' => 0]], "$label, $kind: свои выходы администратора");
    }
}
$fork = ['xray_core' => 'fork', 'xhttp_mux' => ['enabled' => 1]];
$main = array_column($build('xhttp', $bundled, $fork)['outbounds'], null, 'tag')['proxy'];
$check(!isset($main['mux']) && $main['settings']['multiplex'] === ['maxInnerConns' => 8, 'xudpMaxInnerConns' => 16, 'xudpProxyUDP443' => 'allow'], 'Mux.Cool поверх XHTTP: только settings.multiplex (прежний блок форк 26.12.23 не принимает), UDP/443 разрешён');
$main = array_column($build('xhttp', $bundled, $fork + ['smux' => ['enabled' => 1]])['outbounds'], null, 'tag')['proxy'];
$check(isset($main['smux']) && !isset($main['mux']) && !isset($main['settings']['multiplex']), 'SMUX старше: Mux.Cool не выдаётся ни в одном виде');

// --- Свой шаблон с блоком dns без servers: 26.12.22 в нём не разрешает имена и
// правила по IP не срабатывают; прежние ядра localhost подставляли сами -------
foreach ([[['queryStrategy' => 'UseIPv4'], ['queryStrategy' => 'UseIPv4', 'servers' => ['localhost']]], [['servers' => ['1.1.1.1']], ['servers' => ['1.1.1.1']]],
    [[], ['servers' => ['localhost']]], [null, null]] as [$dns, $expected]) { // пустой блок уходил списком [], и ядро не запускалось
    $profile = $build('Websocket', ($dns === null ? [] : ['dns' => $dns]) + $bundled);
    $check(($profile['dns'] ?? null) === $expected, 'dns своего шаблона: ' . json_encode($dns));
}

// --- Сервер: сохранённый xray.json приводится к виду выбранного ядра ----------
$own = [['tag' => 'direct', 'protocol' => 'freedom'],
    ['tag' => 'warp', 'protocol' => 'socks', 'settings' => ['servers' => [['address' => '10.10.0.13', 'port' => 1080]]]],
    ['tag' => 'chain', 'protocol' => 'vless', 'settings' => ['vnext' => [$server + ['users' => [$user]]]], 'mux' => ['enabled' => true, 'concurrency' => 4]]];
// null — выходы не меняются: VLESS и Trojan без TLS на внешний адрес 26.7.28 (слот 3) принимает
// только в прежнем виде, после преобразования ядро не запускалось. Ответ контейнера xr не важен:
// во время обновления он ещё не поднят или работает прошлый выпуск, а форк 26.12.23 с mux не запускается.
$released = ['origin' => '26.11.9', 'origin2' => '26.10.31', 'origin3' => '26.7.28', 'fork' => '26.11.10-1249'];
foreach ([['origin', true], ['origin2', true], ['origin3', null], ['fork', false]] as [$core, $mux]) foreach ([[], $released] as $versions) {
    $bot = new XrayOutboundBot(); $bot->versions = $versions;
    $c = ['outbounds' => $own, 'dns' => ['queryStrategy' => 'UseIPv4']];
    $bot->ensureCoreFormat($c, ['xray_core' => $core]);
    [$direct, $warp, $chainOut] = $c['outbounds'];
    if ($mux === null) $check($c['outbounds'] === $own, "$core: слот 3 получает выходы без изменений");
    else $check($direct === $own[0] && $warp['settings'] === ['address' => '10.10.0.13', 'port' => 1080], "$core: WARP и прямой выход");
    if ($mux !== null) $check($chainOut['settings']['address'] === $server['address'] && !isset($chainOut['settings']['vnext']) && isset($chainOut['mux']) === $mux && isset($chainOut['settings']['multiplex']), "$core: свой выход администратора и его mux");
    $check($c['dns'] === ['queryStrategy' => 'UseIPv4', 'servers' => ['localhost']], "$core: блок dns без servers получает localhost");
    $again = $c; $bot->ensureCoreFormat($again, ['xray_core' => $core]);
    $check($again === $c, "$core: повтор ничего не меняет");
}
$bot = new XrayOutboundBot();
foreach ([['outbounds' => [$own[0]]], ['outbounds' => [$own[0]], 'dns' => ['servers' => ['1.1.1.1']]], ['outbounds' => ['не выход']], ['outbounds' => 'не список'], []] as $same) {
    $c = $same; $bot->ensureCoreFormat($c, []); $check($c === $same, 'без прежних полей конфиг не меняется');
}

// --- Те же профили загружают настоящие ядра ----------------------------------
foreach (array_unique(array_filter([getenv('VLESS_TEST_XRAY'), getenv('XRAY_FORK_TEST_BINARY')])) as $binary) {
    $file = tempnam(sys_get_temp_dir(), 'xo') . '.json';
    foreach (['Websocket', 'xhttp', 'Reality', 'trojan-grpc'] as $transport) foreach ($templates as $name => $template) {
        file_put_contents($file, json_encode($build($transport, $template, $transport === 'xhttp' ? $fork : [])));
        $output = []; exec(escapeshellarg($binary) . ' run -test -c ' . escapeshellarg($file) . ' 2>&1', $output, $code);
        $check($code === 0, "$transport, шаблон $name: ядро " . basename(dirname($binary)) . ' не приняло профиль: ' . substr((string) end($output), -300));
    }
    unlink($file); unlink(substr($file, 0, -5));
}

echo "xray_outbound_test: OK ($checks checks)\n";
