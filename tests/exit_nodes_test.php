<?php
// Узлы выхода: сборка правил, выходов и балансировщиков в xray.json.
require_once __DIR__ . '/../app/bot.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

class ExitBot extends Bot
{
    public array $confPac = ['transport' => 'Reality', 'xray_core' => 'origin'];
    public array $confXray = [];
    public bool $restartOk = true;
    public int $restarts = 0;
    public function __construct()
    {
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 5, 'callback_id' => 'cb', 'username' => 'admin'];
        $this->language = 'ru';
        require __DIR__ . '/../app/i18n.php';
        $this->i18n = $i;
    }
    public array $savedRoutes = [];
    protected function managedNodeTransport(string $id, string $action, $value = null): array {
        if ($action === 'saved-routes') return ['routes' => $this->savedRoutes[$id] ?? []];
        throw new RuntimeException('unexpected transport action');
    }
    public function getPacConf() { return $this->confPac; }
    public function setPacConf(array $conf) { $this->confPac = $conf; return true; }
    public function getXray() { return $this->confXray; }
    public function restartXray($c, $norestart = false)
    {
        $this->restarts++;
        if (!$this->restartOk) return false;
        $this->ensureExitNodes($c, $this->confPac);
        $this->confXray = $c;
        return true;
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
}

$failures = [];
$check = static function (bool $ok, string $name) use (&$failures): void { if (!$ok) $failures[] = $name; };
$uuid = '0b6e8f8a-3c1d-4f6e-9a2b-1c2d3e4f5a6b';
$pbk = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$link = "vless://$uuid@203.0.113.7:443?security=reality&sni=www.example.com&fp=chrome&pbk=$pbk&sid=a1b2&type=tcp&flow=xtls-rprx-vision&encryption=none#fi";
$base = ['inbounds' => [
    ['tag' => 'vless_reality', 'port' => 443, 'protocol' => 'vless', 'sniffing' => ['enabled' => true, 'destOverride' => ['http', 'tls', 'quic']],
        'settings' => ['decryption' => 'none', 'clients' => [
            ['id' => '11111111-1111-4111-8111-111111111111', 'email' => 'alice', 'flow' => 'xtls-rprx-vision'],
            ['id' => '22222222-2222-4222-8222-222222222222', 'email' => 'bob', 'flow' => 'xtls-rprx-vision'],
            ['id' => '33333333-3333-4333-8333-333333333333', 'email' => 'carol', 'flow' => 'xtls-rprx-vision', 'off' => 'x'],
            ['id' => '44444444-4444-4444-8444-444444444444', 'email' => 'relay-example', 'flow' => 'xtls-rprx-vision', 'exit_relay' => 1],
        ]],
        'streamSettings' => ['network' => 'tcp', 'security' => 'reality', 'realitySettings' => ['dest' => '127.0.0.1:8443', 'serverNames' => ['www.example.com'],
            'privateKey' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='), 'shortIds' => ['a1b2']]]],
    ['tag' => 'api', 'listen' => '127.0.0.1', 'port' => 8080, 'protocol' => 'dokodemo-door', 'settings' => ['address' => '127.0.0.1']],
], 'outbounds' => [['tag' => 'direct', 'protocol' => 'freedom'], ['tag' => 'block', 'protocol' => 'blackhole'],
    ['tag' => 'warp', 'protocol' => 'socks', 'settings' => ['servers' => [['address' => '10.10.0.13', 'port' => 1080]]]]],
'routing' => ['rules' => [
    ['type' => 'field', 'inboundTag' => ['api'], 'outboundTag' => 'api'],
    ['type' => 'field', 'outboundTag' => 'block', 'ruleTag' => 'vpnbot:routes:block:domain', 'domain' => ['domain:ads.example']],
    ['type' => 'field', 'outboundTag' => 'warp', 'ruleTag' => 'vpnbot:routes:warp:domain', 'domain' => ['domain:chatgpt.com']],
    ['type' => 'field', 'outboundTag' => 'direct', 'domain' => ['domain:custom.example']],
]]];
$tags = static fn(array $c, string $field) => array_map(static fn($x) => $x['tag'] ?? '', $c[$field] ?? []);
$ruleTags = static fn(array $c) => array_map(static fn($r) => $r['ruleTag'] ?? '-', $c['routing']['rules']);

// --- Без узлов: конфиг не меняется, прежние следы снимаются ---------------
$bot = new ExitBot();
$c = $base; $bot->ensureExitNodes($c, []);
$check($c === $base, 'без узлов конфиг не меняется');
$dirty = $base;
$dirty['outbounds'][] = ['tag' => 'vpnbot-exit-deadbeef', 'protocol' => 'freedom'];
$dirty['inbounds'][] = ['tag' => 'vpnbot-exit-probe-deadbeef', 'port' => 10870, 'protocol' => 'socks'];
$dirty['routing']['rules'][] = ['type' => 'field', 'ruleTag' => 'vpnbot:exit:deadbeef:domain', 'domain' => ['x'], 'balancerTag' => 'vpnbot-exit-deadbeef'];
$dirty['routing']['balancers'] = [['tag' => 'vpnbot-exit-deadbeef', 'selector' => ['vpnbot-exit-deadbeef']]];
$dirty['observatory'] = ['subjectSelector' => ['vpnbot-exit-a1b2c3d4'], 'probeURL' => 'https://x'];
$dirty['burstObservatory'] = ['subjectSelector' => ['vpnbot-exit-a1b2c3d4'], 'pingConfig' => ['interval' => '10s']];
$bot->ensureExitNodes($dirty, []);
$check($dirty === $base, 'следы удалённого узла снимаются полностью');

// --- Узел без пользователей: выход и вход проверки, правил по доменам нет --
$pac = ['exits' => ['a1b2c3d4' => ['name' => 'FI', 'link' => $link, 'routes' => array_fill_keys(ExitBotRoutes::YT, 1)]]];
class ExitBotRoutes { public const YT = ['domain:youtube.com', 'domain:googlevideo.com', 'full:www.youtube.com', 'keyword:ytimg', 'regexp:^yt[0-9]+\.example$', '203.0.113.0/24']; }
$c = $base; $bot->ensureExitNodes($c, $pac);
$check(in_array('vpnbot-exit-a1b2c3d4', $tags($c, 'outbounds'), true), 'выход узла');
$probe = array_values(array_filter($c['inbounds'], static fn($i) => $i['tag'] === 'vpnbot-exit-probe-a1b2c3d4'))[0] ?? [];
$check(($probe['listen'] ?? '') === '127.0.0.1' && ($probe['port'] ?? 0) === 10870 && ($probe['protocol'] ?? '') === 'socks', 'вход проверки только на 127.0.0.1');
$check($c['routing']['rules'][0] === ['type' => 'field', 'ruleTag' => 'vpnbot:exit:a1b2c3d4:probe', 'inboundTag' => ['vpnbot-exit-probe-a1b2c3d4'], 'outboundTag' => 'vpnbot-exit-a1b2c3d4'],
    'правило проверки первым и прямо в узел');
$check(!isset($c['routing']['balancers']) && !isset($c['observatory']) && count(array_filter($ruleTags($c), static fn($t) => str_starts_with($t, 'vpnbot:exit:'))) === 1,
    'без пользователей нет балансировщика и правил');

// --- Пользователи: только alice, правила между block и warp ---------------
$c = $base;
$c['inbounds'][0]['settings']['clients'][0]['exit'] = ['a1b2c3d4'];
$c['inbounds'][0]['settings']['clients'][2]['exit'] = ['a1b2c3d4']; // off
$c['inbounds'][0]['settings']['clients'][3]['exit'] = ['a1b2c3d4']; // служебная учётка узла
$withUsers = $c;
$guardedPac = $pac;
$guardedPac['exits']['a1b2c3d4']['fallback'] = 'direct';
$guardedPac['exits']['a1b2c3d4']['policy']['routes']['block'] = ['domain' => ['keyword:private', 'domain:blocked.example'], 'ip' => ['192.0.2.0/24']];
$guardedPac['exits']['a1b2c3d4']['routes'] = ['domain:list.test' => 1, '192.0.2.0/24' => 1, '198.51.100.0/24' => 1];
$guardedPac['exits']['a1b2c3d4']['quic'] = 'pass';
$guarded = $withUsers;
$bot->ensureExitNodes($guarded, $guardedPac);
$guardRules = array_column($guarded['routing']['rules'], null, 'ruleTag');
$fallback = $guarded['routing']['balancers'][0]['fallbackTag'];
if (($argv[1] ?? '') === '--fallback-fixture') {
    // Pass only generated routing fields to the real-core test.
    $hops = array_values(array_filter($guarded['outbounds'], static fn($o) => $o['protocol'] === 'loopback' || $o['tag'] === $fallback));
    $listeners = array_values(array_filter($guarded['inbounds'], static fn($i) => $i['tag'] === $fallback));
    foreach ($hops as &$o) unset($o['settings']['servers'][0]['password']);
    foreach ($listeners as &$i) unset($i['settings']['clients'][0]['password']);
    echo json_encode(['outbounds' => $hops, 'inbounds' => $listeners,
        'rules' => array_values(array_filter($guarded['routing']['rules'], static fn($r) => isset($r['balancerTag']) || str_contains($r['ruleTag'] ?? '', ':fallback-'))),
        'balancers' => $guarded['routing']['balancers']], JSON_THROW_ON_ERROR);
    exit;
}
$check($fallback === Bot::EXIT_TAG . 'fallback-a1b2c3d4'
    && ($guardRules['vpnbot:exit:fallback-a1b2c3d4:domain']['domain'] ?? []) === ['private', 'domain:blocked.example']
    && ($guardRules['vpnbot:exit:fallback-a1b2c3d4:ip']['ip'] ?? []) === ['192.0.2.0/24']
    && ($guardRules['vpnbot:exit:fallback-a1b2c3d4:resolved']['outboundTag'] ?? '') === 'direct', 'прямой резерв сохраняет блок домена и конечного IP');
$onDisk = $guardedPac;
$approved = $guardedPac['exits']['a1b2c3d4']['policy']['routes'];
$bot->savedRoutes['a1b2c3d4'] = $approved;
$onDisk['exits']['a1b2c3d4']['policy'] = ['routes_digest' => hash('sha256', json_encode($approved, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))];
$onDisk['managed_nodes']['a1b2c3d4']['lists']['block']['routes'] = ['full:draft.test' => 1];
$reloaded = $withUsers;
$bot->ensureExitNodes($reloaded, $onDisk);
$check($reloaded['routing'] === $guarded['routing'], 'подтверждённый снимок восстанавливает резерв независимо от черновика');
$missing = $guardedPac;
$missing['exits']['a1b2c3d4']['policy'] = ['routes_digest' => str_repeat('9', 64)];
$missingConfig = $withUsers;
$bot->ensureExitNodes($missingConfig, $missing);
$check($missingConfig['routing']['balancers'][0]['fallbackTag'] === 'block', 'при утрате подтверждённого снимка резерв закрыт');
$bot->ensureExitNodes($c, $pac);
$order = $ruleTags($c);
$check($order === ['vpnbot:exit:a1b2c3d4:probe', '-', 'vpnbot:routes:block:domain', 'vpnbot:exit:a1b2c3d4:quic-domain', 'vpnbot:exit:a1b2c3d4:quic-ip',
    'vpnbot:exit:a1b2c3d4:domain', 'vpnbot:exit:a1b2c3d4:ip', 'vpnbot:routes:warp:domain', '-'], 'порядок правил: block → узел → warp → свои');
$rule = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === 'vpnbot:exit:a1b2c3d4:domain'))[0];
$check($rule['user'] === ['alice'], 'только включённый, не отключённый и не служебная учётка');
$check($rule['balancerTag'] === 'vpnbot-exit-a1b2c3d4' && !isset($rule['outboundTag']), 'через балансировщик');
$check($rule['domain'] === ['domain:youtube.com', 'domain:googlevideo.com', 'full:www.youtube.com', 'ytimg', 'regexp:^yt[0-9]+\.example$'], 'домены с префиксами');
$ipRule = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === 'vpnbot:exit:a1b2c3d4:ip'))[0];
$check($ipRule['ip'] === ['203.0.113.0/24'], 'подсеть отдельным правилом');
$quic = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === 'vpnbot:exit:a1b2c3d4:quic-domain'))[0];
$check($quic['network'] === 'udp' && $quic['port'] === '443' && $quic['outboundTag'] === 'block' && $quic['user'] === ['alice'], 'QUIC к доменам узла режется');
$check($c['routing']['balancers'] === [['tag' => 'vpnbot-exit-a1b2c3d4', 'selector' => ['vpnbot-exit-a1b2c3d4'], 'strategy' => ['type' => 'random'], 'fallbackTag' => 'direct']],
    'random + fallbackTag direct (leastPing до первой пробы отдал бы трафик мимо узла)');
$check($c['burstObservatory'] === ['subjectSelector' => ['vpnbot-exit-a1b2c3d4'], 'pingConfig' => ['destination' => 'https://www.gstatic.com/generate_204', 'interval' => '10s', 'sampling' => 3, 'timeout' => '5s']]
    && !isset($c['observatory']), 'своя burstObservatory (одна потерянная проба не хоронит узел)');
$again = $c; $bot->ensureExitNodes($again, $pac);
$check($again === $c, 'повторная сборка ничего не меняет');

// --- Без блок-листа правила узла всё равно ниже правила торрентов ----------
$c = $withUsers;
$c['routing']['rules'] = [['type' => 'field', 'inboundTag' => ['vless_reality'], 'protocol' => ['bittorrent'], 'outboundTag' => 'block'],
    ['type' => 'field', 'inboundTag' => ['api'], 'outboundTag' => 'api']];
$bot->ensureExitNodes($c, $pac);
$check(($c['routing']['rules'][1]['protocol'] ?? null) === ['bittorrent'] && str_starts_with($c['routing']['rules'][2]['ruleTag'] ?? '', 'vpnbot:exit:a1b2c3d4:quic'),
    'торренты блокируются раньше правила узла');

// --- QUIC «пропускать», выключенный узел, битая ссылка ---------------------
$c = $withUsers; $q = $pac; $q['exits']['a1b2c3d4']['quic'] = 'pass';
$bot->ensureExitNodes($c, $q);
$check(!array_filter($ruleTags($c), static fn($t) => str_contains($t, ':quic-')), 'QUIC пропускается по настройке');
foreach (['выключенный узел' => ['enabled' => 0], 'битая ссылка' => ['link' => 'vless://x@y:1?security=none']] as $name => $patch) {
    $c = $withUsers; $q = $pac; $q['exits']['a1b2c3d4'] = $patch + $q['exits']['a1b2c3d4'];
    $bot->ensureExitNodes($c, $q);
    $check($c === $withUsers, $name . ': в конфиге ничего');
}
$c = $withUsers; $q = $pac; $q['exits']['a1b2c3d4']['routes'] = ['keyword:' => 1, '999.1.1.1' => 1, 'ext:missing.dat:x' => 1];
$bot->ensureExitNodes($c, $q);
$check(!isset($c['routing']['balancers']), 'пустые и битые записи не превращаются в правило «всё»');

// Полное назначение действует даже при пустом списке и при сломанном наборе другого узла.
$full = $withUsers;
$id = 'a1b2c3d4';
$other = 'beadbead';
foreach ([0, 2, 3] as $i) $full['inbounds'][0]['settings']['clients'][$i]['exit_full'] = $id;
$full['inbounds'][0]['settings']['clients'][0]['exit'][] = $other;
$full['inbounds'][0]['settings']['clients'][1]['exit'] = [$id];
$q = ['exits' => [$other => ['link' => $link, 'fallback' => 'block', 'routes' => ['ext:missing.dat:x' => 1]]] + $pac['exits']];
$c = $full; $bot->ensureExitNodes($c, $q);
$byTag = static fn(array $c) => array_column($c['routing']['rules'], null, 'ruleTag');
$rules = $byTag($c);
$check($rules["vpnbot:exit:$id:full"] === ['type' => 'field', 'ruleTag' => "vpnbot:exit:$id:full", 'user' => ['alice'], 'outboundTag' => "vpnbot-exit-$id"]
    && $rules["vpnbot:exit:$id:domain"]['user'] === ['bob'], 'один узел для полного и выборочного выхода, без прямого fallback для полного');
$check(!isset($rules[Bot::EXIT_UNAVAILABLE . $other]) && $rules["vpnbot:exit:$id:quic-full"]['user'] === ['alice'], 'чужой строгий набор и QUIC');
$order = $ruleTags($c);
$check(array_search('vpnbot:routes:block:domain', $order) < array_search("vpnbot:exit:$id:full", $order)
    && array_search("vpnbot:exit:$id:full", $order) < array_search('vpnbot:routes:warp:domain', $order), 'приоритет блок-листа и WARP');
$bot->ensureWgGuard($c);
$services = array_values(array_filter($c['routing']['rules'], static fn($rule) =>
    in_array('vless_reality', $rule['inboundTag'] ?? [], true) || ($rule['ruleTag'] ?? '') === 'vpnbot:exit:full-guard'));
$check($services[0]['ip'] === [Bot::INTERNAL_DNS]
    && $services[1]['ip'] === [Bot::WARP_SOCKS_IP] && $services[1]['network'] === 'tcp' && $services[1]['port'] === Bot::WARP_SOCKS_PORT
    && $services[2]['ip'] === [Bot::WARP_SOCKS_IP] && $services[2]['network'] === 'udp' && $services[2]['port'] === Bot::WARP_SOCKS_UDP_PORTS
    && $services[3]['ruleTag'] === 'vpnbot:exit:full-guard' && $services[3]['user'] === ['alice'] && $services[3]['outboundTag'] === 'block',
    'полный выход разрешает внутренний DNS и оба канала WARP до запрета Docker-сети');
$again = $c; $bot->ensureExitNodes($again, $q); $bot->ensureWgGuard($again);
$check($again === $c, 'повторная сборка полного маршрута с защитными правилами');
$mixed = $c;
foreach (['vmess', 'trojan', 'socks'] as $protocol) $mixed['inbounds'][] = ['tag' => 'extra-' . $protocol, 'protocol' => $protocol];
$mixed['inbounds'][] = ['tag' => 'wg-in', 'protocol' => 'socks'];
$bot->ensureWgGuard($mixed);
$rules = $mixed['routing']['rules'];
$split = array_search('vpnbot:exit:full-guard', $ruleTags($mixed), true);
$warpTags = static function (array $rules): array {
    return array_values(array_filter($rules, static fn($r) => ($r['ip'] ?? []) === [Bot::WARP_SOCKS_IP] && $r['outboundTag'] === 'direct'));
};
$early = $warpTags(array_slice($rules, 0, $split));
$late = $warpTags(array_slice($rules, $split + 1));
$check(count($early) === 2 && $early[0]['inboundTag'] === ['vless_reality', 'extra-vmess', 'extra-trojan']
    && $early[0]['inboundTag'] === $early[1]['inboundTag'], 'исключения TCP и UDP только для аутентифицированных входов');
$check(count($late) === 2 && in_array('extra-socks', $late[0]['inboundTag'], true) && !in_array('wg-in', $late[0]['inboundTag'], true)
    && $late[0]['inboundTag'] === $late[1]['inboundTag'], 'прежние права прочих входов доступны только после запрета полного профиля');
$withoutNodes = $mixed;
foreach ($withoutNodes['inbounds'][0]['settings']['clients'] as &$client) unset($client['exit'], $client['exit_full']);
unset($client);
$bot->ensureExitNodes($withoutNodes, []); $bot->ensureWgGuard($withoutNodes);
$clean = $withoutNodes; $clean['routing']['rules'] = $base['routing']['rules'];
$bot->ensureWgGuard($clean);
$check($withoutNodes['routing']['rules'] === $clean['routing']['rules']
    && count($warpTags($clean['routing']['rules'])) === 2, 'снятие назначений и удаление узлов восстанавливает обычные правила WARP');
foreach ([['enabled' => 0], ['link' => 'invalid']] as $patch) {
    $c = $full; $down = $q; $down['exits'][$id] = $patch + $down['exits'][$id]; $bot->ensureExitNodes($c, $down);
    $deny = $byTag($c)[Bot::EXIT_UNAVAILABLE . 'full'] ?? [];
    $check(($deny['user'] ?? null) === ['alice'] && $deny['outboundTag'] === 'block', 'выключенный или повреждённый выход закрывается');
    $bot->ensureWgGuard($c);
    $check($c['routing']['rules'][0] === $deny, 'недоступный полный выход закрывается до исключений DNS и WARP');
}
$c = $full; $bot->ensureExitNodes($c, []);
$check($byTag($c)[Bot::EXIT_UNAVAILABLE . 'full']['user'] === ['alice'], 'утраченный при восстановлении узел закрывается');
$c = $full; $q['exits'][$id]['routes'] = []; $q['exits'][$id]['quic'] = 'pass';
$c['inbounds'][0]['settings']['clients'][0]['email'] = 'regexp:.*';
$bot->ensureExitNodes($c, $q);
$users = $byTag($c)["vpnbot:exit:$id:full"]['user'] ?? [];
$check(Bot::exitUserMatches($users, 'regexp:.*') && !Bot::exitUserMatches($users, 'bob')
    && !isset($byTag($c)["vpnbot:exit:$id:quic-full"]), 'без списков, имя с regexp: буквально, QUIC разрешён');

$full['routing']['domainStrategy'] = 'IPIfNonMatch';
$full['routing']['rules'][] = ['type' => 'field', 'ruleTag' => 'vpnbot:routes:block:ip', 'ip' => ['198.51.100.2'], 'outboundTag' => 'block'];
$c = $full; $bot->ensureExitNodes($c, $q);
$rules = $byTag($c);
$hop = $rules["vpnbot:exit:$id:full"]['outboundTag'];
$resolve = array_column($c['outbounds'], null, 'tag')[$hop];
$check($resolve['protocol'] === 'loopback' && $resolve['targetStrategy'] === 'ForceIP'
    && $rules["vpnbot:exit:$id:resolved"]['inboundTag'] === [$hop] && $rules["vpnbot:exit:$id:resolved"]['outboundTag'] === "vpnbot-exit-$id"
    && $rules["vpnbot:exit:$id:unresolved"]['outboundTag'] === 'block', 'повторная проверка IP ограничена полным назначением');
$check(in_array('198.51.100.2', $rules['vpnbot:exit:resolved-block']['ip'], true)
    && array_search('vpnbot:exit:resolved-block', $ruleTags($c)) < array_search("vpnbot:exit:$id:resolved", $ruleTags($c)), 'запрет IP исполняется раньше выхода после DNS');

// Ручное разрешение до блок-листа сохраняется только для обычного клиента.
array_unshift($full['routing']['rules'], ['type' => 'field', 'ruleTag' => 'early-direct', 'outboundTag' => 'direct', 'network' => 'tcp,udp']);
$c = $full; $bot->ensureExitNodes($c, $q); $bot->ensureWgGuard($c);
$order = $ruleTags($c);
$check(array_search("vpnbot:exit:$id:full", $order, true) < array_search('early-direct', $order, true)
    && array_search('early-direct', $order, true) < array_search('vpnbot:routes:block:domain', $order, true)
    && $byTag($c)['vpnbot:exit:full-policy:0']['user'] === ['alice'], 'ранний ручной direct не обходит полный выход или его блок-лист');
$again = $c; $bot->ensureExitNodes($again, $q); $bot->ensureWgGuard($again);
$check($c === $again, 'повторная сборка при нестандартном порядке');

// --- Чужая observatory сохраняется ----------------------------------------
$c = $withUsers; $c['observatory'] = ['subjectSelector' => ['proxy-'], 'probeURL' => 'https://custom.example/204'];
$bot->ensureExitNodes($c, $pac);
$check($c['observatory'] === ['subjectSelector' => ['proxy-', 'vpnbot-exit-a1b2c3d4'], 'probeURL' => 'https://custom.example/204'], 'чужая observatory дополнена');
$bot->ensureExitNodes($c, []);
$check($c['observatory'] === ['subjectSelector' => ['proxy-'], 'probeURL' => 'https://custom.example/204'] && !isset($c['burstObservatory']), 'после удаления узлов чужая observatory прежняя');
$c = $withUsers; $c['burstObservatory'] = ['subjectSelector' => ['lb-'], 'pingConfig' => ['interval' => '1m']];
$bot->ensureExitNodes($c, $pac);
$check($c['burstObservatory']['subjectSelector'] === ['lb-', 'vpnbot-exit-a1b2c3d4'] && $c['burstObservatory']['pingConfig'] === ['interval' => '1m'] && !isset($c['observatory']), 'чужая burstObservatory дополнена');
$bot->ensureExitNodes($c, []);
$check($c['burstObservatory'] === ['subjectSelector' => ['lb-'], 'pingConfig' => ['interval' => '1m']], 'чужая burstObservatory восстановлена');

// --- Несколько узлов: свои порты проверки, порядок = приоритет -------------
$q = $pac; $q['exits']['b5b6b7b8'] = ['name' => 'DE', 'link' => $link, 'routes' => ['domain:example.org' => 1]];
$c = $withUsers; $c['inbounds'][0]['settings']['clients'][1]['exit'] = ['b5b6b7b8'];
$bot->ensureExitNodes($c, $q);
$ports = array_column(array_values(array_filter($c['inbounds'], static fn($i) => str_starts_with($i['tag'], 'vpnbot-exit-probe-'))), 'port', 'tag');
$check($ports === ['vpnbot-exit-probe-a1b2c3d4' => 10870, 'vpnbot-exit-probe-b5b6b7b8' => 10871], 'порты проверки по порядку узлов');
$check($bot->exitProbePort('b5b6b7b8', $q) === 10871 && $bot->exitProbePort('ffffffff', $q) === null, 'exitProbePort');
$deRule = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === 'vpnbot:exit:b5b6b7b8:domain'))[0];
$check($deRule['user'] === ['bob'], 'второй узел — своим пользователям');

// --- id из одних цифр: ключ-число из json_decode не теряется ----------------
$numeric = json_decode(json_encode(['exits' => ['12345678' => ['link' => $link, 'routes' => ['domain:example.org' => 1]]]]), true);
$check(array_map('strval', array_keys($bot->exitNodes($numeric))) === ['12345678'] && $bot->exitProbePort('12345678', $numeric) === 10870, 'числовой ключ узла читается');
for ($n = 0; $n < 2000; $n++) if (!preg_match('~^(?=.*[a-f])[a-f0-9]{8}$~', Bot::exitNewId())) { $check(false, 'новый id всегда с буквой'); break; }

// --- Транзакция: ядро отвергло — pac прежний ------------------------------
$bot->confPac = $pac; $bot->confXray = $withUsers; $bot->restartOk = false;
$error = $bot->applyExitNodes(static function (array &$p) { $p['exits']['a1b2c3d4']['enabled'] = 0; return ''; });
$check($error === 'exit check failed' && $bot->confPac === $pac, 'отказ ядра возвращает прежний pac');
$bot->restartOk = true;
$check($bot->applyExitNodes(static fn(array &$p) => 'exit bad') === 'exit bad' && $bot->confPac === $pac, 'ошибка правки ничего не пишет');
$restarts = $bot->restarts;
$check($bot->applyExitNodes(static fn(array &$p) => '') === '' && $bot->restarts === $restarts, 'без изменений Xray не перезапускается');

// --- Настоящее ядро принимает собранный конфиг ------------------------------
$xray = getenv('VLESS_TEST_XRAY');
if (is_string($xray) && $xray !== '' && is_executable($xray)) {
    $c = $withUsers; $bot->ensureExitNodes($c, $q);
    $c['inbounds'] = array_values(array_filter($c['inbounds'], static fn($i) => $i['tag'] !== 'api'));
    $c['routing']['rules'] = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['outboundTag'] ?? '') !== 'api'));
    $file = sys_get_temp_dir() . '/exit-nodes-' . getmypid() . '.json';
    file_put_contents($file, json_encode($c, JSON_UNESCAPED_SLASHES));
    exec(escapeshellarg($xray) . ' run -test -config ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    unlink($file);
    $check($code === 0, 'ядро принимает конфиг с узлами: ' . implode(' ', array_slice($out, -3)));
}

// A node WARP identity only serves its health probe: no user is routed to the node WARP.
$wid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
$profile = ['link' => $link, 'outbound' => ExitNodeLink::parse($link)['outbound'], 'warp_uuid' => $wid];
$node = ['kind'=>'remote', 'link'=>$link, 'managed_profile'=>$profile, 'enabled'=>1, 'fallback'=>'direct',
    'quic'=>'pass', 'routes'=>['domain:example.org'=>1, '198.51.100.0/24'=>1]];
$p = ['exits'=>[$id=>$node]];
$bot->confPac = $p;
$seed = $base;
foreach ([0,1] as $i) $seed['inbounds'][0]['settings']['clients'][$i]['exit'] = [$id];
// A field left by an earlier version must not route anybody to WARP.
$seed['inbounds'][0]['settings']['clients'][0]['exit_warp'] = [$id];
$wt = Bot::EXIT_TAG . 'warp-' . $id;
foreach ([false,true] as $full) {
    $c = $seed;
    if ($full) foreach ([0,1] as $i) $c['inbounds'][0]['settings']['clients'][$i]['exit_full'] = $id;
    $bot->ensureExitNodes($c, $p);
    $byTag = array_column($c['outbounds'], null, 'tag');
    $probe = array_column($c['inbounds'], null, 'tag')[$wt];
    $check($probe['listen'] === '127.0.0.1' && $probe['protocol'] === 'trojan'
        && $probe['settings']['clients'][0]['password'] === hash_hmac('sha256', 'vpnbot:warp-probe:'.$id, $wid),
        'authenticated TCP loopback probe uses a separate credential');
    $check($byTag[$wt]['settings']['vnext'][0]['users'][0]['id'] === $wid
        && $byTag[Bot::EXIT_TAG.$id]['settings']['vnext'][0]['users'][0]['id'] === $uuid, 'independent node logins');
    $users = array_filter($c['routing']['rules'], static fn($r) => ($r['outboundTag'] ?? '') === $wt && !empty($r['user']));
    $check(!$users, 'no user rule selects the node WARP');
    $normal = array_column($c['routing']['rules'], null, 'ruleTag')[Bot::EXIT_RULE.$id.($full ? ':full' : ':domain')];
    $check(in_array('alice', $normal['user'], true) && ($normal['balancerTag'] ?? $normal['outboundTag']) === Bot::EXIT_TAG.$id, 'users keep the ordinary node');
    $before = $c; $bot->ensureExitNodes($c, $p);
    $check($before === $c, 'idempotent node routes');
}
$diagnostic = $p;
$diagnostic['exits'][$id]['managed_profile']['probe_uuid'] = $probeId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
$diagnostic['exits'][$id]['managed_profile']['warp_probe_uuid'] = $probeWarp = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
$c = $seed;
$bot->ensureExitNodes($c, $diagnostic);
$byTag = array_column($c['outbounds'], null, 'tag');
$rules = array_column($c['routing']['rules'], null, 'ruleTag');
foreach (['probe'=>$probeId, 'warp-trace'=>$probeWarp, 'warp-dns'=>$probeWarp] as $suffix=>$expected) {
    $target = $rules[Bot::EXIT_RULE.$id.':'.$suffix]['outboundTag'];
    $check(str_starts_with($target, Bot::EXIT_TAG.'health-') && ManagedNodeProfile::credential($byTag[$target]) === $expected,
        'diagnostic stream has separate credentials and accounting: '.$suffix);
}
$check(ManagedNodeProfile::credential($byTag[$wt]) === $wid && ManagedNodeProfile::credential($byTag[Bot::EXIT_TAG.$id]) === $uuid,
    'diagnostic streams do not replace main or WARP user routes');
$diagnostic['exits'][$id]['managed_profile']['probe_uuid'] = 'bad';
$c = $seed;
$bot->ensureExitNodes($c, $diagnostic);
$rules = array_column($c['routing']['rules'], null, 'ruleTag');
$check($rules[Bot::EXIT_RULE.$id.':probe']['outboundTag'] === 'block'
    && ($rules[Bot::EXIT_RULE.$id.':domain']['balancerTag'] ?? $rules[Bot::EXIT_RULE.$id.':domain']['outboundTag']) === Bot::EXIT_TAG.$id, 'malformed diagnostic identity closes just the probe');
$second = 'deedfac1';
$gid = 'eeaa7711';
$group = ['kind'=>'group','enabled'=>1,'members'=>[$id,$second]];
// A group must select the egress before deciding which DNS server checks a name.
$guardPac = ['exits'=>[$id=>$node, $second=>$node, $gid=>$group]];
unset($guardPac['exits'][$second]['managed_profile']);
$guard = ['revision'=>str_repeat('a',32), 'controller_ips'=>['11.77.1.0/24'], 'lists'=>[], 'bindings'=>[]];
$guardPac['exits'][$id]['policy'] = $guard;
$guardPac['managed_nodes'][$id] = ['name' => 'guarded', 'connected' => true, 'status' => ['controller_ip_guard' => true]];
$guardSeed = $base;
$guardSeed['routing']['domainStrategy'] = 'IPIfNonMatch';
$guardSeed['routing']['rules'][] = ['type'=>'field','ruleTag'=>'vpnbot:routes:block:ip','ip'=>$guard['controller_ips'],'outboundTag'=>'block'];
$guardSeed['inbounds'][0]['settings']['clients'][0]['exit_full'] = $gid;
$guardSeed['inbounds'][0]['settings']['clients'][0]['exit'] = [$gid];
foreach (['auto',$id,$second] as $choice) {
    $c = $guardSeed;
    $guardPac['exits'][$gid]['choice'] = $choice;
    $bot->ensureExitNodes($c,$guardPac);
    $byTag = array_column($c['outbounds'],null,'tag');
    $rules = array_column($c['routing']['rules'],null,'ruleTag');
    $health = $rules["vpnbot:exit:$id:connectivity"] ?? [];
    $check(($health['inboundTag'] ?? []) === [Bot::EXIT_PROBE_TAG.$id] && ($health['domain'] ?? []) === ['full:www.gstatic.com']
        && ($health['network'] ?? '') === 'tcp' && ($health['port'] ?? '') === '443'
        && ManagedNodeProfile::credential($byTag[$health['outboundTag']]) !== ManagedNodeProfile::credential($byTag[Bot::EXIT_TAG.$id]),
        'a revision-bound connectivity check is restricted to the local probe and its HTTPS destination');
    $route = $rules["vpnbot:exit:$gid:full"];
    if ($choice === 'auto') {
        $balancers = array_column($c['routing']['balancers'],null,'tag');
        $members = $balancers[$route['balancerTag'] ?? '']['selector'] ?? [];
        $bridge = array_values(array_diff($members,[Bot::EXIT_TAG.$id]))[0] ?? '';
        $peer = array_column($c['inbounds'],null,'tag')[$bridge] ?? [];
        $server = $byTag[$bridge]['settings']['servers'][0] ?? [];
        $check(($peer['listen']??'')==='127.0.0.1' && ($server['address']??'')==='127.0.0.1'
            && $server['port']===$peer['port'] && strlen($server['password'])===64
            && $peer['settings']['clients'][0]['password']===$server['password'], 'group health and client connections share an authenticated local IPv4 hop');
        $check(in_array(Bot::EXIT_TAG.$id,$members,true) && count($members)===2
            && !in_array(Bot::EXIT_TAG.$second,$members,true), 'mixed group preserves managed DNS and checks unmanaged destinations');
    } elseif ($choice === $id) {
        $check(($route['outboundTag']??'') === Bot::EXIT_TAG.$id, 'manual managed member receives the original name');
    } else {
        $hop = $route['outboundTag']??'';
        $check(($byTag[$hop]['targetStrategy']??'')==='ForceIP'
            && in_array($hop,$rules['vpnbot:exit:resolved-block']['inboundTag']??[],true), 'manual unmanaged member rechecks the resolved IP');
    }
    $check(ManagedNodeProfile::credential($byTag[Bot::EXIT_TAG.$id]) !== ManagedNodeProfile::credential($profile['outbound']),
        'group member authenticates the confirmed list revision');
}
// Until the node confirms the current list (sync in progress, pending draft or an
// older list), keep the node usable and check the resolved IP on the controller.
foreach ([[], ['198.51.100.0/24']] as $nodeList) {
    $stalePac=$guardPac;
    $stalePac['exits'][$gid]['choice']=$id;
    $stalePac['exits'][$id]['policy']['controller_ips']=$nodeList;
    $c=$guardSeed;
    $bot->ensureExitNodes($c,$stalePac);
    $byTag=array_column($c['outbounds'],null,'tag');
    $rules=array_column($c['routing']['rules'],null,'ruleTag');
    $label = $nodeList ? 'older list' : 'no list yet';
    $check(($byTag[Bot::EXIT_TAG.$id]['protocol'] ?? '')==='vless'
        && ManagedNodeProfile::credential($byTag[Bot::EXIT_TAG.$id]) === ManagedNodeProfile::credential($profile['outbound']),
        "unconfirmed member ($label) keeps the controller login accepted by the node");
    $check(($byTag[$wt]['protocol'] ?? '')==='vless'
        && ManagedNodeProfile::credential($byTag[$wt]) === $wid, "unconfirmed member ($label) keeps its WARP egress");
    $check(($rules["vpnbot:exit:$id:probe"]['outboundTag'] ?? '') === Bot::EXIT_TAG.$id && !isset($rules["vpnbot:exit:$id:connectivity"]),
        "probe of an unconfirmed member ($label) uses the route of its clients");
    $hop = $rules["vpnbot:exit:$gid:full"]['outboundTag'] ?? '';
    $check(($byTag[$hop]['targetStrategy'] ?? '')==='ForceIP'
        && in_array($hop, $rules['vpnbot:exit:resolved-block']['inboundTag'] ?? [], true)
        && in_array('11.77.1.0/24', $rules['vpnbot:exit:resolved-block']['ip'] ?? [], true),
        "full traffic via an unconfirmed member ($label) rechecks the current list on the controller");
}
// Node code without the IP guard cannot confirm controller blocks: keep it usable
// and check the resolved IP on the controller, as before the guard existed.
$legacyPac = ['exits'=>[$id=>$node]];
$legacyPac['managed_nodes'][$id] = ['name' => 'legacy', 'connected' => true, 'status' => []];
$legacySeed = $guardSeed;
$legacySeed['inbounds'][0]['settings']['clients'][0]['exit_full'] = $id;
$legacySeed['inbounds'][0]['settings']['clients'][0]['exit'] = [$id];
$legacySeed['inbounds'][0]['settings']['clients'][1]['exit'] = [$id];
$c = $legacySeed;
$bot->ensureExitNodes($c, $legacyPac);
$byTag = array_column($c['outbounds'], null, 'tag');
$rules = array_column($c['routing']['rules'], null, 'ruleTag');
$hop = $rules["vpnbot:exit:$id:full"]['outboundTag'] ?? '';
$check(($byTag[Bot::EXIT_TAG.$id]['protocol'] ?? '') === 'vless'
    && ManagedNodeProfile::credential($byTag[Bot::EXIT_TAG.$id]) === ManagedNodeProfile::credential($profile['outbound']),
    'a node without the IP guard keeps its controller login instead of a blackhole');
$check(($rules["vpnbot:exit:$id:probe"]['outboundTag'] ?? '') === Bot::EXIT_TAG.$id, 'the probe of a legacy node checks the route used by clients');
$check(($byTag[$hop]['targetStrategy'] ?? '') === 'ForceIP'
    && in_array($hop, $rules['vpnbot:exit:resolved-block']['inboundTag'] ?? [], true)
    && in_array('11.77.1.0/24', $rules['vpnbot:exit:resolved-block']['ip'] ?? [], true),
    'full traffic through a legacy node rechecks the resolved IP on the controller');
$legacyGroup = ['exits'=>[$id=>$node, $second=>$guardPac['exits'][$second], $gid=>$group + ['choice' => $id]]];
$legacyGroup['managed_nodes'][$id] = $legacyPac['managed_nodes'][$id];
$c = $guardSeed;
$bot->ensureExitNodes($c, $legacyGroup);
$byTag = array_column($c['outbounds'], null, 'tag');
$rules = array_column($c['routing']['rules'], null, 'ruleTag');
$hop = $rules["vpnbot:exit:$gid:full"]['outboundTag'] ?? '';
$check(($byTag[$hop]['targetStrategy'] ?? '') === 'ForceIP'
    && in_array($hop, $rules['vpnbot:exit:resolved-block']['inboundTag'] ?? [], true),
    'a legacy managed group member is not trusted to enforce controller IP blocks');
// A standalone WireGuard channel cannot carry a login bound to the list revision:
// while controller IP blocks are active it is closed, confirmed or not. The probe
// still reaches the node itself, so a closed channel is not reported as a failure.
$wgProfile = ['link' => $link, 'channel' => 'wireguard', 'outbound' => ['tag' => 'node', 'protocol' => 'wireguard', 'settings' => [
    'secretKey' => base64_encode(str_repeat('a', 32)), 'mtu' => 1280, 'noKernelTun' => true,
    'address' => ['10.77.77.2/32'], 'remoteDNS' => ['1.1.1.1', '9.9.9.9'],
    'peers' => [['publicKey' => base64_encode(str_repeat('b', 32)), 'preSharedKey' => base64_encode(str_repeat('c', 32)),
        'endpoint' => '203.0.113.7:51820', 'allowedIPs' => ['0.0.0.0/0', '::/0'], 'keepAlive' => 25]]]]];
$wgPac = ['exits' => [$id => ['managed_profile' => $wgProfile, 'policy' => $guard] + $node]];
$wgPac['managed_nodes'][$id] = ['name' => 'wg', 'connected' => true, 'status' => ['controller_ip_guard' => true]];
$check(($bot->exitNodeOutbound($wgPac['exits'][$id])['protocol'] ?? '') === 'wireguard', 'WireGuard channel fixture is valid');
$wgCase = static function (array $pac, array $seed) use ($bot, $id): array {
    $bot->ensureExitNodes($seed, $pac);
    $byTag = array_column($seed['outbounds'], null, 'tag');
    $rules = array_column($seed['routing']['rules'], null, 'ruleTag');
    $full = $rules["vpnbot:exit:$id:full"]['outboundTag'] ?? '';
    // Follow a controller-side resolve hop to the node outbound it re-enters.
    $fullEnd = $rules["vpnbot:exit:$id:resolved"]['outboundTag'] ?? $full;
    $probe = $rules["vpnbot:exit:$id:probe"]['outboundTag'] ?? '';
    return ['node' => $byTag[Bot::EXIT_TAG.$id]['protocol'] ?? '', 'full' => $byTag[$fullEnd]['protocol'] ?? '',
        'list' => $byTag[$rules["vpnbot:exit:$id:domain"]['outboundTag'] ?? '']['protocol'] ?? '',
        'probe' => $byTag[$probe]['protocol'] ?? '', 'probeTag' => $probe];
};
$staleWg = $wgPac;
$staleWg['exits'][$id]['policy']['controller_ips'] = [];
foreach (['a confirmed list' => $wgPac, 'an unconfirmed list' => $staleWg] as $label => $pac) {
    $r = $wgCase($pac, $legacySeed);
    $check($r['node'] === 'blackhole' && $r['full'] === 'blackhole' && $r['list'] === 'blackhole',
        "WireGuard channel with $label is closed for full and list routes");
    $check($r['probe'] === 'wireguard' && $r['probeTag'] === Bot::EXIT_TAG.'health-direct-'.$id,
        "probe of a closed WireGuard channel ($label) still checks the node itself");
}
$noBlocks = $legacySeed;
$noBlocks['routing']['rules'] = array_values(array_filter($noBlocks['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') !== 'vpnbot:routes:block:ip'));
$unreadable = $noBlocks;
$unreadable['routing']['rules'][] = ['type' => 'field', 'ruleTag' => 'vpnbot:routes:block:ip', 'ip' => ['extip:missing.dat:zz'], 'outboundTag' => 'block'];
$check($wgCase($wgPac, $unreadable)['node'] === 'blackhole', 'WireGuard channel stays closed when the controller list cannot be read');
$r = $wgCase($wgPac, $noBlocks);
$check($r['node'] === 'wireguard' && $r['probeTag'] === Bot::EXIT_TAG.$id, 'WireGuard channel is open without controller IP blocks');
if (is_string($xray) && $xray !== '' && is_executable($xray)) {
    $c = $legacySeed; $bot->ensureExitNodes($c, $wgPac);
    $c['inbounds'] = array_values(array_filter($c['inbounds'], static fn($i) => $i['tag'] !== 'api'));
    $c['routing']['rules'] = array_values(array_filter($c['routing']['rules'], static fn($r) => ($r['outboundTag'] ?? '') !== 'api'));
    $file = sys_get_temp_dir() . '/exit-nodes-wg-' . getmypid() . '.json';
    file_put_contents($file, json_encode($c, JSON_UNESCAPED_SLASHES));
    $out = [];
    exec(escapeshellarg($xray) . ' run -test -config ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    unlink($file);
    $check($code === 0, 'core accepts a closed WireGuard channel config: ' . implode(' ', array_slice($out, -3)));
}
// A closed member never joins a group: auto selection uses the other member,
// a manual choice of the closed member blocks.
$wgGroup = ['exits' => [$id => $wgPac['exits'][$id], $second => $guardPac['exits'][$second], $gid => $group + ['choice' => 'auto']],
    'managed_nodes' => $wgPac['managed_nodes']];
$c = $legacySeed;
$c['inbounds'][0]['settings']['clients'][0]['exit_full'] = $gid;
$c['inbounds'][0]['settings']['clients'][0]['exit'] = [$gid];
$bot->ensureExitNodes($c, $wgGroup);
$balancers = array_column($c['routing']['balancers'] ?? [], null, 'tag');
$check(($balancers[Bot::EXIT_TAG.$gid]['selector'] ?? []) === [Bot::EXIT_TAG.$second], 'auto group excludes a closed WireGuard member');
$wgGroup['exits'][$gid]['choice'] = $id;
$c2 = $legacySeed;
$c2['inbounds'][0]['settings']['clients'][1]['exit'] = [$gid];
$bot->ensureExitNodes($c2, $wgGroup);
$rules = array_column($c2['routing']['rules'], null, 'ruleTag');
$check(($rules["vpnbot:exit:$gid:probe"]['outboundTag'] ?? '') === 'block', 'manual choice of a closed WireGuard member blocks');
$oldWg = $wgPac;
$oldWg['managed_nodes'][$id]['status'] = [];
$check($wgCase($oldWg, $legacySeed)['node'] === 'wireguard', 'WireGuard channel of older node code keeps the controller-side check');
if ($failures) { fwrite(STDERR, "exit_nodes_test FAIL:\n - " . implode("\n - ", $failures) . "\n"); exit(1); }
echo "exit_nodes_test OK\n";
