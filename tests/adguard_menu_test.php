<?php

// Меню AdGuard: проверка ввода, сохранность конфига, сведение клиентов с
// пользователями Xray, настройки через API и предупреждения безопасности.

require_once __DIR__ . '/../app/bot.php';

// Хостовый CI запускает тесты без ext-yaml (в образе PHP расширение есть):
// JSON-подмена симметрична, функции работают с уже разобранными массивами.
if (!function_exists('yaml_parse_file')) {
    function yaml_parse_file(string $path) { return json_decode((string) file_get_contents($path), true); }
}
if (!function_exists('yaml_emit_file')) {
    function yaml_emit_file(string $path, $data) { return false !== file_put_contents($path, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)); }
}

$failed = 0; $checks = 0;
function adgAssert(bool $ok, string $what): void
{
    global $failed, $checks;
    $checks++;
    if (!$ok) { $failed++; echo "FAIL: $what\n"; }
}

class AdguardTestBot extends Bot
{
    public ?array $xrayFake = ['inbounds' => [['settings' => ['clients' => []]]]];
    public int $stops = 0;
    public int $starts = 0;
    public array $sent = [];
    public array $replyTargets = [];
    public array $screens = [];
    public array $apiCalls = [];
    public array $apiReply = [];
    public bool $apiDown = false;
    public bool $dotPublished = false;
    public bool $failWrite = false;

    public function getXray() { return $this->xrayFake; }
    public function restartXray($x, $norestart=false) { $this->xrayFake = $x; return true; }
    // Этот однопроцессный тест не зависит от глобального /logs контейнера.
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function stopAd() { $this->stops++; return ''; }
    public function startAd() { $this->starts++; return ''; }
    public function adguardWrite(array $c): bool { return !$this->failWrite && parent::adguardWrite($c); }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) {
        $this->sent[] = $text;
        if ($reply) $this->replyTargets[] = $chat;
        return [];
    }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->screens[] = [$text, is_array($button) ? $button : []]; }
    public function menu($type = false, $arg = false, $return = false) { $this->screens[] = ['menu ' . $type, []]; }
    public function i18n(string $menu): string { return $menu; }
    public function adguardApi(string $method, string $path, ?array $body = null, int $timeout = 8): ?array
    {
        $this->apiCalls[] = [$method, $path, $body];
        $this->adguardApiError = $this->apiDown ? 'AdGuard не отвечает' : '';
        return $this->apiDown ? null : ($this->apiReply["$method $path"] ?? []);
    }
    public function getDomain($alias = false) { return 'vpn.example.test'; }
    public function getHashBot($notset = false) { return 'h4sh'; }
    public function nginxGetTypeCert() { return false; }
    public function adguardVersion(): array { return ['running' => 'v0.107.79', 'pinned' => 'v0.107.79']; }
    public function getPorts() { return ['ad' => ['port' => '853', 'enable' => $this->dotPublished]]; }
    public function cloakNginx() {}
}

$dir = sys_get_temp_dir() . '/vpnbot-adg-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
$new = function () use ($dir): AdguardTestBot {
    $bot = (new ReflectionClass(AdguardTestBot::class))->newInstanceWithoutConstructor();
    $bot->key = '123456:AAHtestBotTokenValue';
    $bot->adguard = "$dir/AdGuardHome.yaml";
    $bot->pac = "$dir/pac.json";
    $bot->ip = '192.0.2.1';
    $bot->input = ['chat' => 1, 'from' => 1, 'message_id' => 2, 'callback_id' => 'x', 'username' => 'adm'];
    return $bot;
};
$yaml = fn() => yaml_parse_file("$dir/AdGuardHome.yaml");
$pac  = fn() => json_decode(file_get_contents("$dir/pac.json"), true);
$base = ['http' => ['address' => '0.0.0.0:80'], 'users' => [['name' => 'admin', 'password' => 'old-hash']],
    'dns' => ['upstream_dns' => ['tls://1.1.1.1'], 'ratelimit' => 20], 'filtering' => ['safe_search' => ['enabled' => false]]];

try {
    // ── Проверка ввода ──────────────────────────────────────────────────────
    foreach (['my-key', 'a', 'abc123', str_repeat('a', 63)] as $id) adgAssert(Bot::adguardClientIdValid($id), "ClientID отвергнут: $id");
    foreach (['', 'My Key!', 'UPPER', '-lead', 'trail-', 'a_b', 'a.b', 'ключ', "a\nb", str_repeat('a', 64)] as $id) {
        adgAssert(!Bot::adguardClientIdValid($id), 'ClientID принят: ' . json_encode($id));
    }
    adgAssert(Bot::adguardPasswordValid('pass<&>word') && Bot::adguardPasswordValid(str_repeat('p', 72)), 'обычный пароль отвергнут');
    foreach (['', 'short', str_repeat('p', 73), "pass\nword1", "pass\0word1"] as $pw) adgAssert(!Bot::adguardPasswordValid($pw), 'пароль принят: ' . json_encode($pw));
    foreach (['1.1.1.1', '2606:4700:4700::1111', 'tls://dns.example', 'https://dns.example/dns-query', 'h3://dns.example/dns-query',
        'quic://dns.example', 'sdns://AQIAAAAAAAAA', 'dns.example:5353', '[/example.org/]9.9.9.9', '[/a.test/b.test/]tls://dns.example', '[/local/]#', '[//]192.0.2.1', '[2001:db8::1]:5353', 'tls://[2001:db8::1]:853'] as $u) {
        adgAssert(Bot::adguardUpstreamValid($u), "апстрим отвергнут: $u");
    }
    foreach (['', '#', ':', '[192.0.2.1', 'dns.example:65536', 'tls://dns.example:99999', '192.0.2.1:0', 'bogus://x', 'tls://', "1.1.1.1\n8.8.8.8", '1.1.1.1 8.8.8.8', '[/example.org/]', '[/exa mple/]1.1.1.1', 'tls://a"b', '<b>', 'a\\b'] as $u) {
        adgAssert(!Bot::adguardUpstreamValid($u), 'апстрим принят: ' . json_encode($u));
    }

    // ── Клиенты: настройки из панели переживают правку пользователя ─────────
    $doh = static fn(string $uid) => 'doh-' . substr(hash('sha256', $uid), 0, 16);
    $u1 = '11111111-1111-4111-8111-111111111111'; $u2 = '22222222-2222-4222-8222-222222222222'; $gone = '33333333-3333-4333-8333-333333333333';
    $existing = [
        ['name' => 'old-name', 'uid' => $u1, 'ids' => [$doh($u1), '192.0.2.50'], 'filtering_enabled' => true, 'use_global_settings' => false,
            'blocked_services' => ['ids' => ['tiktok']], 'upstreams' => ['tls://family.example']],
        ['name' => 'removed', 'uid' => $gone, 'ids' => [$doh($gone)]],
        ['name' => 'legacy-removed', 'uid' => '44444444-4444-4444-8444-444444444444', 'ids' => ['0123456789abcdef']],
        ['name' => 'kids-tablet', 'uid' => '55555555-5555-4555-8555-555555555555', 'ids' => ['192.0.2.77'], 'parental_enabled' => true],
        ['name' => 'bob', 'uid' => '66666666-6666-4666-8666-666666666666', 'ids' => ['192.0.2.78']],
        ['name' => 'no-ids', 'uid' => '77777777-7777-4777-8777-777777777777'],
    ];
    $merged = Bot::adguardMergeClients($existing, [['id' => $u1, 'email' => 'alice'], ['id' => $u2, 'email' => 'bob'], ['id' => $u2, 'email' => 'dup']], $doh, 'UTC');
    $byName = array_column($merged, null, 'name');
    adgAssert(array_keys($byName) === ['alice', 'bob', 'kids-tablet'], 'состав клиентов: ' . json_encode(array_keys($byName)));
    adgAssert($byName['alice']['filtering_enabled'] === true && $byName['alice']['use_global_settings'] === false
        && $byName['alice']['blocked_services']['ids'] === ['tiktok'] && $byName['alice']['upstreams'] === ['tls://family.example'], 'личные настройки пользователя стёрты');
    adgAssert($byName['alice']['ids'] === [$doh($u1), '192.0.2.50'] && $byName['alice']['uid'] === $u1, 'идентификаторы пользователя: ' . json_encode($byName['alice']['ids']));
    adgAssert($byName['bob']['uid'] === $u2 && $byName['bob']['ids'] === [$doh($u2)] && $byName['bob']['use_global_settings'] === true, 'новый пользователь заведён не по умолчанию');
    adgAssert($byName['kids-tablet']['parental_enabled'] === true && $byName['kids-tablet']['ids'] === ['192.0.2.77'], 'клиент, заведённый в панели, потерян');
    adgAssert(Bot::adguardMergeClients($merged, [['id' => $u1, 'email' => 'alice'], ['id' => $u2, 'email' => 'bob']], $doh, 'UTC') === $merged, 'повторное сведение меняет список');

    // В прежних версиях переименование соседа во время паузы записывало
    // политику на временный UUID. Только совпадения UUID недостаточно.
    $pausedUsers = [['id'=>$gone, 'off'=>$u1, 'email'=>'alice'], ['id'=>$u2, 'email'=>'bob']];
    $temporary = ['uid'=>$gone, 'ids'=>[$doh($gone)], 'name'=>'before', 'parental_enabled'=>true];
    $stable = ['uid'=>$u1, 'ids'=>[$doh($u1)], 'name'=>'alice', 'parental_enabled'=>false];
    $manual = ['uid'=>$gone, 'ids'=>['192.0.2.80'], 'name'=>'manual', 'parental_enabled'=>true];
    $merged = Bot::adguardMergeClients([$temporary,$stable], $pausedUsers, $doh, 'UTC');
    adgAssert(count($merged)===2 && !$merged[0]['parental_enabled'], 'приоритет постоянной записи над временной');
    $merged = Bot::adguardMergeClients([$manual], $pausedUsers, $doh, 'UTC');
    adgAssert(!$merged[0]['parental_enabled'] && $merged[2]===$manual, 'ручная запись с временным UUID не переносится');

    $bot = $new();
    $id1 = $bot->dohClientId($u1); $id2 = $bot->dohClientId($u2); $idGone = $bot->dohClientId($gone);
    $old = $bot->legacyDohClientId($u1); $eui = implode(':', str_split($old, 2));
    foreach ([false,true] as $manualDeny) {
        file_put_contents($bot->pac, '{}');
        $bot->xrayFake['inbounds'][0]['settings']['clients'] = $pausedUsers;
        $temporary['ids'] = [$idGone, '192.0.2.51'];
        $c = $base;
        $c['clients']['persistent'] = [$temporary];
        $c['dns']['allowed_clients'] = ['my-key', $u1, $id1, $old, $eui, $gone, $idGone, $id2];
        $c['dns']['disallowed_clients'] = $manualDeny ? ['manual-block',$id1] : ['manual-block'];
        yaml_emit_file($bot->adguard,$c);
        adgAssert($bot->migrateDohClientIds(), 'миграция старого профиля на паузе');
        $saved = $yaml();
        $first = $saved['clients']['persistent'][0];
        adgAssert($first['uid']===$u1 && $first['ids']===[$id1,'192.0.2.51'] && $first['parental_enabled'],
            'перенос прежних настроек с временного UUID на постоянный');
        adgAssert($saved['dns']['allowed_clients']===['my-key',$id2]
            && in_array($id1,$saved['dns']['disallowed_clients'],true), 'на паузе исключены UUID и обе формы старого DNS-имени');
        $starts = $bot->starts;
        adgAssert(!$bot->migrateDohClientIds() && $yaml()===$saved && $bot->starts===$starts, 'повторная миграция не возвращает право доступа');
        $saved['dns']['allowed_clients'][] = $u1;
        yaml_emit_file($bot->adguard,$saved);
        adgAssert($bot->migrateDohClientIds() && $yaml()['dns']['allowed_clients']===['my-key',$id2],
            'оставшийся старый UUID не превращается в разрешённый ClientID при уже установленном запрете');
        $bot->xrayFake['inbounds'][0]['settings']['clients'][0] = ['id'=>$u1,'email'=>'alice'];
        $bot->adguardXrayClients();
        $resumed = $yaml();
        adgAssert($resumed['clients']['persistent'][0]['parental_enabled'] && in_array($id1,$resumed['dns']['allowed_clients'],true)!==$manualDeny
            && in_array($id1,$resumed['dns']['disallowed_clients'],true)===$manualDeny
            && in_array('manual-block',$resumed['dns']['disallowed_clients'],true), 'возобновление сохраняет перенесённые настройки и ручной запрет');
    }

    $c = $base;
    $c['dns']['allowed_clients'] = [$u1, $old, $eui, $id2];
    $c['dns']['disallowed_clients'] = [$id1];
    yaml_emit_file($bot->adguard,$c);
    adgAssert($bot->migrateDohClientIds() && $yaml()['dns']['allowed_clients']===[$id2]
        && !$bot->migrateDohClientIds(), 'старые формы без постоянной записи не обходят ручной запрет');

    // AdGuard Home с v1.0.3 не запускается с записью users без имени.
    foreach ([[['password'=>'h']], [['name'=>'','password'=>'h']], [['name'=>null,'password'=>'h']]] as $users) {
        adgAssert($bot->adguardWrite(['users'=>$users] + $base) && $yaml()['users'][0]==['name'=>'admin','password'=>'h'], 'запись users без имени');
    }
    adgAssert($bot->adguardWrite(['users'=>[]] + $base) && $yaml()['users']===[], 'пустой список users не меняется');
    adgAssert($bot->adguardWrite(['users'=>[['name'=>'root','password'=>'h']]] + $base) && $yaml()['users'][0]['name']==='root', 'своё имя сохраняется');

    // ── adguardXrayClients: список разрешённых и лишние перезапуски ─────────
    $bot = $new();
    $id1 = $bot->dohClientId($u1); $id2 = $bot->dohClientId($u2); $idGone = $bot->dohClientId($gone);
    file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    yaml_emit_file($bot->adguard, $base + ['clients' => ['persistent' => []]]);
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [['id' => $u1, 'email' => 'alice']];
    $bot->adguardXrayClients();
    adgAssert($bot->stops === 1 && $bot->starts === 1 && $yaml()['clients']['persistent'][0]['ids'] === [$id1], 'клиент не записан');
    adgAssert(empty($yaml()['dns']['allowed_clients']) && $yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1'], 'пустой список разрешённых должен остаться пустым, апстримы — на месте');
    $bot->adguardXrayClients();
    adgAssert($bot->stops === 1 && $bot->starts === 1, 'AdGuard перезапущен без изменений');
    // Список ведётся: новый пользователь добавляется, удалённый убирается, сети и ключ остаются.
    $c = $yaml(); $c['dns']['allowed_clients'] = ['10.10.0.0/24', 'my-key', $id1, $idGone]; yaml_emit_file($bot->adguard, $c);
    $bot->xrayFake['inbounds'][0]['settings']['clients'][] = ['id' => $u2, 'email' => 'bob'];
    $bot->adguardXrayClients();
    adgAssert($yaml()['dns']['allowed_clients'] === ['10.10.0.0/24', 'my-key', $id1, $id2], 'список разрешённых: ' . json_encode($yaml()['dns']['allowed_clients']));
    $c = $yaml();
    $c['clients']['persistent'][0]['filtering_enabled'] = true;
    $c['dns']['disallowed_clients'] = ['manual-block'];
    yaml_emit_file($bot->adguard, $c);
    $users = &$bot->xrayFake['inbounds'][0]['settings']['clients'];
    $users[0]['off'] = $u1;
    $users[0]['id'] = $gone;
    $users[1]['email'] = 'renamed';
    $bot->adguardXrayClients();
    $paused = $yaml();
    adgAssert($paused['dns']['allowed_clients'] === ['10.10.0.0/24', 'my-key', $id2]
        && in_array($id1, $paused['dns']['disallowed_clients'], true), 'pause denies real ID without allowing temporary ID');
    adgAssert($paused['clients']['persistent'][0]['uid'] === $u1
        && $paused['clients']['persistent'][0]['filtering_enabled'], 'other edits preserve paused client policy');
    unset($paused['dns']['allowed_clients']);
    yaml_emit_file($bot->adguard, $paused);
    $bot->adguardXrayClients();
    adgAssert(in_array($id1, $yaml()['dns']['disallowed_clients'], true), 'pause denies DNS with an open allow list');
    $users[0]['id'] = $u1;
    unset($users[0]['off']);
    $bot->adguardXrayClients();
    adgAssert($yaml()['dns']['disallowed_clients'] === ['manual-block']
        && $yaml()['clients']['persistent'][0]['filtering_enabled'], 'resume restores policy without affecting manual denial');
    $c = $yaml();
    $c['dns']['disallowed_clients'][] = $id2;
    yaml_emit_file($bot->adguard,$c);
    $bot->adguardXrayClients();
    adgAssert(in_array($id2,$yaml()['dns']['disallowed_clients'],true), 'явный запрет действующего ID не снимается при синхронизации');
    $c = $yaml();
    $c['dns']['disallowed_clients']=['manual-block'];
    $c['dns']['allowed_clients']=[$id1,$id2,$bot->legacyDohClientId($u1)];
    yaml_emit_file($bot->adguard,$c);
    $row=['index'=>0, 'id'=>ManagedProtocol::xraySource($users[0])];
    $operator = new ReflectionMethod(Bot::class,'operatorXrayEdit');
    $operator->invoke($bot,$row,'pause',null);
    adgAssert($yaml()['dns']['allowed_clients']===[$id2], 'пауза не оставляет активным старый DNS-псевдоним');
    $operator->invoke($bot,$row,'resume',null);
    $operator->invoke($bot,$row,'replace',null);
    $replacement = $bot->xrayFake['inbounds'][0]['settings']['clients'][0]['id'];
    $changedId = $bot->dohClientId($replacement);
    adgAssert($replacement!==$u1 && $yaml()['dns']['allowed_clients']===[$id2,$changedId]
        && in_array($id1,$yaml()['dns']['disallowed_clients'],true) && $yaml()['clients']['persistent'][0]['filtering_enabled'],
        'оператор перенёс политику и отозвал старый DNS');
    $bot->failWrite=true;
    try { $operator->invoke($bot,$row,'replace',null); adgAssert(false, 'оператор не получил предупреждение об отказе DNS'); }
    catch (RuntimeException $e) { adgAssert(true,'ошибка DNS показана'); }
    $bot->failWrite=false;
    $finalId = $bot->dohClientId($bot->xrayFake['inbounds'][0]['settings']['clients'][0]['id']);
    $bot->migrateDohClientIds();
    adgAssert($finalId!==$changedId && $yaml()['dns']['allowed_clients']===[$id2,$finalId]
        && in_array($changedId,$yaml()['dns']['disallowed_clients'],true) && $yaml()['clients']['persistent'][0]['filtering_enabled'],
        'повтор после сбоя переносит политику и отзывает старый DNS');
    unset($users);
    $bot->xrayFake['inbounds'][0]['settings']['clients'][1]['device_slot'] = 'test-device';
    $bot->xrayFake['vpnbot_devices']['test-device'] = ['state'=>'idle'];
    $bot->adguardXrayClients();
    adgAssert(!in_array($id2, $yaml()['dns']['allowed_clients'], true), 'свободному месту устройства DNS закрыт');
    $bot->xrayFake['vpnbot_devices']['test-device']['state'] = 'active';
    $bot->adguardXrayClients();
    adgAssert(in_array($id2, $yaml()['dns']['allowed_clients'], true), 'подтверждённому устройству DNS открыт');
    // Удаление последнего управляемого ClientID не превращает ACL в allow-all.
    $c = $yaml(); $c['dns']['allowed_clients'] = [$id1, $id2]; yaml_emit_file($bot->adguard, $c);
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [];
    $bot->adguardXrayClients();
    adgAssert($yaml()['dns']['allowed_clients'] === ['127.0.0.1/32', '::1/128'], 'после удаления последнего пользователя ACL остаётся закрытым');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1'], 'закрытие ACL не меняет свои upstream');
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [['id' => $u1, 'email' => 'alice']];
    $bot->adguardXrayClients();
    adgAssert($yaml()['dns']['allowed_clients'] === ['127.0.0.1/32', '::1/128', $id1], 'новый клиент добавляется к закрытому ACL');
    $prior = $yaml(); $starts = $bot->starts; $bot->failWrite = true;
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [];
    try { $bot->adguardXrayClients(); adgAssert(false, 'ошибка записи клиентов DNS не сообщена'); }
    catch (RuntimeException $e) { adgAssert(true, 'ошибка записи клиентов DNS сообщена'); }
    adgAssert($yaml() === $prior && $bot->starts === $starts + 1, 'при отказе записи DNS старый конфиг сохранён и сервис запускается');
    $bot->failWrite = false;
    // Нечитаемые файлы: ничего не пишется и не перезапускается.
    $stops = $bot->stops; file_put_contents($bot->adguard, '');
    try { $bot->adguardXrayClients(); adgAssert(false,'недоступность установленного DNS не отмечена'); }
    catch (RuntimeException $e) { adgAssert(true,'недоступность DNS показана'); }
    try { $bot->adguardSync(); adgAssert(false, 'ошибка чтения настроек DNS не сообщена'); }
    catch (RuntimeException $e) { adgAssert(true, 'ошибка чтения настроек DNS сообщена'); }
    adgAssert($bot->stops === $stops && file_get_contents($bot->adguard) === '', 'нечитаемый конфиг перезаписан');
    adgAssert($bot->adguardConf() === null, 'пустой файл принят за конфиг');
    yaml_emit_file($bot->adguard, $base); $bot->xrayFake = null;
    $bot->adguardXrayClients();
    adgAssert($bot->stops === $stops && $yaml() == $base, 'при нечитаемом xray.json конфиг AdGuard изменён');

    // ── Пароль ──────────────────────────────────────────────────────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass', 'domain' => 'vpn.example.test']));
    $bot->chpsswd('short');
    adgAssert($pac()['adpswd'] === 'secret-pass' && $yaml()['users'][0]['password'] === 'old-hash' && $bot->stops === 0 && count($bot->sent) === 1, 'короткий пароль принят');
    $bot->chpsswd(" new<&>pass \n");
    adgAssert($pac()['adpswd'] === 'new<&>pass' && password_verify('new<&>pass', $yaml()['users'][0]['password']) && $pac()['domain'] === 'vpn.example.test', 'пароль не сменён');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1'], 'смена пароля задела остальной конфиг');
    // Хеш — bcrypt (другого AdGuardHome не понимает), файл с ним закрыт от посторонних.
    adgAssert(str_starts_with($yaml()['users'][0]['password'], '$2y$') && !password_verify('new<&>pass ', $yaml()['users'][0]['password']), 'хеш пароля не bcrypt');
    clearstatcache();
    adgAssert((fileperms($bot->adguard) & 0777) === 0600 && glob("$dir/*.tmp") === [], 'конфиг с хешем пароля читаем посторонним либо остался временный файл');
    adgAssert(!str_contains(json_encode($bot->sent) . json_encode($bot->screens), 'new<&>pass') && !str_contains(json_encode($bot->sent), 'short'), 'пароль попал в сообщения');
    chmod($bot->adguard, 0644); $bot->chpsswd('second-password'); clearstatcache();
    adgAssert((fileperms($bot->adguard) & 0777) === 0600 && $pac()['adpswd'] === 'second-password', 'запись не закрыла файл, открытый прежде');
    $bot->chpsswd('new<&>pass');
    file_put_contents($bot->adguard, '');
    $bot->chpsswd('another-password');
    adgAssert($pac()['adpswd'] === 'new<&>pass' && file_get_contents($bot->adguard) === '', 'пароль сохранён при нечитаемом конфиге AdGuard');

    // ── ClientID ────────────────────────────────────────────────────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base + []); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass', 'adguardkey' => 'old-key']));
    $c = $base; $c['dns']['allowed_clients'] = ['10.10.0.0/24', 'old-key']; yaml_emit_file($bot->adguard, $c);
    $bot->setAdKey('My Key!');
    adgAssert($pac()['adguardkey'] === 'old-key' && $yaml()['dns']['allowed_clients'] === ['10.10.0.0/24', 'old-key'] && count($bot->sent) === 1, 'неверный ClientID сохранён');
    $bot->setAdKey(' New-Key ');
    adgAssert($pac()['adguardkey'] === 'new-key' && $yaml()['dns']['allowed_clients'] === ['10.10.0.0/24', 'new-key'] && $bot->stops === 1, 'ClientID не заменён в списке разрешённых');
    $bot->setAdKey('-');
    adgAssert($pac()['adguardkey'] === '' && $yaml()['dns']['allowed_clients'] === ['10.10.0.0/24'], 'ClientID не убран');
    // Ключ, сохранённый прежней версией без проверки, в список не попадает.
    file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass', 'adguardkey' => 'Bad Key!']));
    $bot->adgFillAllowedClients();
    adgAssert(!in_array('Bad Key!', $yaml()['dns']['allowed_clients'], true) && in_array('10.10.0.0/24', $yaml()['dns']['allowed_clients'], true), 'неверный ключ попал в allowed_clients');

    // ── Апстримы ────────────────────────────────────────────────────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    $bot->upstream('bogus://x');
    $bot->upstream('tls://1.1.1.1');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1'] && $bot->stops === 0 && count($bot->sent) === 2, 'неверный или повторный апстрим принят');
    $bot->apiReply['POST test_upstream_dns'] = ['tls://192.0.2.1:853' => "couldn't communicate with upstream <x>"];
    $bot->sent = [];
    $bot->upstream('tls://192.0.2.1');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1'] && str_contains($bot->sent[0] ?? '', '&lt;x&gt;'), 'неотвечающий апстрим добавлен: ' . json_encode($bot->sent));
    $bot->apiReply['POST test_upstream_dns'] = ['9.9.9.9:53' => 'WARNING: wrong response'];
    $bot->upstream(' [/example.org/]9.9.9.9 ');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1', '[/example.org/]9.9.9.9'] && $bot->stops === 1, 'рабочий апстрим не добавлен');
    // AdGuard не запущен — проверить нечем, добавление не блокируется.
    $bot->apiDown = true;
    $bot->upstream('tls://8.8.8.8');
    adgAssert(count($yaml()['dns']['upstream_dns']) === 3, 'без ответа AdGuard добавление заблокировано');
    $bot->delupstream(7);
    adgAssert(count($yaml()['dns']['upstream_dns']) === 3, 'удаление по устаревшему номеру что-то удалило');
    $oldButton = '';
    foreach ($bot->adguardMenu()['data'] as $row) {
        if (($row[0]['text'] ?? '') === '[/example.org/]9.9.9.9') $oldButton = $row[1]['callback_data'];
    }
    adgAssert((bool) preg_match('~^/delupstream 1 [a-f0-9]{12}$~D', $oldButton), 'кнопка удаления привязана к апстриму');
    $stamp = explode(' ', $oldButton)[2] ?? '';
    $bot->delupstream(1, $stamp);
    $stops = $bot->stops;
    $bot->delupstream(1, $stamp);
    adgAssert($bot->stops === $stops, 'повтор нажатия не удаляет соседний апстрим');
    adgAssert($yaml()['dns']['upstream_dns'] === ['tls://1.1.1.1', 'tls://8.8.8.8'], 'апстрим не удалён');

    // ── Настройки через API: в запрос уходит только предложенное меню ───────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    $bot->apiReply = ['GET status' => ['protection_enabled' => true], 'GET dns_info' => ['ratelimit' => 20, 'upstream_mode' => ''],
        'GET querylog/config' => ['enabled' => true, 'interval' => 7776000000, 'anonymize_client_ip' => false, 'ignored' => ['skip.test']],
        'GET stats/config' => ['enabled' => true, 'interval' => 86400000, 'ignored' => []],
        'GET safesearch/status' => ['enabled' => false, 'google' => true, 'yandex' => true]];
    $writes = fn() => array_values(array_filter($bot->apiCalls, fn($call) => $call[0] !== 'GET'));
    foreach (Bot::ADG_RATE_LIMITS as $limit) {
        $bot->apiCalls = []; $bot->adgSet('rate', (string) $limit);
        adgAssert($writes() === [['POST', 'dns_config', ['ratelimit' => $limit]]], "лимит $limit не отправлен");
    }
    adgAssert(Bot::ADG_RATE_LIMITS === [0, 20, 100, 300, 500, 700, 900, 1100], 'набор лимитов изменён');
    foreach ([['rate', '250'], ['rate', '-1'], ['mode', 'bogus'], ['qlog', '5'], ['stats', '365'], ['protection', '999'], ['safesearch', 'maybe'], ['anon', '1']] as [$key, $value]) {
        $bot->apiCalls = []; $bot->sent = []; $bot->adgSet($key, $value);
        adgAssert($writes() === [] && count($bot->sent) === 1, "значение вне списка ушло в AdGuard: $key $value");
    }
    $bot->apiCalls = []; $bot->adgSet('qlog', '7');
    adgAssert($writes() === [['PUT', 'querylog/config/update', ['enabled' => true, 'interval' => 604800000, 'ignored' => ['skip.test'], 'anonymize_client_ip' => false]]], 'срок журнала: ' . json_encode($writes()));
    $bot->apiCalls = []; $bot->adgSet('qlog', '0');
    adgAssert($writes()[0][2]['enabled'] === false && $writes()[0][2]['interval'] === 7776000000, 'выключение журнала меняет срок');
    $bot->apiCalls = []; $bot->adgSet('stats', '30');
    adgAssert($writes() === [['PUT', 'stats/config/update', ['enabled' => true, 'interval' => 2592000000, 'ignored' => []]]], 'срок статистики: ' . json_encode($writes()));
    $bot->apiCalls = []; $bot->adgSet('anon', 'on');
    adgAssert($writes()[0][2] === ['enabled' => true, 'interval' => 7776000000, 'ignored' => ['skip.test'], 'anonymize_client_ip' => true], 'скрытие IP задело остальные настройки журнала');
    $bot->apiCalls = []; $bot->adgSet('mode', 'parallel');
    adgAssert($writes() === [['POST', 'dns_config', ['upstream_mode' => 'parallel']]], 'режим апстримов не отправлен');
    $bot->apiCalls = []; $bot->adgSet('protection', '10');
    adgAssert($writes() === [['POST', 'protection', ['enabled' => false, 'duration' => 600000]]], 'пауза защиты не отправлена');
    $bot->apiCalls = []; $bot->adgSet('safesearch', 'on');
    adgAssert($writes() === [['PUT', 'safesearch/settings', ['enabled' => true, 'google' => true, 'yandex' => true]]], 'безопасный поиск: ' . json_encode($writes()));
    adgAssert(Bot::adgRetentionDays(['enabled' => true, 'interval' => 604800000]) === 7 && Bot::adgRetentionDays(['enabled' => false, 'interval' => 604800000]) === 0
        && Bot::adgRetentionDays(null) === 0, 'срок хранения читается неверно');
    // Экран настроек и подменю.
    $bot->screens = []; $bot->adgSettings();
    $buttons = json_encode(end($bot->screens)[1], JSON_UNESCAPED_UNICODE);
    foreach (['/adgSet protection off', '/adgSet protection 10', '/adgSet safesearch on', '/adgSettings rate', '/adgSet mode parallel', '/adgSettings qlog', '/adgSettings stats', '/adgSet anon on'] as $want) {
        adgAssert(str_contains($buttons, $want), "нет кнопки $want");
    }
    adgAssert(str_contains($buttons, '✅ adg mode lb') && str_contains($buttons, '90 adg days'), 'текущие значения не отмечены: ' . $buttons);
    $bot->adgSettings('rate');
    $buttons = json_encode(end($bot->screens)[1], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    adgAssert(str_contains($buttons, '✅ 20/s') && str_contains($buttons, '/adgSet rate 1100') && str_contains($buttons, '/adgSet rate 0'), 'подменю лимита: ' . $buttons);
    foreach (end($bot->screens)[1] as $row) foreach ($row as $button) adgAssert(strlen($button['callback_data']) <= 64, 'длинные данные кнопки');
    $bot->apiDown = true; $bot->adgSettings(); $bot->adgStats();
    adgAssert(str_contains(end($bot->screens)[0], 'adg not responding'), 'нет сообщения при неотвечающем AdGuard');

    // ── Статистика ──────────────────────────────────────────────────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [['id' => $u1, 'email' => 'alice <admin>']];
    $bot->apiReply['GET stats'] = ['time_units' => 'hours', 'dns_queries' => array_fill(0, 24, 1), 'num_dns_queries' => 200, 'num_blocked_filtering' => 50,
        'avg_processing_time' => 0.0123, 'top_blocked_domains' => [['ads.<b>.test' => 30]], 'top_queried_domains' => [['example.org' => 90]],
        'top_clients' => [[$bot->dohClientId($u1) => 120], ['10.0.1.7' => 80]]];
    $bot->adgStats();
    $text = end($bot->screens)[0];
    adgAssert(str_contains($text, 'adg queries: 200') && str_contains($text, 'adg blocked: 50 (25%)') && str_contains($text, '12.3 ms'), 'сводка: ' . $text);
    adgAssert(str_contains($text, 'alice &lt;admin&gt;') && str_contains($text, '10.0.1.7') && str_contains($text, 'ads.&lt;b&gt;.test') && !str_contains($text, '<b>.test'), 'имена не подставлены или не экранированы');

    // ── Главное меню: экранирование и предупреждения ────────────────────────
    $bot = $new();
    $c = $base; $c['dns']['allowed_clients'] = []; yaml_emit_file($bot->adguard, $c);
    file_put_contents($bot->pac, json_encode(['adpswd' => 'p<a>&ss"word', 'adguardkey' => 'Bad <Key>']));
    $bot->apiReply = ['GET status' => ['protection_enabled' => false, 'protection_disabled_duration' => 540000], 'GET stats' => ['num_dns_queries' => 10, 'num_blocked_filtering' => 1]];
    $menu = $bot->adguardMenu();
    adgAssert(str_contains($menu['text'], 'p&lt;a&gt;&amp;ss&quot;word') && !str_contains($menu['text'], 'p<a>'), 'пароль в меню не экранирован');
    adgAssert(!str_contains($menu['text'], 'Bad <Key>'), 'неверный ClientID подставлен в адреса');
    adgAssert(str_contains($menu['text'], 'adg protection: off (9 min) ⚠️') && str_contains($menu['text'], 'adg queries: 10, adg blocked: 1 (10%)'), 'нет состояния защиты или сводки: ' . $menu['text']);
    adgAssert(str_contains($menu['text'], 'adg rate limit: 20/s') && !str_contains($menu['text'], 'adg dot open'), 'лимит не показан либо ложное предупреждение о DoT');
    $bot->dotPublished = true;
    adgAssert(str_contains($bot->adguardMenu()['text'], 'adg dot open'), 'нет предупреждения об открытом DoT');
    // Список разрешённых показывается целиком, у идентификаторов пользователей — имя.
    $bot->xrayFake['inbounds'][0]['settings']['clients'] = [['id' => $u1, 'email' => 'alice <admin>'], ['id' => $u2, 'email' => 'bob']];
    $legacyBob = $bot->legacyDohClientId($u2);
    $c['dns']['allowed_clients'] = array_merge(['10.10.0.0/24', 'my-key', $bot->dohClientId($u1), $legacyBob],
        array_map(fn($i) => sprintf('doh-%016x', $i), range(1, 300))); yaml_emit_file($bot->adguard, $c);
    $text = $bot->adguardMenu()['text'];
    adgAssert(!str_contains($text, 'adg dot open') && str_contains($text, 'my-key') && str_contains($text, sprintf('doh-%016x', 300)), 'список разрешённых показан не целиком');
    adgAssert(str_contains($text, $bot->dohClientId($u1) . ' — alice &lt;admin&gt;') && str_contains($text, "$legacyBob — bob"), 'у идентификаторов нет имён пользователей: ' . mb_substr($text, -800));
    $callbacks = json_encode($bot->adguardMenu()['data']);
    adgAssert(str_contains($callbacks, '/adgSettings') && str_contains($callbacks, '/adgStats') && str_contains($callbacks, '/menuhelp adguard 0'), 'нет кнопок настроек, статистики или справки');
    file_put_contents($bot->adguard, '');
    adgAssert(str_contains($bot->adguardMenu()['text'], 'не читается'), 'меню не сообщает о нечитаемом конфиге');

    $bot = $new();
    yaml_emit_file($bot->adguard, $base);
    file_put_contents($bot->pac, json_encode(['adpswd' => 'fixture-password', 'adguardkey' => 'fixture-client', 'adgbrowser' => 1]));
    $bot->input['chat'] = -101;
    $menu = $bot->adguardMenu();
    $rendered = $menu['text'] . json_encode($menu['data']);
    adgAssert(!str_contains($rendered, 'fixture-password') && !str_contains($rendered, 'fixture-client'), 'групповое меню раскрывает данные доступа');
    adgAssert(str_contains($rendered, '/adguardLink'), 'групповое меню потеряло выдачу ссылки администратору');
    adgAssert(str_contains($rendered, '/adguardPanel close'), 'в групповом меню нет отзыва доступа к панели');
    $bot->apiReply['GET stats'] = ['top_queried_domains'=>[['history.example.test'=>1]]];
    $bot->adgStats();
    adgAssert(!str_contains(end($bot->screens)[0], 'history.example.test'), 'групповая статистика раскрывает историю DNS');
    $bot->adguardpsswd();
    $bot->setAdguardKey();
    adgAssert(!in_array(-101, $bot->replyTargets, true), 'групповой чат запрашивает секрет в ответе');
    $bot->chpsswd('fixture-replacement');
    $bot->setAdKey('group-client');
    adgAssert($pac()['adpswd'] === 'fixture-password' && $pac()['adguardkey'] === 'fixture-client', 'старый групповой запрос применяет данные доступа');
    $bot->input['chat'] = $bot->input['from'];
    $bot->adguardpsswd();
    $bot->setAdguardKey();
    adgAssert(array_slice($bot->replyTargets, -2) === [1, 1], 'личный чат потерял ввод данных доступа');

    // ── Образ: интерфейс официального выпуска ───────────────────────────────
    $dockerfile = (string) file_get_contents(__DIR__ . '/../dockerfile/adguard.dockerfile');
    adgAssert(str_contains($dockerfile, 'npm --prefix client_v2 ci') && str_contains($dockerfile, 'npm --prefix client_v2 run build-prod')
        && !preg_match('~--prefix\s+client\s~', $dockerfile), 'образ AdGuard должен собирать интерфейс официального выпуска 1.0');
    adgAssert(str_contains($dockerfile, 'go-security.sh') && str_contains($dockerfile, 'version.channel=release'), 'из сборки AdGuard пропали исправления Go или канал release');

    // ── Справка: кнопки на экранах, возврат туда, откуда открыта ────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    $bot->adgSettings();
    adgAssert(str_contains(json_encode(end($bot->screens)[1]), '/menuhelp adguard 0 settings'), 'в настройках нет кнопки справки');
    adgAssert(mb_strlen(end($bot->screens)[0]) < 200, 'экран настроек снова перегружен подсказкой');
    $bot->adgSettings('rate');
    adgAssert(str_contains(json_encode(end($bot->screens)[1]), '/menuhelp adguard 0 rate'), 'в выборе лимита нет кнопки справки');
    $bot->adgStats();
    adgAssert(str_contains(json_encode(end($bot->screens)[1]), '/menuhelp adguard 0 statistics'), 'в статистике нет кнопки справки');
    foreach (['' => '/menu adguard', 'settings' => '/adgSettings', 'qlog' => '/adgSettings qlog', 'statistics' => '/adgStats', 'junk' => '/menu adguard'] as $ctx => $route) {
        adgAssert(($bot->menuHelpContent('adguard', $ctx)[1] ?? '') === $route, "справка из «{$ctx}» возвращает не туда");
    }
    $pages = $bot->menuHelpContent('adguard')[2];
    adgAssert(count($pages) >= 8, 'в справке AdGuard не хватает тем');
    foreach ($pages as $title => $body) {
        adgAssert($bot->messageTextLength("AdGuard → help\n\n<b>$title</b>\n\n$body") < 3500, "страница «{$title}» не влезает в сообщение");
        $tags = preg_replace('~</?(?:b|code)>~', '', $body);
        adgAssert(!str_contains($tags, '<') && !str_contains($tags, '>'), "в странице «{$title}» разметка, которую Telegram не примет");
        adgAssert(substr_count($body, '<b>') === substr_count($body, '</b>') && substr_count($body, '<code>') === substr_count($body, '</code>'), "в странице «{$title}» незакрытый тег");
    }
    adgAssert(strlen('/menuhelp adguard ' . count($pages) . ' statistics') <= 64, 'данные кнопки справки длиннее 64 байт');

    // ── Сброс — только с подтверждением ─────────────────────────────────────
    $bot = $new(); yaml_emit_file($bot->adguard, $base); file_put_contents($bot->pac, json_encode(['adpswd' => 'secret-pass']));
    $bot->adguardreset();
    adgAssert($bot->stops === 0 && str_contains(json_encode(end($bot->screens)[1]), '/adguardreset yes') && $yaml() == $base, 'сброс выполнен без подтверждения');
} finally {
    foreach (glob("$dir/*") ?: [] as $file) unlink($file);
    rmdir($dir);
}
echo $failed ? "adguard_menu_test FAILED ($failed из $checks)\n" : "adguard_menu_test OK ($checks проверок)\n";
exit($failed ? 1 : 0);
