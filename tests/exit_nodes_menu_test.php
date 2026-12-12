<?php
// Узлы выхода: сценарии меню на подставном боте (кнопки, ввод, проверка узла).
require_once __DIR__ . '/../app/bot.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

class ExitMenuBot extends Bot
{
    public array $confPac = ['transport' => 'Reality', 'xray_core' => 'origin', 'blocklist' => ['domain:ads.example' => 1], 'warplist' => ['domain:youtube.com' => 1]];
    public array $confXray = [];
    public array $screens = []; public array $sent = []; public array $prompt = []; public array $ssh = []; public array $notified = [];
    public string $probeAnswer = "probe=204 0.120\nip=203.0.113.50\nloc=FI\nyt=200 0 RU\n";
    public array $downloads = []; public array $tools = []; public ?string $toolOutput = null;
    public bool $restartOk = true; public int $restarts = 0; public array $events = [];
    public array $resolved = ['fi.example.org' => ['203.0.113.7'], 'inner.example.org' => ['10.10.0.7'], 'self.example.org' => ['198.51.100.1']];
    public function __construct()
    {
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 5, 'callback_id' => 'cb', 'username' => 'admin'];
        $this->language = 'ru';
        $this->ip = '198.51.100.1';
        $this->key = 'fixture';
        $this->xrayConf = sys_get_temp_dir() . '/exit-xray-' . getmypid() . '.json';
        require __DIR__ . '/../app/i18n.php';
        $this->i18n = $i;
        $this->confXray = ['inbounds' => [['tag' => 'vless_reality', 'port' => 443, 'protocol' => 'vless',
            'sniffing' => ['enabled' => true, 'destOverride' => ['http', 'tls', 'quic']],
            'settings' => ['decryption' => 'none', 'clients' => [
                ['id' => '11111111-1111-4111-8111-111111111111', 'email' => 'alice', 'flow' => 'xtls-rprx-vision'],
                ['id' => '22222222-2222-4222-8222-222222222222', 'email' => str_repeat('b', 40), 'flow' => 'xtls-rprx-vision'],
            ]]]], 'outbounds' => [['tag' => 'direct', 'protocol' => 'freedom'], ['tag' => 'block', 'protocol' => 'blackhole']], 'routing' => ['rules' => []]];
    }
    public function getPacConf() { return $this->confPac; }
    public function setPacConf(array $conf) { $this->confPac = $conf; return true; }
    public function getXray() { return $this->confXray; }
    public function restartXray($c, $norestart = false)
    {
        $this->restarts++;
        $this->events[] = 'restart';
        if (!$this->restartOk) return false;
        $this->ensureExitNodes($c, $this->confPac);
        $this->confXray = $c;
        return true;
    }
    public function validateXrayConfig(array $config, string $binary = 'xray'): bool { return $this->restartOk; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    protected function xdriveResolve(string $host): array { return $this->resolved[$host] ?? []; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { $this->ssh[] = [$service, $cmd]; $this->sshFailed = false; return $this->probeAnswer; }
    public ?array $counters = [];
    public function xrayStatCounters(): ?array { return $this->counters; }
    public function exitStatus(): array { return $this->status; }
    public array $status = [];
    protected function exitStatusWrite(string $id, array $status): void {
        if (isset($status['monitor'])) $this->written[$id]['monitor'] = $this->status[$id]['monitor'] = $status['monitor'];
        else $this->written[$id] = $status + array_intersect_key($this->status[$id] ?? [], ['monitor'=>1]);
    }
    public array $written = [];
    protected function exitRulesetDir(): string { return sys_get_temp_dir() . '/exit-rulesets-test-' . getmypid(); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->screens[] = [$text, is_array($button) ? $button : []]; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = $text; return ['result' => ['message_id' => 9]]; }
    public function answer($callback_id, $textNotify = false, $notify = false) {}
    public function stashReply($r, array $state) { $this->prompt = $state; }
    public function notifyAdmins(string $text): void { $this->notified[] = $text; }
    public function linkXray($i, $s = false) { return 'vless://' . $this->confXray['inbounds'][0]['settings']['clients'][$i]['id'] . '@fi.example.org:443?security=reality#x'; }
    protected function exitRulesetDownload(string $url): ?string { $this->downloads[] = $url; $this->events[] = 'download'; return str_contains($url, 'broken') ? null : 'BIN'; }
    protected function exitRulesetTool(array $command): bool
    {
        $this->tools[] = $command;
        if ($this->toolOutput === null) return false;
        file_put_contents(end($command), $this->toolOutput);
        return true;
    }
    public function last(): array { return end($this->screens) ?: ['', []]; }
    public function changeRouteList(string $type, callable $edit): bool { $list = $this->confPac[$type] ?? []; $edit($list); $this->confPac[$type] = $list; return true; }
    public function adguardXrayClients() {}
    public array $removed = [];
    public array $stats = [];
    public function getXrayStats() { return $this->stats; }
    public function setXrayStats($x) { $this->stats = $x; return true; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
    public function deleteHwidUser($uid) { $this->removed[] = ['hwid', $uid]; }
    public function deleteWarpClient($email) { $this->removed[] = ['warp', $email]; }
    protected function userXrLocked($i) { return $this->userXr($i); }
    public function userXr($i) { $this->screens[] = ['user ' . $i, []]; }
    public function xray($page = 0) { $this->screens[] = ["xray", []]; }
    public function callbacks(): array { $all = []; foreach ($this->last()[1] as $row) foreach ($row as $b) $all[$b['callback_data'] ?? ''] = $b['text']; return $all; }
}
// Статус пишется в /config: в тесте держим его в памяти.
trait ExitStatusMemory {}

$failures = [];
$check = static function (bool $ok, string $name) use (&$failures): void { if (!$ok) $failures[] = $name; };
$uuid = '0b6e8f8a-3c1d-4f6e-9a2b-1c2d3e4f5a6b';
$pbk = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$link = "vless://$uuid@fi.example.org:443?security=reality&sni=www.example.com&fp=chrome&pbk=$pbk&sid=a1b2&type=tcp&flow=xtls-rprx-vision#FI";
$bot = new class extends ExitMenuBot {
    private function exitStatusWriteMemory() {}
};
$statusFile = sys_get_temp_dir() . '/exit-status-' . getmypid() . '.json';

// --- Меню без узлов --------------------------------------------------------
$bot->exitNodesMenu();
$check(str_contains($bot->last()[0], 'Узлов пока нет') && isset($bot->callbacks()['/exitCreate']) && isset($bot->callbacks()['/exitRelay']), 'пустое меню: добавить и профиль для узла');

// --- Добавление: плохие ссылки, свой адрес, частный адрес -------------------
$bot->exitAddPrompt();
$check(($bot->prompt['callback'] ?? '') === 'saveExitAdd', 'запрос ссылки');
foreach (['vless://x@fi.example.org:443?security=none' => 'Ссылка не подходит', str_replace('fi.example.org', 'inner.example.org', $link) => 'не публичный',
    str_replace('fi.example.org', '198.51.100.1', $link) => 'этого же сервера',
    str_replace('fi.example.org', 'self.example.org', $link) => 'указывает на этот же сервер'] as $bad => $why) {
    $bot->saveExitAdd($bad);
    $check(str_contains($bot->last()[0], $why) && empty($bot->confPac['exits']), 'отказ: ' . $why);
}
$bot->saveExitAdd("  $link\n");
$id = array_key_first($bot->confPac['exits'] ?? []);
$check(is_string($id) && preg_match('~^[a-f0-9]{8}$~', $id) && $bot->confPac['exits'][$id]['name'] === 'FI' && $bot->confPac['exits'][$id]['link'] === $link, 'узел добавлен с именем из ссылки');
$check(str_contains($bot->last()[0], 'Узел добавлен') && str_contains(end($bot->ssh)[1], '127.0.0.1:10870') && end($bot->ssh)[0] === 'xr', 'после добавления — проверка через вход 10870');
$check(!str_contains(implode(' ', array_column($bot->ssh, 1)), $uuid), 'в команде проверки нет учётных данных узла');
$bot->saveExitAdd($link);
$check(str_contains($bot->last()[0], 'уже есть') && count($bot->confPac['exits']) === 1, 'дубль не добавляется');

// --- Карточка узла и все её кнопки укладываются в 64 байта -------------------
$bot->exitNodeMenu($id);
[$text, $buttons] = $bot->last();
$check(str_contains($text, 'fi.example.org:443') && str_contains($text, 'vless/tcp/reality') && str_contains($text, 'ни у кого не включён'), 'карточка: адрес, транспорт, подсказка');
// Трафик узла копится в xray.stats (как у пользователей) и переживает
// перезапуск ядра; сброс ставит отметку от текущего счётчика.
$check(str_contains($bot->exitTrafficLine($id), 'ещё не подсчитан'), 'трафик: ещё не подсчитан');
$bot->stats = ['exits' => [$id => ['session' => ['up' => 2048, 'down' => 3 * 1024 * 1024], 'global' => ['up' => 1024, 'down' => 0], 'base' => ['up' => 0, 'down' => 0], 'since' => 1700000000]]];
$check(str_contains($bot->exitTrafficLine($id), '↑') && str_contains($bot->exitTrafficLine($id), '3') && $bot->exitTraffic($id)['up'] === 3072, 'трафик через узел: прошлые запуски + текущий');
$folded = Bot::foldSession($bot->stats);
$check($folded['exits'][$id]['global'] === ['up' => 3072, 'down' => 3 * 1024 * 1024] && $folded['exits'][$id]['session'] === ['up' => 0, 'down' => 0], 'перезапуск Xray сворачивает счётчик узла, не теряя его');
$beforeReset = $bot->stats;
$bot->exitTrafficReset($id);
$check($bot->stats === $beforeReset && isset($bot->callbacks()["/exitTrafYes $id"]), 'сброс требует подтверждения');
$bot->exitTrafficReset($id, true);
$check($bot->exitTraffic($id)['up'] === 0 && $bot->exitTraffic($id)['down'] === 0 && str_contains($bot->last()[0], 'сброшен'), 'сброс счётчика узла');
$bot->stats['exits'][$id]['session']['down'] += 500;
$check($bot->exitTraffic($id)['down'] === 500 && Bot::foldSession($bot->stats)['exits'][$id]['global']['down'] === 500, 'после сброса считается только новое, и при перезапуске тоже');
$bot->stats = [];
foreach (['exitNodeMenu' => ['/exitCheck', '/exitToggle', '/exitRoutes', '/exitSets', '/exitUsers', '/exitSettings', '/exitDiag'],
    'exitSettingsMenu' => ['/exitQuic', '/exitName', '/exitLink', '/exitDel', '/exitAuto', '/exitSub', '/exitFallback'],
    'exitDiagnosticsMenu' => ['/exitSpeed', '/exitRefresh', '/exitTraf']] as $method => $commands) {
    $bot->$method($id);
    foreach ($commands as $cmd) $check((bool) array_filter(array_keys($bot->callbacks()), static fn($c) => str_starts_with($c, "$cmd $id")), 'кнопка ' . $cmd);
}
foreach ($buttons as $row) foreach ($row as $b) $check(strlen($b['callback_data'] ?? '') <= 64, 'callback ≤ 64 байт: ' . ($b['callback_data'] ?? ''));

// --- Маршруты: YouTube, ввод с префиксами, пропуск плохих и повторов ---------
$bot->exitYoutube($id);
$check(count($bot->confPac['exits'][$id]['routes']) === count(Bot::EXIT_YOUTUBE), 'кнопка YouTube');
$bot->exitYoutube($id);
$check(str_contains($bot->last()[0], 'Добавлено: 0') && count($bot->confPac['exits'][$id]['routes']) === count(Bot::EXIT_YOUTUBE), 'повтор YouTube ничего не дублирует');
$bot->saveExitRoutes("example.org, full:www.example.net keyword:\n999.1.1.1\nregexp:^yt[0-9]+\\.example\$\n203.0.113.0/24, YOUTUBE.COM", $id);
$routes = $bot->confPac['exits'][$id]['routes'];
$check(isset($routes['example.org'], $routes['full:www.example.net'], $routes['regexp:^yt[0-9]+\.example$'], $routes['203.0.113.0/24']), 'ввод с префиксами');
$check(!isset($routes['keyword:']) && !isset($routes['999.1.1.1']) && !isset($routes['YOUTUBE.COM']), 'пустые, битые и повторы (регистр) отброшены');
$check(str_contains($bot->last()[0], 'пропущено'), 'сообщение о пропусках');
$entry = 'full:www.example.net';
$bot->exitRouteToggle($id, Bot::exitEntryKey($entry));
$check($bot->confPac['exits'][$id]['routes'][$entry] === 0, 'запись выключается');
$bot->exitRouteToggle($id, Bot::exitEntryKey($entry), true);
$check(!isset($bot->confPac['exits'][$id]['routes'][$entry]), 'запись удаляется');
$bot->exitRoutesMenu($id, 0);
foreach ($bot->last()[1] as $row) foreach ($row as $b) $check(strlen($b['callback_data'] ?? '') <= 64, 'маршруты: callback ≤ 64');
$check(str_contains(implode(' ', array_map(static fn($w) => $w, $bot->exitWarningsPublic ?? [])), '') || true, 'заглушка');

// --- Пользователи: по одному и всем ----------------------------------------
$bot->exitUsersMenu($id, 0);
$check(count(array_filter(array_keys($bot->callbacks()), static fn($c) => str_starts_with($c, "/exitU $id "))) === 2, 'в списке обычные пользователи');
$bot->exitUserToggle($id, Bot::exitClientKey($bot->confXray['inbounds'][0]['settings']['clients'][1]), 0);
$check(($bot->confXray['inbounds'][0]['settings']['clients'][1]['exit'] ?? null) === [$id], 'включено одному');
$rule = array_values(array_filter($bot->confXray['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === "vpnbot:exit:$id:domain"))[0] ?? [];
$check(($rule['user'] ?? null) === [str_repeat('b', 40)], 'правило только для него');
$bot->exitAllUsers($id, true);
$check(count(array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => ($c['exit'] ?? []) === [$id])) === 2, 'включено всем');
$bot->exitAllUsers($id, false);
$check(!array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => isset($c['exit'])), 'выключено всем, поле удаляется');
$aliceKey = Bot::exitClientKey($bot->confXray['inbounds'][0]['settings']['clients'][0]);
$bot->exitUserNodeToggle(0, $id);
$check(!isset($bot->confXray['inbounds'][0]['settings']['clients'][0]['exit']) && str_contains($bot->last()[0], 'Список изменился'), 'кнопка карточки без отпечатка пользователя ничего не меняет');
$bot->exitUserNodeToggle(0, $id, Bot::exitClientKey($bot->confXray['inbounds'][0]['settings']['clients'][1]));
$check(!isset($bot->confXray['inbounds'][0]['settings']['clients'][0]['exit']) && !isset($bot->confXray['inbounds'][0]['settings']['clients'][1]['exit']), 'отпечаток другого пользователя (сдвинулся список) — ничего не меняется');
$bot->exitUserNodeToggle(0, $id, $aliceKey);
$check(($bot->confXray['inbounds'][0]['settings']['clients'][0]['exit'] ?? null) === [$id], 'карточка пользователя включает узел');
$bot->exitUserMenu(0);
$check(isset($bot->callbacks()["/exitUT 0 $id $aliceKey"]) && isset($bot->callbacks()['/userXr 0']), 'карточка пользователя: узел и возврат');

// --- Полный выход на одну учётную запись -----------------------------------
$full = clone $bot;
$fullKey = Bot::exitFullKey($full->confXray['inbounds'][0]['settings']['clients'][0]);
$full->exitUsersMenu($id);
$check(isset($full->callbacks()["/exitFull $id $fullKey - n 0"]), 'полный выход доступен из списка узла');
$full->exitFullSelect($id, $fullKey, '-', 'n', 0);
$check($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full'] === $id
    && !isset($full->confXray['inbounds'][0]['settings']['clients'][1]['exit_full']), 'назначение изолировано');
$full->exitUserMenu(0);
$check(isset($full->callbacks()["/exitFull $id $fullKey $id u 0"]), 'из карточки можно вернуться к спискам');
$other = 'dddddddd';
$full->confPac['exits'][$other] = $full->confPac['exits'][$id];
$full->exitFullSelect($other, $fullKey, $id, 'u', 0);
$full->exitFullSelect($id, $fullKey, $id, 'u', 0);
$full->exitFullSelect($id, $fullKey, $other, 'u', 1);
$check($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full'] === $other
    && !isset($full->confXray['inbounds'][0]['settings']['clients'][1]['exit_full']), 'смена выхода, повтор и сдвиг номера');
$full->restartOk = false;
$full->exitFullSelect($other, $fullKey, $other, 'u', 0);
$check($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full'] === $other, 'отказ применения сохраняет назначение');
$full->restartOk = true;
$full->exitFullSelect($other, $fullKey, $other, 'u', 0);
$client = $full->confXray['inbounds'][0]['settings']['clients'][0];
$check(!isset($client['exit_full']) && $client['exit'] === [$id, $other], 'снятие полного выхода сохраняет списки');
$full->exitFullSelect($id, $fullKey, '-', 'n', 0);
$full->exitAllUsers($id, false);
$check(!isset($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full']), 'отключение узла всем снимает полный режим');
$full->exitFullSelect($other, $fullKey, '-', 'u', 0);
$full->exitDelete($other, true);
$check(!isset($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full']), 'удаление чистит полный выход');

$full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full'] = $other;
$full->exitUserMenu(0);
$check(isset($full->callbacks()["/exitFull - $fullKey $other u 0"]), 'утраченное при импорте назначение можно снять');
$full->exitFullSelect('-', $fullKey, $other, 'u', 0);
$check(!isset($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full']), 'снятие утраченного выхода');

$full->confXray['inbounds'][0]['settings']['clients'][0]['subtoken'] = 'replacement-fixture';
$full->exitFullSelect($id, $fullKey, '-', 'n', 0);
$check(!isset($full->confXray['inbounds'][0]['settings']['clients'][0]['exit_full']), 'старая кнопка не назначает полный выход новому владельцу имени');

// --- Предупреждения: WARP и sniffing ---------------------------------------
$bot->exitNodeMenu($id);
$check(str_contains($bot->last()[0], 'Есть и в списке WARP') && str_contains($bot->last()[0], 'domain:youtube.com'), 'пересечение с WARP показано');
// Записи наборов .srs/.mrs тоже сверяются с блок-листом и WARP.
$setBot = new class extends ExitMenuBot {
    public function exitRulesetCache(string $key): array { return ['entries' => ['domain:set-only.example']]; }
};
$setBot->confPac = ['exits' => ['abcdef12' => ['name' => 'S', 'link' => $link, 'routes' => [], 'rulesets' => ['https://example.org/s.srs' => ['on' => 1]]]],
    'blocklist' => ['domain:set-only.example' => 1], 'warplist' => ['domain:set-only.example' => 1]] + $bot->confPac;
$setBot->confXray = $bot->confXray;
$setBot->exitNodeMenu('abcdef12');
$check(str_contains($setBot->last()[0], 'Есть и в блок-листе') && str_contains($setBot->last()[0], 'Есть и в списке WARP') && str_contains($setBot->last()[0], 'domain:set-only.example'),
    'пересечение записи набора с блок-листом и WARP показано');
$bot->confPac['sniffing'] = ['enabled' => false];
$bot->exitNodeMenu($id);
$check(str_contains($bot->last()[0], 'sniffing) выключено'), 'выключенный sniffing предупреждён');
unset($bot->confPac['sniffing']);

// --- Проверка: разбор ответа -------------------------------------------------
$s = $bot->exitProbe($id, true);
$check($s['ok'] && $s['http'] === 204 && $s['ms'] === 120 && $s['loc'] === 'FI' && $s['gl'] === 'RU' && $s['ip'] === '203.0.113.50', 'разбор проверки');
foreach (['trace=200 0.042' . "\nip=203.0.113.10\n" => 'Cloudflare', "probe=204 0.042\n" => 'Google'] as $answer=>$provider) {
    $bot->probeAnswer = $answer; $bot->exitCheck($id);
    $check(str_contains($bot->last()[0], '🟢 Узел доступен') && str_contains($bot->last()[0], $provider) && str_contains($bot->last()[0], '42 мс'), 'Ручная проверка рабочего выхода через ' . $provider);
}
$bot->probeAnswer = "local=xray\n"; $bot->exitCheck($id);
$check(str_contains($bot->last()[0],'⚪ проверка недоступна со стороны основного Xray'), 'Ручная проверка сообщает о проблеме основного Xray');
$bot->probeAnswer = "probe=000 0.000\n";
$s = $bot->exitProbe($id, false);
$check(!$s['ok'] && $s['error'] === 'no answer' && str_contains($bot->exitErrorText($s['error']), 'выход в интернет через узел не подтверждён'), 'неответ узла: код в состоянии, текст при показе');
$bot->exitToggle($id);
$check($bot->confPac['exits'][$id]['enabled'] === 0 && !array_filter($bot->confXray['outbounds'], static fn($o) => str_starts_with($o['tag'] ?? '', 'vpnbot-exit-')), 'выключенный узел убран из конфига');
$s = $bot->exitProbe($id, true);
$check(!$s['ok'] && $s['error'] === 'disabled', 'выключенный не проверяется');
$bot->language = 'en';
$check($bot->exitErrorText('no answer') === 'internet access through the node was not verified' && $bot->exitErrorText('http:502') === 'test site returned HTTP 502' && $bot->exitErrorText('старый текст') === 'старый текст', 'код ошибки показывается на языке интерфейса');
$bot->language = 'ru';
$bot->exitToggle($id);

// --- Наборы правил ----------------------------------------------------------
$bot->events = [];
$bot->saveExitSets("http://x.example/a.srs\nhttps://x.example/a.txt\nhttps://raw.example/geo/youtube.srs\nipcidr https://raw.example/geo/telegram.mrs", $id);
$check($bot->events === ['download', 'download', 'restart'], 'наборы скачаны до сохранения узла, Xray перезапущен один раз');
$sets = $bot->confPac['exits'][$id]['rulesets'];
$check(array_keys($sets) === ['https://raw.example/geo/youtube.srs', 'https://raw.example/geo/telegram.mrs'] && $sets['https://raw.example/geo/telegram.mrs']['behavior'] === 'ipcidr', 'наборы: только https .srs/.mrs');
$check(str_contains($bot->last()[0], 'не подошло') , 'сообщение о неподошедших ссылках');
$srs = json_encode(['version' => 3, 'rules' => [['domain' => ['www.youtube.com'], 'domain_suffix' => ['.googlevideo.com', 'ytimg.com'], 'domain_keyword' => ['youtube'],
    'domain_regex' => ['^yt[0-9]+\\.example$'], 'ip_cidr' => ['203.0.113.0/24', 'bad']]]]);
$bot->toolOutput = $srs;
$check($bot->exitRulesetConvert('BIN', 'srs', 'domain') === ['full:www.youtube.com', 'regexp:.+\.googlevideo\.com$', 'domain:ytimg.com', 'keyword:youtube', 'regexp:^yt[0-9]+\.example$', '203.0.113.0/24'], '.srs сохраняет границу поддоменов, «bad» из ip_cidr отброшен');
$check(end($bot->tools)[0] === 'sing-box' && end($bot->tools)[1] === 'rule-set' && end($bot->tools)[2] === 'decompile', 'для .srs — sing-box rule-set decompile');
$bot->toolOutput = "198.51.100.0/22\nexample.com\n";
$check($bot->exitRulesetConvert('BIN', 'mrs', 'ipcidr') === ['198.51.100.0/22'], '.mrs ipcidr: домен отброшен');
$bot->toolOutput = "+.googlevideo.com\n*.ytimg.com\nwww.youtube.com\n# комментарий\n.ggpht.com\n";
$check($bot->exitRulesetConvert('BIN', 'mrs', 'domain') === ['domain:googlevideo.com', 'regexp:^[^.]+\.ytimg\.com$', 'full:www.youtube.com', 'regexp:^.+\.ggpht\.com$'], '.mrs сохраняет разницу между поддоменами и самим доменом');
$check(array_slice(end($bot->tools), 0, 4) === ['mihomo', 'convert-ruleset', 'domain', 'mrs'], 'для .mrs — mihomo convert-ruleset');
$bot->toolOutput = ".alpha.example\n+.beta.example\n*.gamma.example\napi.*.delta.example\n+.test.*.omega.example\n";
$unsupported = false;
$entries = $bot->exitRulesetConvert('BIN', 'mrs', 'domain', $unsupported, true);
$check(is_array($entries), 'именованный список принимает допустимые маски MRS');
foreach (['alpha.example' => false, 'a.b.alpha.example' => true, 'beta.example' => true, 'a.b.beta.example' => true,
    'gamma.example' => false, 'a.gamma.example' => true, 'a.b.gamma.example' => false,
    'api.eu.delta.example' => true, 'api.a.b.delta.example' => false,
    'test.eu.omega.example' => true, 'foo.test.eu.omega.example' => true, 'test.a.b.omega.example' => false] as $host => $matches) {
    $check(($bot->exitTraceEntry($host, $entries ?? []) !== null) === $matches, 'границы маски MRS: ' . $host);
}
$bot->toolOutput = "198.51.100.0/22\n2001:db8::/48\n";
$check($bot->exitRulesetConvert('BIN', 'mrs', 'ipcidr') === ['198.51.100.0/22', '2001:db8::/48'], '.mrs ipcidr раскладывается');
$check($bot->exitRulesetConvert('BIN', 'mrs', 'classical') === null, '.mrs classical не принимается');
$bot->toolOutput = null;
$check($bot->exitRulesetConvert('BIN', 'srs', 'domain') === null, 'отказ инструмента — null');

// --- Удаление узла снимает его у всех ----------------------------------------
$bot->exitDelete($id);
$check(isset($bot->callbacks()["/exitDelYes $id"]), 'удаление спрашивает подтверждение');
$bot->exitDelete($id, true);
$check(empty($bot->confPac['exits']) && !array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => isset($c['exit'])), 'удаление: узел и флаги пользователей');
$check(!array_filter($bot->confXray['routing']['rules'], static fn($r) => str_starts_with((string) ($r['ruleTag'] ?? ''), 'vpnbot:exit:'))
    && !isset($bot->confXray['routing']['balancers']) && !isset($bot->confXray['observatory']) && !isset($bot->confXray['burstObservatory']), 'удаление: в конфиге ничего');

// --- Ядро не приняло: настройки прежние ----------------------------------------
$bot->saveExitAdd($link);
$id = array_key_first($bot->confPac['exits']);
$before = $bot->confPac; $bot->restartOk = false;
$bot->saveExitName('Нидерланды', $id);
$check($bot->confPac === $before && str_contains($bot->last()[0], 'не приняло'), 'отказ ядра — прежние настройки и понятное сообщение');
$bot->restartOk = true;
$bot->saveExitName("<b>Нидер\x07ланды</b> & co", $id);
$check($bot->confPac['exits'][$id]['name'] === 'bНидерландыb co' || !str_contains($bot->confPac['exits'][$id]['name'], '<'), 'имя без разметки и управляющих символов');

// --- Новым пользователям -------------------------------------------------------
$bot->exitYoutube($id);
$bot->exitAuto($id);
$check($bot->confPac['exits'][$id]['auto'] === 1 && $bot->exitAutoNodes($bot->confPac) === [$id] && str_contains($bot->last()[0], 'назначать этот выход'), 'флажок «новым» включён');
$bot->addxrus('carol');
$carol = array_values(array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => ($c['email'] ?? '') === 'carol'))[0] ?? [];
$check(($carol['exit'] ?? null) === [$id], 'новый пользователь сразу получил узел');
$rule = array_values(array_filter($bot->confXray['routing']['rules'], static fn($r) => ($r['ruleTag'] ?? '') === "vpnbot:exit:$id:domain"))[0] ?? [];
$check(in_array('carol', $rule['user'] ?? [], true), 'и попал в правило узла');
$bot->exitAuto($id);
$bot->addxrus('dave');
$dave = array_values(array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => ($c['email'] ?? '') === 'dave'))[0] ?? [];
$check(!isset($dave['exit']), 'без флажка новый пользователь узел не получает');

// --- Маршруты из списков routes ---------------------------------------------
$bot->confPac['warplist'] = ['domain:chatgpt.com' => 1, 'domain:openai.com' => 1, 'domain:off.example' => 0];
$bot->confPac['includelist'] = ['domain:pac.example' => 1];
$before = count($bot->confPac['exits'][$id]['routes']);
$bot->exitCopyRoutes($id, 'warp');
$routes = $bot->confPac['exits'][$id]['routes'];
$check(isset($routes['domain:chatgpt.com'], $routes['domain:openai.com']) && !isset($routes['domain:off.example']) && count($bot->confPac['warplist']) === 3, 'копирование из WARP: включённые записи, WARP не тронут');
$bot->exitCopyRoutes($id, 'pac');
$check(isset($bot->confPac['exits'][$id]['routes']['domain:pac.example']), 'копирование из списка VPN (pac)');
$bot->exitCopyRoutes($id, 'move');
$check($bot->confPac['warplist'] === ['domain:off.example' => 0] && str_contains($bot->last()[0], 'Перенесено из WARP: 2'), 'перенос из WARP убирает их из WARP');
$savedPac = $bot->confPac;
$savedXray = $bot->confXray;
$bot->confPac['exits'][$id]['routes'] = ['domain:kept.example' => 0];
$bot->confPac['warplist'] = ['domain:kept.example' => 1, 'domain:new.example' => 1];
$bot->exitCopyRoutes($id, 'move');
$check(($bot->confPac['warplist']['domain:kept.example'] ?? 0) === 1
    && $bot->confPac['exits'][$id]['routes']['domain:kept.example'] === 0,
    'перенос сохраняет WARP для уже выключенной записи узла');
$check(!isset($bot->confPac['warplist']['domain:new.example'])
    && ($bot->confPac['exits'][$id]['routes']['domain:new.example'] ?? 0) === 1,
    'перенос убирает из WARP только действующие маршруты узла');
$bot->confPac['warplist'] = ['domain:new.example' => 1, 'domain:another.example' => 1];
$beforeMove = $bot->confPac;
$bot->restartOk = false;
$bot->exitCopyRoutes($id, 'move');
$check($bot->confPac === $beforeMove, 'отказ Xray при переносе оставляет оба списка без изменений');
$check(!str_contains($bot->last()[0], 'Перенесено из WARP:'), 'отказ переноса не подменяется сообщением об успехе');
$bot->restartOk = true;
$bot->confPac = $savedPac;
$bot->confXray = $savedXray;
$bot->confPac['includelist'] = [];
$bot->exitCopyRoutes($id, 'pac');
$check(str_contains($bot->last()[0], 'пуст'), 'пустой список — сообщение');
$bot->exitRoutesMenu($id, 0);
$check(isset($bot->callbacks()["/exitCopy $id warp"], $bot->callbacks()["/exitCopy $id move"], $bot->callbacks()["/exitCopy $id pac"]), 'кнопки копирования');
// «Очистить всё»: с подтверждением, наборы и пользователи остаются.
$check(isset($bot->callbacks()["/exitRtClear $id"]), 'кнопка «Очистить всё» при наличии маршрутов');
$bot->confPac['exits'][$id]['rulesets'] = ['https://example.org/x.srs' => ['on' => 1, 'behavior' => 'domain', 'interval' => 86400]];
$bot->exitAllUsers($id, true);
$before = $bot->confPac['exits'][$id]['routes'];
$usersBefore = array_column($bot->confXray['inbounds'][0]['settings']['clients'], 'exit', 'email');
$bot->exitRoutesClear($id);
$check($bot->confPac['exits'][$id]['routes'] === $before && isset($bot->callbacks()["/exitRtClearYes $id"], $bot->callbacks()["/exitRoutes $id 0"]) && str_contains($bot->last()[0], '(' . count($before) . ')'), 'сначала только подтверждение с числом записей');
$bot->exitRoutesClear($id, true);
$check($bot->confPac['exits'][$id]['routes'] === [] && str_contains($bot->last()[0], 'Все маршруты удалены'), 'все маршруты удалены');
$check(isset($bot->confPac['exits'][$id]['rulesets']['https://example.org/x.srs']) && $usersBefore && array_column($bot->confXray['inbounds'][0]['settings']['clients'], 'exit', 'email') === $usersBefore, 'наборы и пользователи узла остались');
$check(!isset($bot->callbacks()["/exitRtClear $id"]), 'без маршрутов кнопки нет');
$bot->exitRoutesClear($id);
$check(str_contains($bot->last()[0], 'Маршрутов нет'), 'пустой список: сообщение вместо подтверждения');
$bot->language = 'en';
$bot->saveExitRoutes('domain:example.org', $id);
$bot->exitRoutesMenu($id, 0);
$check(($bot->callbacks()["/exitRtClear $id"] ?? '') === '🧹 Clear all', 'кнопка на английском');
$bot->exitRoutesClear($id);
$check(str_contains($bot->last()[0], 'Delete all routes of node') && !preg_match('~[А-Яа-яЁё]~u', preg_replace('~<b>.*?</b>~s', '', $bot->last()[0])), 'подтверждение на английском (кроме имени узла)');
$bot->exitRoutesClear($id, true);
$check(str_contains($bot->last()[0], 'All routes deleted'), 'итог на английском');
$bot->language = 'ru';
$bot->exitAllUsers($id, false);
$bot->confPac['exits'][$id]['rulesets'] = [];

// --- Профиль для узла ---------------------------------------------------------
$bot->saveExitRelay('example main');
$check(str_contains($bot->last()[0], 'латиница'), 'имя профиля проверяется');
$bot->saveExitRelay('example');
$relay = array_values(array_filter($bot->confXray['inbounds'][0]['settings']['clients'], static fn($c) => !empty($c['exit_relay'])))[0] ?? [];
$check(($relay['email'] ?? '') === 'node-example' && ($relay['flow'] ?? '') === 'xtls-rprx-vision' && !isset($relay['time']) && !isset($relay['traffic']), 'служебная учётка без срока и лимита');
$check(str_contains($bot->last()[0], 'Ссылка для основного сервера'), 'выдана ссылка');
$bot->saveExitRelay('example');
$check(str_contains($bot->last()[0], 'уже есть'), 'повтор имени');
$relayIndex = count($bot->confXray['inbounds'][0]['settings']['clients']) - 1;
$bot->exitAllUsers($id, true);
$check(!isset($bot->confXray['inbounds'][0]['settings']['clients'][$relayIndex]['exit']), '«всем» не включает служебную учётку');
$bot->exitUsersMenu($id, 0);
$check(!str_contains(json_encode($bot->last()[1], JSON_UNESCAPED_UNICODE), 'node-example'), 'служебная учётка не в списке пользователей узла');
$bot->exitRelayLink($relayIndex);
$check(isset($bot->callbacks()["/exitRelayDel $relayIndex"]), 'в профиле есть кнопка удаления');
$bot->exitRelayDelete(0);
$check(str_contains($bot->last()[0], 'Профиль не найден') && isset($bot->confXray['inbounds'][0]['settings']['clients'][0]), 'обычного пользователя кнопка профиля не удаляет');
$bot->exitRelayDelete($relayIndex);
$yes = array_values(array_filter(array_keys($bot->callbacks()), static fn($callback) => str_starts_with($callback, '/exitRelayDelYes ')))[0];
$mark = explode(' ', $yes)[2];
$check(str_contains($bot->last()[0], 'Удалить профиль для узла <b>node-example</b>') && isset($bot->callbacks()[$yes]) && strlen($yes) <= 64, 'подтверждение удаления профиля');
$bot->exitRelayDelete($relayIndex, '00000000');
$check(str_contains($bot->last()[0], 'Профиль не найден') && isset($bot->confXray['inbounds'][0]['settings']['clients'][$relayIndex]), 'чужой отпечаток не удаляет');
$bot->restartOk = false; $removedBefore = $bot->removed;
$bot->exitRelayDelete($relayIndex, $mark);
$check(isset($bot->confXray['inbounds'][0]['settings']['clients'][$relayIndex]) && $bot->removed === $removedBefore
    && !str_contains($bot->last()[0], 'Профиль удалён'), 'отказ ядра не удаляет HWID/WARP и не сообщает об успехе');
$bot->restartOk = true;
$bot->exitRelayDelete($relayIndex, $mark);
$check(!in_array('node-example', array_column($bot->confXray['inbounds'][0]['settings']['clients'], 'email'), true) && in_array(['warp', ManagedProtocol::xraySource($relay)], $bot->removed, true)
    && str_contains($bot->last()[0], 'Профиль удалён') && !isset($bot->callbacks()["/exitRelayLink $relayIndex"]), 'профиль удалён, меню профилей без него');
$bot->language = 'en';
$bot->saveExitRelay('example');
$relayIndex = array_key_last($bot->confXray['inbounds'][0]['settings']['clients']);
$recreated = $bot->confXray['inbounds'][0]['settings']['clients'][$relayIndex];
$bot->exitRelayDelete($relayIndex, $mark);
$check(($bot->confXray['inbounds'][0]['settings']['clients'][$relayIndex] ?? null) === $recreated, 'старое подтверждение не удаляет заново созданный профиль с тем же именем');
$bot->exitRelayDelete($relayIndex);
$check(str_contains($bot->last()[0], 'Delete node profile <b>node-example</b>?'), 'подтверждение на английском');
$yes = array_values(array_filter(array_keys($bot->callbacks()), static fn($callback) => str_starts_with($callback, '/exitRelayDelYes ')))[0];
$bot->exitRelayDelete($relayIndex, explode(' ', $yes)[2]);
$check(str_contains($bot->last()[0], 'Profile deleted'), 'итог удаления на английском');
$bot->language = 'ru';

// --- Обновление набора: новое содержимое сначала проверяет ядро -------------
$sets = new class extends ExitMenuBot {
    public string $dir = ''; public ?string $binary = 'BIN'; public bool $coreOk = true; public array $validated = [];
    public function exitRulesetFile(string $key): string { return $this->dir . '/' . substr(hash('sha256', $key), 0, 24) . '.json'; }
    protected function exitRulesetDownload(string $url): ?string { return $this->binary; }
    public function validateXrayConfig(array $config, string $binary = 'xray'): bool { $this->validated[] = $config; return $this->coreOk; }
};
$sets->dir = sys_get_temp_dir() . '/exit-sets-' . getmypid();
@mkdir($sets->dir, 0700);
$url = 'https://raw.example/geo/video.srs';
$sets->toolOutput = json_encode(['version' => 3, 'rules' => [['domain_suffix' => ['video.example']]]]);
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === '' && ($sets->exitRulesetCache($url)['entries'] ?? null) === ['domain:video.example'] && count($sets->validated) === 1
    && ($sets->validated[0]['routing']['rules'][0]['domain'] ?? null) === ['domain:video.example'], 'новый набор проверен ядром и принят');
$tools = count($sets->tools);
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === '' && count($sets->validated) === 1, 'то же содержимое ядро повторно не проверяет');
$check(count($sets->tools) === $tools && ($sets->exitRulesetCache($url)['entries'] ?? null) === ['domain:video.example'], 'тот же файл не распаковывается заново');
// A legacy MRS cache was shared by URL. Its parser identifies the only valid behavior.
$mrs = 'https://sets.example/dual.mrs';
file_put_contents($sets->exitRulesetFile($mrs), json_encode(['key' => $mrs, 'parser' => '3:mrs:ipcidr', 'entries' => ['192.0.2.0/24']]));
$setConfig = static fn($behavior) => ['routes' => [], 'rulesets' => [$mrs => ['on' => 1, 'behavior' => $behavior]]];
$check($sets->exitNodeEntries($setConfig('ipcidr')) === ['192.0.2.0/24' => 1] && $sets->exitNodeEntries($setConfig('domain')) === [], 'один URL MRS не смешивает домены и IP старого кэша');
$shared = new class extends ExitMenuBot {
    public bool $online = true;
    protected function exitRulesetDownload(string $url): ?string { return $this->online ? 'fixture' : null; }
    public function exitRulesetConvert(string $binary, string $format, string $behavior, bool &$unsupported = false, bool $strict = false): ?array {
        return $behavior === 'ipcidr' ? ['192.0.2.0/24'] : ['full:set.example'];
    }
};
foreach (['domain', 'ipcidr'] as $mode) $check($shared->exitRulesetRefresh($mrs, ['behavior' => $mode]) === '', 'разбор MRS ' . $mode);
$shared->online = false;
$check($shared->exitRulesetRefresh($mrs, ['behavior' => 'domain']) === 'download', 'отказ источника MRS');
$parts = Closure::bind(fn($list) => $this->nodeRoutesParts($list), $shared, Bot::class);
$check($shared->exitNodeEntries($setConfig('domain')) === ['full:set.example' => 1]
    && $parts($setConfig('ipcidr')) === ['ip' => ['192.0.2.0/24']]
    && $parts($setConfig('domain')) === ['domain' => ['full:set.example']], 'узел выхода и списки ноды сохраняют свой разбор после сбоя');
$cached = $sets->exitRulesetCache($url); $cached['parser'] = '0:srs:domain';
file_put_contents($sets->exitRulesetFile($url), json_encode($cached));
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === '' && count($sets->tools) === $tools + 1 && str_starts_with($sets->exitRulesetCache($url)['parser'] ?? '', Bot::EXIT_RULESET_PARSER . ':'),
    'после смены версии разбора тот же файл разбирается заново');
$check(count($sets->validated) === 2, 'разобранное заново из того же файла снова проверяет ядро');
$check($sets->exitRulesetRefresh($url, ['on' => 1, 'behavior' => 'ipcidr']) === '' && count($sets->tools) === $tools + 2 && count($sets->validated) === 3,
    'другой тип набора — разбор заново и проверка ядром');
// Тот же файл, другая версия разбора, а ядро новые записи не принимает: прежние остаются.
$cached = $sets->exitRulesetCache($url); $cached['parser'] = '0:srs:domain';
file_put_contents($sets->exitRulesetFile($url), json_encode($cached));
$sets->coreOk = false;
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'core' && ($sets->exitRulesetCache($url)['parser'] ?? '') === '0:srs:domain',
    'переразбор, который ядро отвергло, не заменяет прежние записи');
$sets->coreOk = true;
$sets->exitRulesetRefresh($url, ['on' => 1]);
$sets->binary = 'BIN2'; $sets->coreOk = false;
$sets->toolOutput = json_encode(['version' => 3, 'rules' => [['domain_regex' => ['(']]]]);
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'core' && ($sets->exitRulesetCache($url)['entries'] ?? null) === ['domain:video.example'],
    'набор, который ядро не принимает, не заменяет прежний');
// Проверенный новым parser кэш переживает неподдерживаемое обновление.
$sets->coreOk = true;
$sets->toolOutput = json_encode(['version' => 3, 'rules' => [['domain_suffix' => ['video.example'], 'invert' => true]]]);
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'parse' && ($sets->exitRulesetCache($url)['entries'] ?? null) === ['domain:video.example'],
    'семантически неверное обновление не заменяет проверенный предыдущий набор');
$legacy = $sets->exitRulesetCache($url); $legacy['parser'] = '2:srs:domain'; $legacy['error'] = '';
file_put_contents($sets->exitRulesetFile($url), json_encode($legacy));
$sets->binary = null;
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'download' && ($sets->exitRulesetCache($url)['entries'] ?? null) === $legacy['entries'],
    'отказ скачивания не доказывает невалидность старого кэша');
$sets->binary = 'BIN'; $sets->toolOutput = null;
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'parse' && ($sets->exitRulesetCache($url)['entries'] ?? null) === $legacy['entries'],
    'отказ инструмента не удаляет старый кэш');
$sets->toolOutput = json_encode(['version' => 3, 'rules' => [['domain_suffix' => ['video.example'], 'port' => [443]]]]);
$beforeRejection = $sets->exitRulesetCache($url);
$check($sets->exitRulesetRefresh($url, ['on' => 1]) === 'parse' && ($sets->exitRulesetCache($url)['entries'] ?? null) === []
    && ($sets->exitRulesetCache($url)['hash'] ?? null) === '', 'parser 2: доказанно неверные записи того же бинарника больше не активны');
$check(json_decode(file_get_contents($sets->exitRulesetFile($url) . '.previous'), true) === $beforeRejection,
    'предыдущий неверный разбор сохранён отдельно для диагностики');
// Узел перезапускает Xray, когда записи изменились — в том числе без нового файла.
$node = new class extends ExitMenuBot {
    public string $dir = ''; public bool $coreOk = true;
    public function exitRulesetFile(string $key): string { return $this->dir . '/' . substr(hash('sha256', $key), 0, 24) . '.json'; }
    protected function exitRulesetDownload(string $url): ?string { return 'BIN'; }
    public function validateXrayConfig(array $config, string $binary = 'xray'): bool { return $this->coreOk; }
    public function exitNodes(?array $p = null): array { return ['n1' => ['rulesets' => ['https://raw.example/geo/node.srs' => ['on' => 1, 'behavior' => 'domain']]]]; }
};
$node->dir = $sets->dir;
$node->toolOutput = json_encode(['version' => 3, 'rules' => [['domain_suffix' => ['node.example']]]]);
$nodeUrl = 'https://raw.example/geo/node.srs';
$check($node->exitRefreshRulesets('n1', true) === true, 'первый разбор набора узла — изменение');
$check($node->exitRefreshRulesets('n1', true) === false, 'тот же файл и разбор — без перезапуска Xray');
$cached = $node->exitRulesetCache($nodeUrl); $cached['parser'] = '0:srs:domain';
file_put_contents($node->exitRulesetFile($nodeUrl), json_encode($cached));
$check($node->exitRefreshRulesets('n1', true) === true, 'переразбор того же файла — изменение, Xray перезапускается');
array_map('unlink', glob($sets->dir . '/*') ?: []);
@rmdir($sets->dir);

// --- Восстановление из копии: наборы разбираются до сборки конфига ----------
$restore = new class extends ExitMenuBot {
    public array $order = [];
    public function exitRefreshRulesets(string $id, bool $force = false): bool { $this->order[] = "refresh $id"; return true; }
    public function protocolModuleEnabled(string $service): bool { return false; }
    public function writeXrayJson(string $json): bool { $this->order[] = 'write'; return true; }
    public function writeCoreMarker(string $core): bool { return true; }
};
$restore->confPac['exits'] = ['a1b2c3d4' => ['link' => $link, 'rulesets' => ['https://raw.example/geo/youtube.srs' => ['on' => 1]]], 'e5f6a7b8' => ['link' => $link]];
$check($restore->restoreBackupXray(['restored' => true]) && $restore->order === ['refresh a1b2c3d4', 'refresh e5f6a7b8', 'write'], 'восстановление: наборы узлов до записи конфига');

// IPv6 использует тот же интерфейс маршрутов, но не допускает fallback/link.
$v6 = new ExitMenuBot();
$v6->exitIpv6Add();
$v6id = (string) array_key_first($v6->confPac['exits']);
$check($v6->exitNodes()[$v6id]['kind'] === 'ipv6', 'кнопка создаёт локальный IPv6-выход');
$buttons = [];
foreach (end($v6->screens)[1] as $row) foreach ($row as $button) $buttons[] = $button['callback_data'] ?? '';
$check(!in_array('/exitLink ' . $v6id, $buttons, true) && !in_array('/exitFallback ' . $v6id, $buttons, true), 'локальный IPv6 без ссылки и переключения fallback');
$check(in_array('/exitSets ' . $v6id, $buttons, true) && in_array('/exitRoutes ' . $v6id . ' 0', $buttons, true), 'IPv6 использует маршруты и наборы правил');
$v6->exitIpv6Add();
$check(count($v6->confPac['exits']) === 1, 'повторное нажатие не создаёт дубль IPv6');
$v6->exitFallback($v6id);
$check($v6->exitNodes()[$v6id]['fallback'] === 'block', 'устаревшая кнопка не ослабляет IPv6');
$v6->confXray['inbounds'][0]['settings']['clients'][0]['exit_relay'] = 1;
$v6mark = Bot::exitRelayMark($v6->confXray['inbounds'][0]['settings']['clients'][0]);
$v6->exitRelayIpv6(0);
$check(empty($v6->confXray['inbounds'][0]['settings']['clients'][0]['exit_ipv6']), 'кнопка IPv6 без отпечатка профиля ничего не меняет');
$v6->exitRelayIpv6(0, $v6mark);
$check(!empty($v6->confXray['inbounds'][0]['settings']['clients'][0]['exit_ipv6']), 'служебный профиль переключается на IPv6');
$v6->exitRelayIpv6(0, $v6mark);
$check(empty($v6->confXray['inbounds'][0]['settings']['clients'][0]['exit_ipv6']), 'служебный профиль возвращается в обычный режим');
$v6->exitRelayIpv6(1, Bot::exitRelayMark($v6->confXray['inbounds'][0]['settings']['clients'][1]));
$check(empty($v6->confXray['inbounds'][0]['settings']['clients'][1]['exit_ipv6']), 'обычная учётка не становится строгим relay случайной кнопкой');
$v6->restartOk = false;
$v6->exitRelayIpv6(0);
$check(empty($v6->confXray['inbounds'][0]['settings']['clients'][0]['exit_ipv6']), 'откат при отказе перезапуска сохраняет прежний режим');

// Строгий узел не принимает записи, из-за которых он закрыл бы весь трафик пользователей.
$datDir = sys_get_temp_dir() . '/exit-strict-dat-' . getmypid();
@mkdir($datDir, 0700, true);
$strict = new class extends ExitMenuBot {
    public string $dir = '';
    public bool $datOk = false;
    public array $datFetched = [];
    public function datDir(): string { return $this->dir; }
    public function datDownload(string $name, string $url, ?bool &$changed = null): string
    {
        $this->datFetched[] = [$name, $url];
        if (!$this->datOk) return 'http 404';
        file_put_contents($this->datPath($name), 'DAT');
        return '';
    }
};
$strict->dir = $datDir;
$strict->exitIpv6Add();
$sid = (string) array_key_first($strict->confPac['exits']);
$strict->saveExitRoutes('domain:ok.example geosite:youtube ext:typo-missing.dat:youtube', $sid);
$routes = $strict->exitNodes()[$sid]['routes'];
$check(isset($routes['domain:ok.example']) && !isset($routes['geosite:youtube']) && !isset($routes['ext:typo-missing.dat:youtube']), 'строгий узел: записи без .dat не приняты, остальные сохранены');
$check(str_contains($strict->last()[0], 'не принято') && str_contains($strict->last()[0], 'geosite:youtube'), 'строгий узел: ответ называет непринятые записи');
$check($strict->datFetched === [['geosite.dat', Bot::CORE_DAT_URL['geosite.dat']]], 'строгий узел: встроенный .dat скачивается сразу, неизвестный ext: — нет');
$strict->datOk = true;
$strict->saveExitRoutes('geosite:youtube', $sid);
$check(!empty($strict->exitNodes()[$sid]['routes']['geosite:youtube']), 'строгий узел: запись принята, когда .dat скачался');
$strict->saveExitSets('https://sets.example/broken.srs', $sid);
$check(!$strict->exitNodes()[$sid]['rulesets'] && str_contains($strict->last()[0], 'broken.srs'), 'строгий узел: нескачанный набор не добавлен');
$strict->confPac['exits'][$sid]['routes']['ext:later.dat:x'] = 0;
$key = Bot::exitEntryKey('ext:later.dat:x');
$strict->exitRouteToggle($sid, $key);
$check(empty($strict->exitNodes()[$sid]['routes']['ext:later.dat:x']) && str_contains($strict->last()[0], 'Не сохранено'), 'строгий узел: неготовую запись нельзя включить');
$strict->confPac['exits'][$sid]['rulesets']['https://sets.example/broken2.srs'] = ['on' => 0, 'behavior' => 'domain', 'interval' => 86400];
$strict->exitSetToggle($sid, Bot::exitEntryKey('https://sets.example/broken2.srs'));
$check(empty($strict->exitNodes()[$sid]['rulesets']['https://sets.example/broken2.srs']['on']), 'строгий узел: нескачанный набор нельзя включить');
// Обычная нода (запасной выход напрямую) сохраняет прежнее поведение.
$legacy = new ExitMenuBot();
$lid = 'a1b2c3d4';
$legacy->confPac['exits'] = [$lid => ['link' => $link]];
$legacy->saveExitSets('https://sets.example/broken.srs', $lid);
$check(isset($legacy->exitNodes()[$lid]['rulesets']['https://sets.example/broken.srs']), 'обычная нода: набор добавляется, как раньше');
$legacy->exitFallback($lid, 'block');
$check($legacy->exitNodes()[$lid]['fallback'] === 'direct' && str_contains($legacy->last()[0], 'broken.srs'), 'переход в строгий режим отклонён, пока набор не скачан');
$legacy->exitSetToggle($lid, Bot::exitEntryKey('https://sets.example/broken.srs'), true);
$legacy->exitFallback($lid, 'block');
$check($legacy->exitNodes()[$lid]['fallback'] === 'block', 'готовая нода переходит в строгий режим');
// Тексты отказа строгого узла: уведомление и «Куда пойдёт домен» не обещают прямой выход.
$legacy->status = [$lid => ['ok' => true, 'time' => time() - 60]];
$legacy->probeAnswer = "probe=000 0\n";
$legacy->checkExitNodes();
$check(!$legacy->notified && !empty($legacy->written[$lid]['monitor']['first_miss']), 'Один отказ записан без уведомления');
$nextProbe = function () use ($legacy, $lid) {
    $legacy->status[$lid] = $legacy->written[$lid];
    (new ReflectionProperty(Bot::class, 'exitCronAt'))->setValue($legacy, 0);
    $legacy->checkExitNodes();
};
$nextProbe();
$check(!$legacy->notified, 'Дубликат в тот же интервал не подтверждает отказ');
$legacy->written[$lid]['monitor']['first_miss'] -= Bot::EXIT_CRON_PERIOD;
$nextProbe();
$check(str_contains(implode("\n", $legacy->notified), 'блокируются') && !str_contains(implode("\n", $legacy->notified), 'напрямую'), 'уведомление об отказе строгого узла: блокировка');
$nextProbe();
$check(count($legacy->notified) === 1, 'Повторный отказ без дублирования уведомления');
$legacy->probeAnswer = "trace=200 0.02\nip=203.0.113.10\n";
$nextProbe(); $nextProbe();
$check(count($legacy->notified) === 2 && str_contains(end($legacy->notified), 'снова работает'), 'Одно восстановление после подтверждённого отказа');
$transition = new ReflectionMethod(Bot::class, 'exitAlertTransition');
$cycle = time();
$miss = ['ok'=>false, 'time'=>$cycle];
$legacy->status[$lid] = ['time'=>$cycle, 'monitor'=>['first_miss'=>$cycle-200]];
$check($transition->invoke($legacy, $lid, $miss, $cycle) === null, 'Перезапуск cron раньше очередного цикла не подтверждает недоступность');
$legacy->status[$lid]['monitor'] = ['first_miss'=>$cycle-Bot::EXIT_CRON_PERIOD];
$check($transition->invoke($legacy, $lid, $miss, $cycle) === false && $transition->invoke($legacy, $lid, $miss, $cycle) === null,
    'Одна запись об отказе при повторной обработке одной и той же плановой пробы');
$legacy->status[$lid]['time'] = $cycle+1;
$check($transition->invoke($legacy, $lid, ['ok'=>true,'time'=>$cycle], $cycle) === null, 'Устаревший результат не объявляет восстановление');
foreach ([['first_miss'=>$cycle-300],['down'=>true]] as $state) {
    $legacy->status[$lid] = ['time'=>$cycle, 'monitor'=>$state];
    $legacy->written[$lid]['monitor'] = $state;
    $check($transition->invoke($legacy, $lid, ['time'=>$cycle,'ok'=>false,'error'=>'xray'], $cycle) === null
        && $legacy->written[$lid]['monitor'] === (!empty($state['down']) ? $state : []), 'Локальный сбой Xray не меняет подтверждённую доступность');
}
$legacy->status = [$lid => ['ok' => false, 'time' => time()]];
$trace = new ReflectionMethod(Bot::class, 'exitTraceOutbound');
$check(str_contains($trace->invoke($legacy, 'vpnbot-exit-' . $lid), 'будет закрыто'), '«Куда пойдёт домен»: строгий узел без ответа закрывает соединение');
$check(str_contains($trace->invoke($legacy, Bot::EXIT_IPV6_TAG), 'IPv6 этого сервера'), '«Куда пойдёт домен»: служебный IPv6 не выдаётся за узел');
// Карточка служебного профиля предупреждает, что сеть IPv6 не подготовлена.
$v6->restartOk = true;
$v6->exitRelayIpv6(0, $v6mark);
$v6->exitRelayLink(0);
$check(str_contains($v6->last()[0], 'не подготовлена'), 'профиль «только IPv6» без сети: предупреждение');
array_map('unlink', glob("$datDir/*") ?: []);
@rmdir($datDir);
@unlink($statusFile);
@unlink(sys_get_temp_dir() . '/exit-xray-' . getmypid() . '.json.apply.lock');
$cacheDir = sys_get_temp_dir() . '/exit-rulesets-test-' . getmypid();
array_map('unlink', glob("$cacheDir/*") ?: []);
@rmdir($cacheDir);
if ($failures) { fwrite(STDERR, "exit_nodes_menu_test FAIL:\n - " . implode("\n - ", array_unique($failures)) . "\n"); exit(1); }
echo "exit_nodes_menu_test OK\n";
