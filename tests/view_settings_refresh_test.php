<?php
// Язык и размер страницы применяются сразу. В polling (init.php) один объект Bot
// обслуживает все апдейты: значения из конструктора «залипали», и размер
// страницы из меню действовал только после перезапуска контейнера php, а язык,
// сменённый в панели, не применялся вовсе. Экран WG листает конфиги клиентов и
// таблицу пиров одним счётчиком страниц.
require_once __DIR__ . '/../app/bot.php';

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };

class ViewBot extends Bot
{
    public $pacFake = []; public bool $broken = false; public array $menus = []; public array $writes = [];
    public array $clientsFake = []; public array $peersFake = [];
    public function getPacConf()
    {
        if ($this->broken) throw new RuntimeException('pac.json damaged');
        return $this->pacFake;
    }
    public function pacConfUpdate(callable $fn)
    {
        $c = $this->pacFake; $fn($c); $this->pacFake = $c; $this->writes[] = $c; return true;
    }
    public function request($method, $data, $json_header = 0) { return ['ok' => true, 'result' => ['message_id' => 1]]; }
    public function auth() { $this->admin = false; }
    public function menu($type = false, $arg = false, $return = false) { $this->menus[] = [$type, $this->limit]; return null; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return null; }
    public function readClients(): array { return $this->clientsFake; }
    public function getXray() { return ['inbounds' => [['settings' => ['clients' => []]]]]; }
    public function readConfig() { return ['interface' => [], 'peers' => $this->peersFake]; }
    public function readStatus() { return ['peers' => []]; }
    public function maybeRotateAmnezia() {}
    public function wgVersion(): string { return ''; }
    public function onlineClients(int $window = 60): array { return []; }
    public function i18n(string $menu): string { return $menu; }
}

$pacFile = tempnam(sys_get_temp_dir(), 'vpnbot-view-pac-');
$bot = (new ReflectionClass(ViewBot::class))->newInstanceWithoutConstructor();
$bot->pac = $pacFile; // getPacConf подменён, файл нужен как признак «настройки есть»
$update = static fn() => $bot->input(['message' => ['message_id' => 5, 'chat' => ['id' => 7], 'from' => ['id' => 7], 'text' => '/id']]);

// ── 1. Настройки перечитываются на каждом апдейте ───────────────────────────
$bot->pacFake = ['language' => 'en', 'limitpage' => 5];
$update();
$check($bot->limit === 5 && $bot->language === 'en' && Lang::$en === true, 'first update: en, 5 rows');
$bot->pacFake = ['language' => 'ru', 'limitpage' => 12];
$update();
$check($bot->limit === 12, 'page size written by another process applies on the next update: ' . var_export($bot->limit, true));
$check($bot->language === 'ru' && Lang::$en === false, 'language changed in the panel applies on the next update');
foreach ([['abc', 5], [0, 5], [-3, 5], [51, 5], [50, 50], [1, 1], ['7', 7], [null, 5], [12.5, 12]] as [$raw, $want]) {
    $bot->pacFake = ['language' => '', 'limitpage' => $raw];
    $bot->refreshViewSettings();
    $check($bot->limit === $want, 'limitpage ' . var_export($raw, true) . " -> $want, got " . var_export($bot->limit, true));
}
$check($bot->language === 'en', 'empty language falls back to en');

// Повреждённый pac.json: прежние значения остаются, апдейт не падает здесь.
$bot->pacFake = ['language' => 'ru', 'limitpage' => 9];
$bot->refreshViewSettings();
$bot->broken = true;
$bot->refreshViewSettings();
$check($bot->limit === 9 && $bot->language === 'ru', 'damaged pac.json keeps the previous language and page size');
$threw = false;
try { $bot->refreshViewSettings(true); } catch (RuntimeException $e) { $threw = true; }
$check($threw, 'strict mode (constructor) still stops on a damaged pac.json');
$fresh = (new ReflectionClass(ViewBot::class))->newInstanceWithoutConstructor();
$fresh->pac = $pacFile;
$fresh->broken = true;
$fresh->refreshViewSettings();
$check($fresh->limit === 5 && $fresh->language === 'en', 'damaged pac.json on a fresh object: defaults, no null page size');
$bot->broken = false;
// pac.json ещё нет (до инициализации): значения не трогаем.
$none = (new ReflectionClass(ViewBot::class))->newInstanceWithoutConstructor();
$none->pac = $pacFile . '.missing';
$none->language = 'ru'; $none->limit = 7; $none->pacFake = ['language' => 'en', 'limitpage' => 3];
$none->refreshViewSettings();
$check($none->language === 'ru' && $none->limit === 7 && Lang::$en === false, 'no pac.json yet: language and page size stay as they are');

// ── 2. setPage применяет размер сразу, в том же процессе ─────────────────────
$bot->pacFake = ['language' => 'en', 'limitpage' => 5];
$bot->refreshViewSettings();
$bot->input = ['chat' => 7, 'message_id' => 5];
$bot->menus = [];
$bot->setPage('10');
$check(($bot->pacFake['limitpage'] ?? null) === 10, 'setPage stores the page size');
$check($bot->limit === 10 && $bot->menus === [['config', 10]], 'settings menu is drawn with the new page size');
$bot->setPage('0');
$check($bot->limit === 10 && $bot->pacFake['limitpage'] === 10, 'invalid page size is refused, previous kept');

// ── 3. WG: конфиги и пиры одним счётчиком страниц ───────────────────────────
$client = static fn(int $i) => ['interface' => ['Address' => "10.0.1.$i/32", 'PrivateKey' => "k$i", '## name' => "c$i"]];
$peer = static fn(int $i) => ['PublicKey' => "p$i", 'AllowedIPs' => "10.0.1.$i/32", '## name' => "p$i"];
$nav = static function (array $data): ?array {
    foreach ($data as $row) if (($row[0]['text'] ?? '') === '<<') return $row;
    return null;
};
$bot->wg = 0;
$bot->pacFake = ['language' => 'en', 'limitpage' => 2];
$bot->refreshViewSettings();
// 2 конфига, 5 пиров (пиры без конфига): 3 страницы по пирам.
$bot->clientsFake = [$client(1), $client(2)];
$bot->peersFake = array_map($peer, range(1, 5));
$r = $bot->statusWg(2);
$row = $nav($r['data']);
$check($row !== null, 'navigation is drawn though client configs fit on one page');
$check(($row[1]['text'] ?? '') == '3/3' && str_ends_with($row[0]['callback_data'] ?? '', ' 1') && str_ends_with($row[2]['callback_data'] ?? '', ' 0'),
    'page 3 of 3: back to 2, forward wraps to 1: ' . json_encode($row));
$check(str_contains($r['text'], 'p5') && !str_contains($r['text'], 'p1 '), 'third page of the peer table is reachable: ' . $r['text']);
$names = array_map(fn($row) => $row[0]['text'] ?? '', $r['data']);
$check(!in_array('c1', $names, true) && !in_array('c2', $names, true), 'no client buttons on a page beyond the client configs');
// Больше конфигов, чем пиров: таблица пиров не «залипает» на прежней странице.
$bot->clientsFake = array_map($client, range(1, 6));
$bot->peersFake = [$peer(1)];
$r = $bot->statusWg(1);
$check(!str_contains($r['text'], 'p1'), 'page 2: peer table shows its own page (empty), not page 1 again');
$names = array_map(fn($row) => $row[0]['text'] ?? '', $r['data']);
$check(in_array('c3', $names, true) && in_array('c4', $names, true), 'page 2 of client configs: c3, c4');
// Последняя страница (-2) и выход за предел.
$r = $bot->statusWg(-2);
$names = array_map(fn($row) => $row[0]['text'] ?? '', $r['data']);
$check(in_array('c5', $names, true) && in_array('c6', $names, true), '-2 is the last page');
$r = $bot->statusWg(99);
$names = array_map(fn($row) => $row[0]['text'] ?? '', $r['data']);
$check(in_array('c6', $names, true) && ($nav($r['data'])[1]['text'] ?? '') == '3/3', 'page beyond the end shows the last page');
// Одна страница — без навигации.
$bot->clientsFake = [$client(1)];
$bot->peersFake = [$peer(1)];
$r = $bot->statusWg(0);
$check($nav($r['data']) === null, 'single page: no navigation row');
// getClients без общего счётчика — прежнее поведение.
$bot->clientsFake = array_map($client, range(1, 5));
$data = $bot->getClients(-2);
$check(($nav($data)[1]['text'] ?? '') == '3/3' && ($data[0][0]['text'] ?? '') === 'c5', 'getClients alone: -2 is the last page of configs');
$check($bot->getClients(-1) && $nav($bot->getClients(-1)) === null, '-1: all configs without navigation');

unlink($pacFile);
echo "view_settings_refresh_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
