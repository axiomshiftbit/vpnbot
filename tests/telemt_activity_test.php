<?php
// TeleMT: «онлайн», накопление трафика и журнал адресов (BotTelemtActivity).
// API ядра подменён снимками; настоящее ядро проверяет набор
// tests/integration/fixtures/telemt-native/probe_activity.py.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return true;
});

class TelemtActivityBot extends Bot
{
    protected function administrativeConfig(): array { return ['admin'=>[1]]; }
    public array $conf = [], $screen = [], $feed = [], $answers = [], $geoCalls = [];
    public string $root;
    public bool $module = true, $running = true;
    public int $fetches = 0;
    public function __construct(string $root, array $strings) {
        $this->root = $root; $this->i18n = $strings; $this->language = 'ru'; $this->admin = true;
        $this->ip = '203.0.113.10'; $this->key = 'fixture';
        $this->conf = ['telemt_users' => ['alice' => str_repeat('ab', 16), 'bob' => str_repeat('cd', 16), '<b>x</b>' => str_repeat('ef', 16), 'carol' => str_repeat('12', 16)], 'telemt_web' => 0];
        $this->input = ['from' => 1, 'chat' => 1, 'message_id' => 2, 'callback_id' => 3, 'callback' => '', 'message' => ''];
        $this->input_raw = ['message'=>['chat'=>['type'=>'private','id'=>1]]];
    }
    public function getPacConf() { return $this->conf; }
    public function getWgMsg() { return null; }
    public function getPorts() { return ['telemt' => ['port' => 8443, 'enable' => true]]; }
    public function protocolModuleEnabled(string $module): bool { return $this->module; }
    public function telemtServiceRunning(): bool { return $this->running; }
    public function telemtActivityPath(): string { return "$this->root/activity.json"; }
    public function telemtApiFetch(array $paths): array { $this->fetches++; return $this->feed; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function getGeoCache(): array { return []; }
    public function setGeoCache(array $cache) {}
    public function geoLookup(string $ip, array &$cache, bool $cacheOnly = false): array { $this->geoCalls[] = $ip; return []; }
    public function telemtVersion(): string { return '3.5.14'; }
    public function update($chat, $message, $text, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->screen = ['text' => $text, 'buttons' => $button]; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
    public function click(string $callback): void { $this->input['callback'] = $callback; $this->action(); }
    protected function sessionApply(callable $fn) { return $fn(); }
}

$root = sys_get_temp_dir() . '/vpnbot-telemt-activity-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) {
    $count++;
    if (!$ok) { $failed++; echo "FAIL: $what\n"; }
};
$row = static fn(string $name, int $conns, array $active, array $recent, int $octets) => [
    'username' => $name, 'current_connections' => $conns, 'active_unique_ips_list' => $active,
    'recent_unique_ips_list' => $recent, 'total_octets' => $octets, 'links' => ['classic' => ['tg://secret-must-not-be-stored']],
];
$feed = static function (TelemtActivityBot $b, array $rows, int $boot = 1000, ?array $quota = null) {
    $b->feed = ['/v1/users' => $rows, '/v1/system/info' => ['process_started_at_epoch_secs' => $boot],
        '/v1/stats/users/quota' => $quota === null ? null : ['users' => $quota]];
    return $b->trackTelemtOnline(true);
};
// Сдвиг часов: тест переписывает метки времени в сохранённом состоянии.
$age = static function (TelemtActivityBot $b, int $seconds) {
    $state = $b->getTelemtActivity();
    $state['at'] -= $seconds;
    foreach ($state['users'] as &$user) {
        if ($user['last']) $user['last'] -= $seconds;
        foreach ($user['ips'] as &$rec) { $rec['first'] -= $seconds; $rec['last'] -= $seconds; }
    }
    file_put_contents($b->telemtActivityPath(), json_encode($state));
};
$labels = static fn(array $screen) => array_map(static fn($r) => $r[0]['text'], $screen['buttons']);

try {
    $b = new TelemtActivityBot($root, $i);

    // ── нет данных ──────────────────────────────────────────────────────────
    $check($b->getTelemtActivity() === ['at' => 0, 'boot' => 0, 'users' => []], 'без файла состояние пустое');
    $b->feed = ['/v1/users' => null, '/v1/system/info' => null];
    $check($b->trackTelemtOnline(true) === false && !is_file($b->telemtActivityPath()), 'недоступный API ничего не пишет');
    $check($b->telemtActivityOf('alice') === null, 'пользователя без данных нет в учёте');
    $b->telemtUserCard('alice');
    $check(str_contains($b->screen['text'], $i['telemt activity none']['ru']), 'карточка объясняет отсутствие данных');
    file_put_contents($b->telemtActivityPath(), '{broken');
    $check($b->getTelemtActivity()['users'] === [], 'повреждённый файл читается как пустой');
    file_put_contents($b->telemtActivityPath(), json_encode(['users' => 'x']));
    $check($b->getTelemtActivity()['users'] === [], 'чужая структура читается как пустая');
    unlink($b->telemtActivityPath());

    // ── первый снимок: онлайн, адреса, трафик ───────────────────────────────
    $check($feed($b, [
        $row('alice', 2, ['198.51.100.1', '2001:db8::1'], ['198.51.100.1', '2001:db8::1', '198.51.100.9'], 10200),
        $row('bob', 0, [], [], 0),
        $row('ghost', 5, ['203.0.113.77'], [], 999),
    ]) === true, 'снимок принят');
    $alice = $b->telemtActivityOf('alice');
    $check($alice['conns'] === 2 && $alice['online'] === ['198.51.100.1', '2001:db8::1'] && $alice['fresh'], 'онлайн: число соединений и адреса');
    $check($alice['bytes'] === 10200 && $alice['last'] > 0, 'трафик и время последнего появления');
    $check(array_keys($alice['ips']) === ['198.51.100.1', '2001:db8::1', '198.51.100.9'], 'в журнал идут активные и недавние адреса');
    $check($alice['ips']['198.51.100.9']['count'] === 1, 'короткое подключение из окна «недавних» засчитано');
    $bob = $b->telemtActivityOf('bob');
    $check($bob['conns'] === 0 && $bob['online'] === [] && $bob['last'] === 0 && $bob['ips'] === [], 'не подключавшийся пользователь чист');
    $check($b->telemtActivityOf('ghost') === null, 'пользователь вне конфига не учитывается');
    $raw = file_get_contents($b->telemtActivityPath());
    $check(!str_contains($raw, 'secret') && !str_contains($raw, 'links') && !str_contains($raw, str_repeat('ab', 16)), 'ссылки и секреты в файл не попадают');
    $check((fileperms($b->telemtActivityPath()) & 0777) === 0600, 'файл с адресами закрыт для остальных');

    // ── накопление трафика ──────────────────────────────────────────────────
    $feed($b, [$row('alice', 2, ['198.51.100.1'], [], 15000)]);
    $check($b->telemtActivityOf('alice')['bytes'] === 15000, 'прирост счётчика прибавляется');
    $feed($b, [$row('alice', 2, ['198.51.100.1'], [], 15000)]);
    $check($b->telemtActivityOf('alice')['bytes'] === 15000, 'повторный снимок трафик не удваивает');
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 700)], 2000);
    $check($b->telemtActivityOf('alice')['bytes'] === 15700, 'после перезапуска ядра счётчик продолжается, а не обнуляется');
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 90000)], 3000);
    $check($b->telemtActivityOf('alice')['bytes'] === 105700, 'перезапуск с быстрым ростом: старое значение не вычитается');
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 0);
    $check($b->telemtActivityOf('alice')['bytes'] === 106200, 'без времени запуска перезапуск виден по уменьшению счётчика');
    $feed($b, [$row('alice', 0, [], [], -5)], 0);
    $check($b->telemtActivityOf('alice')['bytes'] === 106200, 'отрицательный счётчик не уменьшает накопленное');
    // Счётчик ядра упал до нуля, значит следующие 500 байт — новый трафик.
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 0);
    $check($b->telemtActivityOf('alice')['bytes'] === 106700, 'после сброса счётчика ядра учёт продолжается');

    // Время запуска ядра стало известно впервые — это не перезапуск.
    $state = $b->getTelemtActivity(); $state['boot'] = 0; file_put_contents($b->telemtActivityPath(), json_encode($state));
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 7000);
    $check($b->telemtActivityOf('alice')['bytes'] === 106700 && $b->getTelemtActivity()['boot'] === 7000, 'первое известное время запуска трафик не удваивает');
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 0);
    $check($b->getTelemtActivity()['boot'] === 7000, 'пропавшее время запуска не стирает известное');

    // ── журнал: подключения считаются по паузе, а не по опросам ──────────────
    $before = $b->telemtActivityOf('alice')['ips']['198.51.100.1']['count'];
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 0);
    $check($b->telemtActivityOf('alice')['ips']['198.51.100.1']['count'] === $before, 'непрерывное подключение — одно');
    $age($b, 400);
    $first = $b->telemtActivityOf('alice')['ips']['198.51.100.1']['first'];
    $feed($b, [$row('alice', 1, ['198.51.100.1'], [], 500)], 0);
    $rec = $b->telemtActivityOf('alice')['ips']['198.51.100.1'];
    $check($rec['count'] === $before + 1 && $rec['first'] === $first && $rec['last'] > $first, 'появление после паузы — новое подключение, первая дата сохраняется');

    // ── отключение и свежесть ───────────────────────────────────────────────
    $feed($b, [$row('alice', 0, [], [], 500)], 0);
    $alice = $b->telemtActivityOf('alice');
    $check($alice['conns'] === 0 && $alice['online'] === [] && $alice['last'] > 0 && $alice['fresh'], 'отключившийся не в сети, время сохранено');
    $feed($b, [$row('alice', 3, ['198.51.100.1'], [], 500)], 0);
    $age($b, 120);
    $stale = $b->telemtActivityOf('alice');
    $check(!$stale['fresh'] && $stale['conns'] === 0 && $stale['online'] === [], 'устаревший снимок не выдаётся за «онлайн»');
    $check($stale['bytes'] === 106700 && $stale['ips'] !== [], 'накопленное при этом не теряется');

    // ── мусор от API ────────────────────────────────────────────────────────
    $feed($b, [
        ['username' => ['alice'], 'current_connections' => 9],
        'строка вместо записи',
        $row('bob', 1, ['not-an-ip', '198.51.100.2', '<script>', ['x'], '198.51.100.2 ', 7], ['10.0.0.1'], 100),
        ['username' => 'alice'],
    ]);
    $bob = $b->telemtActivityOf('bob');
    $check(array_keys($bob['ips']) === ['198.51.100.2', '10.0.0.1'] && $bob['online'] === ['198.51.100.2'], 'в журнал идут только корректные адреса');
    $check($b->telemtActivityOf('alice')['conns'] === 0, 'запись без полей читается как нули');

    // ── пределы хранения ────────────────────────────────────────────────────
    $many = [];
    for ($n = 1; $n <= 70; $n++) $many[] = '198.18.' . intdiv($n, 250) . '.' . ($n % 250);
    $feed($b, [$row('bob', 70, $many, [], 100)]);
    $check(count($b->telemtActivityOf('bob')['ips']) === 50, 'не больше 50 адресов на пользователя');
    $age($b, 2592000 + 60);
    $feed($b, [$row('bob', 1, ['198.51.100.200'], [], 100)]);
    $check(array_keys($b->telemtActivityOf('bob')['ips']) === ['198.51.100.200'], 'записи старше 30 дней удаляются');

    // ── пользователи: переименование, удаление, выключенный модуль ──────────
    $feed($b, [$row('bob', 1, ['198.51.100.200'], [], 100)]);
    $check($b->telemtActivityOf('alice') !== null && $b->telemtActivityOf('alice')['conns'] === 0, 'пользователь, которого ядро ещё не отдало, сохраняет накопленное');
    $b->telemtActivityForget('alice', true);
    $alice = $b->telemtActivityOf('alice');
    $check($alice['ips'] === [] && $alice['bytes'] === 106700, 'очистка журнала не трогает трафик');
    $b->telemtActivityForget('alice');
    $check($b->telemtActivityOf('alice') === null, 'удалённый пользователь забыт целиком');
    $b->telemtActivityForget('nobody');
    unset($b->conf['telemt_users']['bob']);
    $feed($b, [$row('bob', 1, ['198.51.100.200'], [], 100)]);
    $check($b->telemtActivityOf('bob') === null, 'исчезнувший из конфига пользователь исключается из учёта');
    $b->conf['telemt_users']['bob'] = str_repeat('cd', 16);
    $b->module = false; $fetches = $b->fetches;
    $check($feed($b, [$row('bob', 1, [], [], 1)]) === false && $b->fetches === $fetches, 'выключенный модуль не опрашивается');
    $b->module = true;
    $b->running = false; $fetches = $b->fetches;
    $check($feed($b, [$row('bob', 1, [], [], 1)]) === false && $b->fetches === $fetches, 'остановленный сервис не опрашивается');
    $b->running = true;
    $saved = $b->conf['telemt_users']; $b->conf['telemt_users'] = []; $fetches = $b->fetches;
    $check($feed($b, []) === false && $b->fetches === $fetches, 'без пользователей опроса нет');
    $b->conf['telemt_users'] = $saved;

    // ── частота опроса из cron ──────────────────────────────────────────────
    $b->feed = ['/v1/users' => [$row('bob', 1, ['198.51.100.200'], [], 100)], '/v1/system/info' => []];
    $b->time_telemttrack = 0; $fetches = $b->fetches;
    $b->trackTelemtOnline(); $b->trackTelemtOnline(); $b->trackTelemtOnline();
    $check($b->fetches === $fetches + 1, 'cron опрашивает ядро не чаще раза в 20 с');
    $b->time_telemttrack = time() - 21;
    $b->trackTelemtOnline();
    $check($b->fetches === $fetches + 2, 'по истечении периода опрос повторяется');

    // ── экраны ──────────────────────────────────────────────────────────────
    $feed($b, [
        $row('alice', 2, ['198.51.100.1', '2001:db8::1'], [], 5 * 1024 * 1024),
        $row('bob', 0, [], [], 0),
        $row('<b>x</b>', 1, ['198.51.100.3'], [], 2048),
        $row('carol', 0, [], [], 0),
    ], 4000);
    $fetches = $b->fetches;
    $b->telemtUsers(); $b->telemtUserCard('alice'); $b->telemtUserLog('alice');
    $check($b->fetches === $fetches, 'меню не опрашивают ядро, пока снимку меньше 5 с');
    $state = $b->getTelemtActivity(); $state['at'] -= 6; file_put_contents($b->telemtActivityPath(), json_encode($state));
    $b->telemtUsers();
    $check($b->fetches === $fetches + 1, 'устаревший снимок меню обновляет само');
    $list = $labels($b->screen);
    $check(str_contains($b->screen['text'], 'users: 4 · ' . $i['online']['ru'] . ': 2'), 'список показывает число подключённых');
    $check($list[0] === '🟢 alice · 👤2 · ' . $b->fmtBytes(5 * 1024 * 1024), 'кнопка: соединения и трафик');
    $check(in_array('🟢 <b>x</b> · 👤1 · ' . $b->fmtBytes(2048), $list, true), 'кнопка: одно соединение');
    $check(in_array('🟢 carol', $list, true), 'не подключавшийся — без пометок');
    $check(in_array('🟢 bob · ' . $b->fmtBytes(100), $list, true), 'отключившийся — трафик без отметки «в сети»');
    $check(mb_strlen($list[0]) <= 64, 'подпись кнопки не длиннее прежнего предела');

    $b->telemtUserCard('alice');
    $card = $b->screen['text'];
    $check(str_contains($card, '🟢 ' . $i['online']['ru'] . ' · ' . $i['connections']['ru'] . ': 2')
        && str_contains($card, '<code>198.51.100.1</code>, <code>2001:db8::1</code>'), 'карточка: онлайн, число соединений и адреса');
    $check(!str_contains($card, $i['telemt limits quota']['ru'] . ':'), 'без квоты строки квоты в карточке нет');
    $check(str_contains($card, $i['telemt activity traffic']['ru'] . ': ' . $b->fmtBytes(5 * 1024 * 1024)), 'карточка: трафик');
    $log = array_values(array_filter(array_merge(...$b->screen['buttons']), static fn($btn) => str_contains($btn['text'], $i['connection log']['ru'])));
    $check(count($log) === 1 && strlen($log[0]['callback_data']) <= 64, 'кнопка журнала есть и укладывается в лимит Telegram');

    $b->telemtUserCard('carol');
    $check(str_contains($b->screen['text'], '⚪ ' . $i['offline']['ru']) && !str_contains($b->screen['text'], $i['last seen']['ru']), 'карточка: не в сети, раньше не появлялся');
    $b->telemtUserCard('bob');
    $check(str_contains($b->screen['text'], '⚪ ' . $i['offline']['ru'] . ' · ' . $i['last seen']['ru'] . ': ' . date('d.m.Y')), 'карточка: не в сети, показано последнее появление');

    $b->click($log[0]['callback_data']);
    $view = $b->screen['text'];
    $check(str_contains($view, '198.51.100.1') && str_contains($view, '2001:db8::1') && str_contains($view, $i['telemt activity log note']['ru']), 'журнал открывается кнопкой и показывает адреса');
    $check(in_array('198.51.100.1', $b->geoCalls, true), 'журнал отрисован общей функцией с геоданными');
    $clear = array_values(array_filter(array_merge(...$b->screen['buttons']), static fn($btn) => str_contains($btn['text'], $i['clear log']['ru'])));
    $check(count($clear) === 1, 'у непустого журнала есть очистка');
    // Очистка не должна тут же заполнить журнал заново текущим снимком.
    $b->click($clear[0]['callback_data']);
    $check(str_contains($b->screen['text'], $i['no log']['ru']) && $b->telemtActivityOf('alice')['ips'] === [], 'журнал очищен');
    $check($b->telemtActivityOf('alice')['bytes'] === 5 * 1024 * 1024 && in_array('🗑 ' . $i['log cleared']['ru'], $b->answers, true), 'трафик сохранён, действие подтверждено');
    $check(!array_filter(array_merge(...$b->screen['buttons']), static fn($btn) => str_contains($btn['text'], $i['clear log']['ru'])), 'у пустого журнала кнопки очистки нет');

    // ── кнопка «обновить»: свежий снимок, а не кеш меню ─────────────────────
    $feed($b, [$row('alice', 0, [], [], 5 * 1024 * 1024), $row('bob', 0, [], [], 0), $row('<b>x</b>', 0, [], [], 2048), $row('carol', 0, [], [], 0)], 4000);
    $b->telemtUsers('', 0);
    $refresh = array_values(array_filter(array_merge(...$b->screen['buttons']), static fn($btn) => str_contains($btn['text'], $i['refresh']['ru'])));
    $check(count($refresh) === 1 && $refresh[0]['callback_data'] === '/telemtUsersRefresh 0', 'в списке есть кнопка «обновить»');
    $check(str_contains($b->screen['text'], $i['online']['ru'] . ': 0'), 'до обновления никто не в сети');
    // Пользователь подключился сразу после снимка: меню ещё показывает кеш.
    $b->feed['/v1/users'] = [$row('alice', 3, ['198.51.100.1'], [], 5 * 1024 * 1024), $row('bob', 0, [], [], 0), $row('<b>x</b>', 0, [], [], 2048), $row('carol', 0, [], [], 0)];
    $b->telemtUsers('', 0);
    $check(str_contains($b->screen['text'], $i['online']['ru'] . ': 0'), 'повторное открытие в течение 5 с берёт кеш');
    $fetches = $b->fetches;
    $b->click($refresh[0]['callback_data']);
    $check($b->fetches === $fetches + 1 && str_contains($b->screen['text'], $i['online']['ru'] . ': 1'), 'кнопка «обновить» опрашивает ядро и показывает подключившегося');
    $check(count(array_filter($labels($b->screen), static fn($l) => str_contains($l, 'alice') && str_contains($l, '👤3'))) === 1, 'отметка «в сети» появилась на кнопке пользователя');
    $b->feed['/v1/users'][0] = $row('alice', 0, [], [], 6 * 1024 * 1024);
    $b->telemtUserCard('alice');
    $cardRefresh = array_values(array_filter(array_merge(...$b->screen['buttons']), static fn($btn) => str_contains($btn['text'], $i['refresh']['ru'])));
    $check(count($cardRefresh) === 1 && strlen($cardRefresh[0]['callback_data']) <= 64 && str_contains($b->screen['text'], '🟢 ' . $i['online']['ru']), 'в карточке есть «обновить», пока показан кеш');
    $fetches = $b->fetches;
    $b->click($cardRefresh[0]['callback_data']);
    $check($b->fetches === $fetches + 1 && str_contains($b->screen['text'], '⚪ ' . $i['offline']['ru']) && str_contains($b->screen['text'], $b->fmtBytes(6 * 1024 * 1024)),
        'обновление карточки показывает отключение и новый трафик');
    $check(str_contains($b->screen['text'], 'alice') && !str_contains($b->screen['text'], 'users:'), 'после обновления остаёмся в карточке');
    // Страница и relay сохраняются; слишком длинное имя relay не ломает кнопку.
    $b->conf['telemt_relays'] = ['r1' => ['address' => '203.0.113.5:443'], str_repeat('r', 60) => ['address' => '203.0.113.6:443']];
    $find = static fn(array $screen) => array_values(array_filter(array_merge(...$screen['buttons']), static fn($btn) => str_starts_with($btn['callback_data'], '/telemtUsersRefresh')))[0]['callback_data'];
    $b->telemtUsers('r1', 0);
    $check($find($b->screen) === '/telemtUsersRefresh 0 r1', 'обновление сохраняет выбранный relay');
    $b->click('/telemtUsersRefresh 0 r1');
    $check(str_contains($b->screen['text'], 'MTProxy: r1'), 'после обновления relay тот же');
    $b->telemtUsers(str_repeat('r', 60), 0);
    $check(strlen($find($b->screen)) <= 64, 'длинное имя relay: callback в пределах лимита Telegram');
    foreach (['/telemtUsersRefresh', '/telemtUsersRefresh x', '/telemtUsersRefresh 0 a b', '/telemtUsersRefresh 0 ../x'] as $bad) {
        $fetches = $b->fetches; $b->click($bad);
        $check($b->fetches === $fetches, "«{$bad}» не опрашивает ядро");
    }
    unset($b->conf['telemt_relays']);
    $b->running = false; $b->click('/telemtUsersRefresh 0');
    $check(str_contains($b->screen['text'], 'users: 4'), 'обновление при остановленном сервисе не ломает список');
    $b->running = true;

    // ── квота в списке и карточке ───────────────────────────────────────────
    $b->conf['telemt_user_limits'] = ['alice' => ['quota' => 1000000], 'bob' => ['quota' => 500, 'ips' => 2]];
    $rows = [$row('alice', 1, ['198.51.100.1'], [], 5 * 1024 * 1024), $row('bob', 0, [], [], 0), $row('<b>x</b>', 0, [], [], 2048), $row('carol', 0, [], [], 0)];
    $feed($b, $rows, 4000, [['username' => 'alice', 'used_bytes' => 400000, 'last_reset_epoch_secs' => 1], ['username' => 'bob', 'used_bytes' => 500, 'last_reset_epoch_secs' => 1],
        ['username' => 'carol', 'used_bytes' => 'много'], 'мусор', ['username' => ['x'], 'used_bytes' => 1]]);
    $check($b->telemtActivityOf('alice')['quota_used'] === 400000 && $b->telemtActivityOf('bob')['quota_used'] === 500, 'расход квоты снят с ядра');
    $check($b->telemtActivityOf('carol')['quota_used'] === null && $b->telemtActivityOf('<b>x</b>')['quota_used'] === null, 'мусор и пользователи без квоты — без расхода');
    $b->telemtUsers(); $list = $labels($b->screen);
    $check(count(array_filter($list, static fn($l) => str_contains($l, 'bob') && str_ends_with($l, ' · ⛔'))) === 1, 'исчерпанная квота отмечена в списке');
    $check(!array_filter($list, static fn($l) => str_contains($l, 'alice') && str_contains($l, '⛔')), 'неисчерпанная квота не отмечается');
    $b->telemtUserCard('alice');
    $check(str_contains($b->screen['text'], $i['telemt limits quota']['ru'] . ': ' . $b->fmtBytes(400000) . ' / ' . $b->fmtBytes(1000000))
        && !str_contains($b->screen['text'], $i['telemt limits exhausted']['ru']), 'карточка: расход и размер квоты');
    $b->telemtUserCard('bob');
    $check(str_contains($b->screen['text'], $i['telemt limits exhausted']['ru']), 'карточка: квота исчерпана');
    // Квоту сняли в настройках — старый расход не должен рисовать ⛔.
    unset($b->conf['telemt_user_limits']['bob']['quota']);
    $b->telemtUsers();
    $check(!array_filter($labels($b->screen), static fn($l) => str_contains($l, '⛔')), 'без квоты отметки исчерпания нет');
    $feed($b, $rows, 4000, null);
    $check($b->telemtActivityOf('alice')['quota_used'] === null, 'ядро перестало отдавать расход — устаревшее значение не хранится');
    $b->conf['telemt_user_limits'] = ['alice' => ['quota' => 'много']];
    $b->telemtUsers(); $b->telemtUserCard('alice');
    $check(str_contains($b->screen['text'], 'alice') && !str_contains($b->screen['text'], $i['telemt limits quota']['ru'] . ':'), 'повреждённые лимиты не мешают открыть список и карточку');
    // Срок доступа: действующий виден в карточке, истёкший отмечен и в списке.
    $b->conf['telemt_user_limits'] = ['alice' => ['until' => time() - 60], 'bob' => ['until' => strtotime('2099-01-31 18:00')]];
    $b->telemtUsers(); $list = $labels($b->screen);
    $check(count(array_filter($list, static fn($l) => str_starts_with($l, '🔴 alice') && str_ends_with($l, ' · ⌛'))) === 1, 'истёкший срок отмечен в списке');
    $check(count(array_filter($list, static fn($l) => str_starts_with($l, '🟢 bob') && !str_contains($l, '⌛'))) === 1, 'действующий срок список не меняет');
    $b->telemtUserCard('alice');
    $check(str_contains($b->screen['text'], $i['telemt limits until expired']['ru']), 'карточка: срок истёк');
    $b->telemtUserCard('bob');
    $check(str_contains($b->screen['text'], '31.01.2099 18:00') && !str_contains($b->screen['text'], $i['telemt limits until expired']['ru']), 'карточка: дата окончания');
    unset($b->conf['telemt_user_limits']);
    $feed($b, [
        $row('alice', 2, ['198.51.100.1', '2001:db8::1'], [], 5 * 1024 * 1024),
        $row('bob', 0, [], [], 0),
        $row('<b>x</b>', 1, ['198.51.100.3'], [], 2048),
        $row('carol', 0, [], [], 0),
    ], 4000);

    // Имя с разметкой нигде не становится HTML.
    $b->telemtUserCard('<b>x</b>');
    $check(!str_contains($b->screen['text'], '<b>x</b></b>') && str_contains($b->screen['text'], '&lt;b&gt;x&lt;/b&gt;'), 'имя экранируется в карточке');
    $b->telemtUserLog('<b>x</b>');
    $check(!str_contains($b->screen['text'], '<b>x</b>') && str_contains($b->screen['text'], '&lt;b&gt;x&lt;/b&gt;'), 'имя экранируется в журнале');

    // Чужой и устаревший ключ кнопки не открывает и не чистит чужой журнал.
    $b->click('/tuc 000000000000 0 direct logclear');
    $check($b->telemtActivityOf('<b>x</b>')['ips'] !== [], 'неизвестный ключ ничего не очищает');
    $b->telemtUserLog('nobody');
    $check(str_contains($b->screen['text'], $i['telemt users']['ru'] ?? 'users'), 'журнал несуществующего пользователя возвращает в список');

    // Удаление пользователя стирает его учёт.
    $src = file_get_contents(__DIR__ . '/../app/bot.php');
    $del = substr($src, strpos($src, 'public function telemtDelUser('), 900);
    $check(str_contains($del, '$this->telemtActivityForget((string) $name);'), 'удаление пользователя стирает журнал и трафик');
    $check((bool) preg_match("~'trackWgOnline',\s*'trackTelemtOnline',~", $src), 'опрос включён в шаги cron');
} finally {
    foreach (glob("$root/*") as $file) unlink($file);
    rmdir($root);
}
if ($failed) exit(1);
echo "telemt_activity_test: $count OK\n";
