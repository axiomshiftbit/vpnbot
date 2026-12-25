<?php
require_once __DIR__ . '/../app/bot.php';

// Реальные методы меню/очистки; подменены только каталог и Telegram API.
class LogMenuTestBot extends Bot
{
    public string $dir;
    public array $buttons = [];
    public array $files = [];
    public string $body = '';
    public bool $late = false;
    public bool $failSend = false;
    public string $snapshot = '';
    public array $answers = [];
    public array $pacFake = [];
    public bool $rotated = false;
    public function ttPaths() { return ['log' => "$this->dir/trusttunnel.log"]; }
    public function ovpnPaths() { return ['conn' => "$this->dir/openvpn-connections.log"]; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { $this->sshFailed = true; return ''; }
    public function useLocalLocks(): void { $this->lockDir = "$this->dir/"; }
    protected function logDirectory(): string { return $this->dir; }
    protected function logPaths(): array {
        $paths = parent::logPaths();
        if ($this->rotated) $paths['rotated'] = "$this->dir/vanished";
        return $paths;
    }
    public function getPacConf() { return $this->pacFake; }
    public function setPacConf(array $conf) { $this->pacFake = $conf; return true; }
    public function i18n(string $menu): string { return $menu; }
    public string $lastText = '';
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->buttons = $button; $this->lastText = $text; }
    public function sendFile($chat, $id_url_cFile, $caption = false, $to = false) {
        $this->snapshot = $id_url_cFile->getFilename();
        $this->files[] = $id_url_cFile->getPostFilename();
        if ($this->late) file_put_contents("$this->dir/telemt", "new data\n", FILE_APPEND);
        $this->body = file_get_contents($this->snapshot);
        return ['ok' => !$this->failSend];
    }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->answers[] = $text; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
}
$checks = 0;
function logCheck(bool $ok, string $message): void {
    global $checks;
    $checks++;
    if (!$ok) throw new RuntimeException($message);
}
$root = sys_get_temp_dir() . '/vpnbot-logs-' . bin2hex(random_bytes(6));
mkdir($root);
$b = (new ReflectionClass(LogMenuTestBot::class))->newInstanceWithoutConstructor();
$b->protocolModulesFile = "$root/protocol-services.json";
$b->dir = "$root/logs";
$b->protocolRoot = "$root/protocols";
$b->hysteriaUsersRoot = "$root/hysteria";
$b->input = ['from' => 1, 'chat' => 1, 'message_id' => 2, 'callback_id' => 'test'];
try {
    logCheck($b->logFiles() === [], 'Отсутствующий каталог безопасен');
    mkdir($b->dir);
    $b->useLocalLocks();
    foreach (['trusttunnel.log' => 'clearTtLog', 'openvpn-connections.log' => 'clearOvpnConnLog'] as $file => $clear) {
        $path = "$b->dir/$file";
        file_put_contents($path, "line <normal>\npassword=test\n");
        $tail = $b->ovpnLogTail($path);
        logCheck(!str_contains($tail, 'test') && str_contains($tail, '[redacted]') && str_contains($tail, 'line &lt;normal&gt;'), 'Хвост протокола скрывает секреты');
        $b->$clear();
        logCheck(str_contains(end($b->answers), 'log cleared') && file_get_contents($path) === '', 'Очистка подтверждается после обнуления');
        unlink($path);
        symlink("$root/not-a-log", $path);
        file_put_contents("$root/not-a-log", 'fixture');
        $b->$clear();
        logCheck(!str_contains(end($b->answers), 'log cleared') && file_get_contents("$root/not-a-log") === 'fixture', 'Отказ очистки ссылки виден');
        unlink($path); unlink("$root/not-a-log");
    }
    $b->answers = [];
    $protected = ['reality_mask.json' => '{}', 'export.conf' => 'keep', 'other.log' => 'hidden', 'xray_core' => '3', 'menu_status.json' => '{}', 'menu_versions.json' => '{}', 'sub_ratelimit.json' => '{"requests":9}', '.lock.telemt' => 'lock'];
    foreach ($protected as $name => $data) file_put_contents("$b->dir/$name", $data);
    mkdir("$b->dir/geodata");
    file_put_contents("$root/outside", 'keep');
    symlink("$root/outside", "$b->dir/linked");
    foreach (['wireguard', 'wireguard1', 'warp', 'shadowsocks', 'shadowsocks_proxy', 'telemt'] as $name) file_put_contents("$b->dir/$name", "$name test log\n");
    foreach (['anytls', 'mieru', 'tuic', 'shadowtls', 'snolc', 'masque'] as $protocol) {
        mkdir("$b->protocolRoot/$protocol/runtime", 0777, true);
        foreach (['core.log', 'core.previous.log'] as $name) file_put_contents("$b->protocolRoot/$protocol/runtime/$name", "$protocol $name\n");
        file_put_contents("$b->protocolRoot/$protocol/runtime/status.json", '{"phase":"running"}');
        file_put_contents("$b->protocolRoot/$protocol/runtime/usage.json", '{"bytes":99}');
    }
    mkdir("$b->hysteriaUsersRoot/runtime", 0700, true);
    file_put_contents("$b->hysteriaUsersRoot/runtime/core.log", "hysteria native log\n");
    file_put_contents("$b->hysteriaUsersRoot/runtime/usage.json", '{"bytes":123}');
    logCheck(count($b->logFiles()) === 17, 'Доступны плоские журналы, пять протоколов и нативный журнал Hysteria');
    foreach ($protected as $name => $data) logCheck(!in_array($name, $b->logFiles(), true), "Служебный файл $name скрыт");
    logCheck(!array_intersect($b->logFiles(), ['snolc.core.log','snolc.core.previous.log']), 'Архивные журналы снятого модуля недоступны');
    $b->getLog('anytls.core.previous.log');
    logCheck($b->files === ['anytls.core.previous.log'] && $b->body === "anytls core.previous.log\n" && !file_exists($b->snapshot), 'Кнопка отдаёт нужный журнал');
    foreach (['../outside', 'linked', 'xray_core', 'anytls.status.json'] as $name) { $b->getLog($name); $b->clearLog($name); $b->delLog($name); }
    logCheck(count($b->files) === 1, 'Обход пути, ссылка и служебные файлы не отправлены');
    $b->getLog('hysteria.core.log');
    logCheck(end($b->files) === "hysteria.core.log" && $b->body === "hysteria native log\n", 'Нативный журнал Hysteria доступен из меню');
    link("$root/outside", "$b->dir/xray");
    symlink("$root/outside", "$b->dir/dnstt");
    logCheck(!array_intersect($b->logFiles(), ['xray','dnstt']), 'Ссылки с известным именем исключены');
    foreach (['call/state/call.log', 'turn/runtime/turn.log'] as $relative) {
        mkdir(dirname("$root/$relative"), 0700, true);
        file_put_contents("$root/$relative", "activity\n");
        $b->getLog(basename($relative));
        logCheck($b->body === "activity\n" && !file_exists($b->snapshot), 'Доступен отдельный журнал ' . basename($relative));
    }
    file_put_contents("$root/call/state/abcdef01.out", "state\n");
    file_put_contents("$root/call/state/abcdef01.link", "keep\n");
    file_put_contents("$root/turn/target", 'wg1');
    file_put_contents("$b->dir/telemt", "before\n");
    $b->late = true;
    $b->getLog('telemt');
    logCheck($b->body === "before\n", 'Данные, дописанные во время отправки, не попали в снимок');
    $b->late = false;
    $b->failSend = true;
    $b->getLog('telemt');
    logCheck(end($b->answers) && !file_exists($b->snapshot), 'Ошибка отправки видна, копия удалена');
    $b->failSend = false;
    $fixture = str_repeat('Z', 42);
    foreach (['Authorization: Bearer ', 'Cookie: ', 'private_key = ', 'GET /?k=', 'vless' . '://', 'password' . '=',
              'X-API-Key: ', 'token%3D', 'client_secret: ', 'password\x3d', 'ssh-' . 'ed25519 ',
              'passphrase: ', 'Bearer ', 'ghp' . '_', 'bot_token=', 'user:pwd=', 'password%253D'] as $prefix) {
        file_put_contents("$b->dir/telemt","ok\n$prefix$fixture\n");
        $b->tailLog('telemt');
        $b->getLog('telemt');
        logCheck(!str_contains($b->lastText . $b->body, $fixture) && str_contains($b->body, 'ok'), 'Маскировка на экране и в файле');
    }
    $type = 'OPENSSH ' . 'PRIVATE KEY';
    $body = "test: $fixture\ntest: -----END $type-----\n";
    $tail = $body . str_repeat(' ', 65536 - strlen($body) - 5) . "\nlast";
    file_put_contents("$b->dir/telemt", "test: -----BEGIN $type-----\n" . $tail);
    $b->tailLog('telemt');
    $b->getLog('telemt');
    logCheck(str_contains($b->lastText, 'last') && !str_contains($b->lastText . $b->body, $fixture), 'Начало блока ключа за границей хвоста');
    file_put_contents("$b->dir/telemt", str_repeat('A', 140000) . "$fixture\nlast\n");
    $b->getLog('telemt');
    logCheck(!str_contains($b->body, $fixture) && str_contains($b->body, 'last'), 'Продолжение длинной строки тоже скрыто');
    $b->upload('telemt','demo');
    logCheck(!file_exists($b->snapshot) && file_get_contents("$b->dir/telemt") !== 'demo', 'Одноимённый экспорт не меняет журнал');
    $writer = fopen("$b->dir/telemt", 'ab');
    $inode = fileinode("$b->dir/telemt");
    $b->clearLog('telemt');
    fwrite($writer, "after clear\n"); fflush($writer);
    logCheck(file_get_contents("$b->dir/telemt") === "after clear\n", 'Работающий демон продолжает писать после очистки');
    $b->delLog('telemt');
    fwrite($writer, "after legacy delete\n"); fclose($writer);
    logCheck(fileinode("$b->dir/telemt") === $inode && file_get_contents("$b->dir/telemt") === "after legacy delete\n", 'Старая кнопка удаления не теряет inode демона');
    mkdir("$b->dir/np");
    file_put_contents("$b->dir/np/caddy", "keep\n192.0.2.8\nother\n192x0x2x8\n192.0.2.8");
    $writer = fopen("$b->dir/np/caddy", 'ab');
    $b->logs = ['caddy'];
    $b->cleanLogs('192.0.2.8', true);
    fwrite($writer, "tail\n"); fclose($writer);
    logCheck(file_get_contents("$b->dir/np/caddy") === "keep\nother\n192x0x2x8\ntail\n", 'Фильтр адреса сохраняет inode и ищет адрес буквально');
    $b->cleanLog();
    logCheck(file_get_contents("$root/call/state/abcdef01.out") === "state\n" && file_get_contents("$root/call/state/abcdef01.link") === "keep\n"
        && file_get_contents("$root/turn/target") === 'wg1', 'Очистка не меняет состояние Call и выбор TURN');
    foreach ($b->logFiles() as $name) {
        $before = count($b->files); $b->getLog($name);
        logCheck(count($b->files) === $before && end($b->answers) === 'log empty', "Пустой $name не отправляется в Telegram");
    }
    foreach ($protected as $name => $data) logCheck(file_get_contents("$b->dir/$name") === $data, "$name не стёрт общей очисткой");
    logCheck(file_get_contents("$root/outside") === 'keep', 'Цель симлинка не изменена');
    logCheck(file_get_contents("$b->protocolRoot/anytls/runtime/usage.json") === '{"bytes":99}', 'Расход протокола не сброшен');
    logCheck(file_get_contents("$b->hysteriaUsersRoot/runtime/usage.json") === '{"bytes":123}', 'Очистка Hysteria не сбрасывает расход');
    rename($b->hysteriaUsersRoot, "$root/hysteria-moved");
    symlink("$root/hysteria-moved", $b->hysteriaUsersRoot);
    logCheck(!in_array('hysteria.core.log', $b->logFiles(), true), 'Симлинк каталога Hysteria отфильтрован');
    unlink("$b->protocolRoot/tuic/runtime/core.log");
    symlink("$root/outside", "$b->protocolRoot/tuic/runtime/core.log");
    logCheck(!in_array('tuic.core.log', $b->logFiles(), true), 'Симлинк в журнале протокола отфильтрован');
    rename("$b->protocolRoot/masque", "$root/moved");
    symlink("$root/moved", "$b->protocolRoot/masque");
    logCheck(!in_array('masque.core.log', $b->logFiles(), true), 'Симлинк в каталоге протокола отфильтрован');
    foreach (['upstream_access','upstream_error','dockerproxy_access','dockerproxy_error','unit_access','unit_error','requests',
              'requests_error','php_error','nginx_http_access','nginx_pac_access','nginx_doh_access','nginx_error','adguard',
              'ck-server.log','simple-tls.log','trusttunnel.log','ocserv.log','openvpn.log','ipsec.log','l2tp.log','caddy',
              'nginx_ip_access','nginx_domain_access','nginx_default_access','nginx_webapp_access','nginx_tlgrm_access',
              'nginx_v2ray_access','nginx_tgrelay_access','nginx_certbot_access','nginx_adguard_access',
              'openvpn-connections.log','ipsec-connections.log','xray_stdout'] as $name) {
        file_put_contents("$b->dir/$name", "test\n");
        logCheck(in_array($name, $b->logFiles(), true), 'Сервисный журнал доступен ' . $name);
    }
    logCheck(count($b->logFiles()) > 40, 'Для проверки нужны минимум три страницы');
    $b->logs(2);
    $name = substr($b->buttons[0][0]['callback_data'], 8);
    $b->tailLog($name);
    logCheck(end($b->buttons)[0]['callback_data'] === '/logs 2', 'Возврат из просмотра на исходную страницу');
    $seen = [];
    foreach (range(0, (int) ceil(count($b->logFiles()) / 20) - 1) as $page) {
        $b->logs($page); $buttons = array_merge(...$b->buttons);
        logCheck(count($buttons) < 100, 'Клавиатура помещается в лимит Telegram');
        foreach ($buttons as $button) {
            logCheck(strlen($button['callback_data']) <= 64, 'Callback не длиннее 64 байт');
            if (str_starts_with($button['callback_data'], '/getLog ')) $seen[] = substr($button['callback_data'], 8);
        }
    }
    $all = $b->logFiles(); sort($all); $sorted = $seen; sort($sorted);
    logCheck($sorted === $all && count($seen) === count(array_unique($seen)), 'Пагинация показывает каждый журнал ровно один раз');
    touch("$b->dir/adguard", time() + 60); touch("$b->dir/wireguard", time() + 30);
    $b->logs(0);
    $first = array_values(array_filter(array_merge(...$b->buttons), static fn($x) => str_starts_with($x['callback_data'], '/getLog ')));
    logCheck($first[0]['callback_data'] === '/getLog adguard' && $first[1]['callback_data'] === '/getLog wireguard', 'Свежие журналы сверху');
    logCheck(str_contains($first[0]['text'], 'adguard') && preg_match('~ · \d\d\.\d\d \d\d:\d\d$~', $first[0]['text']) === 1, 'Размер и время изменения на кнопке');
    $rows = array_filter($b->buttons, static fn($r) => str_starts_with($r[0]['callback_data'] ?? '', '/getLog '));
    foreach ($rows as $r) logCheck(count($r) === 3 && $r[1]['callback_data'] === '/tailLog ' . substr($r[0]['callback_data'], 8) && str_starts_with($r[2]['callback_data'], '/clearLog '), 'Строка журнала: файл, просмотр, очистка');
    file_put_contents("$b->dir/shadowsocks", implode("\n", array_map(static fn($n) => "line $n <b>x</b>", range(1, 100))) . "\n");
    $b->tailLog('shadowsocks');
    logCheck(strpos($b->lastText, 'line 100') < strpos($b->lastText, 'line 99') && !str_contains($b->lastText, 'line 60 ') && str_contains($b->lastText, '&lt;b&gt;x&lt;/b&gt;')
        && !str_contains($b->lastText, '<b>x</b>'), 'Последние 40 строк, новые сверху, HTML экранирован');
    file_put_contents("$b->dir/shadowsocks", str_repeat('A', 70000) . "\nlast \xff line\n");
    $b->tailLog('shadowsocks');
    logCheck(mb_check_encoding($b->lastText, 'UTF-8') && str_contains($b->lastText, 'last') && mb_strlen(strip_tags($b->lastText)) < 4096, 'Большой журнал: только хвост, корректный UTF-8, в пределах сообщения');
    $before = $b->lastText; $b->tailLog('../outside');
    logCheck(!str_contains($b->lastText, 'keep'), 'Обход пути не показывается');
    foreach (['wrong', 'now', '/1 day', 'now/1 day/extra', 'now/1 day'] as $schedule) { $b->pacFake = ['autocleanlogs' => $schedule]; $b->logs(999); }
    $b->logs(-10);
    $b->pacFake = [];
    foreach (['now / -2 hours', 'now / 0 days', 'now / now', 'now / tomorrow', 'now / 1 week / 2 days'] as $bad) {
        $b->setAutoCleanLogs($bad);
        logCheck(empty($b->pacFake['autocleanlogs']), 'Запрещён некорректный период');
    }
    $b->setAutoCleanLogs('now / 2 weeks');
    logCheck(str_ends_with($b->pacFake['autocleanlogs'], ' / 2 weeks'), 'Положительный период принят');
    $b->setAutoCleanLogs('');
    logCheck(empty($b->pacFake['autocleanlogs']), 'Автоочистка отключена');
    $b->input = [];
    $b->buttons = [];
    $b->pacFake = ['autocleanlogs' => date('Y-m-d') . '/1 hour'];
    $b->checkLogs();
    logCheck($b->buttons === [], 'Плановая очистка не пытается обновить сообщение Telegram');
    logCheck(!empty($b->pacFake['last_clean_logs_time']), 'Плановая очистка сохраняет время выполнения');
    file_put_contents("$b->dir/telemt", "after schedule\n");
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/telemt") === "after schedule\n", 'Второй запуск в одном периоде ничего не очищает');
    $b->rotated = true;
    unset($b->pacFake['last_clean_logs_time']);
    $b->checkLogs();
    logCheck(empty($b->pacFake['last_clean_logs_time']), 'Частичная очистка не считается успешной');
    file_put_contents("$b->dir/telemt", "new entries\n");
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/telemt") === "new entries\n", 'После ошибки не стираем новые строки каждую минуту');
    $b->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => 'test'];
    $b->logs();
    logCheck(str_contains($b->lastText, '⚠'), 'В меню видна ошибка автоочистки');
    // ── Срок хранения и предел размера ──────────────────────────────────────
    $b->rotated = false;
    $b->pacFake = [];
    $b->input['from'] = 1;
    $trim = new ReflectionMethod(Bot::class, 'trimLog');
    $file = "$b->dir/xray";
    @unlink($file);
    // Время одно на запись и сверку: иначе смена секунды между ними даёт ложный отказ.
    $now = time();
    $day = static fn(int $ago, string $format) => date($format, $now - $ago * 86400);
    $formats = [
        'xray'    => static fn($n) => $day($n, 'Y/m/d H:i:s') . ".123456 from 198.51.100.1:4000$n accepted tcp:example.com:443 email: alice",
        'nginx'   => static fn($n) => '2001:db8:1111:2222:3333:4444:5555:6666 [' . $day($n, 'd/M/Y:H:i:s O') . '] "GET /x HTTP/1.1" 200 1',
        'php'     => static fn($n) => '[' . $day($n, 'd-M-Y H:i:s') . ' Europe/Moscow] PHP Warning: test',
        'telemt'  => static fn($n) => "\e[2m" . $day($n, 'Y-m-d\TH:i:s') . ".123456Z\e[0m  INFO telemt: test",
        'openvpn' => static fn($n) => $day($n, 'Y-m-d H:i:s') . ' TLS test',
        'caddy'   => static fn($n) => '{"level":"info","ts":' . ($now - $n * 86400) . '.123,"msg":"test"}',
        'json'    => static fn($n) => '{"time":"' . $day($n, DATE_ATOM) . '","path":"/"}',
    ];
    foreach ($formats as $label => $line) {
        file_put_contents($file, implode("\n", array_map($line, [40, 31, 29, 1, 0])) . "\n");
        $fresh = implode("\n", array_map($line, [29, 1, 0])) . "\n";
        $inode = fileinode($file);
        $writer = fopen($file, 'ab');
        logCheck($trim->invoke(null, $file, time() - 30 * 86400, 0), "$label: обрезка по сроку выполнена");
        clearstatcache();
        logCheck(file_get_contents($file) === $fresh && fileinode($file) === $inode, "$label: остались строки не старше срока, inode прежний");
        fwrite($writer, "next\n"); fclose($writer);
        logCheck(file_get_contents($file) === $fresh . "next\n", "$label: открытый файл продолжает запись с нового конца");
    }
    // Дата в самой записи (путь запроса) не подменяет дату строки; строки без
    // даты не считаются старыми, пока после них нет просроченной.
    $x = $formats['nginx'];
    file_put_contents($file, "old text\n" . $x(40) . "\nstack #1\n" . $x(35) . "\nstack #2\n" . str_replace('/x', '/2001-01-01T00:00:00', $x(0)) . "\ntail\n");
    $trim->invoke(null, $file, time() - 30 * 86400, 0);
    logCheck(file_get_contents($file) === "stack #2\n" . str_replace('/x', '/2001-01-01T00:00:00', $x(0)) . "\ntail\n", 'Срок: неизвестный возраст и дата внутри запроса');
    file_put_contents($file, $spoof = "worker[2001-01-01T00:00:00]: login 2001-01-01 00:00:00\n1.2.3.4 - [01/Jan/2001:00:00:00 [" . $day(0, 'd/M/Y:H:i:s O') . "] \"GET\"\n");
    $trim->invoke(null, $file, time() - 30 * 86400, 0);
    logCheck(file_get_contents($file) === $spoof, 'Дата из имени пользователя не управляет удалением');
    file_put_contents($file, $plain = str_repeat("Accepted publickey for root from 10.10.0.7 port 40000\n", 30000));
    logCheck($trim->invoke(null, $file, time(), 0) && file_get_contents($file) === $plain, 'Журнал без дат срок не трогает');
    $trim->invoke(null, $file, 0, 1048576); clearstatcache();
    logCheck(filesize($file) <= 1048576 && filesize($file) > 1048576 - 100 && str_starts_with(file_get_contents($file), "Accepted publickey"), 'Предел размера режет с начала строки');
    file_put_contents($file, $exact = str_repeat("0123456\n", 131072));
    $trim->invoke(null, $file, 0, 1048576);
    logCheck(file_get_contents($file) === $exact, 'Файл ровно в предел не меняется');
    file_put_contents($file, "first\n", FILE_APPEND);
    $trim->invoke(null, $file, 0, 1048576);
    logCheck(file_get_contents($file) === substr($exact, 8) . "first\n", 'Граница внутри строки: неполная строка убрана');
    file_put_contents($file, "a\n$exact"); $trim->invoke(null, $file, 0, 1048576);
    logCheck(file_get_contents($file) === $exact, 'Граница на начале строки: строка сохранена');
    unlink($file); symlink("$root/outside", $file);
    logCheck(!$trim->invoke(null, $file, 0, 1) && file_get_contents("$root/outside") === 'keep', 'Ссылка не обрезается');
    unlink($file);

    // Настройки: по умолчанию выключены, проверка раз в час и сразу после смены.
    file_put_contents("$b->dir/adguard", $old = $formats['xray'](40) . "\n");
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/adguard") === $old, 'Без настроек журналы не меняются');
    foreach (['-1', 'abc', '1.5', '3651', ''] as $bad) $b->setLogKeep($bad, 'days');
    foreach (['10241', '1e3'] as $bad) $b->setLogKeep($bad, 'size');
    $b->setLogKeep('5', 'other');
    logCheck($b->pacFake === [], 'Неверные срок, предел и вид настройки отклонены');
    $b->setLogKeep(' 30 ', 'days');
    logCheck($b->pacFake === ['logdays' => 30] && str_contains(json_encode($b->buttons, JSON_UNESCAPED_UNICODE), '· 30'), 'Срок сохранён и виден в меню');
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/adguard") === '', 'Просроченные строки убраны ближайшей проверкой');
    file_put_contents("$b->dir/adguard", $old);
    foreach ($protected as $name => $data) file_put_contents("$b->dir/$name", str_repeat($data, 600000));
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/adguard") === $old, 'В том же часе повторной проверки нет');
    $b->setLogKeep('1', 'size');
    $b->checkLogs();
    logCheck(file_get_contents("$b->dir/adguard") === '', 'Смена настройки применяется сразу');
    foreach ($protected as $name => $data) logCheck(file_get_contents("$b->dir/$name") === str_repeat($data, 600000), "Служебный файл $name больше предела не обрезан");
    $b->setLogKeep('0', 'days'); $b->setLogKeep('0', 'size');
    logCheck($b->pacFake === [], 'Ноль отключает ограничение');
    foreach ([['logdays' => '30'], ['logdays' => -5], ['logsize' => 99999], ['logsize' => [1]]] as $bad) {
        $b->pacFake = $bad;
        file_put_contents("$b->dir/adguard", $old);
        $b->checkLogs();
        logCheck(file_get_contents("$b->dir/adguard") === $old, 'Испорченная настройка из копии ничего не удаляет');
    }
    echo "logs_test OK: $checks checks\n";
} finally {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $file) { if ($file->isDir() && !$file->isLink()) rmdir($file->getPathname()); else unlink($file->getPathname()); }
    rmdir($root);
}
