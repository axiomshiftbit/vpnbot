<?php

// Limit IP Xray (frequencyAnalyze): различные адреса клиента за окно.
//
// Аудит 2026-10-31 на журнале тестового сервера: прежний счёт обнулялся после каждого
// уведомления — два постоянно активных адреса давали 446 уведомлений на 3000
// строк; IPv6 не учитывался; служебный «Профиль для узла» (к нему ходит
// другой сервер) поднимал тревогу. Здесь: одно уведомление на пользователя за
// окно, IPv4 и IPv6, служебные и выключенные учётки — без уведомлений.

require_once __DIR__ . '/../app/bot.php';

set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return false;
});

$checks = 0;
function ipCheck(bool $ok, string $label): void
{
    global $checks;
    if (!$ok) throw new RuntimeException($label);
    $checks++;
}

class IpLimitBot extends Bot
{
    public array $alerts = [];
    public array $xr;
    public function __construct()
    {
        $this->xr = ['inbounds' => [['settings' => ['clients' => [
            ['email' => 'alice', 'id' => 'a'],
            ['email' => 'node-example', 'id' => 'b', 'exit_relay' => 1],
            ['email' => 'carol', 'id' => 'c', 'off' => true],
            ['email' => 'Дима <b>', 'id' => 'd'],
        ]]]]];
    }
    public function getXray() { return $this->xr; }
    protected function ipLimitAlert(string $text, int $client): void { $this->alerts[] = [$text, $client]; }
    public function feed(array $ips, string $email = 'alice', array $pac = ['ip_limit' => 300, 'ip_count' => 1]): int
    {
        $before = count($this->alerts);
        foreach ($ips as $ip) {
            $host = str_contains($ip, ':') ? "[$ip]" : $ip;
            $this->frequencyAnalyze(date('Y/m/d H:i:s') . ".123456 from $host:40000 accepted tcp:example.com:443 [vless_tls >> direct] email: $email\n", $pac);
        }
        return count($this->alerts) - $before;
    }
}

$alternate = array_merge(...array_fill(0, 15, ['198.51.100.1', '198.51.100.2']));

// ── 1. Одно уведомление на окно вместо потока ───────────────────────────────
$b = new IpLimitBot();
ipCheck($b->feed($alternate) === 1, 'два чередующихся адреса — одно уведомление за окно');
ipCheck($b->alerts[0] === ['vless: alice limit ip 2 > 1', 0], 'текст и номер клиента для кнопки');
ipCheck($b->feed($alternate) === 0, 'повторно в том же окне — без уведомлений');
// Окно истекло: время уведомления и адресов отодвинуто назад.
$b->pool['alice']['alerted'] -= 301;
foreach ($b->pool['alice']['ips'] as $ip => $t) $b->pool['alice']['ips'][$ip] = $t - 301;
ipCheck($b->feed(['198.51.100.1']) === 0, 'после окна старые адреса забыты: один адрес — не превышение');
ipCheck($b->feed(['198.51.100.2']) === 1, 'после окна новое превышение — новое уведомление');

// ── 2. Подсчёт различных адресов ───────────────────────────────────────────
$b = new IpLimitBot();
ipCheck($b->feed(array_fill(0, 50, '198.51.100.1')) === 0, 'один адрес — никогда');
ipCheck($b->feed(['198.51.100.2']) === 1, 'смена сети в пределах окна при лимите 1 — два адреса, уведомление');
$b = new IpLimitBot();
$pac2 = ['ip_limit' => 300, 'ip_count' => 2];
ipCheck($b->feed(['198.51.100.1', '198.51.100.2', '198.51.100.1', '198.51.100.2'], 'alice', $pac2) === 0, 'лимит 2: два адреса допустимы');
ipCheck($b->feed(['198.51.100.3'], 'alice', $pac2) === 1 && $b->alerts[0][0] === 'vless: alice limit ip 3 > 2', 'лимит 2: третий адрес — уведомление');
$b = new IpLimitBot();
ipCheck($b->feed(['198.51.100.1', '198.51.100.2'], 'alice', ['ip_limit' => 300, 'ip_count' => 0]) === 1, 'пустое количество — как 1');

class IpLimitSettingsBot extends IpLimitBot
{
    public array $settings = ['ip_limit' => 300, 'ip_count' => 2];
    public string $prompt = '';
    public function getPacConf() { return $this->settings; }
    public function pacConfUpdate(callable $fn) { $fn($this->settings); }
    public function xray($page = 0) {}
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false)
    {
        $this->prompt = $text;
    }
    public function stashReply($r, array $state) {}
}

$b = new IpLimitSettingsBot();
$b->input = ['chat' => 1, 'message_id' => 2, 'username' => 'alice'];
foreach (['', 'abc', '-5', '300:0', '0:2', '300.5', '300::2', '300:2:3', 'abc300', str_repeat('9', 40)] as $raw) {
    $b->prompt = '';
    $b->switchIpLimit($raw);
    ipCheck($b->settings === $pac2 && str_contains($b->prompt, '300:2'), 'опечатка сохраняет лимит и повторяет запрос');
}
foreach (['0600 : 03', '600,3', '600 3', '600'] as $raw) {
    $b->switchIpLimit($raw);
    ipCheck($b->settings === ['ip_limit' => 600, 'ip_count' => $raw === '600' ? 1 : 3], 'форматы лимита по подсказке');
}
unset($b->settings['ip_count']);
$b->setIpLimit();
ipCheck(str_contains($b->prompt, '600:1'), 'прежние настройки без количества');
$b->switchIpLimit('0');
ipCheck(!$b->settings, 'явный ноль отключает лимит');

$b = new IpLimitBot();
ipCheck($b->feed(['127.0.0.1', '127.0.0.2', '::1', '::ffff:127.0.0.1', '198.51.100.1', '::ffff:198.51.100.1']) === 0, 'локальные и дублированные адреса');
ipCheck($b->feed(['198.51.100.2']) === 1, 'другой внешний адрес учитывается');

$b = new IpLimitBot();
ipCheck($b->feed($alternate, 'alice', ['ip_limit' => PHP_INT_MAX]) === 1, 'первое уведомление при большом окне');
$b = new IpLimitBot();
$read = new ReflectionMethod(Bot::class, 'readIpLimitLog');
$b->xrayLog = tempnam(sys_get_temp_dir(), 'iplimit-');
$next = $b->xrayLog . '.next';
try {
    file_put_contents($b->xrayLog, str_repeat(' ', 4096));
    $r = fopen($b->xrayLog, 'r');
    $anchor = '';
    fseek($r, 0, SEEK_END);
    $line = "time from 198.51.100.1:1234 accepted tcp:example.com:443 email: alice\n";
    file_put_contents($b->xrayLog, $line);
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck(isset($b->pool['alice']['ips']['198.51.100.1']), 'чтение после обнуления журнала');
    file_put_contents($next, str_replace('100.1', '100.2', $line));
    rename($next, $b->xrayLog);
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck(count($b->pool['alice']['ips']) === 2, 'новый файл того же размера, сохранение окна');
    file_put_contents($b->xrayLog, str_replace('100.1', '100.3', $line), FILE_APPEND);
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck(count($b->alerts) === 1, 'дозапись после замены журнала');
    file_put_contents($b->xrayLog, str_replace('100.1', '100.4', $line . $line));
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck(isset($b->pool['alice']['ips']['198.51.100.4']), 'обнуление и запись до прежнего размера');

    // Обрезка начала журнала: прочитанные строки не читаются заново, иначе
    // старые адреса получили бы текущее время и дали ложное «limit ip».
    $trim = new ReflectionMethod(Bot::class, 'trimLog');
    $row = static fn(int $n, string $ip) => gmdate('Y/m/d H:i:s', 1790000000 + $n) . sprintf(".%06d from %s:%d accepted tcp:example.com:443 [vless_tls >> direct] email: alice\n", $n, $ip, 30000 + $n);
    $body = '';
    for ($n = 0; $n < 20000; $n++) $body .= $row($n, '198.51.100.' . ($n % 2 ? 1 : 2));
    foreach (['предел размера' => fn() => $trim->invoke(null, $b->xrayLog, 0, 1048576), 'очистка по адресу' => function () use ($b) {
        file_put_contents($b->xrayLog, preg_replace('~^.*198\.51\.100\.2:.*\n~m', '', file_get_contents($b->xrayLog), 15000));
    }] as $label => $cut) {
        file_put_contents($b->xrayLog, $body);
        fseek($r, 0, SEEK_END);
        $anchor = (new ReflectionMethod(Bot::class, 'ipLimitLogAnchor'))->invoke(null, $r);
        $b->pool = []; $b->alerts = [];
        $cut();
        file_put_contents($b->xrayLog, $row(20001, '198.51.100.9') . $row(20002, '198.51.100.9'), FILE_APPEND);
        $read->invokeArgs($b, [&$r, ['ip_limit' => 300, 'ip_count' => 1], &$anchor]);
        ipCheck(array_keys($b->pool['alice']['ips'] ?? []) === ['198.51.100.9'] && !$b->alerts, "$label: прочитаны только новые строки, ложного уведомления нет");
        file_put_contents($b->xrayLog, $row(20003, '198.51.100.8'), FILE_APPEND);
        $read->invokeArgs($b, [&$r, ['ip_limit' => 300, 'ip_count' => 1], &$anchor]);
        ipCheck(count($b->alerts) === 1, "$label: настоящее превышение после обрезки замечено");
    }
    // Во время переноса строк чтение откладывается до следующего прохода.
    $lock = fopen($b->xrayLog, 'r+');
    flock($lock, LOCK_EX);
    $b->pool = [];
    file_put_contents($b->xrayLog, $row(20004, '198.51.100.7'), FILE_APPEND);
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck($b->pool === [], 'занятый журнал не читается');
    fclose($lock);
    $read->invokeArgs($b, [&$r, $pac2, &$anchor]);
    ipCheck(array_keys($b->pool['alice']['ips']) === ['198.51.100.7'], 'после снятия блокировки строка прочитана');
} finally {
    if (isset($r) && is_resource($r)) fclose($r);
    if (is_file($next)) unlink($next);
    unlink($b->xrayLog);
}

// ── 3. IPv6 и запись адреса ─────────────────────────────────────────────────
$b = new IpLimitBot();
ipCheck($b->feed(array_merge(...array_fill(0, 5, ['2001:db8::1', '2001:db8::2']))) === 1, 'IPv6 учитывается');
$b = new IpLimitBot();
ipCheck($b->feed(['2001:db8:0:0::1', '2001:db8::1', '2001:0db8::0001']) === 0 && count($b->pool['alice']['ips']) === 1, 'разные записи одного IPv6 — один адрес');
$b = new IpLimitBot();
$b->frequencyAnalyze("2026/10/31 13:15:25.326665 from tcp:198.51.100.1:42352 accepted tcp:www.gstatic.com:443 [vless_tls >> direct] email: alice\n", ['ip_limit' => 300, 'ip_count' => 1]);
$b->frequencyAnalyze("2026/10/31 13:15:25.326665 from 198.51.100.2:42352 accepted udp:1.1.1.1:53 [vless_tls -> direct] email: alice\n", ['ip_limit' => 300, 'ip_count' => 1]);
ipCheck(count($b->alerts) === 1, 'форматы строки журнала с префиксом tcp: и без него');
foreach (['garbage', "from 999.1.1.1:5 accepted x email: alice\n", "from 198.51.100.9:5 accepted x\n", "from 198.51.100.9:5 accepted x email: \n"] as $junk) {
    $b->frequencyAnalyze($junk, ['ip_limit' => 300, 'ip_count' => 1]);
}
ipCheck(count($b->alerts) === 1 && count($b->pool) === 1, 'мусорные строки не учитываются');

// ── 4. Кому уведомление не нужно ───────────────────────────────────────────
$b = new IpLimitBot();
ipCheck($b->feed($alternate, 'node-example') === 0, 'служебный «Профиль для узла» — без уведомлений');
ipCheck($b->feed($alternate, 'carol') === 0, 'выключенный пользователь — без уведомлений');
ipCheck($b->feed($alternate, 'ghost') === 0, 'неизвестный email — без уведомлений');
ipCheck($b->feed($alternate, 'Дима <b>') === 1 && $b->alerts[0][0] === 'vless: Дима &lt;b&gt; limit ip 2 > 1' && $b->alerts[0][1] === 3, 'имя экранируется для HTML');

echo "iplimit_test OK ($checks проверок)\n";
