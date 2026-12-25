<?php
// AdGuard с одним неверным полем не запускается, и DNS пропадает у всех
// пользователей. Подтверждено на стенде 2026-12-24: пользователь VLESS,
// добавленный как «имя:22», оставлял установку без DNS, cron повторял то же.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
if (!function_exists('yaml_parse_file')) {
    function yaml_parse_file(string $path) { return json_decode((string) file_get_contents($path), true); }
}
if (!function_exists('yaml_emit_file')) {
    function yaml_emit_file(string $path, $data) { return false !== file_put_contents($path, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)); }
}
if (!function_exists('yaml_emit')) {
    function yaml_emit($data) { return json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES); }
}

final class RejectedAdguardBot extends Bot
{
    public array $events = [], $sent = [], $xr = ['inbounds' => [['settings' => ['clients' => []]]]], $conf = ['transport' => 'Reality'];
    public ?array $running = null;
    public string $refuse = '-';
    public bool $readOnly = false;
    public function writePrivateKey(string $path, string $body): bool { return !$this->readOnly && parent::writePrivateKey($path, $body); }
    public function __construct(array $strings) { $this->i18n = $strings; $this->language = 'ru'; $this->key = '1:synthetic'; $this->input = ['chat' => 1, 'message_id' => 1]; }
    public function protocolModuleEnabled(string $service): bool { return true; }
    // Контейнер ad: запускается только с файлом, который понимает AdGuard Home 1.0.3.
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = false;
        if (str_ends_with($cmd, ' -- stop')) { $this->events[] = 'stop'; $this->running = null; return 'VPNBOT_AD_STOPPED'; }
        $c = yaml_parse_file($this->adguard); $names = $uids = [];
        foreach ($c['clients']['persistent'] ?? [] as $row) { $names[] = $row['name']; $uids[] = $row['uid']; }
        $ok = !in_array('', $names, true) && !in_array($this->refuse, $names, true) && count(array_unique($names)) === count($names) && count(array_unique($uids)) === count($uids)
            && !array_filter($uids, static fn($v) => !preg_match('~^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$~D', $v)) && empty($c['bad']);
        $this->events[] = $ok ? 'start' : 'refused';
        if (!$ok) return '';
        $this->running = $c;
        return 'VPNBOT_AD_STARTED';
    }
    public function getXray() { return $this->xr; }
    public function restartXray($x, $norestart = false) { $this->xr = $x; return true; }
    public function getPacConf(): array { return $this->conf; }
    public function pacConfUpdate(callable $fn) { return $fn($this->conf); }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = $text; return []; }
    public function xray($page = 0) { $this->events[] = 'menu'; }
    protected function userXrLocked($i, $page = 0) { $this->events[] = 'card'; }
    public function exitAutoNodes(?array $pac = null): array { return []; }
}
$n = $failed = 0;
$check = static function (bool $ok, string $name) use (&$n, &$failed) { $n++; if (!$ok) { $failed++; echo "FAIL: $name\n"; } };
$dir = sys_get_temp_dir() . '/vpnbot-adr-' . bin2hex(random_bytes(6)); mkdir($dir, 0700);
$log = ini_set('error_log', "$dir/errors.log");
try {
    $b = new RejectedAdguardBot($i); $b->adguard = "$dir/AdGuardHome.yaml"; $b->pac = "$dir/pac.json"; file_put_contents($b->pac, '{}');
    $base = ['users' => [['name' => 'admin', 'password' => 'h']], 'dns' => ['upstream_dns' => ['1.1.1.1']], 'clients' => ['persistent' => []]];
    $b->adguardWrite($base); $b->startAd(); $b->events = [];
    $u1 = '11111111-2222-4333-8444-555555555555';

    // Имя и UUID проверяются до изменения Xray.
    foreach (['имя:22', ':' . $u1, 'a,', 'имя:' . $u1 . ':x', 'имя:' . substr($u1, 1)] as $bad) {
        $b->sent = []; $b->addxrus($bad);
        $check($b->sent !== [] && $b->xr['inbounds'][0]['settings']['clients'] === [] && !in_array('stop', $b->events, true), "отвергнуто: $bad");
    }
    $b->events = []; $b->addxrus('первый:' . strtoupper($u1)); $b->addxrus('второй');
    $clients = $b->xr['inbounds'][0]['settings']['clients'];
    $check(count($clients) === 2 && $clients[0]['id'] === $u1 && $b->running !== null && count($b->running['clients']['persistent']) === 2, 'верные пользователи добавлены, AdGuard работает');

    // Короткий id и пустое имя из прежних версий и чужих конфигураций.
    $b->xr['inbounds'][0]['settings']['clients'][] = ['id' => '22', 'email' => ''];
    $b->xr['inbounds'][0]['settings']['clients'][] = ['id' => 'example', 'email' => 'x'];
    $b->events = []; $b->adguardXrayClients();
    $rows = $b->running['clients']['persistent'] ?? [];
    $check($b->events === ['stop', 'start'] && count($rows) === 4, 'короткий id VLESS не останавливает AdGuard');
    $check(($rows[3]['uid'] ?? '') === 'feb54431-301b-52bb-a6dd-e1e93e81bb9e', 'uid совпадает с тем, что выводит Xray');
    $check(preg_match('~^doh-[0-9a-f]{16}$~', $rows[2]['name'] ?? '') === 1, 'имя без email — ClientID, а не UUID доступа');
    $b->events = []; $b->adguardXrayClients();
    $check($b->events === [], 'повторная сверка ничего не меняет');
    $rows[3]['tags'] = ['device_pc']; $b->running['clients']['persistent'] = $rows; $b->adguardWrite($b->running); $b->startAd();
    $b->xr['inbounds'][0]['settings']['clients'][3]['email'] = 'y'; $b->adguardXrayClients();
    $check($b->running['clients']['persistent'][3]['name'] === 'y' && $b->running['clients']['persistent'][3]['tags'] === ['device_pc'], 'личные настройки DNS короткого id сохраняются');

    // AdGuard не принял новый файл: возвращён прежний, DNS работает.
    $before = file_get_contents($b->adguard); $b->events = [];
    $b->stopAd(); $b->adguardWrite(['bad' => 1] + yaml_parse_file($b->adguard)); $error = '';
    try { $b->startAd(); } catch (RuntimeException $e) { $error = $e->getMessage(); }
    $check(str_contains($error, 'Возвращены прежние') && file_get_contents($b->adguard) === $before && $b->running !== null, 'при отказе запуска возвращаются прежние настройки');
    $check($b->events === ['stop', 'refused', 'stop', 'start'] && (fileperms($b->adguard) & 0777) === 0600, 'прежний файл запущен после остановки, права сохранены');

    // Прежний файл тоже не записан (диск заполнен): служба остаётся включённой, и сторож поднимет её сам.
    $b->stopAd(); $b->adguardWrite(['bad' => 1] + yaml_parse_file($b->adguard)); $b->readOnly = true; $b->events = [];
    try { $b->startAd(); } catch (RuntimeException) {}
    $check($b->events === ['refused', 'stop', 'refused'], 'после неудачного возврата файла запуск запрошен снова');
    $b->readOnly = false; file_put_contents($b->adguard, $before); $b->startAd();

    // Cron не роняет DNS снова и снова одним и тем же отвергнутым файлом.
    $b->xr['inbounds'][0]['settings']['clients'][] = ['id' => '21111111-2222-4333-8444-555555555555', 'email' => 'z'];
    $b->refuse = 'z'; $errors = 0; $events = [];
    foreach ([1, 2, 3] as $_) {
        $b->events = [];
        try { $b->adguardXrayClients(); } catch (AdguardClientSyncException) { $errors++; }
        $events[] = $b->events;
    }
    $check($errors === 3 && $events === [['stop', 'refused', 'stop', 'start'], [], []] && $b->running !== null, 'отвергнутый файл ставится один раз, DNS работает');
    $check(isset($b->conf['adguard_client_state']['pending']), 'сверка остаётся в очереди');
    $b->refuse = '-'; $b->events = []; $b->xr['inbounds'][0]['settings']['clients'][4]['email'] = 'zz'; $b->adguardXrayClients();
    $check($b->events === ['stop', 'start'] && !isset($b->conf['adguard_client_state']) && count($b->running['clients']['persistent']) === 5, 'после исправления сверка проходит');

    $check(Bot::naiveUserOk('user@example') && !Bot::naiveUserOk('a:b') && !Bot::naiveUserOk(''), 'логин Naive без двоеточия');
} finally {
    ini_set('error_log', (string) $log);
    foreach (array_diff(scandir($dir), ['.', '..']) as $f) unlink("$dir/$f");
    rmdir($dir);
}
if ($failed) { echo "adguard_rejected_config_test FAILED: $failed of $n\n"; exit(1); }
echo "adguard_rejected_config_test OK: $n\n";
