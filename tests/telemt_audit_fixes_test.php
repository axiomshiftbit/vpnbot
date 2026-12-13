<?php
// TeleMT: регрессии аудита 07.12.2026 — секреты в журнале, GeoIP журнала,
// чужая история после восстановления, повтор применения, учёт трафика при
// перезапусках, ввод портов, имён и адресов relay, старые формы и кнопки.
// Пути и Telegram подменены; настоящее ядро проверяют наборы telemt-native.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return true;
});

class TelemtAuditFixesBot extends Bot
{
    public string $root;
    public array $screen = [], $sent = [], $answers = [], $requests = [], $sshCalls = [], $geoCalls = [], $prompts = [], $feed = [], $geo = [];
    public $sshHook = null;
    public bool $sendOk = true, $tomlFails = false;
    public string $version = '3.5.17', $portsNotice = '';
    public ?array $replyState = null;
    public int $modulesMenu = 0;
    protected function administrativeConfig(): array { return ['admin' => [1]]; }
    public function __construct(string $root, array $strings)
    {
        $this->root = $root; $this->i18n = $strings; $this->language = 'ru'; $this->admin = true; $this->adminRole = 'owner';
        $this->ip = '203.0.113.10'; $this->key = 'fixture';
        $this->pac = "$root/pac.json"; $this->protocolModulesFile = "$root/modules.json"; $this->portApplyWait = 0;
        $this->ports = ['hy' => '443/udp', 'wg' => '51820/udp', 'wg1' => '51820/udp', 'ss' => '8388', 'ad' => '853', 'dnstt' => '53/udp', 'telemt' => '443'];
        $this->input = ['from' => 1, 'chat' => 1, 'message_id' => 2, 'callback_id' => 3, 'callback' => '', 'message' => '', 'username' => 'owner'];
        $this->input_raw = ['message' => ['chat' => ['type' => 'private', 'id' => 1]]];
    }
    protected function composeOverridePath(): string { return "$this->root/compose"; }
    protected function logDirectory(): string { return "$this->root/logs"; }
    public function telemtLogPath(): string { return "$this->root/logs/telemt"; }
    public function telemtActivityPath(): string { return "$this->root/activity.json"; }
    public function telemtQuotaPath(): string { return "$this->root/data/telemt.limit.json"; }
    public function telemtApplyPendingPath(): string { return "$this->root/telemt.apply.pending"; }
    public function telemtApplyPendingLegacyPath(): string { return "$this->root/telemt/apply.pending"; }
    public function telemtWriteServiceState(bool $enabled): void { file_put_contents("$this->root/service-enabled", $enabled ? "1\n" : "0\n"); }
    public function telemtServiceRunning(): bool { return trim((string) @file_get_contents("$this->root/service-enabled")) !== '0'; }
    public function telemtWriteToml(string $toml): void
    {
        if ($this->tomlFails) throw new RuntimeException('toml write failed');
        file_put_contents("$this->root/telemt.toml", $toml);
    }
    public function telemtWebDecoy(): void {}
    public function cloakNginx() {}
    public function getWgMsg() { return null; }
    public function telemtVersion(): string { return $this->version; }
    public function telemtApiFetch(array $paths): array { return array_intersect_key($this->feed, array_flip($paths)) + array_fill_keys($paths, null); }
    public function getGeoCache(): array { return $this->geo; }
    public function setGeoCache(array $cache) { $this->geo = $cache; }
    public function geoLookup(string $ip, array &$cache, bool $cacheOnly = false): array { $this->geoCalls[] = [$ip, $cacheOnly]; return []; }
    public function update($chat, $message, $text, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->screen = ['text' => (string) $text, 'buttons' => $button ?: []]; return ['ok' => true]; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = (string) $text; return ['ok' => true, 'result' => ['message_id' => 55]]; }
    public function delete($chat, $message_id) { return ['ok' => true]; }
    public function stashReply($r, array $state) { $this->prompts[] = $state; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
    public function request($method, $data, $json_header = 0)
    {
        // Временные файлы удаляются сразу после отправки: содержимое снимаем здесь.
        foreach ($data as $key => $value) {
            if ($value instanceof CURLFile) $data[$key . '_body'] = $value instanceof CURLStringFile ? $value->data : (string) @file_get_contents($value->getFilename());
        }
        $this->requests[] = [$method, $data];
        return $this->sendOk ? ['ok' => true, 'result' => ['message_id' => 77]] : ['ok' => false, 'description' => 'Bad Request: fixture'];
    }
    public function ports(string $notice = '') { $this->portsNotice = $notice; }
    public function protocolModulesMenu(): void { $this->modulesMenu++; }
    public function click(string $callback): void { $this->input['callback'] = $callback; $this->action(); }
    protected function sessionApply(callable $fn) { return $fn(); }
    // Как Bot::withLock: повторный захват той же блокировки с ожиданием — «занято».
    public array $held = [];
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null)
    {
        if (isset($this->held[$name])) { if ($timeout > 0) return $busy; throw new LogicException("Nested lock: $name"); }
        $this->held[$name] = true;
        try { return $fn(); } finally { unset($this->held[$name]); }
    }
    protected function takeReply($messageId): ?array { $s = $this->replyState; $this->replyState = null; return $s; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshCalls[] = $cmd; $this->sshFailed = false; $this->sshExitStatus = 0;
        if ($this->sshHook) return ($this->sshHook)($cmd);
        if (str_contains($cmd, 'telemt_state.py')) return 'TELEMT_STATE_OK';
        return str_contains($cmd, 'pgrep') ? '1' : '';
    }
}

$root = sys_get_temp_dir() . '/vpnbot-telemt-audit-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) {
    $count++;
    if (!$ok) { $failed++; echo "FAIL: $what\n"; }
};
$SECRET = str_repeat('ab', 16);
$fresh = static function (array $pac = []) use ($root, $i, $SECRET): TelemtAuditFixesBot {
    exec('rm -rf ' . escapeshellarg($root) . '/*');
    foreach (['logs', 'data', 'telemt', 'bin'] as $dir) mkdir("$root/$dir", 0700, true);
    file_put_contents("$root/modules.json", json_encode(['telemt' => true]));
    file_put_contents("$root/bin/qrencode", "#!/bin/sh\nwhile [ \$# -gt 0 ]; do [ \"\$1\" = -o ] && { printf 'PNG' > \"\$2\"; shift; }; shift; done\n");
    chmod("$root/bin/qrencode", 0700);
    $b = new TelemtAuditFixesBot($root, $i);
    $b->setPacConf(array_replace(['telemt_users' => ['alice' => $SECRET, 'bob' => str_repeat('cd', 16)], 'telemt_web' => 0], $pac));
    return $b;
};
$publish = static fn(string $port = '15443') => file_put_contents("$root/compose", "services:\n  telemt:\n    restart: always\n    ports:\n      - $port:443/tcp\n");
$row = static fn(string $n, int $conns, array $active, array $recent, int $octets) => ['username' => $n, 'current_connections' => $conns, 'active_unique_ips_list' => $active, 'recent_unique_ips_list' => $recent, 'total_octets' => $octets];
$users = static fn(array $rows, ?int $boot = 1000) => ['/v1/users' => $rows, '/v1/system/info' => $boot === null ? null : ['process_started_at_epoch_secs' => $boot], '/v1/stats/users/quota' => null];
putenv('PATH=' . "$root/bin:" . getenv('PATH'));

try {
    // ── T01: ссылки с секретами не попадают в журнал и выгрузку ────────────
    $b = $fresh();
    $toml = $b->telemtToml();
    $check(!preg_match('~^show_link\s*=~m', $toml) && str_contains($toml, "[general.links]\nshow = []\n"), 'T01: ссылки при старте не печатаются');
    $check(str_contains(file_get_contents(__DIR__ . '/../scripts/start_telemt.sh'), Bot::TELEMT_RUN . ' </dev/null'), 'T01: супервизор запускает ядро той же командой, что и бот');
    $check(str_starts_with(Bot::TELEMT_RUN, 'RUST_LOG=info,telemt::links=off '), 'T01: ссылки горячей перезагрузки отфильтрованы');
    $b->restartTelemt();
    $runs = array_values(array_filter($b->sshCalls, static fn($c) => str_contains($c, 'telemt run')));
    $check($runs === [Bot::TELEMT_RUN], 'T01: бот запускает ядро с фильтром ссылок');
    $line = "Classic: tg://proxy?server=203.0.113.10&port=443&secret=$SECRET\n";
    file_put_contents("$root/logs/telemt", "start\n{$line}WEB: tg://webproxy?server=web.example&secret=dd$SECRET\nt.me/proxy?server=x&port=1&secret=ee$SECRET&x=1\n");
    chmod("$root/logs/telemt", 0644);
    $b->tailLog('telemt');
    $check(!str_contains($b->screen['text'], $SECRET) && str_contains($b->screen['text'], 'secret=[redacted]'), 'T01: экран журнала без секретов');
    $b->getLog('telemt');
    $doc = end($b->requests)[1];
    $check(!str_contains($doc['document_body'], $SECRET) && str_contains($doc['document_body'], 'Classic: tg://proxy') && $doc['document']->getPostFilename() === 'telemt', 'T01: выгрузка журнала без секретов, имя прежнее');
    $check(!glob(sys_get_temp_dir() . '/log-*') || !array_filter(glob(sys_get_temp_dir() . '/log-*'), static fn($f) => str_contains((string) @file_get_contents($f), 'Classic: tg://proxy')), 'T01: временная копия выгрузки удалена');
    $inode = fileinode("$root/logs/telemt");
    $b->telemtScrubLog();
    clearstatcache();
    $check(!str_contains(file_get_contents("$root/logs/telemt"), $SECRET) && (fileperms("$root/logs/telemt") & 0777) === 0600 && fileinode("$root/logs/telemt") === $inode, 'T01: при остановке старые строки вычищены на месте, журнал 0600');
    file_put_contents("$root/logs/telemt", "plain\n");
    $b->getLog('telemt');
    $check(end($b->requests)[1]['document_body'] === "plain\n" && !file_exists(end($b->requests)[1]['document']->getFilename()), 'T01: отправленный снимок обычного журнала удалён');

    // ── T02 (решение владельца): журнал определяет страну и провайдера ───
    $b = $fresh();
    file_put_contents($b->telemtActivityPath(), json_encode(['at' => time(), 'boot' => 1, 'users' => ['alice' => ['bytes' => 1, 'raw' => 1, 'since' => time(), 'last' => time(), 'ips' => ['198.51.100.7' => ['first' => time(), 'last' => time(), 'count' => 1]]]]]));
    $b->telemtUserLog('alice');
    $check(in_array(['198.51.100.7', false], $b->geoCalls, true) && !str_contains(json_encode($b->screen['buttons']), 'geoip'), 'T02: GeoIP журнала включён всегда, без переключателя');

    // ── T03: восстановление не приписывает историю другому профилю ─────────
    $history = ['at' => time(), 'boot' => 1, 'users' => ['alice' => ['bytes' => 241, 'raw' => 0, 'since' => time(), 'last' => time(), 'ips' => ['198.51.100.7' => ['first' => time(), 'last' => time(), 'count' => 1]]]]];
    foreach ([
        'другой секрет без поколения' => [['alice' => str_repeat('99', 16)], [], false],
        'тот же секрет без поколения' => [['alice' => $SECRET], [], true],
        'то же поколение после ротации' => [['alice' => str_repeat('99', 16)], ['alice' => 'g1'], true],
        'другое поколение с тем же секретом' => [['alice' => $SECRET], ['alice' => 'g2'], false],
    ] as $label => [$backupUsers, $gen, $kept]) {
        $b = $fresh(['telemt_user_gen' => ['alice' => 'g1']]);
        if (!$gen) $b->setPacConf(array_diff_key($b->getPacConf(), ['telemt_user_gen' => 1]));
        file_put_contents($b->telemtActivityPath(), json_encode($history));
        $b->telemtQuotaRestore(null, ['telemt_users' => $backupUsers, 'telemt_web' => 0] + ($gen ? ['telemt_user_gen' => $gen] : []));
        $check(isset($b->getTelemtActivity()['users']['alice']) === $kept, "T03: $label");
    }
    $b = $fresh();
    $b->telemtUserAdd('dave');
    $gen = $b->getPacConf()['telemt_user_gen']['dave'] ?? '';
    $b->telemtRegen('dave');
    $check(preg_match('~^[a-f0-9]{16}$~', $gen) && ($b->getPacConf()['telemt_user_gen']['dave'] ?? '') === $gen, 'T03: поколение задаётся при создании и переживает ротацию');
    $b->telemtDelUser('dave');
    $check(!isset($b->getPacConf()['telemt_user_gen']['dave']), 'T03: удаление снимает поколение');

    // ── T04: фоновый запуск проверяется ────────────────────────────────────
    $b = $fresh();
    $b->sshHook = static fn($cmd) => str_contains($cmd, 'telemt_state.py alive') ? '' : (str_contains($cmd, 'telemt_state.py') ? 'TELEMT_STATE_OK' : '');
    $error = '';
    try { $b->restartTelemt(); } catch (RuntimeException $e) { $error = $e->getMessage(); }
    $check(str_contains($error, 'TeleMT не запустился') && is_file($b->telemtApplyPendingPath()), 'T04: неработающее ядро — ошибка и метка повтора');
    $check((bool) array_filter($b->sshCalls, static fn($c) => str_contains($c, 'telemt_state.py alive') && str_contains($c, 'pgrep -x telemt')), 'T04: без Python остаётся проверка процесса');
    $b->sshHook = null;
    $b->retryTelemtApply();
    $check(!is_file($b->telemtApplyPendingPath()), 'T04: повтор после освобождения порта снимает метку');

    // ── T05: метка повтора вне каталога конфигурации TeleMT ───────────────
    $b = $fresh();
    $b->tomlFails = true;
    try { $b->telemtSetMode('secure'); } catch (RuntimeException $e) {}
    $check(is_file($b->telemtApplyPendingPath()), 'T05: отказ записи конфигурации оставляет метку');
    $b->tomlFails = false;
    $b->retryTelemtApply();
    $check(str_contains((string) @file_get_contents("$root/telemt.toml"), "secure = true") && !is_file($b->telemtApplyPendingPath()), 'T05: cron применяет сохранённый режим');
    file_put_contents($b->telemtApplyPendingLegacyPath(), '1');
    $b->retryTelemtApply();
    $check(!is_file($b->telemtApplyPendingLegacyPath()), 'T05: метка прежнего места учитывается и снимается');

    // ── T06: сброс расхода при отказе готовности ───────────────────────────
    $b = $fresh(['telemt_user_limits' => ['alice' => ['quota' => 1000], 'bob' => ['quota' => 1000]]]);
    $b->telemtQuotaWrite(['last_reset_epoch_secs' => 100, 'users' => ['alice' => ['used_bytes' => 900, 'last_reset_epoch_secs' => 100], 'bob' => ['used_bytes' => 215, 'last_reset_epoch_secs' => 100]]]);
    $failReady = 1;
    $b->sshHook = function ($cmd) use (&$failReady, $b) {
        if (preg_match("~telemt_state.py reset '([^']*)'~", $cmd, $m)) {
            $s = $b->telemtQuotaRead([]); $s['users'][base64_decode($m[1])] = ['used_bytes' => 0, 'last_reset_epoch_secs' => time()]; $b->telemtQuotaWrite($s);
        }
        if (str_contains($cmd, 'telemt_state.py ready') && $failReady > 0) { $failReady--; return ''; }
        return str_contains($cmd, 'telemt_state.py') ? 'TELEMT_STATE_OK' : '';
    };
    $error = null;
    try { $b->telemtChangeLimit('alice', 'reset', 0, hash('sha256', $SECRET)); } catch (Throwable $e) { $error = $e->getMessage(); }
    $q = $b->telemtQuotaRead($b->getPacConf());
    $check($error === null && $q['users']['alice']['used_bytes'] === 0 && $q['users']['bob']['used_bytes'] === 215, 'T06: сброс состоялся, повторный запуск удался — без ложной ошибки');
    $failReady = 2;
    try { $b->telemtChangeLimit('alice', 'reset', 0, hash('sha256', $SECRET)); } catch (Throwable $e) { $error = $e->getMessage(); }
    $check(str_contains((string) $error, 'Расход сброшен') && is_file($b->telemtApplyPendingPath()), 'T06: повтор не удался — честное сообщение и метка');

    // Флаг прошлого успешного сброса не выдаёт новый отказ за сброс.
    $b->telemtResetCommitted = true;
    $b->sshHook = static fn($cmd) => str_contains($cmd, 'telemt_state.py stop') ? '' : (str_contains($cmd, 'telemt_state.py') ? 'TELEMT_STATE_OK' : '');
    $error = null;
    try { $b->telemtChangeLimit('alice', 'reset', 0, hash('sha256', $SECRET)); } catch (Throwable $e) { $error = $e->getMessage(); }
    $check($error !== null && !str_contains($error, 'Расход сброшен'), 'T06: отказ остановки до сброса не называется сбросом');

    // ── T07/T08: трафик при перезапусках ───────────────────────────────────
    $b = $fresh();
    $octets = 200; $boot = 1000;
    $b->feed = $users([$row('alice', 1, ['198.51.100.7'], [], $octets)], $boot); $b->trackTelemtOnline(true);
    $b->feed = $users([$row('alice', 1, ['198.51.100.7'], [], 380)], $boot);
    $b->sshHook = function ($cmd) use (&$octets, &$boot, $b, $row, $users) {
        if (str_contains($cmd, 'telemt run')) { $octets = 0; $boot = 1005; $b->feed = $users([$row('alice', 0, [], [], 0)], $boot); }
        return str_contains($cmd, 'telemt_state.py') ? 'TELEMT_STATE_OK' : '';
    };
    $b->restartTelemt();
    $b->feed = $users([$row('alice', 1, ['198.51.100.7'], [], 10)], $boot); $b->trackTelemtOnline(true);
    $check($b->getTelemtActivity()['users']['alice']['bytes'] === 390, 'T07: интервал до штатной остановки не теряется');
    $b = $fresh();
    $b->feed = $users([$row('alice', 1, [], [], 100)], 1000); $b->trackTelemtOnline(true);
    $b->sshHook = function ($cmd) use ($b, $row, $users) {
        if (str_contains($cmd, 'telemt run')) $b->feed = $users([$row('alice', 0, [], [], 0)], 1000);
        return str_contains($cmd, 'telemt_state.py') ? 'TELEMT_STATE_OK' : '';
    };
    $b->restartTelemt();
    $b->feed = $users([$row('alice', 1, [], [], 140)], 1000); $b->trackTelemtOnline(true);
    $check($b->getTelemtActivity()['users']['alice']['bytes'] === 240, 'T08: перезапуск в ту же секунду не прячет новый счётчик');
    $b = $fresh();
    $b->feed = $users([$row('alice', 1, [], [], 440)], 1000); $b->trackTelemtOnline(true);
    $b->feed = $users([$row('alice', 1, [], [], 50)], null); $b->trackTelemtOnline(true);
    $b->feed = $users([$row('alice', 1, [], [], 50)], 1010); $b->trackTelemtOnline(true);
    $b->feed = $users([$row('alice', 1, [], [], 50)], 1010); $b->trackTelemtOnline(true);
    $check($b->getTelemtActivity()['users']['alice']['bytes'] === 490, 'T08: снимок без времени запуска не удваивает трафик');

    // ── T09: срок хранения без опросов ─────────────────────────────────────
    $b = $fresh();
    $old = time() - 31 * 86400;
    file_put_contents($b->telemtActivityPath(), json_encode(['at' => $old, 'boot' => 1, 'users' => ['alice' => ['bytes' => 5, 'raw' => 5, 'since' => $old, 'last' => $old, 'ips' => ['198.51.100.9' => ['first' => $old, 'last' => $old, 'count' => 1]]]]]));
    $b->telemtWriteServiceState(false);
    $b->telemtUserLog('alice');
    $check(!str_contains($b->screen['text'], '198.51.100.9'), 'T09: адрес старше 30 дней не показывается');
    $b->trackTelemtOnline(true);
    $check(!str_contains(file_get_contents($b->telemtActivityPath()), '198.51.100.9') && $b->getTelemtActivity()['users']['alice']['bytes'] === 5, 'T09: при остановленной службе адрес удаляется с диска, трафик остаётся');

    $b = $fresh();
    file_put_contents($b->telemtActivityPath(), json_encode(['at' => $old, 'boot' => 1, 'users' => ['alice' => ['bytes' => 5, 'raw' => 5, 'since' => $old, 'last' => $old, 'ips' => ['198.51.100.9' => ['first' => $old, 'last' => $old, 'count' => 1]]]]]));
    $b->feed = [];
    $check($b->trackTelemtOnline(true) === false && !str_contains(file_get_contents($b->telemtActivityPath()), '198.51.100.9'), 'T09: при молчащем API адрес тоже удаляется');

    // ── T10/T16: очистка журнала и короткие сессии ─────────────────────────
    $b = $fresh();
    $b->feed = $users([$row('alice', 0, [], ['198.51.100.7'], 64)]); $b->trackTelemtOnline(true);
    $check($b->getTelemtActivity()['users']['alice']['last'] > 0, 'T16: короткая сессия между опросами отмечает «был в сети»');
    $b->telemtUserLog('alice', 0, '', true);
    $b->trackTelemtOnline(true);
    $check($b->getTelemtActivity()['users']['alice']['ips'] === [], 'T10: хвост «недавних» адресов не возвращается в очищенный журнал');
    $b->feed = $users([$row('alice', 0, [], [], 64)]); $b->trackTelemtOnline(true);
    $b->feed = $users([$row('alice', 0, [], ['198.51.100.7'], 90)]); $b->trackTelemtOnline(true);
    $check(isset($b->getTelemtActivity()['users']['alice']['ips']['198.51.100.7']), 'T10: новое подключение после очистки снова в журнале');
    $b->telemtUserLog('alice', 0, '', true);
    $b->feed = $users([$row('alice', 1, ['198.51.100.7'], ['198.51.100.7'], 99)]); $b->trackTelemtOnline(true);
    $check(isset($b->getTelemtActivity()['users']['alice']['ips']['198.51.100.7']), 'T10: активный адрес после очистки записывается');

    // ── T17: остановленная служба ──────────────────────────────────────────
    $b = $fresh();
    $b->feed = $users([$row('alice', 1, ['198.51.100.7'], [], 200)]); $b->trackTelemtOnline(true);
    $b->telemtWriteServiceState(false);
    $a = $b->telemtActivityOf('alice');
    $check($a['conns'] === 0 && $a['online'] === [] && str_contains(implode("\n", $b->telemtActivityLines('alice')), 'TeleMT остановлен'), 'T17: после остановки нет «в сети»');

    // ── T19: ошибка записи активности ──────────────────────────────────────
    $b = $fresh();
    mkdir("$root/ro", 0700);
    $ro = new class($root, $i) extends TelemtAuditFixesBot { public function telemtActivityPath(): string { return "$this->root/ro/activity.json"; } };
    $ro->setPacConf($b->getPacConf());
    file_put_contents("$root/service-enabled", "1\n");
    chmod("$root/ro", 0500);
    $ro->feed = $users([$row('alice', 0, [], [], 120)]);
    $writable = @file_put_contents("$root/ro/probe", '') !== false; // root пишет и в 0500
    set_error_handler(static fn() => true);
    $tracked = $ro->trackTelemtOnline(true);
    restore_error_handler();
    chmod("$root/ro", 0700);
    $check($writable || $tracked === false, 'T19: несохранённый снимок не выдаётся за успех');

    // ── T11: ссылка только при опубликованном порте или relay с портом ─────
    $b = $fresh(['telemt_relays' => ['r1' => ['address' => 'relay.example', 'port' => '2443', 'portmap' => []], 'r2' => ['address' => 'relay2.example', 'port' => '', 'portmap' => []]]]);
    $b->telemtUserCard('alice');
    $buttons = json_encode($b->screen['buttons'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $check(!str_contains($b->screen['text'], 'tg://proxy') && !str_contains($buttons, 'tg://proxy') && !str_contains($buttons, 'QR · MTProxy') && str_contains($b->screen['text'], 'порт TeleMT не опубликован'), 'T11: неопубликованный порт — без ссылки и QR');
    $b->telemtQr('alice', '', true);
    $check(!array_filter($b->requests, static fn($r) => $r[0] === 'sendPhoto') && str_contains((string) end($b->answers), 'не опубликован'), 'T11: старая кнопка QR ссылку не выдаёт');
    $b->telemtUserCard('alice', 'r1');
    $check(str_contains($b->screen['text'], 'server=relay.example') && str_contains($b->screen['text'], 'port=2443'), 'T11: relay с явным портом работает без публикации');
    $b->telemtUserCard('alice', 'r2');
    $check(!str_contains($b->screen['text'], 'tg://proxy'), 'T11: relay без порта не выдаёт ссылку на резервный порт');
    $publish();
    $b->telemtUserCard('alice');
    $check(str_contains($b->screen['text'], 'port=15443') && str_contains(json_encode($b->screen['buttons'], JSON_UNESCAPED_UNICODE), 'QR · MTProxy'), 'T11: опубликованный порт — ссылка и QR');

    // ── T21/T22: QR — картинка PNG и отказ доставки ───────────────────────
    $b->telemtQr('alice', '', true);
    $photo = array_values(array_filter($b->requests, static fn($r) => $r[0] === 'sendPhoto'))[0][1]['photo'] ?? null;
    $check($photo instanceof CURLFile && $photo->getMimeType() === 'image/png' && $photo->getPostFilename() === 'telemt-qr.png', 'T21: QR уходит как image/png с расширением');
    $b->sendOk = false; $b->answers = [];
    $b->telemtQr('alice', '', true);
    $check(str_contains((string) end($b->answers), 'QR не отправлен'), 'T22: отказ Telegram виден администратору');
    $b->sendOk = true;

    // ── T15: старая кнопка WEB-QR после отката версии ──────────────────────
    $b = $fresh(['telemt_web' => 1, 'domain' => 'example.com', 'letsencrypt' => 'example.com', 'tw_domain' => 'tw']);
    $publish();
    $b->version = '3.4.25';
    $b->telemtWebLink('alice', true);
    $check(!array_filter($b->requests, static fn($r) => $r[0] === 'sendPhoto'), 'T15: WEB-QR не выдаётся ядру без WEB');

    // ── T12: ошибочный ввод relay не стирает значения ─────────────────────
    $b = $fresh(['telemt_relays' => ['r1' => ['address' => 'relay.example', 'port' => '1234', 'portmap' => ['9443' => '2443']]]]);
    foreach (['12a4', '70000', '-1'] as $typo) {
        $b->telemtRelaySetPort($typo, 'r1');
        $check($b->getPacConf()['telemt_relays']['r1']['port'] === '1234' && str_contains($b->screen['text'], '65535'), "T12: порт «{$typo}» отвергнут с объяснением");
    }
    $b->telemtRelaySetPortMap('oops', 'r1');
    $check($b->getPacConf()['telemt_relays']['r1']['portmap'] === ['9443' => '2443'] && str_contains($b->screen['text'], 'Карта не сохранена'), 'T12: карта портов с ошибкой не сохраняется');
    $b->telemtRelaySetAddress('bad host!', 'r1');
    $check($b->getPacConf()['telemt_relays']['r1']['address'] === 'relay.example' && str_contains($b->screen['text'], 'Адрес не сохранён'), 'T12: адрес с ошибкой объясняется');
    $b->telemtRelaySetPort('2443', 'r1');
    $b->telemtRelaySetPortMap('15443:443', 'r1');
    $check($b->getPacConf()['telemt_relays']['r1']['port'] === '2443' && $b->getPacConf()['telemt_relays']['r1']['portmap'] === ['15443' => '443'], 'T12: верный ввод сохраняется');
    $b->telemtRelaySetPort('0', 'r1');
    $b->telemtRelaySetPortMap('0', 'r1');
    $check($b->getPacConf()['telemt_relays']['r1']['port'] === '' && $b->getPacConf()['telemt_relays']['r1']['portmap'] === [], 'T12: 0 очищает');

    // ── T13: ошибочный ввод основного порта ───────────────────────────────
    foreach (['15a43', '443', '80', '70000', '65536', '-5', '1e3'] as $typo) {
        $b = $fresh();
        $publish('9443');
        $before = file_get_contents("$root/compose");
        $b->setPort($typo, 'telemt');
        $check(file_get_contents("$root/compose") === $before && empty($b->getPacConf()['restart']) && str_contains($b->portsNotice, '65535'), "T13: ввод «{$typo}» не меняет Compose");
    }
    $b = $fresh(); $publish('9443');
    $b->setPort('65535', 'telemt');
    $c = yaml_parse(file_get_contents("$root/compose"));
    $request = json_decode((string) @file_get_contents("$root/port-apply.request.json"), true);
    $check($c['services']['telemt']['ports'] === ['65535:443/tcp'] && $c['services']['telemt']['restart'] === 'always'
        && ($request['services'] ?? null) === ['telemt'] && empty($b->getPacConf()['restart']), 'T13: верхняя граница принимается, соседние параметры целы, хост пересоздаёт только telemt');
    $b->setPort('0', 'telemt');
    $c = yaml_parse(file_get_contents("$root/compose"));
    $check(!isset($c['services']['telemt']['ports']) && $c['services']['telemt']['restart'] === 'always', 'T13: 0 снимает только публикацию');
    file_put_contents("$root/compose", "services:\n  tt:\n    restart: always\n");
    $b->backupEnvFile = "$root/port-vars";
    file_put_contents($b->backupEnvFile, "TTPORT=2443\n");
    $b->setPort('9443', 'tt');
    $check(str_contains(file_get_contents("$root/compose"), "ports: !override"), 'T13: !override ставится и после соседнего ключа');
    file_put_contents("$root/compose", "services:\n  hy:\n    ports:\n      - 5443:443/udp\n");
    $b->setPort('443', 'hy');
    $check(trim(file_get_contents("$root/compose")) === '', 'T13: у hy 443 по-прежнему означает снятие публикации');

    // ── T14: выключенный модуль и старые формы ─────────────────────────────
    $b = $fresh(['telemt_relays' => ['r1' => ['address' => 'relay.example', 'port' => '', 'portmap' => []]]]);
    file_put_contents("$root/modules.json", json_encode(['telemt' => false]));
    $b->replyState = ['callback' => 'setTelemtDomain', 'args' => [], 'start_message' => 2, 'chat' => 1];
    $b->input['reply'] = 9; $b->input['message'] = 'late.example';
    $b->reply();
    $check(!isset($b->getPacConf()['telemt_domain']) && $b->modulesMenu === 1, 'T14: поздний ответ формы выключенного модуля не сохраняется');
    $b->input['reply'] = null; $b->input['message'] = '';
    $b->click('/setTelemtRelayAddress r1');
    $check(!$b->prompts && $b->modulesMenu === 2, 'T14: старая кнопка relay не открывает редактор');
    file_put_contents("$root/modules.json", json_encode(['telemt' => true]));
    $b->replyState = ['callback' => 'setTelemtDomain', 'args' => [], 'start_message' => 2, 'chat' => 1];
    $b->input['reply'] = 9; $b->input['message'] = 'late.example';
    $b->reply();
    $check(($b->getPacConf()['telemt_domain'] ?? '') === 'late.example', 'T14: при включённом модуле ответ применяется');

    // ── T18/T20: диагностика ───────────────────────────────────────────────
    $b = $fresh();
    $b->feed = ['/v1/health' => ['status' => 'ok']];
    $b->telemtDiagnostics();
    $check(str_contains($b->screen['text'], 'loopback API (127.0.0.1): 🟢') && str_contains(json_encode($b->screen['buttons']), 'telemtReport'), 'T20: API и отчёт не зависят от beobachten');
    $b->feed = [];
    $b->telemtDiagnostics();
    $check(str_contains($b->screen['text'], 'loopback API (127.0.0.1): 🔴'), 'T20: молчащий API виден');
    $b->feed = ['/v1/health' => ['status' => 'ok'], '/v1/stats/users' => [$row('alice', 3, ['198.51.100.7'], [], 10), $row('bob', 0, [], [], 0)], '/v1/stats/summary' => ['configured_users' => 2]];
    $b->telemtReport();
    $check(str_contains((string) end($b->sent), 'connected: 1 / 2 · connections: 3') && !str_contains((string) end($b->sent), 'active views'), 'T18: в отчёте подключённые, а не все настроенные');

    // ── T23: имя нового клиента ────────────────────────────────────────────
    foreach (['car ol' => 'не создан', 'Пётр' => 'не создан', str_repeat('a', 21) => 'не создан', 'alice' => 'уже занято', 'dave_2' => 'создан'] as $input => $notice) {
        $b = $fresh();
        $before = $b->getPacConf()['telemt_users'];
        $b->telemtUserAdd($input);
        $added = array_diff(array_keys($b->getPacConf()['telemt_users']), array_keys($before));
        $check(str_contains($b->screen['text'], $notice) && ($notice === 'создан' ? array_values($added) === [$input] : !$added) && $b->getPacConf()['telemt_users']['alice'] === $SECRET, "T23: «{$input}» — {$notice}");
    }
    $b = $fresh();
    file_put_contents($b->telemtActivityPath(), json_encode(['at' => time(), 'boot' => 1, 'users' => ['eve' => ['bytes' => 9, 'raw' => 9, 'since' => 1, 'last' => 1, 'ips' => []]]]));
    $b->telemtUserAdd('eve');
    $check(!isset($b->getTelemtActivity()['users']['eve']), 'T23: новый клиент не наследует остаток чужого журнала');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
if ($failed) exit(1);
echo "telemt_audit_fixes_test: $count OK\n";
