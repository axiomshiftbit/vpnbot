<?php
// MAN-01: управляемая служба Hysteria проверяет новую конфигурацию и при
// отказе продолжает работать со старой (включая прежний общий пароль).
// Бот обязан дождаться подтверждения применения именно записанного YAML,
// а смена общего пароля при отказе не должна оставаться в настройках.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

class HyApplyBot extends Bot
{
    public array $conf = ['domain' => 'vpn.example', 'hysteria_pass' => 'old-shared', 'language' => 'ru'];
    public string $worker = 'accept';   // accept | reject | legacy
    public array $menus = [], $sent = [];
    public ?string $applied = null;     // sha256 YAML, работающего в «службе»
    public array $published = [];
    public int $statusAge = 0;
    public bool $running = true;
    public ?Closure $duringApply = null;
    public function __construct(string $root, array $strings) {
        $this->pac = "$root/pac.json"; $this->hysteriaUsersRoot = "$root/hysteria"; $this->hysteriaConf = "$root/hysteria.yaml";
        $this->i18n = $strings; $this->language = 'ru'; $this->ip = '203.0.113.10'; $this->admin = true;
        $this->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => 'cb', 'callback' => '', 'message' => '', 'from' => 1, 'username' => 'u'];
        if (property_exists($this, 'hysteriaApplyTimeout')) $this->hysteriaApplyTimeout = 2;
    }
    public function getPacConf() { return $this->conf; }
    public function setPacConf(array $conf) { $this->conf = $conf; return true; }
    public function getPorts() { return ['hy' => ['enable' => true, 'port' => 443]]; }
    public function getDomain($cdn = false) { return $this->conf['domain'] ?? ''; }
    public function protocolModuleEnabled(string $key): bool { return true; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        if (str_contains($cmd, 'hysteria version')) return "Version:\tv2.8.1\n";
        if (!str_contains($cmd, 'printf managed')) return '';
        $this->published[] = hash('sha256', $this->linkHysteria());
        if ($this->duringApply) {
            $edit = $this->duringApply; $this->duringApply = null; $edit($this);
        }
        // Имитация супервизора: YAML уже записан; служба принимает или отвергает его.
        $sha = hash_file('sha256', $this->hysteriaConf);
        $status = ['schema' => 1, 'time' => time() - $this->statusAge, 'running' => $this->running, 'last_success' => time(), 'revision' => 1, 'users' => 0];
        // Уже работающий файл служба принимает и в режиме отказа (тот же отпечаток).
        if ($this->worker === 'accept' || ($this->worker === 'reject' && $sha === $this->applied)) { $this->applied = $sha; $status += ['error' => '', 'config_sha256' => $sha]; }
        elseif ($this->worker === 'reject') $status += ['error' => 'configuration_rejected', 'config_sha256' => (string) $this->applied, 'checked_sha256' => $sha];
        else $status += ['error' => ''];   // прежний образ: поля config_sha256 нет
        @mkdir("{$this->hysteriaUsersRoot}/runtime", 0700, true);
        file_put_contents("{$this->hysteriaUsersRoot}/runtime/status.json", json_encode($status));
        return 'managed';
    }
    public function menu($type = false, $arg = false, $return = false) { $this->menus[] = $type; }
    public function hyMasqMenu() { $this->menus[] = 'hyMasq'; }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->menus[] = $text; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = $text; return []; }
    public function answer($callback_id, $textNotify = false, $notify = false) { if ($textNotify) $this->sent[] = $textNotify; }
    public function yaml(): array { return yaml_parse_file($this->hysteriaConf); }
}

if (!extension_loaded('yaml')) { echo "hysteria_apply_confirm_test: пропущен, нет расширения yaml\n"; exit(0); }
$root = sys_get_temp_dir() . '/vpnbot-hy-apply-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
try {
    $b = new HyApplyBot($root, $i);
    copy(__DIR__ . '/../config/hysteria.yaml', $b->hysteriaConf);
    $check($b->restartHysteria() === true, 'принятая службой конфигурация подтверждается');
    $check($b->yaml()['resolver']['type'] === 'tcp' && $b->yaml()['resolver']['tcp']['addr'] === '10.10.0.5:53', 'DNS ядра идёт к AdGuard по TCP');
    $own = ['url' => 'https://' . Bot::FULL_DNS_NGINX, 'rewriteHost' => false, 'insecure' => true];
    $check($b->yaml()['masquerade']['proxy'] === $own, 'свой сайт берётся у nginx по внутренней сети');

    // Файл прежней установки: DNS по UDP и внешний адрес своего сайта.
    $old = $b->yaml();
    $old['resolver'] = ['type' => 'udp', 'udp' => ['addr' => '10.10.0.5:53', 'timeout' => '10s']];
    $old['masquerade']['proxy'] = ['url' => 'https://vpn.example', 'rewriteHost' => true];
    file_put_contents($b->hysteriaConf, yaml_emit($old));
    $check($b->restartHysteria() && $b->yaml()['resolver'] === ['type' => 'tcp', 'tcp' => ['addr' => '10.10.0.5:53', 'timeout' => '10s']]
        && $b->yaml()['masquerade']['proxy'] === $own, 'настройки прежней установки переводятся на новые пути');
    $resolver = ['type' => 'udp', 'udp' => ['addr' => '192.0.2.53:53', 'timeout' => '4s']];
    file_put_contents($b->hysteriaConf, yaml_emit(['resolver' => $resolver] + $b->yaml()));
    $check($b->restartHysteria() && $b->yaml()['resolver'] === $resolver, 'резолвер администратора не меняется');
    copy(__DIR__ . '/../config/hysteria.yaml', $b->hysteriaConf);
    $b->chHySNI('mask.example');
    $check($b->yaml()['masquerade']['proxy'] === ['url' => 'https://mask.example', 'rewriteHost' => true, 'insecure' => false], 'сторонний сайт маскировки проверяется по сертификату');
    foreach (['-', 'a b', 'http://x.example', '.example', '10.10.0.5', 'ad', 'localhost', '8.8.8.8'] as $bad) {
        $b->sent = []; $b->chHySNI($bad);
        $check($b->conf['hysteria_sni'] === 'mask.example' && count($b->sent) === 1, "неверное имя сайта отвергается с сообщением: $bad");
    }
    $b->conf['domain_aliases'] = ['second.example'];
    $b->chHySNI('Second.example');
    $check($b->yaml()['masquerade']['proxy'] === $own, 'второй домен сервера — тот же свой сайт у nginx');
    unset($b->conf['domain_aliases']);
    $b->chHySNI('0');
    $check(!isset($b->conf['hysteria_sni']) && $b->yaml()['masquerade']['proxy']['url'] === $own['url'], 'сброс возвращает свой сайт');

    $b->worker = 'reject';
    $b->conf['hysteria_sni'] = 'decoy.example';   // другой YAML, который служба отвергнет
    $started = microtime(true);
    $check($b->restartHysteria() === false, 'отвергнутая службой конфигурация не считается применённой');
    $check(microtime(true) - $started < 1.5, 'явный отказ службы распознаётся без ожидания тайм-аута');

    unset($b->conf['hysteria_sni']);
    // Смена общего пароля, которую служба отвергла: настройки и YAML прежние.
    $b->sent = [];
    $b->chhypass('new-shared');
    $check(($b->conf['hysteria_pass'] ?? null) === 'old-shared', 'отвергнутый пароль не сохраняется в настройках');
    $check(($b->yaml()['auth']['password'] ?? null) === 'old-shared', 'YAML возвращён к прежнему паролю');
    $check($b->sent === ['Hysteria не приняла новый пароль: действует прежний.'], 'пользователь узнаёт, что действует прежний пароль');

    // Отключение общего пароля, которое служба отвергла: сервер его всё ещё принимает.
    $b->sent = [];
    $b->hyUserCommand('legacy-confirm');
    $check(($b->conf['hysteria_pass'] ?? null) === 'old-shared' && $b->yaml()['auth']['password'] === 'old-shared',
        'отвергнутое отключение общего пароля не показывается как выполненное');
    $check(count($b->sent) === 1, 'пользователь узнаёт, что общий пароль продолжает действовать');

    $b->worker = 'accept'; $b->sent = [];
    $b->chhypass('new-shared');
    $check(($b->conf['hysteria_pass'] ?? null) === 'new-shared' && $b->yaml()['auth']['password'] === 'new-shared', 'принятый пароль сохраняется');
    $check(!$b->sent, 'успешная смена пароля без сообщений об ошибке');

    $b->hyUserCommand('legacy-confirm');
    $check(!isset($b->conf['hysteria_pass']) && $b->yaml()['auth']['password'] === '' && !$b->sent, 'принятое отключение общего пароля сохраняется');
    $b->chhypass('new-shared');

    // Служба из прежнего образа не сообщает config_sha256: прежнее поведение.
    $b->worker = 'legacy';
    $check($b->restartHysteria() === true, 'прежний образ службы: применение не блокируется');

    $b->hysteriaApplyTimeout = 0;
    foreach (['legacy', 'accept'] as $worker) {
        $b->worker = $worker; $b->statusAge = 3600;
        $check(!$b->restartHysteria() && !$b->hyPersonalReady(), "HY-2 $worker: старое подтверждение не принимается");
        $b->statusAge = 0; $b->running = false;
        $check(!$b->restartHysteria(), "HY-2 $worker: остановленное ядро не подтверждает изменение");
        $b->running = true;
        $check($b->restartHysteria(), "HY-2 $worker: свежая работающая конфигурация подтверждает повтор");
    }
    $b->chHyBw('40 80');
    $expected = $b->conf; $attempts = count($b->published);
    foreach (['40 mbps', '', '0 80', '1 2 3', '-1', '10,,20'] as $input) {
        $b->sent = []; $b->chHyBw($input);
        $check($b->conf === $expected && count($b->published) === $attempts && count($b->sent) === 1,
            'HY-3: ошибка ввода сохраняет оба лимита и не применяет YAML');
    }
    foreach (['20'=>['20 mbps', '20 mbps'], '30, 45'=>['30 mbps', '45 mbps'], '0'=>[null, null]] as $input=>$pair) {
        $b->chHyBw($input);
        $check([$b->conf['hysteria_bw_up'] ?? null, $b->conf['hysteria_bw_down'] ?? null] === $pair, 'HY-3: поддерживаемая форма ввода');
    }
    $b->worker = 'reject';
    foreach ([fn() => $b->toggleHyObfs(), fn() => $b->chHySNI('decoy.example'), fn() => $b->setHyMasq(2),
        fn() => $b->chHyBw('10 20')] as $change) {
        $prior = $b->conf; $sha = $b->applied; $link = hash('sha256', $b->linkHysteria());
        $b->published = []; $b->sent = []; $change();
        $check($b->sent && $b->conf === $prior && hash_file('sha256', $b->hysteriaConf) === $sha
            && $b->published && array_unique($b->published) === [$link], 'HY-1: отказ сохраняет настройки, рабочий YAML и выдачу во время применения');
    }
    $b->worker = 'accept'; $b->toggleHyObfs(); $b->worker = 'reject';
    $prior = $b->conf; $b->sent = []; $b->genHyObfs();
    $check($b->sent && $b->conf === $prior && $b->yaml()['obfs']['salamander']['password'] === $prior['hysteria_obfs'],
        'HY-1: отклонённая ротация сохраняет секрет клиента');
    $b->worker = 'accept';
    $b->duringApply = static function ($bot) { $bot->conf['hysteria_sni'] = 'restored.example'; $bot->conf['other_setting'] = 42; };
    $b->chHySNI('new.example');
    $check($b->conf['hysteria_sni'] === 'restored.example' && $b->conf['other_setting'] === 42
        && $b->yaml()['masquerade']['proxy']['url'] === 'https://restored.example', 'HY-1: параллельное восстановление сохраняет свою конфигурацию');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "hysteria_apply_confirm_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
