<?php
// Синтетическое ядро запоминает конфигурацию отдельно от файла. Проверяются
// настоящие обработчики подтверждения, расчёт расхода, расписания и сброс.
require_once __DIR__ . '/../app/bot.php';

function usageCheck(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}

class UsageRecoveryBot extends Bot
{
    public array $conf, $live, $pacData = [], $actions = [], $stats = [];
    public ?array $snapshot = null;
    public bool $unknown = false, $accept = true;
    public int $sent = 0, $dnsUpdates = 0;

    public function __construct(string $root)
    {
        $this->input = ['from' => 7, 'chat' => 7, 'message_id' => 7];
        $this->admin = true;
        $this->lockDir = "$root/";
        $this->pac = "$root/pac";
        $this->xrayConf = "$root/xray";
        $this->hysteriaUsersRoot = "$root/hy";
        $this->protocolRoot = "$root/protocols";
        $this->protocolModulesFile = "$root/modules.json";
        $this->conf = ['inbounds' => [['tag' => 'main', 'protocol' => 'vless', 'settings' => [
            'clients' => [['id' => 'sample', 'email' => 'u', 'traffic' => 100]], 'decryption' => 'none']]],
            'outbounds' => [['tag' => 'direct', 'protocol' => 'freedom']], 'routing' => ['rules' => []]];
        $this->live = $this->conf;
    }

    public function getPacConf() { return $this->pacData + self::PAC_DEFAULTS; }
    public function pacConfUpdate(callable $fn) { return $fn($this->pacData); }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function getXray() { return $this->conf; }
    public function readXrayJson(): string { return json_encode($this->conf); }
    public function writeXrayJson(string $json): bool { $this->conf = json_decode($json, true); return true; }
    public function getXrayStats() {
        if ($this->unknown) throw new XrayStatsUnavailable('fixture');
        return $this->stats;
    }
    public function setXrayStats($stats) { $this->stats = $stats; return true; }
    public function xrayStatCounters(): ?array { return $this->snapshot; }
    public function exitNodes(?array $p = null): array { return []; }
    public function validateXrayConfig(array $config, string $binary = 'xray'): bool { return $this->accept; }
    public function syncXrayNginxRoutes(array $config): bool { return true; }
    protected function tryXrayHotApply(array $previous, array $target, string $action = 'apply'): bool {
        $this->actions[] = $action;
        if ($action === 'sync') return false;
        $this->live = $target;
        return true;
    }
    public function adguardXrayClients() { $this->dnsUpdates++; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { throw new LogicException('unexpected external call'); }
    public function xray($page = 0) {}
    public function notifyAdmins(string $text): void {}
    protected function userXrLocked($i) {}
    protected function sessionApply(callable $fn) { return $fn(); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') {}
    public function accessAlertAdmins(): array { return [5]; }
    public function accessGroupCommand(string $action = 'list', string $id = '', string $key = '', int $page = 0, ?string $expected = null): void {}
    public function extend(string $group, string $source): void {
        $users = (new ReflectionMethod(Bot::class, 'groupedXrayUsers'))->invoke($this, $this->conf, $group);
        $preview = AccessBatch::preview($users, [$source], 'extend', 30, time());
        $token = (new ReflectionMethod(Bot::class, 'rememberAdminReview'))->invoke($this, 'group_xray', compact('preview', 'group'));
        $this->groupXrayFinish($token, true);
    }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) {
        return ['result' => ['message_id' => ++$this->sent]];
    }
    public function client(bool $live = false): array { return ($live ? $this->live : $this->conf)['inbounds'][0]['settings']['clients'][0]; }
    public function tick(string $tag, int $n): void {
        $this->snapshot = ["inbound>>>$tag>>>traffic>>>downlink" => $n, 'user>>>u>>>traffic>>>downlink' => $n];
        unset($this->time_xray_stats);
        $this->xrayStatsUser();
        $this->checkTrafficLimits();
    }
}

$root = sys_get_temp_dir() . '/usage-recovery-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
    $b = new UsageRecoveryBot($root);
    $b->unknown = true;
    $b->accessEditPreview('xr', '0', 'quota', 110);
    $b->accessEditFinish($_SESSION['access_review'][7]['token'], true);
    usageCheck(!empty($b->client()['off']) && !empty($b->client(true)['off']) && $b->actions === ['apply'], 'quota change must reach the active core');
    usageCheck($b->dnsUpdates > 0, 'access revoked in DNS too');
    $b->checkTrafficLimits();
    usageCheck(!empty($b->client(true)['off']), 'unconfirmed quota remains blocked');
    $b->unknown = false;
    $b->checkTrafficLimits();
    usageCheck(empty($b->client(true)['off']), 'temporary block lifted after counters return');

    foreach (['main', 'second'] as $tag) {
        $b = new UsageRecoveryBot($root);
        $b->conf['inbounds'][] = ['tag' => 'second', 'protocol' => 'vless'];
        $b->tick($tag, 80);
        $b->tick($tag, 40);
        usageCheck($b->xrUserTraffic($b->stats, 0) === 120 && !empty($b->client()['off']), "preserve counters on restart with traffic on $tag");
    }
    foreach ([true, false] as $individual) {
        $b = new UsageRecoveryBot($root);
        $b->conf['inbounds'][0]['settings']['clients'][0]['traffic'] = 900;
        $b->stats = ['global' => ['upload' => 0, 'download' => 700], 'users' => [['global' => ['upload' => 0, 'download' => 700]]]];
        $b->tick('main', 40);
        $b->accept = false;
        try {
            if ($individual) $b->resetXrUser(0);
            else $b->resetXrStats(1);
            throw new LogicException('reset should fail');
        } catch (RuntimeException) {}
        usageCheck($b->xrUserTraffic($b->stats, 0) === 740, 'rejected reset keeps global and session usage');
        $b->tick('main', 40);
        usageCheck($b->xrUserTraffic($b->stats, 0) === 740, 'no loss or re-count after rejected reset');
    }
    $b->pacData = ['reset_monthly' => 0, 'last_reset_xray_time' => strtotime('first day of previous month midnight')];
    $b->switchMonthlyStats();
    $b->checkResetXrayStats();
    usageCheck($b->xrUserTraffic($b->stats, 0) === 740, 'enabling monthly resets does not charge the previous month');

    $b = new UsageRecoveryBot($root);
    $expiry = time() - 60;
    $b->conf['inbounds'][0]['settings']['clients'][0]['time'] = $expiry;
    $source = ManagedProtocol::xraySource($b->client());
    $group = 'aaabbbccc1';
    $b->pacData['access_groups']['members']["xr.$source"] = ['group' => $group];
    $b->shutdownClientXr();
    usageCheck(!empty($b->client()['off']) && $b->client()['time'] === $expiry, 'expiration retains the date');
    $manual = clone $b;
    unset($manual->conf['inbounds'][0]['settings']['clients'][0]['expired_off']);
    $manual->extend($group, $source);
    usageCheck(!empty($manual->client()['off']) && $manual->client()['time'] > time(), 'renewal does not clear a manual pause');
    $b->extend($group, $source);
    usageCheck(empty($b->client()['off']) && $b->client()['time'] > time(), 'renewal restores an automatically expired client');

    // Дата, введённая в карточке, продлевает доступ так же, как групповое продление.
    $renew = static function (UsageRecoveryBot $b, string $date): void {
        $b->previewXrayEdit($date, 0, 'expires');
        $b->accessEditFinish($_SESSION['access_review'][7]['token'], true);
    };
    $expired = static function () use ($root): UsageRecoveryBot {
        $b = new UsageRecoveryBot($root);
        $b->conf['inbounds'][0]['settings']['clients'][0]['time'] = time() - 60;
        $b->shutdownClientXr();
        usageCheck($b->client()['off'] === 'sample' && !empty($b->client()['expired_off']), 'expired client is disabled');
        return $b;
    };
    $next = strtotime('+30 days');
    foreach (['@' . $next => $next, '0' => null] as $date => $time) {
        $b = $expired();
        $renew($b, (string) $date);
        usageCheck($b->client()['id'] === 'sample' && !isset($b->client()['off'], $b->client()['expired_off']) && ($b->client()['time'] ?? null) === $time
            && $b->live['inbounds'][0]['settings']['clients'][0]['id'] === 'sample' && $b->dnsUpdates === 2, 'a new date restores the expired client at once');
    }
    $renew($b, '@' . $next);
    foreach (['pause', 'resume'] as $step) {
        $b->switchXr(0, 1);
        usageCheck(!empty($b->client()['off']) === ($step === 'pause') && $b->client()['time'] === $next, "manual $step keeps the date");
    }
    $b->switchXr(0, 1); $renew($b, '@' . ($next + 60));
    usageCheck(!empty($b->client()['off']) && $b->client()['time'] === $next + 60, 'a new date does not clear a manual pause');
    $b = $expired();
    (new ReflectionMethod(Bot::class, 'operatorXrayEdit'))->invoke($b, ['index' => 0, 'id' => ManagedProtocol::xraySource($b->client())], 'extend', $next);
    usageCheck($b->client()['id'] === 'sample' && $b->client()['time'] === $next, 'an operator extension restores the expired client');
    // Квота, увеличенная оператором, открывает доступ, закрытый квотой, и не снимает ручную паузу.
    foreach ([[900, true, true], [600, true, false], [900, false, false]] as [$quota, $byQuota, $open]) {
        $b = new UsageRecoveryBot($root);
        $b->conf['inbounds'][0]['settings']['clients'][0]['traffic'] = 500;
        $b->stats = ['global' => ['upload' => 0, 'download' => 700], 'users' => [['global' => ['upload' => 0, 'download' => 700]]]];
        if ($byQuota) $b->checkTrafficLimits(); else $b->switchXr(0, 1);
        usageCheck(!empty($b->client()['off']) && !empty($b->client()['traffic_off']) === $byQuota, 'client is closed before the operator edit');
        (new ReflectionMethod(Bot::class, 'operatorXrayEdit'))->invoke($b, ['index' => 0, 'id' => ManagedProtocol::xraySource($b->client())], 'quota', $quota);
        usageCheck($b->client()['traffic'] === $quota && ($b->client()['id'] === 'sample') === $open && empty($b->client()['off']) === $open, 'operator quota ' . $quota . ($open ? ' opens' : ' keeps') . ' the client');
    }
    $b = $expired();
    $b->unknown = true; $renew($b, '@' . $next); $b->unknown = false;
    usageCheck(!empty($b->client()['off']) && !empty($b->client()['traffic_off']) && !isset($b->client()['expired_off']), 'a renewed client without quota stays closed by the quota only');
    $b->conf = $b->reenableTrafficClients($b->conf);
    usageCheck($b->client()['id'] === 'sample' && $b->client()['time'] === $next, 'the next usage reset opens a renewed client');

    $b = new UsageRecoveryBot($root);
    $store = $b->hysteriaUsersStore();
    $id = $store->add('u');
    $now = time();
    $store->change(static function (&$s) use ($id, $now) {
        $u = &$s['users'][$id];
        $u['alerts'] = ['percent' => 80, 'days' => 3];
        $u['expires'] = $now + 86400;
        $u['quota'] = 100;
        $u['quota_schedule'] = ['period' => 'day', 'anchor' => $now - 300, 'next' => $now - 300];
    });
    file_put_contents("$root/access-alerts.json", '{');
    $b->checkAccessPolicies($now);
    $b->checkAccessPolicies($now);
    usageCheck($b->sent === 1 && $store->read()['users'][$id]['quota_schedule']['next'] > $now,
        'broken alert history and missing usage do not block expiry notice or scheduled reset');
    unlink("$root/access-alerts.json"); mkdir("$root/access-alerts.json");
    $b->checkAccessPolicies($now); $b->checkAccessPolicies($now);
    usageCheck($b->sent === 1, 'no repeated notices while the delivery mark cannot be saved');
    rmdir("$root/access-alerts.json");
    $b->checkAccessPolicies($now); $b->checkAccessPolicies($now);
    usageCheck($b->sent === 2, 'the notice is delivered once when the mark can be saved again');

    foreach ([true, false] as $offline) {
        $b = new class($root) extends UsageRecoveryBot {
            public function protocolModuleEnabled(string $service): bool { return true; }
            public function captureAccessGroupUsage(): void {}
            public function restartXray($config, $norestart = false) { $this->conf = $config; return true; }
        };
        $b->protocolRoot = "$root/" . ($offline ? 'offline' : 'active');
        $b->conf['inbounds'][0]['settings']['clients'][0]['time'] = $now + 3600;
        $stores = [];
        foreach (['tuic', 'mieru'] as $kind) {
            $stores[$kind] = $b->protocolStore($kind);
            $stores[$kind]->configure(['host' => 'vpn.example.test', 'sni' => 'vpn.example.test'], true);
        }
        $ack = function (string $kind, int $used) use ($stores) {
            $store = $stores[$kind];
            $users = [];
            foreach ($store->read()['users'] as $id => $user) $users[$id] = ['upload' => $used, 'download' => 0, 'reset' => $user['reset']];
            ManagedProtocol::writeJson($store->directory() . '/runtime/usage.json', ['users' => $users]);
        };
        $b->syncXrayProtocolUsers();
        $ack('tuic', 15);
        $ack('mieru', 15);
        if ($offline) $stores['tuic']->configure([], false);
        $b->syncXrayProtocolUsers();
        usageCheck(array_sum($b->xrayProtocolUsage($b->client())) === 30, 'known usage before reset');
        $b->resetXrStats(1);
        // Службы подтверждают новый счётчик через несколько секунд: сброс расхода
        // не отключает пользователей с квотой ни в VLESS, ни в остальных протоколах.
        $b->checkTrafficLimits();
        $b->syncXrayProtocolUsers();
        usageCheck(empty($b->client()['off']) && array_values($stores['mieru']->read()['users'])[0]['enabled']
            && array_sum($b->xrayProtocolUsage($b->client())) === 0, 'reset does not cut quota users before the services confirm it');
        $ack('mieru', 0);
        $stores['tuic']->change(static function (&$state) { foreach ($state['users'] as &$user) $user['reset_at'] -= 60; });
        $b->checkTrafficLimits();
        usageCheck(!empty($b->client()['traffic_usage_unavailable']), 'unconfirmed counter epoch does not grant access');
        if ($offline) ManagedProtocol::writeJson("$root/protocol-services.status.json", ['settings' => ['tuic' => false], 'checked_at' => time()]);
        else $ack('tuic', 0);
        $b->checkTrafficLimits();
        $b->syncXrayProtocolUsers();
        usageCheck(array_sum($b->xrayProtocolUsage($b->client())) === 0 && empty($b->client()['off'])
            && !empty($b->client()['time']) && array_values($stores['mieru']->read()['users'])[0]['enabled'],
            'a late acknowledgement restores both Xray and the other module with their original expiry');
        $stores['tuic']->snapshot();
    }
    echo "OK usage recovery\n";
} finally {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($root);
}
