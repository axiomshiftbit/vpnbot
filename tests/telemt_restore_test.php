<?php
// Служба и Telegram подменены. Применение PAC, расхода и импорт из файла настоящие.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';

class TelemtRestoreBot extends Bot
{
    public array $conf, $journal = ['users' => ['alice' => ['bytes' => 63]], 'boot' => 0, 'at' => 0];
    public int $stops = 0, $writes = 0, $checks = 0, $restarts = 0;
    public bool $enabled = true, $internal = false;
    public string $fault = '', $screen = '';

    public function __construct(public string $root, array $strings, bool $web = false)
    {
        $this->conf = ['domain' => 'host.example', 'telemt_domain' => 'mask.example', 'letsencrypt' => 1,
            'telemt_web' => (int) $web, 'telemt_users' => ['alice' => str_repeat('a', 32)], 'telemt_user_gen' => ['alice' => 'gen1']];
        $this->admin = true;
        $this->ip = '192.0.2.10';
        $this->language = 'ru';
        $this->input = ['chat' => 1, 'message_id' => 2];
        $this->i18n = $strings;
        $this->protocolModulesFile = "$root/modules.json";
        $this->pac = "$root/pac.json";
        $this->lockDir = "$root/";
    }

    public function getHashSubdomain($subdomain) { return 'hub'; }
    public function protocolModuleEnabled(string $module): bool { return $module === 'telemt'; }
    public function getPacConf() { return $this->conf; }
    public function setPacConf(array $conf) {
        if ($this->fault === 'pac') return false;
        $this->conf = $conf;
        return $this->fault !== 'after-pac';
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) {
        if ($name === $this->fault) return $busy;
        return parent::withLock($name, $fn, $timeout, $busy);
    }
    public function restartTelemt() {
        $this->internal = str_contains($this->telemtToml($this->conf), 'dns_overrides');
        $this->restarts++;
        return true;
    }
    public function getPorts() { return ['telemt' => ['port' => 9443, 'enable' => true]]; }
    public function telemtVersion(): string { return '3.5.17'; }
    public function setUpstreamDomainNaive($domain) {}
    public function setUpstreamDomainOcserv($domain) {}
    public function chocdomain($domain) {}
    public function syncManagedSelfHosts(): void {}
    public function reconcileManagedUpstreams(): void {}
    public function cloakNginx() { return true; }
    public function menu($type = false, $arg = false, $return = false) {}
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return ['ok' => true]; }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->screen = $text; }
    public function telemtApiFetch(array $paths): array { return []; }
    public function telemtQuotaPath(): string { return "$this->root/quota.json"; }
    public function telemtApplyPendingPath(): string { return "$this->root/apply.pending"; }
    public function telemtApplyPendingLegacyPath(): string { return "$this->root/legacy.pending"; }
    public function restartNaive() { return true; }
    public function pacUpdate($import = '') {}
    public function dnsttStart() { return true; }
    public function telemtStop(): void {
        $this->stops++;
        if ($this->fault === 'stop') throw new RuntimeException('fixture stop');
    }
    public function telemtQuotaWrite(array $state): void {
        if ($this->fault === 'quota') throw new RuntimeException('fixture quota');
        parent::telemtQuotaWrite($state);
    }
    public function telemtWriteServiceState(bool $enabled): void { $this->enabled = $enabled; }
    public function telemtWriteToml(string $toml): void {
        if ($this->fault === 'toml') throw new RuntimeException('fixture toml');
        $this->writes++;
    }
    public function telemtStateRun(string $action, string $name = '', bool $required = true): void {}
    public function telemtScrubLog(): void {}
    public function getTelemtActivity(): array { return $this->journal; }
    public function setTelemtActivity(array $state): bool { $this->journal = $state; return true; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        if ($service === 'telemt' && str_contains($cmd, 'VPNBOT_SERVICE_READY')) $this->checks++;
        $this->sshFailed = false;
        return 'VPNBOT_SERVICE_READY';
    }
    public function refreshViewSettings(bool $strict = false): void {}
    protected function backupImportError(string $stage, bool $local, ?Throwable $error = null, string $reason = ''): bool { return false; }
    public function restoreFixture(array $payload): bool {
        file_put_contents("$this->root/input.json", json_encode($payload));
        return $this->importCliFile("$this->root/input.json");
    }
}

$root = sys_get_temp_dir() . '/telemt-restore-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$check = static function (bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); };
try {
    foreach ([false, true] as $web) {
        $b = new TelemtRestoreBot($root, $i, $web);
        $b->addDomainAlias('mask.example');
        $check($b->internal && $b->restarts === 1, 'adding own alias refreshes TeleMT once');
        $b->delDomainAlias(0);
        $check(!$b->internal && $b->restarts === 2, 'removing alias refreshes TeleMT once');
        $b->addDomain('mask.example', true);
        $check($b->internal && $b->restarts === 3, 'changing main domain refreshes TeleMT once');
    }
    $b->fault = 'telemt';
    $b->telemtLimitReply('1', 'alice', 0, '', 'ips', hash('sha256', $b->conf['telemt_users']['alice']));
    $check(!str_contains($b->screen, $b->i18n('telemt limits saved')) && empty($b->conf['telemt_user_limits']), 'busy lock rejects limit change');
    $told = '';
    try { $b->telemtToggleUser('alice'); } catch (RuntimeException $error) { $told = $error->getMessage(); }
    $check($told !== '' && empty($b->conf['telemt_user_enabled']), 'an unavailable lock is reported, not silently ignored');

    foreach (['legacy', 'quota-only', 'empty'] as $case) {
        $b = new TelemtRestoreBot($root, $i);
        $payload = ['pac' => ['language' => 'ru']];
        if ($case === 'empty') $payload['pac']['telemt_users'] = [];
        if ($case === 'quota-only') $payload['telemt_quota'] = ['last_reset_epoch_secs' => 0, 'users' => []];
        $check($b->restoreFixture($payload), "$case import");
        $check(!$b->conf['telemt_users'] && !$b->journal['users'] && $b->stops && $b->writes && $b->checks, "$case replaces previous TeleMT state");
    }

    foreach (['telemt', 'telemtactivity', 'stop', 'quota', 'pac', 'after-pac', 'toml', ''] as $fault) {
        $b = new TelemtRestoreBot($root, $i);
        $b->conf['telemt_user_limits'] = ['alice' => ['quota' => 100]];
        $state = ['last_reset_epoch_secs' => 1, 'users' => ['alice' => ['used_bytes' => 68, 'last_reset_epoch_secs' => 1]]];
        $b->telemtQuotaWrite($state);
        $incoming = $b->conf;
        $incoming['telemt_user_gen']['alice'] = 'gen2';
        $state['users']['alice']['used_bytes'] = 12;
        $b->fault = $fault;
        $check($b->restoreFixture(['pac' => $incoming, 'telemt_quota' => $state]) === ($fault === ''), "result $fault");
        $b->fault = '';
        $b->retryTelemtApply();
        $new = in_array($fault, ['after-pac', 'toml', ''], true);
        $check($b->enabled && !is_file($b->telemtApplyPendingPath()), "service retry $fault");
        $check(($b->conf['telemt_user_gen']['alice'] === 'gen2') === $new && empty($b->journal['users']) === $new
            && $b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === ($new ? 12 : 68), "coherent settings, activity and quota $fault");
    }
    echo "OK TeleMT restore\n";
} finally {
    foreach (scandir($root) as $name) if ($name !== '.' && $name !== '..') unlink("$root/$name");
    rmdir($root);
}
