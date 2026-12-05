<?php

require_once __DIR__ . '/../app/bot.php';

final class GatewayApplyFixture extends Bot
{
    public array $calls = [];
    public array $notice = [];
    public bool $transportFailure = false;
    public bool $ready = true;
    public function __construct(public string $dir) { $this->input = ['callback_id' => 1]; }
    public function ovpnPaths() { return ['ccd' => $this->dir]; }
    public function getOvpnUsers() { return ['fixture']; }
    public function ovpnTraffic(string $user): array { return ['limited' => false]; }
    public function ovpnTrafficSync(?callable $mutate = null): array { return ['fixture']; }
    public function ovpnMgmt(array $cmds) {}
    public function ovpnClientMenu($user) {}
    protected function ovpnAdminChat() { return null; }
    public function menu($type = false, $arg = false, $return = false) {}
    public function getPacConf() { return ['ocserv_users' => ['demo' => 'fixture']]; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function protocolModuleEnabled(string $module): bool { return true; }
    public function writePrivateKey(string $path, string $data): bool { return true; }
    public function getHashSubdomain($subdomain) { return 'vpn'; }
    public function restartIpsec() { return $this->ready; }
    public function answer($id, $text = false, $alert = false) { $this->notice[] = [$text, $alert]; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->calls[] = $cmd;
        $this->sshFailed = $this->transportFailure || (!$this->ready && str_contains($cmd, 'occtl'));
        return '';
    }
}
$dir = sys_get_temp_dir() . '/vpn-gateway-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$bot = new GatewayApplyFixture($dir);
$file = $dir . '/fixture';
$extra = "ifconfig-push 10.8.0.20 255.255.255.0\n# local option\n";
try {
    $checks = [];
    file_put_contents($file, $extra);
    $bot->disableOvpnUser('fixture');
    $checks['disable preserves directives'] = $bot->isOvpnUserDisabled('fixture') && str_contains(file_get_contents($file), $extra);
    $bot->enableOvpnUser('fixture');
    $checks['enable preserves directives'] = file_exists($file) && file_get_contents($file) === $extra;
    file_put_contents($file, $extra);
    $withoutNewline = "# comment\r\nifconfig-push 10.8.0.20 255.255.255.0";
    file_put_contents($file, $withoutNewline); chmod($file, 0640);
    $bot->disableOvpnUser('fixture'); $bot->enableOvpnUser('fixture');
    clearstatcache(true, $file);
    $checks['nonterminal line and mode preserved'] = file_get_contents($file) === $withoutNewline && (fileperms($file) & 0777) === 0640;
    file_put_contents($file, $extra);
    $bot->trackOvpnTraffic();
    $checks['quota preserves directives'] = $bot->isOvpnUserDisabled('fixture') && str_contains(file_get_contents($file), $extra);
    $bot->restartIpsecMenu('ikev2');
    $success = end($bot->notice);
    $bot->ready = false;
    $bot->restartIpsecMenu('l2tp');
    $failure = end($bot->notice);
    $checks['restart result reaches UI'] = $success[0] !== $failure[0] && $failure[1];
    $bot->ready = true;
    $checks['ocserv accepts healthy restart'] = $bot->restartOcserv('auth = plain', false) === true;
    $bot->transportFailure = true;
    $checks['ocserv propagates failed restart'] = $bot->restartOcserv('auth = plain', false) === false;
    $bot->transportFailure = false; $bot->ready = false;
    $checks['ocserv verifies readiness'] = $bot->restartOcserv('auth = plain', false) === false;
    foreach ($checks as $label => $passed) echo ($passed ? 'PASS ' : 'FAIL ') . $label . "\n";
    $status = in_array(false, $checks, true) ? 1 : 0;
} finally { if (is_file($file)) unlink($file); rmdir($dir); }
exit($status);
