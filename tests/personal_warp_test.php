<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';

class PersonalWarpFixture extends Bot
{
    public array $xr, $buttons = [];
    public int $calls = 0;
    public string $fail = '', $notice = '';
    public bool $ordinary = false;
    public function __construct(string $root, array $strings) {
        $this->adminRole = 'owner'; $this->admin = true;
        $this->lockDir = "$root/"; $this->backupWarpRoot = $root; $this->language = 'ru'; $this->i18n = $strings;
        $this->ip = '192.0.2.1'; $this->protocolRoot = "$root/protocols"; $this->protocolModulesFile = "$root/modules.json";
        $this->input_raw = ['callback_query'=>['message'=>['chat'=>['type'=>'private']]]];
        $this->input = ['from'=>1, 'chat'=>1, 'message_id'=>2, 'message'=>'', 'callback_id'=>'test'];
        $this->xr = ['inbounds'=>[['settings'=>['clients'=>[
            ['id'=>self::xrayUuid(), 'subtoken'=>bin2hex(random_bytes(16)), 'email'=>'first'],
        ]], 'streamSettings'=>['realitySettings'=>['serverNames'=>['example.com'], 'shortIds'=>['abcd']]]]]];
    }
    protected function administrativeConfig(): array { return ['admin'=>[1,2]]; }
    public function getXray() { return $this->xr; }
    public function restartXray($c, $norestart = false) { if ($this->fail === 'apply') return false; $this->xr = $c; return true; }
    public function saveXray(array $c): void { if (!$this->restartXray($c)) throw new RuntimeException('storage'); }
    public function getXrayStats() { return []; }
    public function getPacConf() { return ['transport'=>'Reality', 'domain'=>'vpn.example.test', 'outbound'=>'proxy',
        'xray'=>rtrim(strtr(base64_encode(str_repeat('p',32)), '+/', '-_'), '=')] + self::PAC_DEFAULTS; }
    public function getHashBot($notset = false) { return 'test'; }
    public function subDomain(array $pac): string { return 'vpn.example.test'; }
    public function nginxGetTypeCert() { return false; }
    public function flagName(string $name, string|array $hosts, bool $cacheOnly = true): string { return $name; }
    public function subscriptionCompatibilityError(array $xr, array $pac, string $type): string { return ''; }
    public function smuxActive(?array $p = null): bool { return false; }
    public function subTemplate(string $template, string $type, array $pac) {
        $tpl = json_decode(file_get_contents(__DIR__ . '/../templates/mihomo-warp.json'), true);
        return $this->ordinary ? ['proxies'=>[$tpl['proxies'][0]]] : $tpl;
    }
    public function adguardXrayClients() {}
    protected function userXrLocked($i) {}
    public function xray($page = 0) { $this->notice = 'stale'; }
    public function answer($callback_id, $textNotify = false, $notify = false) {}
    protected function sessionApply(callable $fn) { return $fn(); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') {
        $this->notice = $text;
        $this->buttons = array_column(array_merge(...$this->xrayIdentityKeyboard($button)), 'callback_data');
        foreach ($this->buttons as $button) if (strlen($button) > 64) throw new RuntimeException('callback length');
    }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->calls++; $this->sshFailed = $this->fail === 'ssh';
        if ($this->sshFailed || $service !== 'wp' || !preg_match("~mkdir -p '([^']+)'~", $cmd, $m)) return '';
        if ($this->fail === 'key') return 'VPNBOT_WARP_KEY';
        $d = $m[1];
        if (!str_starts_with($d, "$this->backupWarpRoot/clients/")) throw new RuntimeException('unexpected destination');
        @mkdir($d,0700,true);
        file_put_contents("$d/wgcf-account.toml", 'synthetic');
        $key = $this->fail === 'invalid' ? 'invalid' : base64_encode(random_bytes(32));
        file_put_contents("$d/wgcf-profile.conf", "[Interface]\nPrivateKey = $key\nAddress = 172.16.0.5/32\n[Peer]\nPublicKey = "
            . base64_encode(random_bytes(32)) . "\nEndpoint = example.test:2408\n");
        return '';
    }
    public function press(string $command): void {
        $this->input['callback'] = $command;
        $this->notice = ''; $this->buttons = [];
        $this->action();
    }
    public function profile(): array {
        $_GET = ['s'=>$this->xr['inbounds'][0]['settings']['clients'][0]['subtoken'], 't'=>'clj'];
        return json_decode($this->subscription(true), true) ?: [];
    }
}
$root = sys_get_temp_dir() . '/personal-warp-' . bin2hex(random_bytes(8));
mkdir($root,0700);
$checks = 0;
$check = static function ($ok, string $what) use (&$checks) {
    if (!$ok) throw new RuntimeException($what);
    $checks++;
};
try {
    $bot = new PersonalWarpFixture($root, $i);
    $first = $bot->xr['inbounds'][0]['settings']['clients'][0]; $source = ManagedProtocol::xraySource($first);
    $dir = $bot->warpClientDir($source);
    $legacy = "$root/clients/first-" . substr(sha1('first'), 0, 8);
    mkdir($legacy, 0700, true);
    file_put_contents("$legacy/wgcf-account.toml", 'isolated');
    $bot->ordinary = true;
    $check(!empty($bot->profile()['proxies']) && !$bot->calls, 'ordinary');
    $bot->ordinary = false;
    $p = $bot->profile();
    $check(is_file("$dir/wgcf-profile.conf") && file_get_contents("$legacy/wgcf-account.toml") === 'isolated', 'identity');
    $key = $p['proxies'][1]['private-key'];
    $check($p['proxies'][0]['type'] === 'vless' && $p['proxies'][1]['dialer-proxy'] === $p['proxies'][0]['name'], 'primary');
    $bot->renXrUs('second',0);
    $check($bot->profile()['proxies'][1]['private-key'] === $key && $bot->calls === 1, 'rename');
    $bot->rotateSubToken(0);
    $check(!$bot->warpClientProfile($first), 'stale subscription');
    $bot->xr['inbounds'][0]['settings']['clients'][0]['id'] = Bot::xrayUuid();
    $check($bot->profile()['proxies'][1]['private-key'] === $key && $bot->calls === 1, 'rotation');
    $button = $bot->xrayIdentityButtons([[['callback_data'=>'/warpXr 0']]], $bot->xr)[0][0]['callback_data'];
    $bot->input['from'] = $bot->input['chat'] = 2;
    $bot->press($button);
    $check(!$bot->buttons && $bot->calls===1, 'owner rechecked');
    $bot->input['from'] = $bot->input['chat'] = 1;
    $bot->press($button);
    $check(count($bot->buttons) >= 3 && !str_contains($bot->notice,$key) && $bot->calls === 1, 'status');
    $rotate = $bot->buttons[0]; $delete = $bot->buttons[1];
    $help = $bot->buttons[2];
    $bot->press($help);
    $check(str_contains($bot->notice, 'mihomo-warp.json') && str_contains($bot->notice, 'mihomo_cust_warp')
        && !str_contains($bot->notice, $key) && $bot->calls === 1 && count($bot->buttons) === 1, 'read-only help');
    $bot->press($bot->buttons[0]);
    $check($bot->buttons[0] === $rotate && $bot->calls === 1, 'help returns to the same client');
    $bot->press($rotate); $confirm = $bot->buttons[0];
    $check($bot->calls === 1 && $rotate !== $confirm, 'confirm');
    $bot->xr['inbounds'][0]['settings']['clients'][0] = ['id'=>Bot::xrayUuid(), 'subtoken'=>bin2hex(random_bytes(16)), 'email'=>'first'];
    $bot->press($confirm);
    $check($bot->notice === 'stale' && $bot->calls === 1, 'stale client');
    $check($bot->profile()['proxies'][1]['private-key'] !== $key && $bot->calls === 2, 'reuse');
    $bot->xr['inbounds'][0]['settings']['clients'][0] = $first;
    $bot->press($rotate); $bot->fail = 'invalid'; $bot->press($bot->buttons[0]); $bot->fail = '';
    $check($bot->profile()['proxies'][1]['private-key'] === $key, 'rollback');
    @unlink("$dir.new.retry");
    $bot->press($rotate); $bot->press($bot->buttons[0]);
    $new = $bot->profile()['proxies'][1]['private-key'];
    $check($new !== $key && strlen($new) === 44, 'replace');
    $bot->press($delete); $confirm = $bot->buttons[0]; $bot->admin = false; $bot->adminRole = 'none'; $bot->press($confirm);
    $check(is_file("$dir/wgcf-profile.conf"), 'denied');
    $bot->admin = true; $bot->adminRole = 'owner';
    $bot->fail = 'apply'; $bot->press($confirm); $bot->fail = '';
    $check(is_dir($dir) && $bot->profile()['proxies'][1]['private-key']===$new, 'persist refusal');
    $bot->press($delete); $confirm=$bot->buttons[0];
    $bot->press($confirm); $n = $bot->calls;
    $check(!is_dir($dir) && $bot->profile()['proxies'][0]['type'] === 'vless' && $bot->calls === $n, 'disabled');
    $bot->press($button); $bot->press($bot->buttons[0]);
    $check(!empty($bot->profile()['proxies'][1]['private-key']) && $bot->calls === $n+1, 'create');
    $bot->press($confirm);
    $check(is_dir($dir), 'replay');
    // WARP+ key refused by Cloudflare: the screen names the reason, not the storage.
    $bot->press($button); $bot->press($bot->buttons[1]); $bot->press($bot->buttons[0]);
    $bot->press($button); $bot->fail = 'key'; $bot->press($bot->buttons[0]); $bot->fail = '';
    $check(str_contains($bot->notice, 'не принял ключ WARP+') && !str_contains($bot->notice, 'хранилище'), 'key refusal reason');
    $bot->press($button); $bot->press($bot->buttons[0]);
    $check(is_file("$dir/wgcf-profile.conf") && !str_contains($bot->notice, 'WARP+'), 'recovers after the key is replaced');
    $bot->press('/warpOld');
    $check(!str_contains(json_encode($bot->buttons),'first') && !str_contains($bot->notice, 'first'), 'opaque');
    $bot->press($bot->buttons[0]); $old = $bot->buttons[0];
    $check(is_dir($legacy), 'isolated');
    $bot->admin = false; $bot->adminRole = 'none'; $bot->press($old);
    $check(is_dir($legacy), 'legacy denied');
    $bot->admin = true; $bot->adminRole = 'owner'; $bot->press($old);
    $check(!is_dir($legacy) && is_dir($dir), 'legacy confirmed');
    $recovered = $bot->profile()['proxies'][1]['private-key'];
    rename($dir,"$dir.old");
    $check($bot->profile()['proxies'][1]['private-key']===$recovered && !is_dir("$dir.old"), 'interrupted replacement');
    $bot->xr['inbounds'][0]['settings']['clients'][] = $bot->xr['inbounds'][0]['settings']['clients'][0];
    $check(!$bot->warpClientProfile($bot->xr['inbounds'][0]['settings']['clients'][0]), 'duplicate source');
    array_pop($bot->xr['inbounds'][0]['settings']['clients']);
    file_put_contents("$dir/foreign", 'retain');
    $check($bot->deleteWarpClient($source) === false && is_file("$dir/foreign"), 'cleanup failure');
    unlink("$dir/foreign");
    $bot->retryWarpCleanup();
    $check(!is_dir($dir), 'retry');
    symlink($root, $dir);
    $check($bot->warpClientProfile($source) === false && $bot->deleteWarpClient($source) === false, 'symlink');
    echo "personal_warp: $checks\n";
} finally {
    $remove = static function ($p) use (&$remove) {
        if (is_link($p) || !is_dir($p)) { unlink($p); return; }
        foreach (array_diff(scandir($p), ['.','..']) as $item) $remove("$p/$item");
        rmdir($p);
    };
    $remove($root);
}
