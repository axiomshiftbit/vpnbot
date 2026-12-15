<?php
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/managed_protocol_fixture.php';

class TransportStateBot extends Bot
{
    public string $plugin = '', $server = 'vpn.example.test';
    public bool $reload = true;
    public bool $tls = true;
    public string $domain = 'site.example.test';
    public function getHashBot($notset = false) { return 'fixture'; }
    public array $xr, $errors = [];
    public function __construct(string $root) {
        $this->language = 'ru'; $this->admin = true; $this->ip = '192.0.2.23';
        $this->lockDir = "$root/"; $this->xrayConf = "$root/xray.json";
        $this->protocolRoot = "$root/protocols"; $this->protocolModulesFile = "$root/modules.json";
        $this->upstreamFile = "$root/upstream.conf";
    }
    public function getPacConf() { return ['domain' => $this->domain] + self::PAC_DEFAULTS; }
    public function getXray() { return $this->xr; }
    public function getXrayStats() { return []; }
    public function protocolMenu(string $protocol, string $id = '', int $page = 0): void {}
    public function protocolError(string $message, string $back, string $retry = ''): void { $this->errors[] = $message; }
    public function getDomain($cdn = false) { return $this->server; }
    public function getSSConfig() { return ['method'=>'aes-256-gcm', 'password'=>'fixture', 'plugin'=>$this->plugin === 'v2ray']; }
    public function getStlsConfig() { return ['Enabled'=>$this->plugin === 'simple-tls']; }
    public function getCloakConfig() { return ['Enabled'=>$this->plugin === 'cloak']; }
    public function getPorts() { return ['ss'=>['port'=>8388]]; }
    public function nginxGetTypeCert() { return $this->tls ? 'letsencrypt' : false; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        if (str_contains($cmd, 'VPNBOT_STAGED')) return 'VPNBOT_STAGED';
        if (str_contains($cmd, 'VPNBOT_VALID')) return 'VPNBOT_VALID';
        return $this->reload ? 'VPNBOT_APPLIED' : '';
    }
}

$root = sys_get_temp_dir() . '/vpnbot-transport-state-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$failures = []; $checks = 0;
$test = static function (string $name, callable $fn) use (&$failures, &$checks) {
    $checks++;
    try { if ($fn()) return; } catch (Throwable $error) { /* Never print credentials from a profile. */ }
    $failures[] = $name;
};
try {
    $bot = new TransportStateBot($root);
    $client = ['id'=>Bot::xrayUuid(), 'email'=>'fixture', 'subtoken'=>bin2hex(random_bytes(16))];
    $source = ManagedProtocol::xraySource($client);
    $bot->xr = ['inbounds'=>[['settings'=>['clients'=>[$client]]]]];
    $modules = new ProtocolModules($bot->protocolModulesFile);
    $tuic = $bot->protocolStore('tuic');
    $tuic->configure(['host'=>'vpn.example.test', 'sni'=>'vpn.example.test'], true);
    $legacy = managedProtocolFixtureUser($tuic, 'Legacy user');
    $modules->set('tuic', true);
    $mieru = $bot->protocolStore('mieru');
    $mieru->configure(['host'=>'vpn.example.test'], true);
    $bot->syncXrayProtocolUsers();
    ManagedProtocol::writeJson("$root/protocol-services.status.json", ['bindings'=>[
        'tuic'=>$tuic->read()['settings']['port'], 'mieru'=>$mieru->read()['settings']['port']]]);

    foreach ([['h3'], ['h2'], ['h2', 'h3']] as $alpn) {
        if ($alpn !== ['h3']) $tuic->configureOption('server.tls.alpn', $alpn);
        $test('TUIC-1 ' . implode('/', $alpn), static function () use ($tuic, $legacy, $alpn) {
            parse_str(parse_url($tuic->connectionUri($legacy), PHP_URL_QUERY), $query);
            return $tuic->read()['config']['inbounds'][0]['tls']['alpn'] === $alpn
                && $tuic->profile($legacy, 'singbox')['outbounds'][0]['tls']['alpn'] === $alpn
                && $tuic->profile($legacy, 'mihomo')['proxies'][0]['alpn'] === $alpn && explode(',', $query['alpn']) === $alpn;
        });
    }
    $tuic->configureOption('client.alpn', ['h3']);
    $tuic->configureOption('singbox.tls.alpn', ['h2']);
    $test('TUIC-1 explicit overrides', fn() => $tuic->profile($legacy, 'singbox')['outbounds'][0]['tls']['alpn'] === ['h2']
        && $tuic->profile($legacy, 'mihomo')['proxies'][0]['alpn'] === ['h3']);
    $test('TUIC-1 reject disjoint lists before write', static function () use ($tuic) {
        $revision = $tuic->read()['revision'];
        try { $tuic->configureOption('server.tls.alpn', ['h3']); } catch (InvalidArgumentException $e) { return $tuic->read()['revision'] === $revision; }
        return false;
    });

    $status = ['time'=>time(), 'running'=>true, 'phase'=>'running', 'revision'=>$tuic->read()['revision']];
    foreach (['applied'=>[], 'rejected'=>['running'=>false, 'phase'=>'error', 'revision'=>0], 'stale'=>['time'=>time()-3600],
        'old-revision'=>['revision'=>0], 'stopped'=>['running'=>false]] as $label=>$changes) {
        ManagedProtocol::writeJson($tuic->directory() . '/runtime/status.json', $changes + $status);
        $ready = $label === 'applied';
        $test("SUB-1 selector $label", static function () use ($bot, $client, $ready, $label) {
            $base = ['outbounds'=>[['type'=>'vless', 'tag'=>'VPN']]]; $profile = $base;
            $selected = $bot->appendXrayProtocols($profile, $client, 'si', 0, null, false, $unavailable);
            return $selected === $ready && ($ready
                ? $profile['outbounds'][0]['default'] === 'TUIC v5' && $unavailable === null
                : $profile === $base && str_contains((string) $unavailable, $label === 'rejected' ? 'не применила' : 'не подтвердила'));
        });
        $test("SUB-1 single export $label", static function () use ($bot, $source, $ready) {
            try { return isset($bot->connectionExport($source, 'tuic', 'si')['outbounds']) && $ready; }
            catch (RuntimeException $e) { return !$ready; }
        });
    }
    $modules->set('mieru', true);
    $mieru->configureOption('native.socks5Port', 15673);
    $bot->syncXrayProtocolUsers();
    ManagedProtocol::writeJson($mieru->directory() . '/runtime/status.json', ['revision'=>$mieru->read()['revision']] + $status);
    $linkedId = array_key_first($mieru->read()['users']);
    foreach (['native', 'native-uri'] as $format) $test("MIERU-1 $format", fn() => isset($bot->connectionFormats('mieru')[$format])
        && $bot->connectionExport($source, 'mieru', $format) === $mieru->profile($linkedId, $format)
        && $mieru->profile($linkedId, 'native')['socks5Port'] === 15673);
    $test('MIERU-1 lossy short URI omitted', fn() => !isset($bot->connectionFormats('mieru')['uri']));

    $any = $bot->protocolStore('anytls');
    $any->configure(['host'=>'old.example.test', 'sni'=>'old.example.test'], true);
    $modules->set('anytls', true);
    $original = "other.example.test reality;\n#anytls\nold.example.test anytls_bridge;\n#anytls\n";
    file_put_contents($bot->upstreamFile, $original);
    foreach (['site.example.test', 'OTHER.example.test', 'reload-failure.example.test'] as $sni) {
        $before = $any->read(); $bot->errors = []; $bot->reload = $sni !== 'reload-failure.example.test';
        $bot->protocolReply("vpn.example.test $sni 443", 'anytls', 'settings');
        $test("ANYTLS-1 atomic edit $sni", fn() => (bool) $bot->errors && $any->read() === $before
            && $modules->enabled('anytls') && file_get_contents($bot->upstreamFile) === $original);
    }
    $bot->reload = true;
    $any->configure(['sni'=>'site.example.test'], false); $modules->set('anytls', false);
    $disabled = "#anytls\n# disabled\n#anytls\n"; file_put_contents($bot->upstreamFile, $disabled);
    $before = $any->read(); $bot->errors = []; $bot->protocolCommand('anytls', 'toggle');
    $test('ANYTLS-1 atomic enable', fn() => (bool) $bot->errors && $any->read() === $before
        && !$modules->enabled('anytls') && file_get_contents($bot->upstreamFile) === $disabled);
    $bot->errors = []; $bot->protocolReply('vpn.example.test usable.example.test 443', 'anytls', 'settings');
    $bot->protocolCommand('anytls', 'toggle');
    $test('ANYTLS-1 enable after correction', fn() => !$bot->errors && $any->read()['enabled'] && $modules->enabled('anytls')
        && str_contains(file_get_contents($bot->upstreamFile), 'usable.example.test anytls_bridge;'));

    foreach (['192.0.2.7', 'vpn.example.test', '2001:db8::7'] as $server) foreach (['plain', 'v2ray', 'cloak', 'simple-tls'] as $plugin) {
        $bot->server = $server; $bot->plugin = $plugin;
        $test("SS-1 $server $plugin", static function () use ($bot, $server, $plugin) {
            $uri = parse_url($bot->buildSSLink());
            $port = match ($plugin) { 'plain'=>8388, 'v2ray'=>443, 'cloak'=>(int)(getenv('CKPORT') ?: 7443), default=>(int)(getenv('STLSPORT') ?: 3443) };
            return ($uri['host'] ?? '') === (str_contains($server, ':') ? "[$server]" : $server) && $uri['port'] === $port;
        });
    }
    $bot->plugin = 'v2ray';
    $bot->server = 'vpn.example.test';
    foreach ([[true,''], [false,'vpn.example.test'], [true,'vpn.example.test']] as [$bot->tls,$bot->domain]) {
        $valid = $bot->tls && $bot->domain !== '';
        $menu = $bot->menuSS();
        $test('SS-2 TLS prerequisites', fn() => ($bot->buildSSLink() !== '') === $valid
            && str_contains($menu['text'],'server: <code>') === $valid
            && str_contains($menu['text'],'options: <code>') === $valid
            && str_contains(json_encode($menu['data']), 'qrSS') === $valid);
    }
} finally {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($root);
}
foreach ($failures as $name) echo "FAIL $name\n";
echo 'transport_state_regressions_test: ' . ($checks - count($failures)) . "/$checks\n";
exit($failures ? 1 : 0);
