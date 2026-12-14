<?php
require_once __DIR__ . '/../app/bot.php';

class TunnelIsolationBot extends Bot
{
    public function __construct() { $this->ip = '192.0.2.32'; }
    public function getPacConf() {
        return ['domain' => 'Primary.example.test', 'domain_aliases' => ['alias.example.test'], 'linkdomain' => 'subscriptions.example.test'];
    }
    protected function exitIpv6Network(): array { return ['public' => '2001:db8::4']; }
}
function isolationCheck($ok, $case) {
    if (!$ok) throw new RuntimeException($case);
}

putenv('VPNBOT_HOST_ADDRS=192.0.2.50 2001:db8::4 invalid');
$b = new TunnelIsolationBot();
$c = ['inbounds' => [['tag'=>'main', 'protocol'=>'vless'], ['tag'=>'wg-in','protocol'=>'socks'],
        ['tag'=>'api','protocol'=>'dokodemo-door'], ['tag'=>'xdrive','protocol'=>'vless']],
    'outbounds' => [['protocol'=>'freedom','tag'=>'direct']],
    'routing'=>['rules'=>[['type'=>'field','network'=>'tcp,udp','outboundTag'=>'direct']]]];
$b->ensureFreedomCompat($c);
$b->ensureWgGuard($c);
$before = $c;
$b->ensureFreedomCompat($c);
$b->ensureWgGuard($c);
isolationCheck($c === $before, 'Repeated application');
$rules = array_column($c['routing']['rules'], null, 'ruleTag');
foreach (['host-ip','host-name'] as $kind) {
    $rule = $rules['vpnbot:'.$kind] ?? [];
    isolationCheck(($rule['outboundTag'] ?? '') === 'block' && $rule['inboundTag'] === ['main','wg-in','xdrive'], $kind);
}
isolationCheck($rules['vpnbot:host-ip']['ip'] === ['192.0.2.32','2001:db8::4','192.0.2.50'], 'IPv4 and IPv6');
isolationCheck($rules['vpnbot:host-name']['domain'] === ['full:primary.example.test','full:alias.example.test','full:subscriptions.example.test'], 'Domains');
isolationCheck(end($c['routing']['rules'])['outboundTag'] === 'direct', 'Placement before user routes');
$last = $c['outbounds'][0]['settings']['finalRules'][0];
isolationCheck($last['action'] === 'block' && $last['ip'] === $rules['vpnbot:host-ip']['ip'], 'Final DNS guard');
putenv('VPNBOT_HOST_ADDRS');
$b->ip = '192.0.2.34';
$b->ensureFreedomCompat($c);
$b->ensureWgGuard($c);
isolationCheck(!str_contains(json_encode($c), '192.0.2.32'), 'Retire previous address');
$legacy = "http {\n    server {\n        listen 10443 ssl;\n        ssl_certificate_key /certs/local;\n    }\n}\n";
$prepared = Bot::nginxInternalGuard($legacy);
isolationCheck(str_contains($prepared,'if ($vpnbot_internal_denied)') && Bot::nginxInternalGuard($prepared) === $prepared, 'Internal TLS access');
echo "OK\n";
