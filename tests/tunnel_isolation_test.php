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
// Домен ссылок — обычно CDN, его адреса не наши: он больше не блокируется по имени.
isolationCheck($rules['vpnbot:host-name']['domain'] === ['full:primary.example.test','full:alias.example.test'], 'Domains');
// HTTPS своего сервера: только TCP 443, только в nginx без PROXY, до запретов.
$tags = array_column($c['routing']['rules'], 'ruleTag');
foreach (['name' => ['domain', $rules['vpnbot:host-name']['domain']], 'ip' => ['ip', $rules['vpnbot:host-ip']['ip']]] as $kind => [$field, $value]) {
    $web = $rules['vpnbot:host-web:'.$kind] ?? [];
    isolationCheck(($web['outboundTag'] ?? '') === Bot::HOST_WEB_TAG && $web['network'] === 'tcp' && $web['port'] === '443'
        && $web['inboundTag'] === ['main','wg-in','xdrive'] && $web[$field] === $value, 'Host web '.$kind);
    isolationCheck(array_search('vpnbot:host-web:'.$kind, $tags, true) < array_search('vpnbot:host-ip', $tags, true), 'Host web before blocks: '.$kind);
}
$web = array_values(array_filter($c['outbounds'], static fn($o) => ($o['tag'] ?? '') === Bot::HOST_WEB_TAG));
isolationCheck(count($web) === 1 && $web[0]['protocol'] === 'freedom' && $web[0]['settings']['redirect'] === '10.10.1.2:443'
    && $web[0]['settings']['finalRules'] === [['action'=>'allow','network'=>'tcp','port'=>'443','ip'=>['10.10.1.2/32']], ['action'=>'block','ip'=>['0.0.0.0/0','::/0']]],
    'Host web outbound reaches only nginx 443');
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
$oldMap = <<<'NGINX'
        ~^10443\|[^|]+\|/dns-query[0-9a-zA-Z]*(/|$) 0;
        ~^10443\|[^|]+\|/$ 0;
NGINX;
$strictMap = <<<'NGINX'
        ~^10443\|10\.10\.0\.9\|/dns-query[0-9a-zA-Z]*(/|$) 0;
        ~^10443\|10\.10\.0\.(17|22|25)\|/(override/.*)?$ 0;
        ~^10443\|10\.10\.0\.(17|22|25)\| 2;
NGINX;
isolationCheck(str_contains($prepared, $strictMap), 'Only DNS from Xray, cover page from AnyTLS, ShadowTLS and Hysteria');
$previous = str_replace($strictMap, $oldMap, $prepared);
isolationCheck($previous !== $prepared && Bot::nginxInternalGuard($previous) === $prepared, 'Upgrade the previous internal map');
$cover = '        if ($vpnbot_internal_denied = 2) { rewrite ^ /decoy$uri last; }'."\n";
$closed = '        if ($vpnbot_internal_denied) { return 403; }'."\n";
isolationCheck(str_contains($prepared, $cover.$closed), 'A cover-site visitor is answered as on the public entry, then everything else is closed');
foreach (['(22|25)', '(17|22|25)'] as $sources) {
    $previous = str_replace([$strictMap, $cover], [str_replace("/(override/.*)?$ 0;\n        ~^10443\|10\.10\.0\.(17|22|25)\| 2;", '/$ 0;', $strictMap), ''], $prepared);
    $previous = str_replace('(17|22|25)', $sources, $previous);
    isolationCheck(!str_contains($previous, 'override') && !str_contains($previous, 'decoy') && Bot::nginxInternalGuard($previous) === $prepared, 'Upgrade the map for '.$sources);
}
$custom = str_replace($closed, '', str_replace($cover, "        # own note\n", $prepared));
isolationCheck(!str_contains($custom, 'return 403') && str_contains(Bot::nginxInternalGuard($custom), $cover.$closed), 'A comment after the key does not skip the guard');
foreach (['nginx.conf', 'nginx_default.conf'] as $file) {
    $text = file_get_contents(__DIR__.'/../config/'.$file);
    isolationCheck(str_contains($text, $strictMap), $file.' internal sources');
    $deny = 'if ($server_port = 10443) { return 403; }';
    foreach ([$text, preg_replace('/^    # ?/m', '', $text)] as $variant) {
        $old = preg_replace('/^[ \t#]*'.preg_quote($deny, '/').'\R/m', '', $variant);
        isolationCheck($old !== $variant && Bot::nginxInternalGuard($old) === $variant, $file.' TeleMT internal guard');
    }
}
echo "OK\n";
