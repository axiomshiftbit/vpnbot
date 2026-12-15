<?php
// Full-profile DNS route: auto/tunnel/direct/off on clients and the controller-side DoH rule.
require_once __DIR__ . '/../app/bot.php';
final class FullDnsRouteBot extends Bot
{
    public array $pacState = ['domain' => 'controller.example', 'domain_aliases' => ['alias.example', 'cdn.example'], 'linkdomain' => 'cdn.example'];
    public array $xrayState = [];
    public bool $nginxReady = true;
    public int $restarts = 0;
    public string $notice = '';
    public function __construct() { $this->key = 'dns-route-fixture'; $this->ip = '192.0.2.1'; $this->language = 'en'; }
    public function getPacConf() { return $this->pacState; }
    public function setPacConf(array $conf) { $this->pacState = $conf; return true; }
    public function pacConfUpdate(callable $fn) { return $fn($this->pacState); }
    public function getXray() { return $this->xrayState; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function restartXray($c, $norestart = false) { $this->restarts++; $this->ensureWgGuard($c); $this->xrayState = $c; return true; }
    public function ensureNginxPhpMultipartGuard(): bool { return $this->nginxReady; }
    public function warpSocksIp(): string { return '10.10.0.13'; }
    public function exitDnsRouteMenu(string $notice = ''): void { $this->notice = $notice; }
}
$checks = 0;
function frCheck(bool $ok, string $label): void { global $checks; if (!$ok) throw new RuntimeException($label); $checks++; }

$b = new FullDnsRouteBot();
$build = new ReflectionMethod(Bot::class, 'applyFullDns');

// Route selection.
frCheck(Bot::fullDnsRoute([]) === 'auto' && Bot::fullDnsRoute(['full_dns_route' => 'bogus']) === 'auto', 'Unknown route means auto');
frCheck(Bot::fullDnsTunnel([], true) && !Bot::fullDnsTunnel([], false), 'Auto tunnels relay profiles only');
frCheck(Bot::fullDnsTunnel(['full_dns_route' => 'tunnel'], false) && !Bot::fullDnsTunnel(['full_dns_route' => 'direct'], true)
    && !Bot::fullDnsTunnel(['full_dns_route' => 'off'], true), 'Explicit routes');

// Xray JSON: the DoH request rides the carrier, keeps the verified name and the client ID.
$v2 = ['outbounds' => [['tag' => '🇫🇷 proxy', 'protocol' => 'vless']], 'routing' => ['rules' => [['type' => 'field', 'outboundTag' => '🇫🇷 proxy']]]];
$tunnel = $v2;
frCheck($build->invokeArgs($b, [&$tunnel, 'v2ray', $b->pacState, 'uid', 'test', 0, true]), 'Build Xray tunnel profile');
$tags = array_column($tunnel['outbounds'], 'tag');
frCheck(!in_array('vpnbot-full-doh-transport', $tags, true), 'Tunnel profile has no direct DoH transport');
frCheck($tunnel['routing']['rules'][0] === ['type' => 'field', 'inboundTag' => ['vpnbot-full-doh'], 'outboundTag' => '🇫🇷 proxy'], 'DoH is routed to the carrier');
frCheck(str_starts_with($tunnel['dns']['servers'][0], 'https://controller.example:10443/dns-querytest/doh-') && $tunnel['dns']['disableFallback'] === true, 'Strict DoH URL with client ID on the dedicated tunnel port');
frCheck(end($tunnel['outbounds'])['streamSettings']['sockopt']['dialerProxy'] === '🇫🇷 proxy', 'Wire DNS stays inside the VPN');
$again = $tunnel;
frCheck($build->invokeArgs($b, [&$again, 'v2ray', $b->pacState, 'uid', 'test', 0, true]) && $again === $tunnel, 'Tunnel profile is reusable');
frCheck($build->invokeArgs($b, [&$again, 'v2ray', $b->pacState, 'uid', 'test', 0, false])
    && in_array('vpnbot-full-doh-transport', array_column($again['outbounds'], 'tag'), true)
    && $again['routing']['rules'][0]['outboundTag'] === 'vpnbot-full-doh-transport'
    && count(array_filter($again['routing']['rules'], static fn($r) => ($r['inboundTag'] ?? null) === ['vpnbot-full-doh'])) === 1, 'Tunnel profile converts back to direct');

// Mihomo: application lookups use the carrier, bootstrap stays outside the tunnel.
$cl = ['proxies' => [['name' => '🇫🇷🇩🇪 proxy', 'type' => 'vless', 'server' => 'relay.example', 'port' => 443]]];
$clTunnel = $cl;
frCheck($build->invokeArgs($b, [&$clTunnel, 'clash', $b->pacState, 'uid', 'test', 0, true]), 'Build Mihomo tunnel profile');
$suffix = '#' . rawurlencode('🇫🇷🇩🇪 proxy');
frCheck(str_ends_with($clTunnel['dns']['nameserver'][0], $suffix) && str_starts_with($clTunnel['dns']['nameserver'][0], 'https://controller.example:10443/')
    && $clTunnel['dns']['direct-nameserver'] === $clTunnel['dns']['nameserver'], 'Mihomo DoH uses the carrier and the tunnel port');
frCheck(str_ends_with($clTunnel['dns']['proxy-server-nameserver'][0], '#DIRECT') && str_ends_with($clTunnel['dns']['default-nameserver'][0], '#DIRECT'), 'Mihomo bootstrap stays direct');
frCheck(rawurldecode(parse_url($clTunnel['dns']['nameserver'][0], PHP_URL_FRAGMENT)) === '🇫🇷🇩🇪 proxy', 'Mihomo decodes the proxy name');
$amp = ['proxies' => [['name' => 'a&b', 'type' => 'vless', 'server' => 'relay.example']]];
frCheck($build->invokeArgs($b, [&$amp, 'clash', $b->pacState, 'uid', 'test', 0, true]) && str_ends_with($amp['dns']['nameserver'][0], '#DIRECT'), 'An unusable proxy name keeps the strict direct route');

$mixed = ['outbounds' => [
    ['type'=>'selector', 'tag'=>'proxy', 'default'=>'carrier', 'outbounds'=>['carrier','tuic']],
    ['type'=>'tuic','tag'=>'tuic','server'=>'relay.example'],
    ['type'=>'vless','tag'=>'carrier','server'=>'controller.example'],
]];
frCheck($build->invokeArgs($b, [&$mixed, 'sing', $b->pacState, 'uid', 'test', 0, true])
    && (array_column($mixed['dns']['servers'], null, 'tag')['vpnbot-full-dns']['detour'] ?? '') === 'carrier',
    'mixed sing-box profile retains the tunnel via its original VPN outbound');
// sing-box: every strict server detours through the carrier; endpoints never resolve through themselves.
$pac = $b->pacState + ['relays' => ['spb' => ['address' => '198.51.100.7']]];
$sing = ['outbounds' => [['type' => 'vless', 'tag' => 'proxy', 'server' => '198.51.100.7'], ['type' => 'vless', 'tag' => 'main', 'server' => 'controller.example'], ['type' => 'vless', 'tag' => 'cdn', 'server' => 'cdn.example', 'domain_resolver' => 'template'],
    ['type' => 'direct', 'tag' => 'direct']], 'dns' => ['servers' => [['type' => 'local', 'tag' => 'template']]]];
$singTunnel = $sing;
frCheck($build->invokeArgs($b, [&$singTunnel, 'sing', $pac, 'uid', 'test', 0, true]), 'Build sing-box tunnel profile');
$servers = array_column($singTunnel['dns']['servers'], null, 'tag');
frCheck(($servers['vpnbot-full-dns']['detour'] ?? '') === 'proxy' && ($servers['template']['detour'] ?? '') === 'proxy'
    && $servers['vpnbot-full-dns']['server_port'] === 10443 && !isset($servers['vpnbot-full-dns-bootstrap']['server_port']), 'Strict servers use the carrier and the tunnel port');
frCheck(!isset($singTunnel['outbounds'][0]['domain_resolver']) && $singTunnel['outbounds'][1]['domain_resolver'] === 'vpnbot-full-dns-hosts', 'Literal and known endpoints never use the tunnel resolver');
frCheck($singTunnel['outbounds'][2]['domain_resolver'] === 'vpnbot-full-dns-bootstrap' && !isset($servers['vpnbot-full-dns-bootstrap']['detour'])
    && $servers['vpnbot-full-dns-bootstrap']['server'] === 'controller.example', 'An unknown endpoint bootstraps directly');
$singAgain = $singTunnel;
frCheck($build->invokeArgs($b, [&$singAgain, 'sing', $pac, 'uid', 'test', 0, true]) && $singAgain === $singTunnel, 'sing-box tunnel profile is reusable');
$singDirect = $sing;
frCheck($build->invokeArgs($b, [&$singDirect, 'sing', $pac, 'uid', 'test', 0, false])
    && !str_contains(json_encode($singDirect['dns']), '"detour"') && !str_contains(json_encode($singDirect), 'bootstrap'), 'Direct sing-box profile is unchanged by the tunnel option');
$noCarrier = ['outbounds' => [['type' => 'selector', 'tag' => 'select']]];
frCheck($build->invokeArgs($b, [&$noCarrier, 'sing', $pac, 'uid', 'test', 0, true]) && !str_contains(json_encode($noCarrier['dns']), '"detour"'), 'Without a carrier the strict direct route remains');

// Controller side.
$nginx = tempnam(sys_get_temp_dir(), 'nginx-route-');
$text = "server {\n    listen 10.10.0.2:443 ssl proxy_protocol default_server;\n    listen 10.10.1.2:443 ssl default_server;\n}\n#     listen 10.10.0.2:443 ssl proxy_protocol;\n";
// DoH through nginx: AdGuard must never see an internal peer, which it would admit without a ClientID.
foreach (['nginx.conf', 'nginx_default.conf'] as $file) {
    $conf = file_get_contents(__DIR__ . '/../config/' . $file);
    preg_match_all('~location /dns-query[0-9a-zA-Z]* \{.*?\n[ \t]*(?:\#[ \t]*)?\}~s', $conf, $blocks);
    $doh = implode("\n", $blocks[0]);
    frCheck(count($blocks[0]) >= 2 && !preg_match('~X-(?:Real-IP|Forwarded-For|Forwarded-Host)[ \t]+\$remote_addr~', $doh)
        && substr_count($doh, 'X-Real-IP $vpnbot_doh_peer;') === count($blocks[0]), "$file: DoH passes the guarded peer");
    // dnsproxy prefers CF-Connecting-IP and True-Client-IP to X-Real-IP; a client must not supply them.
    frCheck(substr_count($doh, 'CF-Connecting-IP $vpnbot_doh_peer;') === count($blocks[0]) && substr_count($doh, 'True-Client-IP $vpnbot_doh_peer;') === count($blocks[0])
        && substr_count($doh, 'Forwarded "";') === count($blocks[0]), "$file: DoH overrides every address header AdGuard reads");
    frCheck(str_contains($conf, 'geo $vpnbot_doh_internal_peer {') && str_contains($conf, '10.0.0.0/8 1;') && str_contains($conf, '1 100::1;')
        && Bot::nginxDohPeer($conf) === $conf, "$file: shipped template is already guarded");
}
$legacy = "http {\n    server {\n        location /dns-querytest {\n            proxy_set_header X-Real-IP \$remote_addr;\n            proxy_set_header X-Forwarded-For \$remote_addr;\n        }\n        location /pac {\n            proxy_set_header X-Real-IP \$remote_addr;\n        }\n    }\n}\n";
$fixed = Bot::nginxDohPeer($legacy);
frCheck(str_contains($fixed, "location /dns-querytest {\n            proxy_set_header X-Real-IP \$vpnbot_doh_peer;\n")
    && str_contains($fixed, "proxy_set_header Forwarded \"\";\n            proxy_set_header X-Forwarded-For \$vpnbot_doh_peer;\n        }")
    && str_contains($fixed, "location /pac {\n            proxy_set_header X-Real-IP \$remote_addr;") && substr_count($fixed, 'geo $vpnbot_doh_internal_peer') === 1
    && Bot::nginxDohPeer($fixed) === $fixed, 'Existing installations are upgraded once; other locations keep the client address');
frCheck(str_contains($fixed, "X-Real-IP \$vpnbot_doh_peer;\n            proxy_set_header CF-Connecting-IP \$vpnbot_doh_peer;\n            proxy_set_header True-Client-IP \$vpnbot_doh_peer;\n            proxy_set_header Forwarded \"\";")
    && substr_count($fixed, 'CF-Connecting-IP') === 1, 'Upgraded DoH location sets CF-Connecting-IP and True-Client-IP itself');
// The previous release already passes $vpnbot_doh_peer in X-Real-IP but not the headers dnsproxy reads first.
$previous = preg_replace('~^[ \t]*proxy_set_header (?:CF-Connecting-IP|True-Client-IP|Forwarded) [^\n]*\n~m', '', $fixed);
$upgraded = Bot::nginxDohPeer($previous);
frCheck(!str_contains($previous, 'CF-Connecting-IP') && $upgraded === $fixed && Bot::nginxDohPeer($upgraded) === $upgraded,
    'Installations of the previous release get the header override once');
$commented = "http {\n#     location /dns-queryx {\n#         proxy_set_header X-Real-IP \$remote_addr;\n#     }\n}\n";
frCheck(str_contains(Bot::nginxDohPeer($commented), "#         proxy_set_header CF-Connecting-IP \$vpnbot_doh_peer;\n"), 'Commented DoH templates keep their comment prefix');
$prepared = Bot::nginxInternalTls($text);
frCheck(str_contains($prepared, "proxy_protocol default_server;\n    listen 10.10.0.2:10443 ssl default_server;\n") && Bot::nginxInternalTls($prepared) === $prepared
    && substr_count($prepared, '10443') === 1, 'nginx internal TLS listener is added once, comments untouched');
file_put_contents($nginx, $text);
$b->protocolNginxFile = $nginx;
frCheck($b->fullDnsServerRules(['alice']) === [], 'No controller rule before nginx has the internal listener');
file_put_contents($nginx, $prepared);
$rules = $b->fullDnsServerRules(['alice']);
frCheck(count($rules) === 2 && $rules[0]['domain'] === ['full:controller.example', 'full:alias.example'] && $rules[1]['ip'] === ['192.0.2.1']
    && $rules[0]['port'] === '10443' && $rules[0]['network'] === 'tcp' && $rules[0]['user'] === ['alice'] && $rules[0]['outboundTag'] === 'vpnbot-full-doh'
    && $rules[0]['ruleTag'] !== $rules[1]['ruleTag'], 'Controller rule matches only its own names and address');
frCheck($b->fullDnsServerRules([]) === [], 'No full users, no rule');
$out = Bot::fullDnsServerOutbound();
frCheck($out['settings']['redirect'] === '10.10.0.2:10443' && $out['settings']['finalRules'][0]['ip'] === ['10.10.0.2/32']
    && $out['settings']['finalRules'][1]['action'] === 'block', 'The redirect reaches only nginx');

$client = ['email' => 'alice', 'id' => 'a', 'exit_full' => 'aabbccdd'];
$base = ['inbounds' => [['tag' => 'vless-in', 'protocol' => 'vless', 'settings' => ['clients' => [$client, ['email' => 'bob', 'id' => 'b']]]]],
    'outbounds' => [['tag' => 'direct', 'protocol' => 'freedom'], ['tag' => 'block', 'protocol' => 'blackhole']], 'routing' => ['rules' => []]];
$c = $base;
$b->ensureFreedomCompat($c);
$b->ensureWgGuard($c);
$order = array_map(static fn($r) => $r['ruleTag'] ?? ($r['ip'][0] ?? ''), $c['routing']['rules']);
$doh = array_keys(array_filter($c['routing']['rules'], static fn($r) => str_starts_with($r['ruleTag'] ?? '', 'vpnbot:exit:full-doh:')));
$ruleTags = array_values(array_filter(array_column($c['routing']['rules'], 'ruleTag')));
frCheck(count($ruleTags) === count(array_unique($ruleTags)), 'Every ruleTag is unique: Xray refuses duplicates');
$guard = array_search('vpnbot:exit:full-guard', $order, true);
frCheck(count($doh) === 2 && max($doh) < $guard, 'Controller DoH rule precedes the full-exit guard');
frCheck(count(array_filter($c['outbounds'], static fn($o) => ($o['tag'] ?? '') === 'vpnbot-full-doh')) === 1, 'One controller DoH outbound');
$same = $c;
$b->ensureFreedomCompat($c);
$b->ensureWgGuard($c);
frCheck($c === $same, 'Guard with controller DoH is idempotent');
frCheck(Bot::fullDnsServerActive($c) && !Bot::fullDnsServerActive($base), 'Profiles see whether the controller rule is live');
$b->pacState['full_dns_route'] = 'direct';
$b->ensureWgGuard($c);
frCheck(!str_contains(json_encode($c), 'vpnbot-full-doh'), 'Direct route removes the controller rule and outbound');
unset($b->pacState['full_dns_route']);

// Admin switch: reloads Xray only when the controller rule changes.
$b->xrayState = $base;
$b->admin = false;
$b->exitDnsRoute('tunnel');
frCheck(!isset($b->pacState['full_dns_route']) && $b->restarts === 0, 'Only the administrator changes the route');
$b->admin = true;
$b->exitDnsRoute('tunnel');
frCheck(($b->pacState['full_dns_route'] ?? '') === 'tunnel' && $b->restarts === 0, 'auto → tunnel keeps the Xray rule set');
$b->exitDnsRoute('direct');
frCheck(($b->pacState['full_dns_route'] ?? '') === 'direct' && $b->restarts === 1 && !str_contains(json_encode($b->xrayState), 'vpnbot-full-doh'), 'tunnel → direct reloads without the rule');
$b->exitDnsRoute('off');
frCheck($b->pacState['full_dns_route'] === 'off' && $b->restarts === 1, 'direct → off keeps Xray');
$b->nginxReady = false;
$b->exitDnsRoute('auto');
frCheck($b->pacState['full_dns_route'] === 'off' && $b->restarts === 1 && $b->notice !== '', 'Mode stays when nginx cannot be prepared');
$b->nginxReady = true;
$b->exitDnsRoute('auto');
frCheck(!isset($b->pacState['full_dns_route']) && $b->restarts === 2 && str_contains(json_encode($b->xrayState), 'vpnbot-full-doh'), 'off → auto reloads with the rule');
$b->exitDnsRoute('bogus');
frCheck(!isset($b->pacState['full_dns_route']) && $b->restarts === 2, 'Unknown route is ignored');
// Cron brings the live config in line once nginx gained its listener, and stays quiet afterwards.
$b->xrayState = $base;
$b->restarts = 0;
$b->ensureFullDnsServerRoute();
frCheck($b->restarts === 1 && Bot::fullDnsServerActive($b->xrayState), 'Cron adds the controller rule');
$b->ensureFullDnsServerRoute();
frCheck($b->restarts === 1, 'Cron does not restart Xray again');
$b->pacState['full_dns_route'] = 'direct';
$b->ensureFullDnsServerRoute();
frCheck($b->restarts === 2 && !Bot::fullDnsServerActive($b->xrayState), 'Cron removes the rule for the direct route');
$b->ensureFullDnsServerRoute();
frCheck($b->restarts === 2, 'Cron is idle when nothing changes');
unlink($nginx);
echo "full_dns_route_test OK ($checks)\n";
