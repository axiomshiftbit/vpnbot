<?php
require_once __DIR__ . '/../app/bot.php';
final class FullDnsTestBot extends Bot
{
    public array $pacState = ['domain' => 'controller.example'];
    public array $fixtureClients = [];
    public string $notice = '';
    public function __construct() { $this->key = 'dns-fixture'; $this->ip = '192.0.2.1'; $this->language = 'ru'; }
    public function getPacConf() { return $this->pacState; }
    public function getXray() { return ['inbounds' => [['settings' => ['clients' => $this->fixtureClients]]]]; }
    public function pacConfUpdate(callable $fn) { return $fn($this->pacState); }
    public function exitNodesMenu(string $notice = ''): void { $this->notice = $notice; }
}
function fdCheck(bool $ok, string $label): void { if (!$ok) throw new RuntimeException($label); }
$b = new FullDnsTestBot();
$build = new ReflectionMethod(Bot::class, 'applyFullDns');
$b->pacState['hashbot'] = 'test';
$pac = $b->pacState + ['domain_aliases'=>['Alias.Example', 'cdn.example'], 'linkdomain'=>'cdn.example'];
foreach (['controller.example', 'ALIAS.example', 'cdn.example', 'external.example'] as $server) {
    $route = $b->createRuleSet(['rules'=>[['outbound'=>'proxy', 'createruleset'=>[['name'=>'warp', 'interval'=>'1d']]]]], 'fixture', $server);
    $external = ['type'=>'remote', 'tag'=>'external', 'format'=>'binary', 'url'=>'https://external.example/list.srs', 'http_client'=>['connect_timeout'=>'10s']];
    $route['rule_set'][] = $external;
    $profile = ['route'=>$route, 'outbounds'=>[['type'=>'trojan', 'tag'=>'proxy', 'server'=>$server, 'domain_resolver'=>'template-dns']],
        'dns'=>['servers'=>[['tag'=>'template-dns', 'type'=>'local']]]];
    fdCheck($build->invokeArgs($b,[&$profile,'sing',$pac,'fixture','test']), 'Build strict sing-box with remote rule sets');
    $pinned = in_array($server, ['controller.example','ALIAS.example'], true);
    fdCheck(($profile['route']['rule_set'][0]['http_client']['domain_resolver'] ?? null) === ($pinned ? 'vpnbot-full-dns-hosts' : null),
        'Only controller rule downloads use the known address: ' . $server);
    fdCheck($profile['route']['rule_set'][1] === $external && $profile['route']['default_domain_resolver'] === 'vpnbot-full-dns',
        'External rules keep the strict resolver');
    fdCheck($profile['outbounds'][0]['server'] === $server && $profile['outbounds'][0]['domain_resolver'] === ($pinned ? 'vpnbot-full-dns-hosts' : 'template-dns'),
        'Select the resolver for the final VPN endpoint without changing its TLS name: ' . $server);
    if ($pinned) fdCheck($profile['dns']['servers'][0]['predefined'][strtolower($server)] === $b->ip, 'The bootstrap resolver has the matching address');
}
foreach (['192.0.2.1'=>'192.0.2.1', '2001:db8::1'=>'[2001:db8::1]'] as $ip=>$authority) {
    $route = $b->createRuleSet(['rules'=>[['createruleset'=>[['name'=>'warp','interval'=>'1d']]]]], 'fixture', $ip);
    fdCheck(parse_url($route['rule_set'][0]['url'], PHP_URL_HOST) === $authority, 'Valid HTTPS rule-set URL for IP-only subscriptions');
}
foreach (['vless', 'trojan', 'vmess'] as $protocol) {
    $multi = ['outbounds' => [['tag'=>'other-vpn','protocol'=>'vless'], ['tag'=>'controller','protocol'=>$protocol]]];
    fdCheck($build->invokeArgs($b,[&$multi,'v2ray',$b->pacState,'uid','test',1])
        && end($multi['outbounds'])['streamSettings']['sockopt']['dialerProxy'] === 'controller',
        'Wire DNS uses the selected controller transport ' . $protocol);
}
foreach (['sing'=>[], 'clash'=>[], 'v2ray'=>['outbounds'=>[['tag'=>'proxy','protocol'=>'vless']]]] as $type=>$profile) {
    fdCheck($build->invokeArgs($b,[&$profile,$type,$b->pacState,'uid','test']), 'Valid ' . $type);
    $once = $profile;
    fdCheck($build->invokeArgs($b,[&$profile,$type,$b->pacState,'uid','test']) && $profile === $once, 'Reusable strict template ' . $type);
}
$b->ip = '2001:db8::1'; $ipv6 = [];
fdCheck($build->invokeArgs($b,[&$ipv6,'clash',$b->pacState,'uid','test']) && str_starts_with($ipv6['dns']['default-nameserver'][0],'https://[2001:db8::1]/'), 'IPv6 bootstrap literal');
fdCheck(!$build->invokeArgs($b,[&$ipv6,'clash',['domain'=>'invalid/path'],'uid','test']), 'Invalid controller fails closed');
foreach (['192.0.2.1','2001:db8::1'] as $ip) {
    $b->ip = $ip;
    $authority = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
    foreach (['sing'=>[], 'clash'=>[], 'v2ray'=>['outbounds'=>[['tag'=>'vpn','protocol'=>'trojan']]]] as $type=>$profile) {
        fdCheck($build->invokeArgs($b,[&$profile,$type,[],'uid','test']), 'IP-only controller ' . $type);
        $endpoint = match ($type) {
            'sing' => $profile['dns']['servers'][0]['server'],
            'clash' => $profile['dns']['nameserver'][0],
            default => $profile['dns']['servers'][0],
        };
        fdCheck($type === 'sing' ? $endpoint === $ip : str_starts_with($endpoint, 'https://' . $authority . '/dns-querytest/'),
            'Pinned verified TLS endpoint for an IP-only installation');
    }
}
$b->ip = '192.0.2.1';
$b->fixtureClients = [
    ['id'=>'full','exit_full'=>'aabbccdd'], ['id'=>'plain'], ['id'=>'off','off'=>1,'exit_full'=>'aabbccdd'],
    ['id'=>'expired','time'=>1,'exit_full'=>'aabbccdd'], ['id'=>'relay','exit_relay'=>1,'exit_full'=>'aabbccdd'],
    ['id'=>'invalid','exit_full'=>'malformed'],
];
fdCheck(!$b->fullDnsBackupAllowed($b->dohClientId('full')), 'Backup defaults to off');
$b->exitDnsBackup(true);
fdCheck(empty($b->pacState['full_dns_backup']), 'Only an administrator can enable external DNS');
$b->admin = true;
$b->exitDnsBackup(true); $b->exitDnsBackup(true);
fdCheck($b->fullDnsBackupAllowed($b->dohClientId('full')), 'Current authorized full assignment');
foreach (['plain','off','expired','relay','invalid','missing'] as $id) fdCheck(!$b->fullDnsBackupAllowed($b->dohClientId($id)), 'Reject ' . $id);
fdCheck(!$b->fullDnsBackupAllowed('doh-') && !$b->fullDnsBackupAllowed($b->legacyDohClientId('full')), 'Reject truncated and legacy IDs');
unset($b->fixtureClients[0]['exit_full']);
fdCheck(!$b->fullDnsBackupAllowed($b->dohClientId('full')), 'Unassigned account loses backup access');
$b->fixtureClients[0]['exit_full'] = 'aabbccdd'; $b->exitDnsBackup(false);
fdCheck(!$b->fullDnsBackupAllowed($b->dohClientId('full')) && empty($b->pacState['full_dns_backup']), 'Switch applies immediately');
$wire = hex2bin('ace001000001000000000000') . "\07example\04test\0\0\01\0\01";
$encoded = rtrim(strtr(base64_encode($wire), '+/', '-_'), '=');
fdCheck(Bot::fullDnsQuestion('GET', '', $encoded, '') === $wire, 'RFC 8484 GET');
fdCheck(Bot::fullDnsQuestion('POST', 'application/dns-message', null, $wire) === $wire, 'RFC 8484 POST');
$edns = substr_replace($wire, "\x00\x01", 10, 2) . hex2bin('00002904d000008000');
$ecs = hex2bin('0008000700011800c00002');
fdCheck(Bot::fullDnsQuestion('POST','application/dns-message',null,$edns.pack('n',strlen($ecs)).$ecs) === $edns."\x00\x00", 'EDNS removes client subnet and preserves DNSSEC-OK');
$xrayEdns = substr_replace($edns,"\xe0",-4,1);
fdCheck(Bot::fullDnsQuestion('POST','application/dns-message',null,$xrayEdns."\0\0") === $edns."\0\0", 'Normalize the extended query RCODE used by Xray');
foreach ([['GET','',[$encoded],''],['GET','','not+base64',''],['DELETE','',null,$wire],
    ['POST','text/plain',null,$wire],['POST','application/dns-message',null,str_repeat('x',65536)],
    ['POST','application/dns-message',null,substr_replace($wire,"\x80",2,1)],
    ['POST','application/dns-message',null,substr($wire,0,-1)],
    ['POST','application/dns-message',null,substr_replace($wire,"\x40",12,1)],
    ['POST','application/dns-message',null,substr_replace($wire,"\xc0\x0c",12,2)],
    ['POST','application/dns-message',null,substr($wire,0,12) . str_repeat("\x3f" . str_repeat('x',63),4) . "\0\0\1\0\1"],
    ['POST','application/dns-message',null,substr($wire,0,-1) . "\x03"]] as $args) {
    fdCheck(Bot::fullDnsQuestion(...$args) === null, 'Reject malformed or unsupported request');
}
$sample = "location /dns-queryabc {\n    proxy_pass https://ad/dns-query;\n}\n# location /dns-query {\n#     proxy_pass https://ad/dns-query;\n# }\n";
$fixed = Bot::nginxFullDnsBackup($sample);
fdCheck(Bot::nginxFullDnsBackup($fixed) === $fixed && substr_count($fixed, 'location @vpnbot_full_dns_backup') === 2, 'Idempotent active and commented vhosts');
fdCheck(substr_count($fixed, 'error_page 502 503 504') === 2 && !str_contains($fixed,'error_page 403'), 'Transport failure only');
foreach (['config/nginx.conf','config/nginx_default.conf'] as $file) {
    $text=file_get_contents(__DIR__ . '/../' . $file);
    fdCheck(str_contains($text,'location @vpnbot_full_dns_backup') && Bot::nginxFullDnsBackup($text)===$text, 'Bundled nginx matches migration');
}
echo "full_dns_test OK\n";
