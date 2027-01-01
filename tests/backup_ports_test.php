<?php
// Published ports live outside config/ (compose override, .env). A restored server must
// get them back, keep what the copy does not describe, and refuse malformed sections.
require_once __DIR__ . '/../app/bot.php';

final class BackupPortsBot extends Bot
{
    public array $env = [];
    public array $upstream = [];
    public array $pacConf = [];
    public function __construct(string $dir)
    {
        $this->backupComposeFile = "$dir/compose"; $this->backupEnvFile = "$dir/.env";
        $this->protocolModulesFile = "$dir/protocol-services.json"; $this->portApplyWait = 0;
    }
    public function setEnvVar($key, $value) { $this->env[$key] = $value; return true; }
    public function setUpstreamPortTt($port) { $this->upstream['tt'] = (int) $port; }
    public function setUpstreamPortOvpn($port, $proto = null) { $this->upstream['ovpn'] = (int) $port; }
    public function pacConfUpdate(callable $fn) { $fn($this->pacConf); return true; }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/backup-ports-' . bin2hex(random_bytes(4));
mkdir("$root/source", 0700, true); mkdir("$root/target", 0700, true);

file_put_contents("$root/source/compose", <<<'YAML'
services:
  hy:
    ports:
    - 8555:443/udp
  wg:
    ports:
    - 51999:51820/udp
  tt:
    ports: !override
    - 9555:8443/tcp
    - 9555:8443/udp
  ad:
    ports:
    - 853:853
  ss:
    ports:
    - "host.example:8388:8388"
  foo:
    environment:
      A: b
YAML);
file_put_contents("$root/source/.env", "VER=1\nTTPORT=9555\nOVPNPORT=1194\n");
$source = new BackupPortsBot("$root/source");
$ports = $source->backupPorts();
$check($ports['services']['hy'] === ['8555:443/udp'] && $ports['services']['wg'] === ['51999:51820/udp'], 'export keeps custom published ports');
$check($ports['services']['wg1'] === null && $ports['services']['telemt'] === null, 'export marks default services');
$check(!array_key_exists('ss', $ports['services']) && $source->backupPortsSkipped === ['ss'], 'unrepresentable binding is left out (and reported) instead of failing the export');
$check($ports['override'] === ['tt'] && $ports['env'] === ['TTPORT' => 9555, 'OVPNPORT' => 1194], 'export keeps !override and .env ports');
$check(!isset($ports['services']['foo']) && !str_contains(json_encode($ports), 'environment'), 'export carries only port entries');

file_put_contents("$root/target/compose", <<<'YAML'
services:
  wg1:
    ports:
    - 51777:51820/udp
  ss:
    ports:
    - "[::]:8999:8388"
  bar:
    environment:
      C: d
YAML);
file_put_contents("$root/target/.env", "VER=1\n");
$target = new BackupPortsBot("$root/target");
$target->call('restoreBackupPorts', json_decode(json_encode($ports), true));
$restored = file_get_contents("$root/target/compose");
$parsed = yaml_parse($restored);
$check($parsed['services']['hy']['ports'] === ['8555:443/udp'] && $parsed['services']['wg']['ports'] === ['51999:51820/udp'], 'restore writes the saved ports');
$check(preg_match('~tt:\s*\n\s+ports: !override~', $restored) === 1, 'restore keeps ports: !override for tt');
$check(!isset($parsed['services']['wg1']), 'restore removes a custom port the copy does not have');
$check($parsed['services']['ss']['ports'] === ['[::]:8999:8388'] && $parsed['services']['bar']['environment'] === ['C' => 'd'], 'restore keeps what the copy does not describe');
$check($target->env === ['TTPORT' => '9555', 'OVPNPORT' => '1194'] && $target->upstream === ['tt' => 9555, 'ovpn' => 1194], 'restore syncs .env and upstream listen ports');
$request = json_decode((string) @file_get_contents("$root/target/port-apply.request.json"), true);
$check(($request['services'] ?? null) === ['wg', 'wg1', 'ad', 'hy', 'tt', 'ovpn'] && empty($target->pacConf['restart']),
    'restore asks the host to recreate only the changed services: ' . json_encode($request['services'] ?? null));
$noDir = new BackupPortsBot("$root/target");
$noDir->protocolModulesFile = "$root/missing/protocol-services.json";
file_put_contents("$root/target/.env", "TTPORT=1\nOVPNPORT=1194\n");
$noDir->call('restoreBackupPorts', json_decode(json_encode($ports), true));
$check(!empty($noDir->pacConf['restart']), 'request not written: the restart button is offered as before');
file_put_contents("$root/target/.env", "VER=1\nTTPORT=9555\nOVPNPORT=1194\n");
$again = new BackupPortsBot("$root/target");
file_put_contents("$root/target/.env", "TTPORT=9555\nOVPNPORT=1194\n");
$mtime = filemtime("$root/target/compose"); clearstatcache();
$check($again->call('restoreBackupPorts', json_decode(json_encode($ports), true)) === 'unchanged' && empty($again->pacConf['restart'])
    && $again->env === [] && $again->upstream === [] && file_get_contents("$root/target/compose") === $restored, 'restoring the same ports changes nothing and asks no restart');
$fresh = new BackupPortsBot("$root/none");
$check($fresh->call('restoreBackupPorts', ['services' => ['hy' => null, 'wg' => null], 'override' => [], 'env' => []]) === 'unchanged' && !file_exists("$root/none/compose"), 'default ports on a server without an override write nothing');
$second = $again->backupPorts();
foreach (['hy', 'wg', 'tt', 'ad', 'wg1'] as $service) $check($second['services'][$service] === $ports['services'][$service], "round trip keeps $service");

// Порты IPsec открывают в docker-compose.override.yml вручную: после переезда
// IKEv2 и L2TP не подключались, и копия об этом не предупреждала.
$check(!array_key_exists('ipsec', $ports['services']), 'unpublished IPsec ports stay out of the copy');
mkdir("$root/ipsec", 0700);
file_put_contents("$root/ipsec/compose", "services:\n  ipsec:\n    ports:\n    - 500:500/udp\n    - 4500:4500/udp\n");
$ipsec = (new BackupPortsBot("$root/ipsec"))->backupPorts();
$check(($ipsec['services']['ipsec'] ?? null) === ['500:500/udp', '4500:4500/udp'], 'published IPsec ports are saved');
mkdir("$root/ipsectarget", 0700);
$moved = new BackupPortsBot("$root/ipsectarget");
$moved->call('restoreBackupPorts', json_decode(json_encode($ipsec), true));
$check((yaml_parse((string) @file_get_contents("$root/ipsectarget/compose"))['services']['ipsec']['ports'] ?? null) === ['500:500/udp', '4500:4500/udp']
    && in_array('ipsec', json_decode((string) @file_get_contents("$root/ipsectarget/port-apply.request.json"), true)['services'] ?? [], true),
    'published IPsec ports are restored and applied');

// Порты в .env, которые меню тоже меняет: Cloak, simple-tls, IPsec. Значения по
// умолчанию в копию не идут (её принимают и прежние версии), заданные — идут.
mkdir("$root/env", 0700);
file_put_contents("$root/env/.env", "TTPORT=2443\nOVPNPORT=1194\nCKPORT=7443\nSTLSPORT=3443\n");
$defaults = (new BackupPortsBot("$root/env"))->backupPorts();
$check($defaults['env'] === ['TTPORT' => 2443, 'OVPNPORT' => 1194], 'default Cloak/simple-tls ports and unset IPsec ports stay out of the copy: ' . json_encode($defaults['env']));
file_put_contents("$root/env/.env", "TTPORT=2443\nOVPNPORT=1194\nCKPORT=7555\nSTLSPORT=3555\nIPSECIKEPORT=1500\nIPSECNATTPORT=14500\n");
$custom = (new BackupPortsBot("$root/env"))->backupPorts();
$check(($custom['env']['CKPORT'] ?? 0) === 7555 && ($custom['env']['STLSPORT'] ?? 0) === 3555
    && ($custom['env']['IPSECIKEPORT'] ?? 0) === 1500 && ($custom['env']['IPSECNATTPORT'] ?? 0) === 14500, 'custom Cloak, simple-tls and IPsec ports are saved');
mkdir("$root/envtarget", 0700);
file_put_contents("$root/envtarget/.env", "TTPORT=2443\nOVPNPORT=1194\nCKPORT=7443\nSTLSPORT=3443\n");
$envTarget = new BackupPortsBot("$root/envtarget");
$envTarget->call('restoreBackupPorts', ['services' => [], 'override' => [], 'env' => $custom['env']]);
$check($envTarget->env === ['CKPORT' => '7555', 'STLSPORT' => '3555', 'IPSECIKEPORT' => '1500', 'IPSECNATTPORT' => '14500'] && $envTarget->upstream === [],
    'restore writes the Cloak, simple-tls and IPsec ports to .env only: ' . json_encode($envTarget->env));
$check(getenv('CKPORT') === '7555' && getenv('IPSECNATTPORT') === '14500', 'restored ports are visible to the running bot without a restart');
$request = json_decode((string) @file_get_contents("$root/envtarget/port-apply.request.json"), true);
$check(($request['services'] ?? null) === ['ss', 'ipsec'], 'Cloak/simple-tls recreate ss, IPsec ports recreate ipsec: ' . json_encode($request['services'] ?? null));
foreach (['CKPORT', 'STLSPORT', 'IPSECIKEPORT', 'IPSECNATTPORT'] as $key) putenv($key);
// Порт включённого Cloak — из его восстановленного BindAddr, в том числе для копий до CKPORT.
$cloak = static fn(array $json) => $envTarget->backupPortsToRestore($json);
$check(($cloak(['cloak' => ['Enabled' => 1, 'BindAddr' => [':7555']]])['env']['CKPORT'] ?? null) === 7555, 'old copy without ports: Cloak port comes from its BindAddr');
$check(($cloak(['ports' => ['services' => [], 'env' => ['TTPORT' => 2443]], 'cloak' => ['Enabled' => 1, 'BindAddr' => [':7443']]])['env'] ?? null) === ['TTPORT' => 2443, 'CKPORT' => 7443],
    'default Cloak port left out of the copy is still restored from BindAddr');
$check(($cloak(['ports' => ['services' => [], 'env' => ['CKPORT' => 7600]], 'cloak' => ['Enabled' => 1, 'BindAddr' => [':7555']]])['env']['CKPORT'] ?? null) === 7600, 'an explicit CKPORT wins');
$check($cloak(['cloak' => ['Enabled' => 0, 'BindAddr' => [':8443']]]) === null && $cloak([]) === null, 'disabled Cloak (stale BindAddr) and no Cloak change nothing');
$check($cloak(['ports' => 'bad', 'cloak' => ['Enabled' => 1, 'BindAddr' => [':7555']]]) === 'bad' && $cloak(['cloak' => ['Enabled' => 1, 'BindAddr' => [':99999']]]) === null, 'malformed section is left to validation, invalid port ignored');

$bad = [
    'equal IKE and NAT-T ports' => ['services' => [], 'env' => ['IPSECIKEPORT' => 4500, 'IPSECNATTPORT' => 4500]],
    'unknown service' => ['services' => ['php' => ['80:80']]],
    'malformed entry' => ['services' => ['hy' => ['8555:443/udp; rm -rf /']]],
    'newline in entry' => ['services' => ['hy' => ["8555:443/udp\nx"]]],
    'override of absent service' => ['services' => ['hy' => null], 'override' => ['hy']],
    'unknown env key' => ['services' => [], 'env' => ['PATH' => 1]],
    'env out of range' => ['services' => [], 'env' => ['TTPORT' => 70000]],
    'env as string' => ['services' => [], 'env' => ['TTPORT' => '9555']],
    'unknown long-form key' => ['services' => ['hy' => [['target' => 443, 'published' => 8555, 'x' => 1]]]],
    'not a list' => ['services' => ['hy' => ['a' => '8555:443/udp']]],
    'section not an object' => 'ports',
];
foreach ($bad as $what => $section) {
    try { $target->call('validateBackupPorts', $section); $check(false, "rejects $what"); }
    catch (InvalidArgumentException $error) { $check(true, "rejects $what"); }
}
$check((function () use ($target) { try { $target->call('validateBackupPorts', ['services' => ['hy' => [['target' => '443', 'published' => '8555', 'protocol' => 'udp']]]]); return true; } catch (Throwable $e) { return false; } })(), 'accepts long-form entries');

exec('rm -rf ' . escapeshellarg($root));
echo $failed ? "backup_ports_test: $failed/$count FAILED\n" : "backup_ports_test: $count/$count OK\n";
exit($failed ? 1 : 0);
