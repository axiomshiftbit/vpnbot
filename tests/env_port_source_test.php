<?php
// Порты simple-tls, Cloak и IPsec живут в .env: после смены порта другой
// процесс PHP (и этот же, до перезапуска) должен видеть записанное значение,
// а не окружение, с которым процесс запустился (аудит 09.12 № 14).
require_once __DIR__ . '/../app/bot.php';

final class EnvPortBot extends Bot
{
    public array $ck = [], $st = [];
    public function __construct(string $env) { $this->backupEnvFile = $env; }
    public function getSSConfig() { return ['method' => 'aes-256-gcm', 'password' => 'p']; }
    public function getDomain($a = false) { return 'vpn.example'; }
    public function getCloakConfig() { return $this->ck; }
    public function getStlsConfig() { return $this->st; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$env = sys_get_temp_dir() . '/env-port-' . bin2hex(random_bytes(4));
file_put_contents($env, "VER=1\nSTLSPORT=3444\nCKPORT=7444\nIPSECIKEPORT=5500\nIPSECNATTPORT=5501\n");
putenv('STLSPORT=3443'); putenv('CKPORT=7443'); putenv('IPSECIKEPORT=500'); putenv('IPSECNATTPORT=4500');
$bot = new EnvPortBot($env);
$bot->st = ['Enabled' => true, 'ServerName' => 'vpn.example'];
$check(str_contains($bot->buildSSLink(), '@vpn.example:3444/'), 'simple-tls link uses the port written to .env');
$bot->ck = ['Enabled' => true, 'UID' => 'u', 'PublicKey' => 'k'];
$check(str_contains($bot->buildSSLink(), '@vpn.example:7444/'), 'Cloak link uses the port written to .env');
$check($bot->ipsecPorts() === ['ike' => 5500, 'natt' => 5501], 'IPsec ports come from .env');
file_put_contents($env, "VER=1\n");
$check($bot->ipsecPorts() === ['ike' => 500, 'natt' => 4500], 'without .env values the process environment and defaults apply');
unlink($env);
echo "env_port_source_test: " . ($count - $failed) . "/$count passed\n";
exit($failed ? 1 : 0);
