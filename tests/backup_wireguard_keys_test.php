<?php
// Ключи AmneziaWG в pac.json обязаны совпадать с работающим интерфейсом: из копии они
// берутся только вместе с ним. Прежде после отказа новые клиенты получали чужие S1–S4.
require __DIR__ . '/../app/bot.php';

class KeysRestoreBot extends Bot {
    public array $starts = [];
    public array $outcomes = [];
    public function __construct(string $root, int $instance) {
        $this->pac = "$root/pac.json"; $this->clients = "$root/clients.json"; $this->clients1 = "$root/clients1.json";
        $this->protocolModulesFile = "$root/modules.json";
        $this->wg = $instance; $this->ip = '192.0.2.1'; $this->language = 'ru';
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function getPorts() { return ['wg' => ['port' => 51820], 'wg1' => ['port' => 51821]]; }
    public function restartWG($body, $switch = false, bool $full = false) {
        $this->starts[] = $body;
        return array_shift($this->outcomes) ?? false;
    }
    public function iptablesWG() { $this->sshFailed = false; }
}
function wgKeysCheck(bool $ok, string $name): void { if (!$ok) throw new RuntimeException($name); }

$restore = new ReflectionMethod(Bot::class, 'restoreBackupWireGuard');
foreach ([0, 1] as $instance) foreach ([true, false] as $success) {
    $root = sys_get_temp_dir() . '/vpnbot-wg-keys-' . bin2hex(random_bytes(6)); mkdir($root, 0700);
    $bot = new KeysRestoreBot($root, $instance);
    $p = $instance ? 'wg1_' : '';
    $state = fn(int $n) => [$p . 'amnezia_keys' => ['S1' => $n], $p . 'presharedkey' => "psk$n", $p . 'amnezia_keepalive' => (string) $n];
    $bot->setPacConf(['domain' => '', $p . 'amnezia' => 1, $p . 'amnezia_tpl' => 'standard_2'] + $state(10));
    file_put_contents("$root/wg$instance.conf", 'previous');
    file_put_contents($instance ? $bot->clients1 : $bot->clients, '[]');
    $bot->outcomes = [$success, true];
    $copy = ['domain' => 'copy.example.test', $p . 'amnezia' => 1] + $state(20);
    $kept = $bot->preserveBackupSettings($copy, $bot->getPacConf());
    wgKeysCheck($kept[$p . 'amnezia_keys'] === ['S1' => 10] && $kept['domain'] === 'copy.example.test', 'settings restore keeps the live WireGuard keys');
    $result = $restore->invoke($bot, ['server' => ['interface' => ['Address' => '10.0.0.1/24', 'ListenPort' => 51821],
        'peers' => [['PublicKey' => 'live', 'AllowedIPs' => '10.0.0.2/32'], [], ['# PublicKey' => 'paused']]], 'clients' => []], 0, true, $copy);
    $pac = $bot->getPacConf();
    wgKeysCheck($result === $success && array_intersect_key($pac, $state(1)) == $state($success ? 20 : 10), 'keys follow the interface');
    wgKeysCheck(isset($pac[$p . 'amnezia_tpl']) === !$success && $pac['domain'] === '', 'keys absent in the copy are dropped, other settings untouched');
    wgKeysCheck(str_contains($bot->starts[0], 'ListenPort = 51820') && substr_count($bot->starts[0], '[Peer]') === 2, 'container port is fixed, a peer without a key is dropped');
}
echo "backup_wireguard_keys_test: 4 scenarios OK\n";
