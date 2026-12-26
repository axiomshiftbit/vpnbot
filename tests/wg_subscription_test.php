<?php
require_once __DIR__ . '/../app/bot.php';

class WgSubscriptionBot extends Bot
{
    public array $settings = [];
    public string $compose = '';
    public function __construct() {}
    protected function composeOverridePath(): string { return $this->compose; }
    public function getPorts() {
        $r = [];
        foreach (['wg', 'wg1'] as $s) $r[$s] = ['port' => ComposePorts::forTarget(yaml_parse_file($this->compose)['services'][$s]['ports'] ?? [], 51820)];
        return $r;
    }
    public function getPacConf() { return $this->settings; }
    public function awgSupports3Cached(string $prefix = ''): ?bool { return true; }
    public function awgSupports31Cached(string $prefix = ''): ?bool { return true; }
}
$b = new WgSubscriptionBot();
$b->clients = tempnam(sys_get_temp_dir(), 'wg-sub-');
$b->clients1 = tempnam(sys_get_temp_dir(), 'wg1-sub-');
$b->mtu = 1350;
$b->ip = '192.0.2.1';
$b->compose = tempnam(sys_get_temp_dir(), 'wg-sub-compose-');
$publish = fn(array $ports) => file_put_contents($b->compose, yaml_emit(['services' => array_map(fn($p) => ['ports' => ["$p:51820/udp"]], $ports)]));
$publish(['wg' => 51820, 'wg1' => 51821]);
$peer = ['interface' => ['PrivateKey' => 'test-private-0', 'Address' => '10.0.1.2/32'],
    'peers' => [['PublicKey' => 'test-public', 'Endpoint' => '192.0.2.1:51820']]];
try {
    file_put_contents($b->clients, json_encode([$peer]));
    $peer['interface']['PrivateKey'] = 'test-private-1';
    $peer['peers'][0]['PresharedKey'] = 'active-peer-psk';
    file_put_contents($b->clients1, json_encode([$peer]));
    $b->settings = ['amnezia' => 0, 'amnezia_keys' => ['Jc' => 4, 'H1' => 100],
        'presharedkey' => 'stale-psk', 'wg1_amnezia' => 1,
        'wg1_amnezia_keys' => ['Jc' => 7, 'H1' => 200], 'wg1_presharedkey' => 'stale-psk-1'];
    $plain = $b->getAwgClient('test-private-0');
    if ($plain['amnezia-wg-option'] !== [] || $plain['pre-shared-key'] !== '') {
        throw new RuntimeException('Обычный WireGuard получил старые параметры Amnezia');
    }
    $awg = $b->getAwgClient('test-private-1');
    if ((int) ($awg['amnezia-wg-option']['Jc'] ?? 0) !== 7
        || $awg['pre-shared-key'] !== 'active-peer-psk') {
        throw new RuntimeException('Экспорт второго инстанса не совпадает с его peer');
    }
    if ($awg['server'] !== '192.0.2.1' || $awg['port'] !== 51821) throw new RuntimeException('Адрес второго инстанса');
    // Порт и домен сменили — сохранённый в clients1.json Endpoint прежний, подписка обязана отдать новые.
    $publish(['wg' => 51820, 'wg1' => 40000]);
    $b->settings['domain'] = 'vpn.example.test';
    $awg = $b->getAwgClient('test-private-1');
    if ($awg['server'] !== 'vpn.example.test' || $awg['port'] !== 40000) throw new RuntimeException('Подписка отдала прежний адрес: ' . $awg['server'] . ':' . $awg['port']);
    // Узел, который не подключится, в подписку не входит.
    $publish(['wg' => 51820]);
    if ($b->getAwgClient('test-private-1') !== false || $b->getAwgClient('test-private-0') === false) throw new RuntimeException('Порт инстанса снят, а узел остался в подписке');
    $publish(['wg' => 51820, 'wg1' => 51821]);
    foreach ([['# off' => 1], ['interface' => ['## time' => '2000-01-01 00:00']]] as $change) {
        file_put_contents($b->clients1, json_encode([array_replace_recursive($peer, $change)]));
        if ($b->getAwgClient('test-private-1') !== false) throw new RuntimeException('Выключенный или истёкший клиент остался в подписке');
    }
    file_put_contents($b->clients1, json_encode([$peer]));
    // Сервер AWG 3.0 с header protection: без блока 3.0 узел Mihomo не подключится, поэтому он выдаётся, пока его не выключили.
    $b->settings['wg1_amnezia_keys'] = ['Jc' => 7, 'S1' => 20, 'S2' => 36, 'S3' => 28, 'S4' => 24, 'H1' => 1, 'H2' => 2, 'H3' => 3, 'H4' => 4,
        'HeaderProtectionKey' => base64_encode(str_repeat('k', 32))];
    foreach ([[null, true], [1, true], [0, false]] as [$flag, $want]) {
        if ($flag === null) unset($b->settings['mihomo_awg3']); else $b->settings['mihomo_awg3'] = $flag;
        // Без блока 3.0 узел к такому серверу не подключится, поэтому и не выдаётся.
        $awg = $b->getAwgClient('test-private-1')['amnezia-wg-option'] ?? [];
        if (($awg !== []) !== $want || (($awg['version'] ?? null) === 3) !== $want || isset($awg['header-protection-key']) !== $want) {
            throw new RuntimeException('Блок AWG 3.0 в подписке Mihomo не соответствует переключателю: ' . json_encode($flag));
        }
    }
} finally {
    unlink($b->clients);
    unlink($b->clients1);
    unlink($b->compose);
}
echo "wg_subscription_test OK\n";
