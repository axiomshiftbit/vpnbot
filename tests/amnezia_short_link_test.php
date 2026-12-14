<?php

require_once __DIR__ . '/../app/bot.php';

class AmneziaLinkBot extends Bot
{
    public bool $awg2 = false;
    public array $params = [];
    public function getPacConf() { return []; }
    public function getPorts() { return ['wg' => ['port' => 51820]]; }
    public function getDomain($cdn = false) { return 'origin.example.test'; }
    public function amneziaKeysEffective(): array { return $this->params; }
    public function wgRelay(): ?array
    {
        return $this->awg2 ? ['awg_address' => 'relay.example.test', 'awg_portmap' => [51820 => 45182]] : null;
    }
}

// Вызов из каталога тестов проверяет и путь до кодировщика.
chdir(__DIR__);
$bot = (new ReflectionClass(AmneziaLinkBot::class))->newInstanceWithoutConstructor();
$key = static fn() => base64_encode(random_bytes(32));
$client = [
    'interface' => ['## name' => 'Профиль 🛰', 'Address' => '192.0.2.2/32', 'MTU' => 1350,
                    'DNS' => '192.0.2.1', 'PrivateKey' => $key()],
    'peers' => [['PublicKey' => $key(), 'PresharedKey' => $key(), 'AllowedIPs' => '192.0.2.1/32',
                 'Endpoint' => 'origin.example.test:51820']],
];
foreach ([
    [[], 1], [['I1'=>'<r 10>'], 2], [['I2'=>'<r 10>'], 2],
    [['S3'=>20, 'S4'=>18], 2], [['S3'=>20, 'S4'=>18, 'RekeyAfterTime'=>'110-120'], 3],
] as [$params, $version]) {
    $bot->params = $params;
    $kind = $version === 1 ? 'amnezia-awg' : 'amnezia-awg2';
    [$host, $port] = $version === 1 ? ['origin.example.test', 51820] : ['relay.example.test', 45182];
    $bot->awg2 = $kind === 'amnezia-awg2';
    $link = $bot->getAmneziaShortLink($client);
    if (!preg_match('~^vpn://([A-Za-z0-9_-]+)$~D', $link, $m)) throw new RuntimeException('Неверный формат ссылки');
    $packed = base64_decode(strtr($m[1], '-_', '+/'), true);
    $json = gzuncompress(substr($packed, 4));
    if ($json === false || strlen($json) !== unpack('N', $packed)[1]) throw new RuntimeException('Неверная длина qCompress');
    $data = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
    $container = $data['containers'][0];
    $config = json_decode($container['awg']['last_config'], true, flags: JSON_THROW_ON_ERROR);
    if (Bot::amneziaProtoVer($params) !== $version ||
        $container['awg']['protocol_version'] !== (string) min($version, 2) ||
        $config['protocol_version'] !== (string) min($version, 2) ||
        $data['defaultContainer'] !== $kind || $container['container'] !== $kind ||
        $data['description'] !== $client['interface']['## name'] || $data['hostName'] !== $host ||
        $container['awg']['port'] !== $port || !str_contains($config['config'], "Endpoint = $host:$port") ||
        $config['client_priv_key'] !== $client['interface']['PrivateKey'] ||
        $config['psk_key'] !== $client['peers'][0]['PresharedKey']) {
        throw new RuntimeException('Параметры профиля не сохранились при кодировании');
    }
}
echo "OK\n";
