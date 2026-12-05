<?php
require $argv[1] . '/app/bot.php';
require $argv[1] . '/tests/managed_protocol_fixture.php';
class MieruLinkedFixture extends Bot
{
    public array $client;
    public function __construct(string $root) {
        $this->protocolRoot = "$root/state"; $this->protocolModulesFile = "$root/modules.json";
        $this->xrayConf = "$root/xray.json"; $this->lockDir = "$root/";
        $this->client = ['id'=>Bot::xrayUuid(), 'email'=>'Linked Mieru fixture', 'subtoken'=>bin2hex(random_bytes(16))];
    }
    public function getXray() { return ['inbounds'=>[['settings'=>['clients'=>[$this->client]]]]]; }
    public function getXrayStats() { return []; }
    public function getPacConf() { return self::PAC_DEFAULTS; }
}
$bot = new MieruLinkedFixture($argv[2]);
$store = $bot->protocolStore('mieru');
$store->configure(['host' => '127.0.0.1', 'port' => 24445, 'transport' => 'TCP'], true);
$id = managedProtocolFixtureUser($store, 'Idle timeout fixture');
(new ProtocolModules($bot->protocolModulesFile))->set('mieru', true);
$store->configureOption('native.socks5Port', 18084);
$store->configureOption('native.rpcPort', 18085);
$bot->syncXrayProtocolUsers();
$store->configureOption('server.advancedSettings.tcpIdleTimeout', '1m');
ManagedProtocol::writeJson($store->directory() . '/runtime/status.json', ['time'=>time(), 'running'=>true, 'revision'=>$store->read()['revision']]);
ManagedProtocol::writeJson($argv[2] . '/protocol-services.status.json', ['bindings'=>['mieru'=>24445]]);
file_put_contents($argv[2] . '/server.json', json_encode($store->read()['config']));
file_put_contents($argv[2] . '/client.json', json_encode($store->profile($id, 'native')));
$source = ManagedProtocol::xraySource($bot->client);
file_put_contents($argv[2] . '/linked.json', json_encode($bot->connectionExport($source, 'mieru', 'native')));
file_put_contents($argv[2] . '/linked-uri.txt', $bot->connectionExport($source, 'mieru', 'native-uri'));
$snapshot = $store->snapshot();
copy($store->directory() . '/desired.json', $argv[2] . '/initial-state.json');
$store->configureOption('server.advancedSettings.tcpIdleTimeout', null);
copy($store->directory() . '/desired.json', $argv[2] . '/reset-state.json');
$store->restore($snapshot);
// First edit before the supervisor has consumed the pending restore.
$store->configureOption('server.advancedSettings.tcpIdleTimeout', '1m');
copy($store->directory() . '/desired.json', $argv[2] . '/restored-state.json');
