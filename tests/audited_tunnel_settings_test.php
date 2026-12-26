<?php
require_once __DIR__.'/../app/bot.php';

class TunnelSettingsFixture extends Bot
{
    public string $fault = '';
    public function __construct(public string $root, int $index=0) {
        $this->pac = "$root/pac.json"; $this->clients = "$root/clients.json"; $this->clients1 = "$root/clients1.json";
        $this->adguard = "$root/AdGuardHome.yaml"; $this->wg = $index; $this->ip = '2001:db8::19'; $this->language = 'en';
        $this->input = ['from'=>12,'chat'=>12,'message_id'=>8];
    }
    public function withLock(string $name,callable $fn,int $timeout=0,$busy=null) { return $fn(); }
    public function menu($type=false,$arg=false,$return=false) {}
    protected function composeOverridePath(): string {
        file_put_contents($f = "$this->root/compose.yml", yaml_emit(['services'=>['wg'=>['ports'=>['51820:51820/udp']],'wg1'=>['ports'=>['51821:51820/udp']]]]));
        return $f;
    }
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {}
    public function getPorts() { return ['wg'=>['port'=>51820],'wg1'=>['port'=>51821]]; }
    public function wgRelay(): ?array { return null; }
    public function awgSupports3(): ?bool { return true; }
    public function awgSupports31(): ?bool { return true; }
    public function readConfig() {
        $config = ['interface'=>['PrivateKey'=>'test-server','ListenPort'=>51820],'peers'=>[['PublicKey'=>'test-peer']]];
        if (!empty($this->getPacConf()[$this->getInstanceWG(1).'amnezia'])) {
            $config['interface']['Jc'] = 3;
            $config['peers'][0]['PresharedKey'] = base64_encode(str_repeat('x',32));
        }
        return $config;
    }
    public function awgLinkUp(): bool { return true; }
    public function ssh($cmd,$service='wg',$wait=true,$log='/dev/null') {
        if (!str_contains($cmd,'genpsk')) throw new RuntimeException('Unexpected fixture call');
        return base64_encode(str_repeat('x',32));
    }
    public function restartWG($conf,$switch=false,bool $full=false) {
        if ($this->fault === 'restart' || $this->fault === 'invalid' && str_contains($conf, 'Jc = 199')) return false;
        file_put_contents("$this->root/runtime-".$this->getInstanceWG(),$this->getWGType());
        return true;
    }
    protected function verifyWireguardPeers(string $config): bool {
        return $this->fault !== 'verify' && (str_contains($config,'Jc =') === ($this->getWGType() === 'awg'));
    }
    public function saveClients(array $clients) { return $this->fault === 'clients' ? false : parent::saveClients($clients); }
    public function stopAd() { return ''; }
    public function startAd() { return ''; }
}

$dir = sys_get_temp_dir().'/tunnel-settings-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
$errors = [];
$check = static function ($ok,$label) use (&$errors) { if (!$ok) $errors[] = $label; };
try {
    foreach ([0,1] as $index) foreach ([false,true] as $before) foreach (['','restart','verify','clients'] as $fault) {
        foreach (glob("$dir/*") as $file) unlink($file);
        $bot = new TunnelSettingsFixture($dir,$index);
        $prefix = $index ? 'wg1_' : '';
        $bot->setPacConf([$prefix.'amnezia'=>(int)$before,$prefix.'amnezia_keys'=>['Jc'=>3],$prefix.'presharedkey'=>base64_encode(str_repeat('x',32)),'domain'=>'']);
        $row = ['interface'=>['PrivateKey'=>'fixture','Address'=>'192.0.2.2/32'],'peers'=>[['PublicKey'=>'server','Endpoint'=>'example.test:51820']]];
        if ($before) { $row['interface']['Jc']=3; $row['peers'][0]['PresharedKey']=base64_encode(str_repeat('x',32)); }
        $client = $index ? $bot->clients1 : $bot->clients;
        file_put_contents($bot->clients,'[]'); file_put_contents($bot->clients1,'[]');
        file_put_contents($client,json_encode([$row]));
        $runtime="$dir/runtime-".$bot->getInstanceWG();
        file_put_contents($runtime,$before ? 'awg':'wg');
        $bot->fault=$fault;
        try { $bot->switchAmnezia(silent:true); } catch (RuntimeException $error) {}
        $read = static fn() => json_decode(file_get_contents($client),true)[0];
        $case = "wg=$index initial=".(int)$before." fault=$fault";
        if ($fault !== '') {
            $check($bot->hasWireguardPending() && (bool) $bot->getPacConf()[$prefix.'amnezia'] === $before && isset($read()['peers'][0]['PresharedKey']) === $before, "unpublished pending $case");
            $bot = new TunnelSettingsFixture($dir,$index);
            $check($bot->retryWireguardApply(), "retry after controller restart $case");
        }
        $check(!$bot->hasWireguardPending() && (bool) $bot->getPacConf()[$prefix.'amnezia'] !== $before
            && isset($read()['peers'][0]['PresharedKey']) !== $before && (file_get_contents($runtime)==='awg') !== $before,"confirmed $case");
    }
    foreach ([0,1] as $index) foreach (['192.0.2.9','2001:db8::19','vpn.example.test'] as $host) {
        $bot = new TunnelSettingsFixture($dir,$index);
        $bot->ip = $host; $bot->setPacConf(['domain'=>'']);
        file_put_contents($bot->clients,'[]');file_put_contents($bot->clients1,'[]');
        $row['peers'][0]['Endpoint'] = 'example.test:1';
        $bot->saveClients([$row]);
        $port=51820+$index; $expected=(str_contains($host,':')?"[$host]":$host).":$port";
        $file=$index ? $bot->clients1 : $bot->clients;
        $record=json_decode(file_get_contents($file),true)[0];
        $export=$bot->getAwgClient('fixture');
        $native=$bot->createConfig($record);
        $check($record['peers'][0]['Endpoint'] === $expected && str_contains($native,"Endpoint = $expected") && $export['server'] === $host && (int)$export['port'] === $port,"endpoint $index $host");
        // Адрес берётся из настроек: прежний или испорченный Endpoint клиента не выдаётся.
        foreach (["$host:$port","$host:0","$host:65536","$host:100x",'old.example.test:1'] as $stored) {
            $record['peers'][0]['Endpoint'] = $stored;
            file_put_contents($file,json_encode([$record]));
            $old=$bot->getAwgClient('fixture');
            $check($old['server'] === $host && $old['port'] === $port,"stored endpoint is ignored $index $host");
        }
    }
    $bot = new TunnelSettingsFixture($dir);
    $bot->setPacConf(['amnezia'=>1,'amnezia_keys'=>['Jc'=>3],'presharedkey'=>base64_encode(str_repeat('x',32)),
        'amnezia_tpl'=>'standard_2','amnezia_last_rotation'=>12345,'unrelated'=>'keep']);
    file_put_contents($bot->clients,'[]');
    $bot->fault='invalid';
    $accepted = $bot->awgApplyGuarded(0, function () use ($bot) {
        $bot->pacConfUpdate(static function (&$pac) {
            $pac['amnezia_keys']['Jc']=199; $pac['amnezia_tpl']='trial'; $pac['amnezia_last_rotation']=54321;
        });
    }, true);
    $pac = $bot->getPacConf();
    $check(!$accepted && !$bot->hasWireguardPending() && $pac['amnezia_keys']['Jc']===3 && $pac['amnezia_tpl']==='standard_2'
        && $pac['amnezia_last_rotation']===12345 && $pac['unrelated']==='keep','rejected AWG trial restores verified configuration and previous rotation');
    $bot = new TunnelSettingsFixture($dir);
    $bot->setPacConf(['adguardkey'=>'old-key']);
    $bot->adguardWrite(['dns'=>['allowed_clients'=>['127.0.0.1','old-key']]]);
    $obstacle=$bot->adguard.'.'.getmypid().'.tmp'; mkdir($obstacle,0700);
    $bot->setAdKey('new-key');
    $check($bot->getPacConf()['adguardkey']==='old-key' && in_array('old-key',$bot->adguardConf()['dns']['allowed_clients'],true),'failed DNS write keeps confirmed ID');
    rmdir($obstacle); $bot->setAdKey('new-key');
    $check($bot->getPacConf()['adguardkey']==='new-key' && $bot->adguardConf()['dns']['allowed_clients']===['127.0.0.1','new-key'],'retry updates both stores');
    $bot->adguardWrite(['dns'=>['allowed_clients'=>['127.0.0.1']]]);
    $bot->setAdKey('new-key');
    $check($bot->adguardConf()['dns']['allowed_clients']===['127.0.0.1','new-key'],'repair previously recorded ID in restricted ACL');
} finally {
    foreach (glob("$dir/*") as $file) { if (is_dir($file)) rmdir($file); else unlink($file); } rmdir($dir);
}
if ($errors) throw new RuntimeException(implode('; ',$errors));
echo "PASS WG/AWG durable mode changes, endpoints and AdGuard ClientID retry\n";
