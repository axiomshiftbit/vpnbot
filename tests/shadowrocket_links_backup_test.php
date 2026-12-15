<?php
require __DIR__.'/shadowrocket_fixture.php';
require_once __DIR__.'/../app/BackupCli.php';
if (!extension_loaded('pdo_sqlite')) { echo "shadowrocket: SKIP sqlite\n"; return; }

class LinkRestoreFixture extends ShadowrocketFixture
{
    public bool $mismatch = false;
    public function __construct(string $root,array $strings) {
        parent::__construct($root,$strings);
        $this->pac="$root/pac.json";
        $this->xrayConf="$root/xray.json";
        $this->update="$root/import.json";
        $this->clients="$root/clients.json";
        $this->clients1="$root/clients1.json";
        $this->protocolModulesFile="$root/modules.json";
    }
    protected function restoreBackupXrayLocked(array $config): bool {
        // Двойник заменяет реальный участок смены клиентов вместе с отзывом.
        $this->revokeXrayGrantsForRestore();
        $this->xr=self::xrayClientsField($config);
        if ($this->mismatch) $this->xr['inbounds'][0]['settings']['clients'][0]['id']=self::xrayUuid();
        return true;
    }
    public function adguardXrayClients() {}
    public function setUpstreamDomain($domain) {}
    public function cloakNginx() {}
    public function restoreLegacyModules(array $json): void {}
    public function verifyBackupServices(array $json): array { return []; }
    public function update($chat,$message_id,$text,$button=false,$reply=false,$mode='HTML') {
        if (!$button) { $this->text=$text; return; }
        parent::update($chat,$message_id,$text,$button,$reply,$mode);
    }
    public function snapshot(ShadowrocketStore $db): array {
        $seal=new ReflectionMethod(Bot::class,'shadowBackupLinks');
        return ['xray'=>$this->xr,'xraystats'=>[]]+$db->backup(fn($grants,$files)=>$seal->invoke($this,$grants,$files,$this->xr));
    }
    public function loadCopy(array $copy): bool {
        file_put_contents($this->update,json_encode($copy,JSON_THROW_ON_ERROR));
        return $this->importFile($this->update);
    }
}

$root=sys_get_temp_dir().'/sr-links-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
    $bot=new LinkRestoreFixture($root,$i);
    $db=new ShadowrocketStore("$root/shadowrocket/store.sqlite");
    $db->change($db->stamp(),'upload',['main.conf'=>"[Rule]\nDOMAIN-SET,site.list,DIRECT\nFINAL,PROXY\n",'site.list'=>"site.example\n"]);
    $db->change($db->stamp(),'publish');
    $client=$bot->xr['inbounds'][0]['settings']['clients'][0];
    $source=ManagedProtocol::xraySource($client);
    $client['protocol_source']=$source;
    $bot->xr['inbounds'][0]['settings']['clients']=[$client,['id'=>Bot::xrayUuid(),'email'=>'second']];
    $card=$bot->xrayIdentityButtons([[['callback_data'=>'/srXr 0']]],$bot->xr)[0][0]['callback_data'];
    foreach ([7,30,90,365,0] as $days) {
        $bot->press($card);
        $bot->push('/srXr 0 pick ');
        $bot->push('/srXr 0 set '.ShadowrocketProfile::id('main.conf')." $days !");
        $bot->push('/sr yes ');
        verifySr(preg_match('~<code>(https://[^<]+)</code>~',$bot->text,$m)===1,'issued profile');
        $url=$m[1];
        $body=$bot->get($url);
        verifySr(preg_match('~DOMAIN-SET,(https://[^,]+),DIRECT~',$body,$m)===1,'signed list');
        $list=$m[1];
        $issued=$db->grant($source);
        $copy=$bot->snapshot($db);
        verifySr(isset($copy['shadowrocket_links']) && !str_contains(json_encode($copy),$issued['id']),'encrypted grants');
        $db->wipe($db->wipeStamp());
        verifySr(!$bot->get($url) && !$bot->get($list),'deleted');
        verifySr($bot->loadCopy($copy) && $db->grant($source)===$issued,'original grant and absolute expiry');
        verifySr($bot->get($url)===$body && $bot->get($list)==="site.example\n",'old links work after restore');
        verifySr(!$bot->get($list,['REQUEST_METHOD'=>'HEAD']) && http_response_code()===200,'old HEAD');
    }
    $unavailable=new class($root,$i) extends ShadowrocketFixture {
        public function xrayCoreProbe(bool $fresh=false): array { return ['ok'=>false]; }
    };
    $unavailable->key=$bot->key;
    $unavailable->xr=$bot->xr;
    verifySr(!$unavailable->restoreBackupXray($copy['xray']) && $db->grant($source)===$issued,
        'unavailable core does not revoke existing grants');
    $cli=new class extends BackupCli {
        public function __construct() {}
    };
    $cli->i18n=$i; $cli->language='ru';
    foreach ([$bot->key,bin2hex(random_bytes(32))] as $key) {
        $cli->key=$key;
        $cli->cliOut=fopen('php://memory','w+');
        $cli->cliErr=fopen('php://memory','w+');
        $in=fopen('php://memory','w+');
        fwrite($in,json_encode($copy,JSON_THROW_ON_ERROR)); rewind($in);
        verifySr($cli->cli(['--check'],$in)===0,'CLI preflight with protected links');
        rewind($cli->cliOut);
        $out=stream_get_contents($cli->cliOut);
        verifySr(str_contains($out,$key===$bot->key?'отозванные позже':'Ключ бота отличается')
            && !str_contains($out,$issued['id']) && !str_contains($out,$url),'CLI warnings without URLs');
    }
    $changed=$copy;
    $changed['xray']['inbounds'][0]['settings']['clients'][0]['email']='renamed';
    $changed['xray']['inbounds'][0]['settings']['clients']=array_reverse($changed['xray']['inbounds'][0]['settings']['clients']);
    verifySr($bot->loadCopy($changed) && $bot->get($url)===$body,'independent of display name and order');

    $invalid=[];
    foreach (['id'=>Bot::xrayUuid(),'subtoken'=>bin2hex(random_bytes(16)),'protocol_source'=>bin2hex(random_bytes(16)),
        'exit_relay'=>1,'device_slot'=>'slot'] as $field=>$value) {
        $bad=$copy;
        $bad['xray']['inbounds'][0]['settings']['clients'][0][$field]=$value;
        $invalid[]=$bad;
    }
    $bad=$copy; $bad['xray']['inbounds'][0]['settings']['clients'][]=$client; $invalid[]=$bad;
    $bad=$copy; $bad['xray']['inbounds'][0]['settings']['clients'][1]['id']=$client['id']; $invalid[]=$bad;
    $bad=$copy; $bad['xray']['inbounds'][0]['settings']['clients'][0]['id']=[]; $invalid[]=$bad;
    $bad=$copy; $bad['xray']['inbounds'][0]['settings']['clients']='bad'; $invalid[]=$bad;
    $bad=$copy; unset($bad['xray']); $invalid[]=$bad;
    $bad=$copy; unset($bad['shadowrocket']); $invalid[]=$bad;
    $bad=$copy; $bad['shadowrocket']['site.list']="other.example\n"; $invalid[]=$bad;
    $bad=$copy; $bad['shadowrocket_links']['version']=2; $invalid[]=$bad;
    $bad=$copy; $bad['shadowrocket_links']['data'][0]=$bad['shadowrocket_links']['data'][0]==='a'?'b':'a'; $invalid[]=$bad;
    $stamp=$db->stamp();
    foreach ($invalid as $bad) verifySr(!$bot->loadCopy($bad) && $db->stamp()===$stamp && $bot->get($url)===$body,'rejected before changes');

    foreach (['off'=>$client['id'],'time'=>time()-1,'hwid_enabled'=>true,'traffic_off'=>true,'traffic'=>1] as $field=>$value) {
        $limited=$copy;
        $limited['xray']['inbounds'][0]['settings']['clients'][0][$field]=$value;
        verifySr($bot->loadCopy($limited) && !$bot->get($url) && !$bot->get($list),'restored client limits '.$field);
    }
    $expired=$issued;
    $expired['expires']=1;
    $late=$copy;
    $seal=new ReflectionMethod(Bot::class,'shadowBackupLinks');
    $late['shadowrocket_links']=$seal->invoke($bot,[$expired],$copy['shadowrocket'],$copy['xray']);
    verifySr($bot->loadCopy($late) && !$db->grant($source) && str_contains($bot->text,'Срок истёк'),'expiry between export and restore');
    verifySr($bot->loadCopy($copy) && $db->grant($source)===$issued,'unlimited remains unlimited');
    $db->assign($source,null,0,$issued['id']);
    verifySr(!isset($bot->snapshot($db)['shadowrocket_links']),'revoked before export excluded');
    $bot->mismatch=true;
    verifySr(!$bot->loadCopy($copy) && !$db->grant($source) && !$bot->get($url),'verify actual Xray identity after apply');
    $bot->mismatch=false;
    $key=$bot->key;
    $bot->key=bin2hex(random_bytes(32));
    verifySr($bot->loadCopy($copy) && $db->files()===$copy['shadowrocket'] && !$db->grant($source)
        && str_contains($bot->text,'Ключ бота') && !$bot->get($url),'different bot restores files only');
    $bot->key=$key;
    verifySr($bot->loadCopy($copy) && $bot->get($url)===$body,'original key');
    unset($copy['shadowrocket_links']);
    verifySr($bot->loadCopy($copy) && !$bot->get($url) && !$db->grant($source),'legacy snapshot does not inherit grants');
} finally {
    unset($db);
    foreach (glob("$root/shadowrocket/*") as $file) unlink($file);
    if (is_dir("$root/shadowrocket")) rmdir("$root/shadowrocket");
    foreach (scandir($root) as $file) if ($file!=='.' && $file!=='..') unlink("$root/$file");
    rmdir($root);
}
echo "shadowrocket link restore ok\n";
