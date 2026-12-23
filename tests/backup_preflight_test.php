<?php
$root=sys_get_temp_dir().'/vpnbot-preflight-'.bin2hex(random_bytes(6)); mkdir($root,0700);
mkdir("$root/app",0700); mkdir("$root/config",0700); mkdir("$root/logs",0700);
foreach (glob(__DIR__.'/../app/*.php') as $source) {
    if (in_array(basename($source),['config.php','debug.php'],true)) continue;
    $body=str_replace(['/config/','/logs/'],["$root/config/","$root/logs/"],file_get_contents($source));
    file_put_contents("$root/app/".basename($source),$body);
}
require "$root/app/bot.php";
require_once __DIR__.'/backup_pki_fixture.php';
require __DIR__ . '/../app/i18n.php';
class BackupPreflightBot extends Bot {
    public array $messages = [];
    public int $writes = 0;
    public function __construct(public string $root, array $translations) {
        $this->pac="$root/pac.json"; $this->update="$root/backup.json";
        $this->protocolModulesFile="$root/modules.json"; $this->protocolCertRoot=$root;
        $this->input=['chat'=>1,'message_id'=>1]; $this->i18n=$translations; $this->language='ru';
        parent::setPacConf(['domain'=>'before.example','language'=>'ru','limitpage'=>5]);
    }
    public function setPacConf(array $conf) { $this->writes++; return parent::setPacConf($conf); }
    public function ovpnPaths() { return ['pki'=>"$this->root/openvpn/pki"]; }
    public function ipsecPaths() { return ['conf'=>"$this->root/ipsec"]; }
    public function restartNaive() { return true; }
    public function pacUpdate($import='') {}
    public function dnsttStart() { return true; }
    public function setUpstreamDomainOcserv($domain) {}
    public function setUpstreamDomainNaive($domain) {}
    public function cloakNginx() { return true; }
    public function update($chat,$message_id,$text,$button=false,$reply=false,$mode='HTML') { $this->messages[]=$text; }
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) { $this->messages[]=$text; }
}
$oldLog=ini_set('error_log',"$root/errors.log"); $failed=[];
try {
    foreach (['partial','bad-yaml','bad-write','bad-long'] as $case) {
        $b = new class($root,$i) extends BackupPreflightBot {
            public function setEnvVar($key,$value) { return false; }
            public function verifyBackupServices(array $json): array { return []; }
            public function requestPortApply(array $services): bool { throw new RuntimeException('unexpected queue'); }
        };
        $b->backupEnvFile="$root/ports";
        $b->backupComposeFile="$root/compose";
        file_put_contents($b->backupEnvFile,"IPSECNATTPORT=4500\n");
        $before=$case==='bad-yaml'?"services: [\n":"services:\n  wg:\n    ports: ['51820:51820/udp']\n";
        file_put_contents($b->backupComposeFile,$before);
        $entry=$case==='bad-long'?['target'=>'5300-5310','published'=>'6300-6310']:'51821:51820/udp';
        $env=match($case){'partial'=>['IPSECIKEPORT'=>4500],'bad-write'=>['IPSECIKEPORT'=>5500],default=>[]};
        file_put_contents($b->update,json_encode(['pac'=>['domain'=>'after.example','language'=>'ru','limitpage'=>5],
            'ports'=>['services'=>['wg'=>[$entry]],'env'=>$env]]));
        if ($b->importFile($b->update) || $b->writes || file_get_contents($b->backupComposeFile)!==$before) $failed[]=$case;
    }
    $pair=backupPkiFixture();
    $pki=['pki/ca.crt'=>$pair['ca'],'pki/issued/server.crt'=>$pair['server'],'pki/private/server.key'=>$pair['key'],'server.conf'=>'fixture'];
    $cases=[
        'orphan passwords'=>['ocu'=>'synthetic'], 'empty oc'=>['ocu'=>'synthetic','oc'=>''],
        'orphan cloak users'=>['ckusers'=>['sample']], 'null ssl'=>['ssl'=>null],
        'oc type'=>['oc'=>['invalid']], 'ocu type'=>['oc'=>'tcp-port = 443','ocu'=>['invalid']],
        'ovpn incomplete'=>['ovpn'=>['pki/ca.crt'=>base64_encode('incomplete')]],
        'ipsec base64'=>['ipsec'=>['psk'=>'%%%']],
        'dnstt pair'=>['dnstt'=>['private'=>'incomplete']],
        'wg interface'=>['wg'=>['server'=>['interface'=>'invalid'],'clients'=>[]]],
        'wg clients'=>['wg'=>['server'=>[],'clients'=>'invalid']],
        'null pac'=>['pac'=>null], 'false hwid'=>['hwid'=>false],
        'invalid device list'=>['hwid'=>['user'=>'invalid']], 'invalid device record'=>['hwid'=>['user'=>['device'=>null]]],
        'ovpn wrong key'=>['ovpn'=>array_map('base64_encode',array_replace($pki,['pki/private/server.key'=>$pair['ca_key']]))],
        'ovpn invalid certificate'=>['ovpn'=>array_map('base64_encode',array_replace($pki,['pki/issued/alice.crt'=>'corrupted PEM']))],
        'ipsec wrong key'=>['ipsec'=>array_map('base64_encode',['pki/ca.crt'=>$pair['ca'],'pki/server.crt'=>$pair['server'],'pki/server.key'=>$pair['ca_key']])],
        'ssl broken chain'=>['ssl'=>['private'=>$pair['key'], 'public'=>$pair['server']."\n-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"]],
        'ssl truncated chain'=>['ssl'=>['private'=>$pair['key'], 'public'=>$pair['server']."\n-----BEGIN CERTIFICATE-----\ntruncated\n"]],
    ];
    foreach ($cases as $name=>$case) {
        $b=new BackupPreflightBot($root,$i);
        $before=file_get_contents($b->pac);
        file_put_contents($b->update,json_encode($case+['pac'=>['domain'=>'after.example','language'=>'ru','limitpage'=>5]]));
        $result=$b->importFile($b->update);
        if ($result!==false || $b->writes!==0 || file_get_contents($b->pac)!==$before) $failed[]=$name;
    }
    $b->validateBackup(['cloak'=>null,'ckusers'=>null,'ssl'=>false]);
    $b = new class($root,$i) extends BackupPreflightBot {
        public string $scenario;
        public function verifyBackupServices(array $json): array { return []; }
        public function requestPortApply(array $services): bool {
            if ($this->scenario==='manual' || !parent::requestPortApply($services)) return false;
            if ($this->scenario==='timeout') return true;
            $id=ManagedProtocol::readJson($this->portApplyFile('request'))['id'];
            $status=['request'=>$this->scenario==='stale' ? 'older' : $id, 'results'=>[]];
            if ($this->scenario!=='missing') $status['results'][$services[0]]=['state'=>$this->scenario==='stale'?'applied':$this->scenario];
            ManagedProtocol::writeJson($this->portApplyFile('status'),$status);
            return true;
        }
    };
    $b->backupEnvFile="$root/ports"; $b->backupComposeFile="$root/compose"; $b->portApplyWait=0;
    foreach (['manual','timeout','failed','rolled_back','port_unavailable','missing','stale','applied','inactive','unchanged'] as $case) {
        $b->scenario=$case;
        file_put_contents($b->backupComposeFile,"services:\n  wg:\n    ports: ['51820:51820/udp']\n");
        file_put_contents($b->update,json_encode(['pac'=>['language'=>'ru','limitpage'=>5],
            'ports'=>['services'=>['wg'=>['51821:51820/udp']],'env'=>[]]]));
        $ok=in_array($case,['applied','inactive','unchanged'],true);
        if ($b->importFile($b->update)!==$ok || str_contains(end($b->messages),'✅ Восстановление завершено.')!==$ok) $failed[]="ports-$case";
        if (!$ok && $b->importFile($b->update)!==false) $failed[]="retry-$case";
    }
    // Аудит 15.12 Н7: сбой отката портов не подменяет итог восстановления.
    $b = new class($root,$i) extends BackupPreflightBot {
        public function verifyBackupServices(array $json): array { return []; }
        // Отказ раздела после записи портов, плюс чужая правка файла до отката:
        // откат портов обязан отказать.
        public function dnsttStart() {
            file_put_contents($this->backupComposeFile, "services:\n  wg:\n    ports: ['51999:51820/udp']\n");
            return false;
        }
    };
    $b->backupEnvFile="$root/ports"; $b->backupComposeFile="$root/compose"; $b->portApplyWait=0;
    file_put_contents($b->backupComposeFile,"services:\n  wg:\n    ports: ['51820:51820/udp']\n");
    file_put_contents($b->update,json_encode(['pac'=>['language'=>'ru','limitpage'=>5],
        'ports'=>['services'=>['wg'=>['51821:51820/udp']],'env'=>[]]]));
    $b->messages=[];
    $result=$b->importFile($b->update);
    $text=implode("\n",$b->messages);
    if ($result!==false || !str_contains($text,'Порты из копии не отменены') || str_contains($text,'Восстановление прервано')
        || count(array_filter($b->messages, static fn($m) => str_contains($m, 'Порты из копии не отменены')))!==1) $failed[]='ports-undo-failure';
    $b = new class($root,$i) extends BackupPreflightBot {
        public function protocolModuleEnabled(string $service): bool { return $service==='ovpn'; }
        public function importOvpnPki(array $files, bool $locked=false) { return true; }
        public function restartOvpn() { return false; }
        public function ssh($cmd,$service='wg',$wait=true,$log='/dev/null') { return 'VPNBOT_SERVICE_READY'; }
    };
    file_put_contents($b->update,json_encode(['ovpn'=>array_map('base64_encode',$pki)]));
    if ($b->importFile($b->update)!==false || str_contains(end($b->messages),'✅ Восстановление завершено.')) $failed[]='OpenVPN restart';
    $b->validateBackup(['ssl'=>['private'=>$pair['key'], 'public'=>$pair['server'].$pair['ca']]]);
    // Аудит 09.12 № 31: пустой список routes как false допустим, строка или число вместо списка — нет.
    $b->validateBackup(['pac'=>['packagelist'=>false, 'blocklist'=>[]]]);
    $b->validateBackup(['pac'=>['xdrive'=>['service'=>'gdrive', 'secrets'=>['', '']]]]);
    foreach ([false, ['service'=>[]], ['service'=>'unknown'], ['secrets'=>[[]]], ['secrets'=>[1=>'']]] as $drive) {
        try { $b->validateBackup(['pac'=>['xdrive'=>$drive]]); $failed[]='pac.xdrive'; } catch (InvalidArgumentException) {}
    }
    foreach (['packagelist'=>'abc', 'warplist'=>5, 'tunpackage'=>true, 'tunpackageru'=>'abc'] as $key=>$value) {
        try { $b->validateBackup(['pac'=>[$key=>$value]]); $failed[]="pac.$key"; } catch (InvalidArgumentException) {}
    }
    if ($failed) throw new RuntimeException('Повреждённые секции изменили настройки: '.implode(', ',$failed));
    echo "backup_preflight_test OK\n";
} finally { ini_set('error_log',$oldLog); (new BotCleanup)->remove($root); }
class BotCleanup {
    public function remove(string $path): void {
        if (is_dir($path) && !is_link($path)) { foreach (scandir($path) as $n) if ($n!=='.' && $n!=='..') $this->remove("$path/$n"); rmdir($path); }
        else unlink($path);
    }
}
