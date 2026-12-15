<?php
require __DIR__ . '/shadowrocket_fixture.php';
if (!extension_loaded('pdo_sqlite')) { echo "shadowrocket: SKIP sqlite\n"; return; }

class OnlineFixture extends ShadowrocketFixture
{
    public array $remote = [], $requests = [];
    public array $edits = [];
    public function request($method,$data,$json_header=0) {
        verifySr($method==='editMessageText' && (string)$data['chat_id']==='1' && $data['message_id']===11,'edit original owner menu only');
        $this->edits[]=$data['text'];
        return ['ok'=>false,'error_code'=>400,'description'=>'Bad Request: message to edit not found'];
    }
    public bool $apply = true;
    public function setPacConf(array $pac) { $this->srPac = $pac; return true; }
    public function restartXray($x,$norestart=false) {
        if (!$this->apply) return false;
        $this->xr = $x;
        return true;
    }
    protected function srFetch(string $url, array $old, int $limit, float $deadline): array
    {
        $this->requests[]=$url;
        $raw=$this->remote[$url] ?? null;
        if ($raw===null) throw new DomainException('HTTP 404');
        if ($raw instanceof Throwable) throw $raw;
        if (strlen($raw)>$limit) throw new DomainException('size');
        $etag=hash('sha256',$raw);
        return [($old['etag'] ?? '')===$etag ? null : $raw,['etag'=>$etag]];
    }
    public function safeExtUrlIps(string $url): array { return []; }
    public function blocked(string $url): void { parent::srFetch($url,[],10,microtime(true)+1); }
    public function add(string $url): void
    {
        $this->press('/sr online');
        $this->push('/sr add');
        $this->input['reply']=37;
        $this->input['message']=$url;
        $this->reply();
    }
}

function rejectSource(callable $fn): void {
    try { $fn(); } catch (DomainException $e) { return; }
    throw new RuntimeException('invalid source accepted');
}

$root = sys_get_temp_dir().'/sr-online-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
    $bot = new OnlineFixture($root,$i);
    $db = new ShadowrocketStore("$root/shadowrocket/store.sqlite");
    $bot->xr['inbounds'][0]['streamSettings'] = ['security'=>'reality','sockopt'=>['acceptProxyProtocol'=>true],
        'realitySettings'=>['target'=>'10.10.1.2:443','xver'=>0]];
    $bot->press('/sr log -');
    $bot->push('/sr proxy ');
    $yes = $bot->button('/sr yes ');
    $bot->xr['inbounds'][0]['streamSettings']['realitySettings']['target']='outside.example:443';
    $bot->press($yes);
    verifySr(!isset($bot->srPac['reality']),'stale confirmation cannot change external destination');
    $bot->press('/sr log -');
    verifySr(!in_array('/sr proxy -',$bot->buttons,true),'not available on external REALITY');
    $bot->xr['inbounds'][0]['streamSettings']['realitySettings']['target']='10.10.1.2:443';
    foreach ([false,true] as $accept) {
        $bot->apply=$accept;
        $bot->press('/sr log -');
        $bot->push('/sr proxy ');
        $bot->push('/sr yes ');
        $rs=$bot->xr['inbounds'][0]['streamSettings']['realitySettings'];
        verifySr($accept ? ($bot->srPac['reality']['xver']===1 && $rs['xver']===1 && $rs['dest']==='10.10.0.2:443' && !isset($rs['target']))
            : (!isset($bot->srPac['reality']) && !$rs['xver']),'enable PROXY protocol or roll back');
    }
    $legacy = "http {\n    location /pacabcd {\n        proxy_set_header X-Real-IP \$remote_addr;\n    }\n}\n";
    $migrated=Bot::nginxShadowrocketPeer($legacy);
    verifySr(str_contains($migrated,'X-Real-IP $vpnbot_sr_peer;') && Bot::nginxShadowrocketPeer($migrated)===$migrated,'existing installation upgraded once');
    $base = 'https://raw.githubusercontent.com/example/rules/refs/heads/main';
    $raw = "$base/config/main.conf";
    $list = "$base/lists/direct.list";
    $other = 'https://github.com/example/extra/releases/latest/download/extra.list';
    $blob = 'https://github.com/example/rules/blob/refs/heads/main/config/main.conf';
    verifySr(ShadowrocketGithub::url($blob)===$raw && ShadowrocketGithub::url($other)===$other,'public URL formats');
    foreach (['http://github.com/a/b/raw/main/a.list','https://github.com.evil.test/o/r/blob/v/a.list',
        'https://github.com@localhost/o/r/raw/v/a.list','https://localhost/a.list','https://[::1]/a.list',
        "$raw?v=1","$raw#frag","$base/%2e%2e/a.conf","$base/dir%2fa.conf","$base/a.zip",
        "$base/a.list\nX-Test", "$base/invalid%00.list",'https://github.com/a/b/settings/a.list'] as $bad) {
        rejectSource(fn()=>ShadowrocketGithub::url($bad));
    }
    rejectSource(fn()=>ShadowrocketGithub::resolve($raw,'../../bad.list'));
    rejectSource(fn()=>ShadowrocketGithub::resolve($raw,'//evil.test/a.list'));
    rejectSource(fn()=>$bot->blocked($raw));
    $bot->remote = [
        $raw=>"[Rule]\n# RULE-SET,https://invalid.test/ignored.list,PROXY\nRULE-SET,../lists/direct.list,DIRECT\n"
            ."DOMAIN-SET,./site.list,PROXY\nRULE-SET,$other,PROXY\nFINAL,DIRECT\n",
        $list=>"DOMAIN,a.example\n","$base/config/site.list"=>"example.org\n",$other=>"IP-CIDR,192.0.2.0/24\n"
    ];
    $bot->input['chat']=$bot->input['from']=2;
    $bot->press('/sr online');
    verifySr(!$bot->buttons,'nonowner cannot open online menu');
    $bot->input['chat']=$bot->input['from']=1;
    $bot->add($blob);
    verifySr(str_contains($bot->text,'очереди') && count($db->sources())===1 && !$db->files(),'background job');
    rejectSource(fn()=>$db->addSource($raw));
    rejectSource(fn()=>$db->requestCheck());
    $bot->withLock('shadowrocket-sync',fn()=>$bot->checkShadowrocketUpdates());
    verifySr(!$bot->requests && $db->source(1)['job'],'concurrent worker excluded');
    $bot->checkShadowrocketUpdates();
    $files=$db->files();
    verifySr(!$bot->reports && count($bot->edits)===1 && str_contains($bot->edits[0],'extra.list')
        && !str_contains($bot->edits[0],'https://'),'completion edits original message without a second notification');
    $db->change($db->stamp(),'upload',['manual.conf'=>"[Rule]\nRULE-SET,direct.list,DIRECT\nFINAL,PROXY\n"]);
    $initial = $bot->remote[$raw];
    $bot->remote[$raw]="[Rule]\nFINAL,PROXY\n";
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->files()===$files && isset($db->files(0)['direct.list']) && $db->source(1)['error'],'draft-only dependency preserved');
    $db->change($db->stamp(),'upload',['partial.conf'=>"[Rule]\nRULE-SET,missing.list,DIRECT\nFINAL,PROXY\n"]);
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->files()===$files && isset($db->files(0)['direct.list']) && $db->source(1)['error'],'no new missing dependency in incomplete draft');
    $db->change($db->stamp(),'discard');
    $bot->remote[$raw]=$initial;
    verifySr(count($files)===4 && $files['direct.list']===$bot->remote[$list] && !$bot->reports
        && count($bot->edits)===1,'background checks leave the menu alone');
    verifySr(!$db->totals('')['lists'] && !$db->log('','',90,'all',0)[0]['n'],'imports not counted as downloads');
    $bot->press('/sr online');
    $bot->push('/sr sources');
    $bot->push('/sr source ');
    $bot->push('/sr check ');
    $rev=$db->revision();
    $bot->checkShadowrocketUpdates();
    verifySr($db->revision()===$rev && count($bot->requests)===10 && str_contains(end($bot->edits),'Изменений нет'),'304 checks all files');
    $db->change($db->stamp(),'upload',['local.list'=>"DOMAIN,local.example\n"]);
    $bot->remote[$list]="DOMAIN,b.example\n";
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->draft() && !isset($db->files()['local.list']) && isset($db->files(0)['local.list'])
        && $db->files(0)['direct.list']===$bot->remote[$list] && $db->files()['direct.list']===$bot->remote[$list],'nonconflicting draft rebased');
    $db->change($db->stamp(),'upload',['partial.conf'=>"[Rule]\nRULE-SET,missing.list,DIRECT\nFINAL,PROXY\n"]);
    $bot->remote[$list]="DOMAIN,updated.example\n";
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->files()['direct.list']===$bot->remote[$list] && isset($db->files(0)['partial.conf'])
        && $db->files(0)['direct.list']===$bot->remote[$list],'independent update preserves incomplete draft');
    $db->change($db->stamp(),'upload',['direct.list'=>"DOMAIN,draft.example\n"]);
    $bot->remote[$list]="DOMAIN,c.example\n";
    $before=[$db->files(),$db->files(0),$db->stamp()];
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr([$db->files(),$db->files(0),$db->stamp()]===$before && str_contains($db->source(1)['error'],'черновика'),'draft conflict');
    $db->change($db->stamp(),'discard');
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->files()['direct.list']===$bot->remote[$list],'retry deferred update');
    $before=$db->files();
    $saved=$bot->remote;
    $bot->remote[$raw]=str_replace('FINAL,DIRECT','FINAL,PROXY',$bot->remote[$raw]);
    foreach ([null,new DomainException('HTTP 429'),new DomainException('Timeout'),new RuntimeException('private diagnostic'),
        "DOMAIN,a\n<script>","[Script]\ntest",str_repeat('x',2097153)] as $broken) {
        $bot->remote[$other]=$broken;
        $bot->press('/sr check 1');
        $bot->checkShadowrocketUpdates();
        verifySr($db->files()===$before && $db->source(1)['error']!=='' && !$bot->reports && !str_contains(end($bot->edits),'private diagnostic'),'failure keeps old release');
    }
    $bot->remote=$saved;
    $bot->remote[$raw]="[Rule]\nRULE-SET,https://127.0.0.1/unsafe.list,PROXY\nFINAL,DIRECT";
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr($db->files()===$before && end($bot->requests)===$raw,'non-GitHub dependency rejected before fetch');
    $bot->remote=$saved;
    $bot->remote[$raw]=str_replace('FINAL,DIRECT','FINAL,PROXY',$bot->remote[$raw]);
    $db->requestCheck();
    $bot->checkShadowrocketUpdates();
    verifySr(str_contains($db->files()['main.conf'],'FINAL,PROXY'),'new configuration');
    $bot->remote["$base/direct.list"]="DOMAIN,other.example\n";
    $bot->add("$base/direct.list");
    $bot->checkShadowrocketUpdates();
    verifySr($db->source(2)['error'] && $db->files()['direct.list']===$saved[$list],'conflicting sources');
    $bot->press('/sr source 2');
    $bot->push('/sr unlink ');
    $bot->push('/sr yes ');
    verifySr(count($db->sources())===1,'unlink');
    $bot->remote["$base/single.list"]="DOMAIN,single.example\n";
    $bot->add("$base/single.list");
    $bot->checkShadowrocketUpdates();
    verifySr(isset($db->files()['single.list']),'single file');
    $bot->press('/sr source 3');
    $bot->push('/sr pause ');
    verifySr(!$db->source(3)['enabled'],'pause');
    $bot->push('/sr resume ');
    $bot->press('/sr online');
    $bot->push('/sr check');
    $job=$db->source(1)['job'];
    verifySr($job && $job===$db->source(3)['job'],'common manual run');
    $edits=count($bot->edits);
    $bot->checkShadowrocketUpdates();
    verifySr(count($bot->edits)===$edits,'no intermediate notification');
    $bot->push('/sr online');
    $bot->checkShadowrocketUpdates();
    verifySr(!$bot->reports && count($bot->edits)===$edits,'back before completion preserves the current screen');
    verifySr(count($db->run($job)['results'])===2 && !$db->run($job)['pending'],'batch complete');
    $bot->press('/sr runs');
    $bot->push('/sr run ');
    verifySr(str_contains($bot->text,'single.list') && str_contains($bot->text,'main.conf'),'report lists both sources');
    $bot->press('/sr summary');
    verifySr(str_contains($bot->text,'Ошибок'),'source summary');
    $now=strtotime('2028-01-31 12:00:00');
    foreach (['6h'=>21600,'12h'=>43200,'1d'=>86400,'3d'=>259200,'7d'=>604800,'14d'=>1209600,'month'=>2505600,'off'=>0] as $period=>$elapsed) {
        $db->setPeriod($period,$now);
        $db = new ShadowrocketStore("$root/shadowrocket/store.sqlite");
        verifySr($db->schedule()['next']===($elapsed?$now+$elapsed:0) && !$db->pending($now+$elapsed-1),'persistent schedule '.$period);
        if (!$elapsed) {
            verifySr(!$db->pending($now+99999999),'manual only');
            continue;
        }
        $s=$db->pending($now+$elapsed);
        verifySr($s && $db->run($s['job'])['reason']==='auto','scheduled job '.$period);
        $bot->checkShadowrocketUpdates();
        $bot->checkShadowrocketUpdates();
        verifySr(!$db->pending($now+$elapsed),'one execution '.$period);
    }
    rejectSource(fn()=>$db->setPeriod('invalid',time()));
    $bot->press('/sr period');
    $bot->push('/sr period 14d');
    verifySr($db->schedule()['period']==='14d','schedule UI');
    $db->requestCheck();
    $s=$db->pending(time());
    $backup=$db->backup();
    $bot->validateBackup($backup);
    verifySr(!str_contains(json_encode($backup),'etag'),'HTTP validators not in backup');
    $invalid=$backup;
    $invalid['shadowrocket_online']['sources']['http://localhost/x.list']=[];
    try { $bot->validateBackup($invalid); throw new RuntimeException('unsafe source in backup'); }
    catch (InvalidArgumentException) {}
    $db->wipe($db->wipeStamp());
    verifySr(!$db->finish($s,['stale.list'=>'example.net'],[]) && !$db->sources() && !$db->files(),'no revival after wipe');
    $bot->checkShadowrocketUpdates();
    verifySr(!$db->files(),'queue cleared');
    $db->restore($backup['shadowrocket'],$backup['shadowrocket_online']);
    verifySr($db->backup()===$backup && !array_sum(array_column($db->sources(),'enabled'))
        && !$db->pending(time()+20*86400),'backup restores sources without authorizing network activity');
    foreach ([1, 3] as $writer) {
        foreach ([false, true] as $remove) {
            $shared = new ShadowrocketStore("$root/shadowrocket/shared-$writer-".(int)$remove.".sqlite");
            $sync = static function ($version) use ($shared) {
                $src = $shared->pending(time());
                [$files,$manifest] = ShadowrocketGithub::collect($src,$shared->files(),static fn($url) => [
                    str_ends_with($url,'.list') ? "DOMAIN,$version.example\n" : "[Rule]\nRULE-SET,shared.list,PROXY\nFINAL,DIRECT\n", []
                ]);
                $run = $shared->finish($src,$files,$manifest);
                return $run['results'][0]['error'];
            };
            for ($k=1;$k<=3;$k++) {
                $shared->addSource("https://raw.githubusercontent.com/example/repo/main/p$k.conf");
                verifySr($sync('a')==='','initial shared list');
            }
            $reader = 4-$writer;
            $shared->editSource($reader,'pause');
            $shared->requestCheck($writer);
            verifySr($sync('b')==='','second shared version');
            if ($remove) $shared->editSource($writer,'remove');
            $shared->editSource($reader,'resume');
            $shared->requestCheck($reader);
            verifySr($sync('c')==='' && $shared->files()['shared.list']==="DOMAIN,c.example\n",'third version after resume or owner removal');
            $shared->change($shared->stamp(),'upload',['shared.list'=>"DOMAIN,manual.example\n"]);
            $shared->change($shared->stamp(),'publish');
            $shared->requestCheck(2);
            verifySr($sync('d')!=='' && $shared->files()['shared.list']==="DOMAIN,manual.example\n",'preserve genuine local edit');
            unset($sync, $shared);
        }
    }
} finally {
    unset($db);
    foreach (glob("$root/shadowrocket/*") as $file) unlink($file);
    if (is_dir("$root/shadowrocket")) rmdir("$root/shadowrocket");
    foreach (glob("$root/.lock.*") as $file) unlink($file);
    rmdir($root);
}
echo "shadowrocket online ok\n";
