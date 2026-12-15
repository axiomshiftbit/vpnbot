<?php
require __DIR__.'/shadowrocket_fixture.php';
if (!extension_loaded('pdo_sqlite')) { echo "shadowrocket: SKIP sqlite\n"; return; }

$root = sys_get_temp_dir().'/sr-bot-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
    $bot = new ShadowrocketFixture($root,$i);
    $bot->input['chat']=$bot->input['from']=2;
    $bot->press('/sr');
    verifySr(!$bot->buttons && !is_dir("$root/shadowrocket"),'other administrator');
    $bot->input['chat']=$bot->input['from']=1;
    $bot->input_raw['message']['chat']['type']='group';
    $bot->press('/sr');
    verifySr(!$bot->buttons,'no group');
    $bot->input_raw['message']['chat']['type']='private';
    $bot->press('/sr');
    verifySr(in_array('/xray',$bot->buttons,true) && in_array('/sr online',$bot->buttons,true),'VLESS back and online');
    $bot->push('/sr upload ');
    $bot->input += ['reply'=>37,'file_id'=>'fixture','file_name'=>'unauthorized.conf'];
    $bot->upload = "[Rule]\nFINAL,DIRECT\n";
    $bot->adminRole = 'none';
    $bot->reply();
    $bot->adminRole = 'owner';
    $bot->press('/sr');
    verifySr(!str_contains(implode(' ',$bot->buttons),'/sr publish '),'late upload after privilege loss');
    $bot->uploadFile('rules.conf',"[Rule]\nRULE-SET,test.list,PROXY\nFINAL,DIRECT\n");
    verifySr(str_contains($bot->text,'test.list'),'missing file in draft');
    $bot->uploadFile('test.list',"DOMAIN-SUFFIX,example.com\n");
    $bot->push('/sr zip ');
    $bot->press($bot->buttons[1]);
    verifySr(count(ShadowrocketProfile::upload('draft.zip',$bot->zip))===2,'draft export');
    $bot->push('/sr publish ');
    $bot->push('/sr yes ');
    $db = new ShadowrocketStore("$root/shadowrocket/store.sqlite");
    $bot->push('/sr zip ');
    verifySr(ShadowrocketProfile::upload('export.zip',$bot->zip)===$db->files(),'owner ZIP round trip');
    $bot->push('/sr file ');
    $bot->push('/sr log ');
    $bot->push('/sr file ');
    $bot->push('/sr page ');
    verifySr(in_array('/xray',$bot->buttons,true),'file log back to file and VLESS');
    $client = &$bot->xr['inbounds'][0]['settings']['clients'][0];
    $source = ManagedProtocol::xraySource($client);
    $card = $bot->xrayIdentityButtons([[['callback_data'=>'/srXr 0']]],$bot->xr)[0][0]['callback_data'];
    $bot->press($card);
    $bot->push('/srXr 0 pick ');
    verifySr(in_array('♾ Бессрочно',$bot->captions,true),'unlimited available');
    $bot->push('/srXr 0 set ');
    $yes=$bot->button('/sr yes ');
    $bot->press($yes);
    verifySr(preg_match('~<code>(https://vpn\.example\.test/pacfixture/sr/[^<]+)</code>~',$bot->text,$m)===1,'personal URL');
    $url=$m[1];
    $bot->press($yes);
    verifySr(!$bot->text || !str_contains($bot->text,$url),'confirmation consumed');
    $profile = $bot->get($url);
    verifySr(http_response_code()===200 && str_contains($profile,'update-url = '.$url) && !str_contains($profile,$client['id'])
        && !str_contains($profile,$client['subtoken']) && !str_contains($profile,'invalid.example.test'),'no VPN secrets, trusted host');
    verifySr(preg_match('~RULE-SET,(https://[^,]+),PROXY~',$profile,$m)===1,'list URL');
    $list = $m[1];
    verifySr($bot->get($list,['HTTPS'=>'','REMOTE_ADDR'=>'10.10.0.2','HTTP_X_FORWARDED_PROTO'=>'https','HTTP_X_REAL_IP'=>'192.0.2.5'])==="DOMAIN-SUFFIX,example.com\n",'proxy');
    verifySr(!$bot->get($url,['REQUEST_METHOD'=>'HEAD']) && http_response_code()===200, 'HEAD');
    // Аудит 15.12 Н9: занятая блокировка xray не задерживает и не обрывает выдачу.
    $held = fopen($bot->root.'/.lock.xray','c'); flock($held,LOCK_EX); $start = microtime(true);
    verifySr(!$bot->get($url,['REQUEST_METHOD'=>'HEAD']) && http_response_code()===200 && microtime(true)-$start < 2, 'download while the xray lock is held');
    flock($held,LOCK_UN); fclose($held);
    verifySr($db->totals($source)===['profiles'=>1,'lists'=>1] && $bot->lookups===0,'GET only, no geo on download');
    $events = $db->log('','',90,'all',0)[1];
    verifySr(array_column($events,'ip')===['192.0.2.5','2606:4700:4700::1111'],'trusted IP');
    $bot->press('/sr log -');
    verifySr($bot->lookups===0 && str_contains($bot->text,'&lt;A&gt;') && !str_contains($bot->text,$url),'no IP lookup on view');
    $bot->press($card);
    $bot->push('/sr stats ');
    verifySr(str_contains($bot->text,'rules.conf</code> — <b>1') && str_contains($bot->text,'test.list</code> — <b>1')
        && !str_contains($bot->text,$url),'per-file stats');
    $bot->push('/srXr 0 !');
    verifySr(str_starts_with($bot->button('/userXr 0 '),'/userXr 0 !'),'back carries user identity');
    $bot->ip = '';
    $bot->warmGeoCache();
    $bot->press('/sr log '.$source);
    verifySr($bot->lookups===1 && str_contains($bot->text,'🇨🇦') && str_contains($bot->text,'&lt;ISP&gt;'),'async geo');
    verifySr(in_array('🔄 Обновить',$bot->captions,true),'readable refresh');
    $bot->push('/srXr 0 !');
    verifySr(str_contains($bot->text,$url),'back to client');
    foreach ([['HTTPS'=>'','HTTP_X_FORWARDED_PROTO'=>'https'], ['REQUEST_METHOD'=>'POST'], ['QUERY_STRING'=>'unexpected=1']] as $bad) {
        verifySr(!$bot->get($url,$bad) && http_response_code()===404,'method, transport, query');
    }
    foreach (['off'=>true,'device_slot'=>'test','exit_relay'=>'test','traffic'=>100,'time'=>time()-1,'hwid_enabled'=>true,'traffic_off'=>true] as $k=>$v) {
        $client[$k]=$v;
        verifySr(!$bot->get($url,['HTTP_X_HWID'=>'test']) && !$bot->get($list) && http_response_code()===404,'blocked '.$k);
        unset($client[$k]);
    }
    $bot->srPac['hwid_limit_enabled']=true;
    verifySr(!$bot->get($url) && !file_exists($bot->hwid),'HWID has no side effects');
    $bot->srPac['hwid_limit_enabled']=false;
    $bot->enabled=false;
    verifySr(!$bot->get($url),'module disabled');
    $bot->enabled=true;
    $domain = $bot->srPac['domain'];
    foreach (['bad..example.test','127.0.0.1','host.example.org/other',''] as $badDomain) {
        $bot->srPac['domain']=$badDomain;
        verifySr(!$bot->get($url),'invalid configured domain');
    }
    $bot->srPac['domain']=$domain;
    $bot->tls=false;
    verifySr(!$bot->get($url),'TLS missing');
    $bot->tls=true;
    $bot->xr['inbounds'][0]['settings']['clients'][]=$client;
    verifySr(!$bot->get($url),'ambiguous identity');
    array_pop($bot->xr['inbounds'][0]['settings']['clients']);
    $old=$client;
    $client=['id'=>Bot::xrayUuid(),'email'=>'replacement'];
    $bot->press($card);
    verifySr(!$bot->get($url) && $bot->text==='stale','stale index');
    $client=$old;
    $bot->press($card);
    $bot->push('/srXr 0 revoke');
    $bot->push('/sr yes ');
    verifySr(!$bot->get($url) && !$bot->get($list) && !$db->grant($source),'revoked');
    verifySr(in_array('sr-list',$bot->scopes,true) && in_array('sr-miss',$bot->scopes,true) && in_array('sr-conf',$bot->scopes,true),'independent limits');
    $bot->press('/sr log -');
    $bot->push('/sr log - 7 ');
    $bot->push('/sr log - 7 deny');
    verifySr(str_contains($bot->text,'⛔') && !str_contains($bot->text,'✓'),'log filters');
    $bot->push('/sr clear -');
    $bot->push('/sr yes ');
    verifySr(!$db->totals($source)['profiles'] && !$db->log('','',90,'all',0)[0]['n'],'clear confirmed');
    foreach (['7','30','90','365','0'] as $period) {
        $bot->press($card);
        $bot->push('/srXr 0 pick ');
        $start = time();
        $bot->push('/srXr 0 set '.ShadowrocketProfile::id('rules.conf').' '.$period.' !');
        $bot->push('/sr yes ');
        $g = $db->grant($source);
        verifySr($period==='0' ? $g['expires']===0 && str_contains($bot->text,'Бессрочно') :
            ($g['expires'] >= $start + $period*86400 && $g['expires'] <= time()+$period*86400),'duration '.$period);
        verifySr((bool)preg_match('~<code>(https://[^<]+)</code>~',$bot->text,$m),'duration link');
        $issued = $m[1];
        verifySr((bool)$bot->get($issued),'duration GET');
    }
    $client['time']=time()-1;
    verifySr(!$bot->get($issued),'no expiry still enforces client expiry');
    unset($client['time']);
    verifySr((bool)$bot->get($issued),'client renewed');
    for ($n=0;$n<9;$n++) $bot->get($issued);
    $bot->press('/sr log '.$source);
    $bot->push('/sr log '.$source.' 90 all 1');
    verifySr(in_array('🔄 Обновить',$bot->captions,true) && in_array('2/3',$bot->captions,true),'event pages');
    $bot->press('/sr stats '.$source.' 0');
    verifySr(str_contains($bot->text,'rules.conf</code> — <b>15</b>') && str_contains($bot->text,'Отказов — 1'),'lifetime stats');
    $bot->language='en';
    $bot->press('/sr log -');
    verifySr(in_array('🔄 Refresh',$bot->captions,true) && !str_contains($bot->text,'скачиваний'),'English log');
    $bot->language='ru';
    $bot->validateBackup(['shadowrocket'=>$db->files()]);
    try { $bot->validateBackup(['shadowrocket'=>['bad.conf'=>'[Proxy]']]); throw new RuntimeException('bad backup accepted'); }
    catch (InvalidArgumentException $e) {}
    $bot->press('/sr');
    $bot->press('/sr file '.$db->stamp().' '.ShadowrocketProfile::id('test.list'));
    $bot->push('/sr delete ');
    $bot->push('/sr yes ');
    verifySr($db->draft() && isset($db->files()['test.list']) && !isset($db->files(0)['test.list'])
        && str_contains($bot->text,'rules.conf') && in_array('Применить черновик',$bot->captions,true),'explain missing dependency');
    $bot->push('/sr publish ');
    verifySr(str_contains($bot->text,'test.list') && str_contains($bot->text,'rules.conf')
        && !str_contains(implode(' ',$bot->buttons),'/sr yes '),'broken draft cannot be confirmed');
    $bot->push('/sr recover ');
    $bot->push('/sr publish ');
    $bot->push('/sr yes ');
    verifySr(!$db->draft() && isset($db->files()['test.list']),'recover one list');
    $bot->uploadFile('unused.list',"DOMAIN,demo.example\n");
    $bot->push('/sr publish ');
    $bot->push('/sr yes ');
    $bot->press('/sr file '.$db->stamp().' '.ShadowrocketProfile::id('unused.list'));
    $bot->push('/sr delete ');
    $bot->push('/sr yes ');
    $bot->push('/sr publish ');
    $bot->push('/sr yes ');
    verifySr(!$db->draft() && !isset($db->files()['unused.list']),'deleting an unused list can be applied');
    $bot->press('/sr');
    $bot->push('/sr wipe ');
    $cancelled=$bot->button('/sr yes ');
    $bot->press(end($bot->buttons));
    $bot->press($cancelled);
    verifySr(count($db->files())===2,'cancel wipe invalidates confirmation');
    $bot->press('/sr');
    $bot->push('/sr wipe ');
    $confirm=$bot->button('/sr yes ');
    $db->change($db->stamp(),'delete',[],'test.list');
    $bot->press($confirm);
    verifySr($db->draft() && $db->files(),'stale wipe');
    $bot->press('/sr');
    $bot->push('/sr wipe ');
    $bot->push('/sr yes ');
    verifySr(!$db->files() && !$db->draft() && !$db->grant($source) && !$bot->get($issued)
        && $db->totals($source)['profiles']===15,'wipe keeps logs only');
    $many=[];
    for ($n=0;$n<64;$n++) $many[str_pad((string)$n,2,'0',STR_PAD_LEFT) . str_repeat('Я',71) . '.conf'] = "[Rule]\nFINAL,DIRECT\n";
    $db->restore($many);
    $bot->press($card);
    $bot->push('/srXr 0 page 1');
    $bot->push('/srXr 0 pick ');
    $bot->press(end($bot->buttons));
    verifySr(in_array('2/11',$bot->captions,true),'back from duration preserves page');
    $bot->press('/sr page 10');
    $bot->push('/sr file ');
    $bot->press(end($bot->buttons));
    verifySr(in_array('11/11',$bot->captions,true),'file back to last page');
    $bot->press('/sr help');
    verifySr(str_contains($bot->text,'GitHub') && in_array('/sr',$bot->buttons,true),'new help');
} finally {
    unset($db);
    foreach (glob("$root/shadowrocket/*") as $file) unlink($file);
    if (is_dir("$root/shadowrocket")) rmdir("$root/shadowrocket");
    foreach (array_merge(glob("$root/*"),glob("$root/.lock.*")) as $file) unlink($file);
    rmdir($root);
}
echo "shadowrocket bot ok\n";
