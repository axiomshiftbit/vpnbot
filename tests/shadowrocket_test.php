<?php

require_once __DIR__ . '/../app/ShadowrocketStore.php';

function checkSr(bool $ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
}
function rejectedSr(callable $fn, string $label): void {
    try { $fn(); } catch (DomainException $e) { return; }
    throw new RuntimeException($label);
}
function zipSr(array $entries, bool $link = false): string {
    $path = tempnam(sys_get_temp_dir(), 'srtest');
    try {
        $zip = new ZipArchive();
        $zip->open($path, ZipArchive::OVERWRITE);
        foreach ($entries as $name=>$data) $zip->addFromString($name, $data);
        if ($link) $zip->setExternalAttributesIndex(0, ZipArchive::OPSYS_UNIX, 0120777 << 16);
        $zip->close();
        return file_get_contents($path);
    } finally { unlink($path); }
}

$conf = "[General]\r\nipv6 = false\r\nupdate-url = https://example.org/rules.conf\r\n[Rule]\r\n"
    . "# RULE-SET,https://example.org/old.list,REJECT\nDOMAIN-SET,https://example.org/dom.list,PROXY\n"
    . "RULE-SET,ip.list,DIRECT,no-resolve\nDOMAIN,site.example,REJECT\nFINAL,PROXY\n";
$files = ['main.conf'=>$conf, 'dom.list'=>".example.com\nexample.net\n", 'ip.list'=>"192.0.2.1\n2001:db8::/32\nIP-ASN,64512\n"];
$bundle = ShadowrocketProfile::upload('rules.zip', zipSr($files));
$deps = ShadowrocketProfile::validate($bundle);
checkSr(ShadowrocketProfile::upload('export.zip', ShadowrocketProfile::archive($files))===$files,'reimport ZIP');
checkSr($deps['main.conf'] === ['dom.list','ip.list'], 'dependencies');
foreach (['../a.list', '/a.list', 'A\\b.list', '.hidden.list', 'a.php', 'A.list.php'] as $name) {
    rejectedSr(fn()=>ShadowrocketProfile::upload('test.zip', zipSr([$name=>'example.net'])), 'unsafe zip');
}
rejectedSr(fn()=>ShadowrocketProfile::upload('test.zip', zipSr(['a.list'=>'b'], true)), 'symlink');
rejectedSr(fn()=>ShadowrocketProfile::upload('test.zip', zipSr(['a.list'=>'a','A.list'=>'b'])), 'collision');
rejectedSr(fn()=>ShadowrocketProfile::upload('a.list', str_repeat('x', 2097153)), 'size');
rejectedSr(fn()=>ShadowrocketProfile::validate(['main.conf'=>$conf]), 'missing list');
foreach (["[Script]\nscript-path = https://example.org", "[MITM]\nenable = true", "[Proxy]\nsecret",
          "[General]\nupdate-url = http://example.org", "[Host]\na = 127.0.0.1",
          "[Rule]\nRULE-SET,../dom.list,PROXY", "[Rule]\nRULE-SET,https://example.org/dom.list?x=1,PROXY",
          "[Rule]\nUNKNOWN,example.com,DIRECT", "[Rule]\nSCRIPT,some,PROXY", "[Rule]\nDOMAIN,a,ss://test"] as $invalid) {
    rejectedSr(fn()=>ShadowrocketProfile::upload('a.conf', "$invalid\nFINAL,DIRECT"), 'unsupported config');
}
foreach (["[Rule]", "RULE-SET,other.list,PROXY", "ss://example.org", "invalid\0", "IP-CIDR,192.0.2.1/40", "DOMAIN,a,https://example.org", "SCRIPT,a"] as $invalid) {
    rejectedSr(fn()=>ShadowrocketProfile::upload('a.list', $invalid), 'unsafe list');
}
rejectedSr(fn()=>ShadowrocketProfile::validate(['dom.list'=>'DOMAIN,a']+$files), 'typed domain set');
rejectedSr(fn()=>ShadowrocketProfile::validate(['ip.list'=>"example.net\n"]+$files), 'plain domains need DOMAIN-SET');
rejectedSr(fn()=>ShadowrocketProfile::upload('mixed.list',"example.net\nDOMAIN,example.org\n"),'mixed domain list');
rejectedSr(fn()=>ShadowrocketProfile::validate(['ip.list'=>"192.0.2.3/50\n"]+$files),'invalid mask');
rejectedSr(fn()=>ShadowrocketProfile::validate(['z.conf'=>str_replace('example.org/dom.list','example.net/dom.list',$conf)]+$files), 'ambiguous same-name URLs');
$rules = "[Rule]\n"
    . "AND,((PROTOCOL,UDP),(DST-PORT,443)),REJECT-NO-DROP\n"
    . "OR,((DOMAIN-WILDCARD,*.example.org),(RULE-SET,ip.list)),PROXY\n"
    . "NOT,((GEOIP,LAN)),DIRECT\nURL-REGEX,^https?://.+/item.+,REJECT\n"
    . "USER-AGENT,App*,REJECT-DROP\nIP-CIDR,2001:db8::/32,DIRECT,no-resolve\nFINAL,DIRECT";
$logical = ['logical.conf'=>$rules,'ip.list'=>$files['ip.list']];
checkSr(ShadowrocketProfile::validate($logical)===['logical.conf'=>['ip.list']], 'nested dependencies');
checkSr(str_contains(ShadowrocketProfile::profile('logical.conf',$rules,'https://example.test/profile',fn()=>'local.list'),
    '(RULE-SET,local.list)'), 'nested rewrite');
foreach (['NOT,((SCRIPT,test))','PROTOCOL,UDP','NOT,((DOMAIN,a),(DOMAIN,b))','AND,((DOMAIN,a))',
    'AND,((DOMAIN,a),(RULE-SET,https://example.org/other.list?x=1))','AND,((DOMAIN,a),(IP-CIDR,::/140))'] as $bad) {
    rejectedSr(fn()=>ShadowrocketProfile::upload('bad.conf',"[Rule]\n$bad,DIRECT\nFINAL,DIRECT"), 'invalid condition');
}
rejectedSr(fn()=>ShadowrocketProfile::upload('bad.conf',"# password = fixture\n[Rule]\nFINAL,DIRECT"),'secret in comment');
rejectedSr(fn()=>ShadowrocketProfile::upload('bad.list',"NOT,((RULE-SET,f.list))"),'list cannot request another file');
echo "profiles ok\n";

if (!extension_loaded('pdo_sqlite')) { echo "SKIP sqlite\n"; return; }
$dir = sys_get_temp_dir() . '/rules-' . bin2hex(random_bytes(6));
$path = "$dir/store.sqlite";
try {
    $db = new ShadowrocketStore($path);
    $sample = "\xEF\xBB\xBF# RULE-SET,old.list,PROXY\r\n[Rule]\n  Rule-Set , old.list , PROXY   # old.list\r\n"
        . "AND,((RULE-SET,https://example.org/old.list),(PROTOCOL,TCP)),DIRECT\rFINAL,DIRECT";
    $db->change($db->stamp(),'upload',['sample.conf'=>$sample,'old.list'=>"DOMAIN,test.example\n"]);
    $db->change($db->stamp(),'rename',[],'old.list','renamed.list');
    $expected = str_replace([' old.list ,','https://example.org/old.list'],[' renamed.list ,','renamed.list'],$sample);
    $draft = $db->files(0);
    checkSr($draft['sample.conf'] === $expected, 'only list references change, keeping BOM, comments, spacing and endings');
    checkSr(ShadowrocketProfile::upload('draft.zip',ShadowrocketProfile::archive($draft))===$draft,'renamed ZIP');
    $db->change($db->stamp(),'discard');
    checkSr((fileperms($path) & 0777) === 0600 && (fileperms($dir) & 0777) === 0700, 'private storage');
    $db->change('initial','upload',['main.conf'=>$conf]);
    rejectedSr(fn()=>$db->change('initial','discard'), 'stale draft');
    rejectedSr(fn()=>$db->change($db->stamp(),'publish'), 'missing dependency');
    checkSr(!$db->profiles() && !$db->revision(), 'no partial publish');
    $db->change($db->stamp(),'upload',$files+['other.conf'=>"[Rule]\nRULE-SET,ip.list,DIRECT\nFINAL,PROXY\n"]);
    $db->change($db->stamp(),'publish');
    $backup = $db->files();
    checkSr($db->profiles() === ['main.conf','other.conf'], 'two profiles');
    $source = bin2hex(random_bytes(16));
    $other = bin2hex(random_bytes(16));
    $key = random_bytes(32);
    $base = 'https://vpn.example.test/pacfixture/sr/';
    $db->assign($source,'main.conf',time()+600,null);
    $db->assign($other,'other.conf',time()+600,null);
    $a = $db->grant($source);
    $b = $db->grant($other);
    $link = ShadowrocketStore::path($a,$key);
    checkSr(str_ends_with($link,'/profile') && !str_contains($link,'.conf'),'nginx reserved extension');
    $ipList = ShadowrocketStore::path($a,$key,ShadowrocketProfile::id('ip.list') . '.list');
    $domList = ShadowrocketStore::path($a,$key,ShadowrocketProfile::id('dom.list') . '.list');
    checkSr(!$db->authenticate($link,random_bytes(32)) && $db->authenticate($link,$key)===$a, 'signature');
    checkSr(!$db->authenticate(str_replace($a['id'],$b['id'],$link),$key), 'different client');
    checkSr(!$db->authenticate(dirname($ipList).'/profile',$key), 'list cannot become profile');
    $get = fn($g,$url,$label='test',$ip='192.0.2.17',$head=false)=>$db->download($g,$url,$key,$base,$label,$ip,$head);
    $profile = $get($a,$link);
    checkSr(!str_contains($profile,'example.org') && str_contains($profile,$base.$link)
        && str_contains($profile,$base.$domList) && str_contains($profile,$base.$ipList.',DIRECT,no-resolve'), 'rewrite only local dependencies');
    checkSr($get($a,$domList)===$files['dom.list'], 'domain list');
    checkSr($get($b,ShadowrocketStore::path($b,$key,basename($domList)))===null, 'scope');
    checkSr($get($a,$ipList,null)===null && $get($a,$link,null)===null, 'blocked');
    $get($a,$link,'test','2001:db8::1',true);
    checkSr($db->totals($source)===['profiles'=>1,'lists'=>1], 'distinct totals and HEAD');
    checkSr($db->log($source,'',1,'deny',0)[0]['n']===2 && $db->log('','main.conf',90,'list',0)[0]['n']===1,'filtered log');
    $db->change($db->stamp(),'rename',[],'ip.list','new.list');
    checkSr($get($a,$ipList)===$files['ip.list'], 'draft is isolated');
    $db->change($db->stamp(),'publish');
    checkSr(!$get($a,$ipList) && str_contains($get($b,ShadowrocketStore::path($b,$key)),ShadowrocketProfile::id('new.list')), 'rename updates both');
    $db->change($db->stamp(),'delete',[],'new.list');
    rejectedSr(fn()=>$db->change($db->stamp(),'publish'), 'no dangling references');
    $db->change($db->stamp(),'discard');
    $db->change($db->stamp(),'rollback',[],'1');
    $db->change($db->stamp(),'publish');
    checkSr($db->files()===$backup && $get($a,$ipList)===$files['ip.list'], 'rollback');
    $db->assign($source,'main.conf',time()+600,$a['id']);
    rejectedSr(fn()=>$db->assign($source,null,0,$a['id']), 'stale revoke');
    checkSr(!$get($a,$link) && !$get($a,$ipList), 'rotation');
    $a = $db->grant($source);
    $url = ShadowrocketStore::path($a,$key);
    $get($a,$url,'one','2606:4700:4700::1111');
    $get($a,$url,'one','2606:4700:4700::1111');
    $calls = 0;
    $db->maintain(function ($ip) use (&$calls) {
        checkSr($ip==='2606:4700:4700::1111','only public IP looked up'); $calls++;
        return ['ts'=>time(),'country'=>'CA','org'=>'Test ISP'];
    });
    checkSr($calls===1 && $db->log($source,'',90,'conf',0)[1][0]['org']==='Test ISP', 'geo once');
    $direct = new PDO('sqlite:'.$path);
    $direct->exec('UPDATE events SET ts=1 WHERE id=(SELECT MIN(id) FROM events)');
    $before = $db->totals($source);
    $db->maintain(fn()=>[]);
    checkSr(!$direct->query('SELECT COUNT(*) FROM events WHERE ts=1')->fetchColumn() && $before===$db->totals($source),'90 day expiry');
    $direct->exec('UPDATE grants SET expires=1');
    $expired = $db->grant($source);
    checkSr(!$get($expired,ShadowrocketStore::path($expired,$key)), 'expired');
    // Как при обновлении с v1, могли сохраниться общие счётчики за период длиннее истории.
    $direct->exec('DROP TABLE file_counts; DROP TABLE sources; DROP TABLE runs; DROP TABLE schedule; PRAGMA user_version=1');
    $db = new ShadowrocketStore($path);
    $details = $db->stats($source,'',0,0)[0];
    checkSr($db->totals($source)===$before && $details['profiles']===$before['profiles']-1 &&
        $db->grant($source)===$expired && $db->files()===$backup,'v1 migration preserves previous totals and grants');
    $db = new ShadowrocketStore($path);
    checkSr($details===$db->stats($source,'',0,0)[0],'migration is idempotent');
    $direct->exec('UPDATE events SET ts=1');
    $db->maintain(fn()=>[]);
    checkSr($details===$db->stats($source,'',0,0)[0] && !$db->stats($source,'',90,0)[0]['n'],'file counters survive timed cleanup');
    $b=$db->grant($other);
    $get($b,ShadowrocketStore::path($b,$key));
    $db->clear($source);
    checkSr(!$db->stats($source,'',0,0)[0]['n'],'explicit clear resets file counters');
    checkSr(!$db->totals($source)['profiles'] && $db->log('','',90,'all',0)[0]['n']>0, 'clear per client');
    $db->change($db->stamp(),'delete',[],'main.conf');
    $db->change($db->stamp(),'publish');
    checkSr(!$db->grant($source) && $db->grant($other), 'deleted profile revoked');
    $db->change($db->stamp(),'upload',$files);
    $db->change($db->stamp(),'publish');
    checkSr(count($db->history())===4 && !$db->grant($source),'bounded history and no revival');
    rejectedSr(fn()=>$db->restore(['bad.conf'=>'nonsense']), 'restore checks');
    checkSr($db->grant($other)!==null,'invalid restore is atomic');
    $logCount = $db->log('','',90,'all',0)[0]['n'];
    $db->restore($backup);
    checkSr(!$db->grant($other) && $db->files()===$backup && $db->log('','',90,'all',0)[0]['n']===$logCount,'restore preserves local log');
    $db->assign($other,'other.conf',time()+60,null);
    $db->revokeAll();
    checkSr(!$db->grant($other) && $db->files()===$backup,'legacy restore revokes without deleting files');
    checkSr(!str_contains(file_get_contents($path),$link),'no plaintext download URLs');
} finally {
    unset($get,$db,$direct);
    foreach (glob("$dir/*") as $file) unlink($file);
    rmdir($dir);
}
echo "shadowrocket ok\n";
