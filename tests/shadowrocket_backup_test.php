<?php
require __DIR__ . '/shadowrocket_fixture.php';
if (!extension_loaded('pdo_sqlite')) { echo "shadowrocket: SKIP sqlite\n"; return; }

$root = sys_get_temp_dir().'/sr-backup-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
    $bot = new ShadowrocketFixture($root,$i);
    $db = new ShadowrocketStore("$root/shadowrocket/store.sqlite");
    $restore = static function (array $copy) use ($bot,$db) {
        $bot->validateBackup($copy);
        $db->restore($copy['shadowrocket'],$copy['shadowrocket_online'] ?? null,$copy['shadowrocket_draft'] ?? null);
    };
    $profile = ['main.conf'=>"[Rule]\nDOMAIN-SET,site.list,PROXY\nFINAL,DIRECT\n"];
    $list = ['site.list'=>"one.example\n"];
    $db->change($db->stamp(),'upload',$profile);
    $copy = $db->backup();
    $db->wipe($db->wipeStamp());
    $restore($copy);
    verifySr(!$db->history() && !$db->files() && $db->draft() && $db->files(0)===$profile,'first unfinished upload stays private');
    $bot->press('/sr');
    $bot->push('/sr publish ');
    verifySr(str_contains($bot->text,'site.list') && !$db->profiles(),'publication still requires dependencies');
    $db->change($db->stamp(),'upload',$list);
    $db->change($db->stamp(),'publish');
    $old = $db->backup();
    verifySr(!array_key_exists('shadowrocket_draft',$old),'backwards compatible without draft');

    $db->change($db->stamp(),'upload',['site.list'=>"two.example\n"]);
    $draft = $db->files(0);
    $copy = $db->backup();
    $ref = ['sha256'=>hash('sha256',$profile['main.conf'])];
    verifySr($copy['shadowrocket_draft']===['main.conf'=>$ref,'site.list'=>"two.example\n"],'unchanged files use checksums');
    $restore($copy);
    verifySr($db->files()===$profile+$list && $db->files(0)===$draft && $copy===$db->backup(),'separate and repeatable');
    $bot->press('/sr');
    $bot->push('/sr publish ');
    verifySr($db->files()===$profile+$list,'confirmation required');
    $bot->push('/sr yes ');
    verifySr($db->files()===$draft && !$db->draft(),'explicit publish after restore');

    $db->change($db->stamp(),'delete',[],'main.conf');
    $db->change($db->stamp(),'delete',[],'site.list');
    $empty = $db->backup();
    $restore($empty);
    verifySr($db->draft() && $db->files(0)===[] && $db->files()===$draft,'intentional empty draft');
    $restore($old);
    verifySr(!$db->draft() && $db->files()===$profile+$list,'older backup without draft');
    $db->assign('client','main.conf',0,null);
    $stamp = $db->stamp();
    foreach ([null,false,'bad',['main.conf'=>null],['main.conf'=>['sha256'=>str_repeat('0',64)]],
        ['unknown.conf'=>$ref],['main.conf'=>$ref+['extra'=>1]],['../site.list'=>"bad.example\n"],
        ['main.conf'=>"[Proxy]\n"],['site.list'=>"bad\x00line"],array_fill(0,65,'x')] as $broken) {
        try {
            $restore(['shadowrocket_draft'=>$broken]+$copy);
            throw new RuntimeException('bad draft accepted');
        } catch (InvalidArgumentException) {}
    }
    try {
        $bot->validateBackup(['pac'=>[],'shadowrocket_draft'=>[]]);
        throw new RuntimeException('draft without working section accepted');
    } catch (InvalidArgumentException) {}
    try {
        $db->restore(['main.conf'=>"[Rule]\nFINAL,DIRECT\n"],null,$copy['shadowrocket_draft']);
        throw new RuntimeException('reference to other revision accepted');
    } catch (DomainException) {}
    verifySr($db->stamp()===$stamp && $db->backup()===$old && $db->grant('client')!==null,'bad snapshots leave existing data intact');
} finally {
    unset($restore,$db);
    foreach (glob("$root/shadowrocket/*") as $file) unlink($file);
    if (is_dir("$root/shadowrocket")) rmdir("$root/shadowrocket");
    foreach (glob("$root/.lock.*") as $file) unlink($file);
    rmdir($root);
}
echo "shadowrocket backup ok\n";
