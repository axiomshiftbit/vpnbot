<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';

class ReleaseFixture extends Bot
{
    public array $sent = [], $queued = [];
    public int $fail = 0, $backups = 0, $fetches = 0;
    public bool $auto = false, $backupOk = true, $disableDuringBackup = false, $queueOk = true;
    public function __construct(public string $root, array $strings) {
        $this->lockDir = "$root/"; $this->update = "$root/json"; $this->language = 'ru'; $this->i18n = $strings;
        $this->input = ['chat'=>9];
    }
    protected function administrativeConfig(): array { return ['admin'=>[1,2]]; }
    protected function updateRepository(): string { return "$this->root/local"; }
    protected function fetchUpdates(): void { $this->fetches++; parent::fetchUpdates(); }
    public function changelogUrl(): string { return 'https://example.test/changes'; }
    public function getPacConf() { return ['autoupdate'=>$this->auto]; }
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {
        $ok = count($this->sent)+1 !== $this->fail;
        $this->sent[] = [$chat, $text, (bool)$button, $ok];
        return ['ok'=>$ok, 'parameters'=>['retry_after'=>10]];
    }
    public function pinBackup($file=false) {
        $this->backups++;
        if ($this->disableDuringBackup) $this->auto = false;
        return $this->backupOk && $this->writePrivateKey($file,'{}');
    }
    public function queueUpdateCommand(string $command, array $draft): bool {
        if (!$this->queueOk) return false;
        $this->queued[] = [$command,$this->input['from']];
        return $this->writePrivateKey("$this->root/pipe",$command);
    }
}
$root = sys_get_temp_dir().'/release-test-'.bin2hex(random_bytes(8));
mkdir($root,0700);
$checks = 0;
$check = static function ($ok, string $name) use (&$checks) {
    if (!$ok) throw new RuntimeException($name);
    $checks++;
};
$git = static function (string $repo, string ...$args) use ($root): string {
    $cmd = ['git','-C',"$root/$repo",'-c','user.name=fixture','-c','user.email=fixture@example.test','-c','commit.gpgSign=false','-c','gc.auto=0',...$args];
    exec(implode(' ',array_map('escapeshellarg',$cmd)).' 2>/dev/null', $out, $rc);
    if ($rc) throw new RuntimeException('fixture git');
    return implode("\n",$out);
};
try {
    putenv('VPNBOT_TAG=dev');
    foreach (['remote','local'] as $dir) {
        mkdir("$root/$dir",0700);
        $git($dir,'init','-q','-b','dev');
    }
    file_put_contents("$root/remote/version", "unchanged\n");
    $git('remote','add','version');
    $git('remote','commit','-qm','base');
    $git('local','remote','add','origin',"$root/remote");
    $git('local','fetch','-q','origin');
    $git('local','merge','-q','--ff-only','origin/dev');
    $run = static function (array $options=[]) use ($root,$i) {
        $bot = new ReleaseFixture($root,$i);
        foreach ($options as $k=>$v) $bot->$k = $v;
        $bot->checkVersion();
        return $bot;
    };
    $check(!$run()->sent, 'no change');
    $git('remote','commit','--allow-empty','-qm','more <b> & '.str_repeat('x',8000));
    $git('remote','commit','--allow-empty','-qm','<test> & '.str_repeat('&',1300));
    $bot = $run(['fail'=>1]);
    $check($bot->fetches===1 && count($bot->sent)===1 && !$bot->sent[0][3] && !file_exists("$root/notification-progress.json"),'failed delivery');
    $bot->checkVersion();
    $check($bot->fetches===1, 'retry delay');
    $bot = $run();
    $check(count($bot->sent)===1 && $bot->sent[0][0]===1 && $bot->sent[0][2] && $bot->sent[0][3]
        && str_contains($bot->sent[0][1],'&lt;test&gt; &amp;') && strlen($bot->sent[0][1]) < 4096, 'same version, owner only, escaped');
    $check(!$run()->sent, 'durable acknowledgement');
    for ($n=0;$n<6;$n++) $git('remote','commit','--allow-empty','-qm',"$n <".str_repeat('&',500));
    $bot = $run(['fail'=>2]);
    $check(count($bot->sent)===2 && !$bot->sent[0][2] && $bot->sent[0][3] && !$bot->sent[1][3], 'partial');
    $again = $run();
    $check($again->sent[0][1] === $bot->sent[1][1] && end($again->sent)[2], 'resume');
    $parts = array_merge([$bot->sent[0]], $again->sent);
    $check(count(array_filter(array_column($parts,2)))===1 && max(array_map('strlen',array_column($parts,1)))<=4096, 'chunking');
    $normalize = new ReflectionMethod(Bot::class,'releaseText');
    $check($normalize->invoke(null,"\xEF\xBB\xBFПривет") === 'Привет'
        && $normalize->invoke(null,mb_convert_encoding('Привет','Windows-1251','UTF-8'))==='Привет', 'encoding');
    // Check the delivery ledger independently of the single-owner production policy.
    $notes = new ReflectionMethod(Bot::class, 'sendReleaseNotes');
    $range = (new ReflectionMethod(Bot::class, 'releaseRange'))->invoke(null, "$root/local");
    $bot = new ReleaseFixture($root,$i); $bot->fail=count($parts)+1;
    $check(!$notes->invoke($bot,$range,[3,4]) && array_column($bot->sent,0) === [...array_fill(0,count($parts),3),4], 'independent delivery');
    $bot = new ReleaseFixture($root,$i);
    $check($notes->invoke($bot,$range,[3,4]) && array_unique(array_column($bot->sent,0))===[4], 'resume recipient');
    $target = 'dev:'.$git('remote','rev-parse','HEAD');
    file_put_contents("$root/update_pid",'1'); touch("$root/pipe");
    $check(!$run()->backups && !file_exists("$root/release-check"),'disabled');
    $auto = ['auto'=>true];
    $bot = $run($auto);
    $check(!$bot->backups && !$bot->queued && file_get_contents("$root/release-check")===$target, 'not ready');
    $waiting = $bot;
    file_put_contents("$root/release-ready",'master:'.str_repeat('a',40));
    $check(!$run($auto)->backups, 'wrong release');
    file_put_contents("$root/release-ready",$target);
    file_put_contents("$root/branch",'master');
    $check(!$run($auto)->backups, 'branch switch');
    unlink("$root/branch");
    putenv('VPNBOT_TAG=sha-locked');
    $check(!$run($auto)->backups, 'pin');
    putenv('VPNBOT_TAG=dev');
    $bot = $run($auto+['backupOk'=>false]);
    $check(!$bot->queued && !file_exists("$root/json.auto"), 'backup failure');
    (new ReflectionProperty(Bot::class,'nextVersionCheck'))->setValue($bot,0); $bot->checkVersion();
    $check($bot->backups===2 && count($bot->sent)===1 && str_contains($bot->sent[0][1],'Автообновление отложено'), 'backup failure is reported once');
    $check(!$run($auto+['disableDuringBackup'=>true])->queued && !file_exists("$root/json.auto"), 'cancelled');
    $check(!$run($auto+['queueOk'=>false])->queued && !file_exists("$root/json.auto"), 'queue failure');
    $waiting->checkVersion(); $bot = $waiting;
    $check($bot->queued===[["auto:$target",1]] && $bot->input===['chat'=>9] && !$bot->sent, 'enabled after release');
    $check(!$run($auto)->backups, 'worker busy');
    file_put_contents("$root/pipe",'');
    rename("$root/remote","$root/offline");
    $check(!$run($auto)->backups, 'fetch error ignores cached ref');
    rename("$root/offline","$root/remote");
    $git('local','commit','--allow-empty','-qm','local');
    $git('remote','commit','--allow-empty','-qm','other');
    $bot = $run($auto);
    $check(!$bot->sent && !$bot->backups, 'diverged');
    $git('local','checkout','-q','--detach');
    $check(!$run($auto)->sent, 'detached');
    echo "release_updates: $checks\n";
} finally {
    $remove = static function ($path) use (&$remove) {
        if (is_link($path) || !is_dir($path)) { unlink($path); return; }
        foreach (array_diff(scandir($path),['.','..']) as $name) $remove("$path/$name");
        rmdir($path);
    };
    $remove($root);
}
