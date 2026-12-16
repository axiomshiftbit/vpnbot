<?php
require_once __DIR__.'/../app/bot.php';

class WarpRegistrationFixture extends Bot
{
    public array $messages = [];
    public string $loseAcknowledgement = '';
    public function __construct(public string $root) {
        $this->pac = "$root/pac.json"; $this->input = ['chat'=>1]; $this->language = 'en';
        require __DIR__.'/../app/i18n.php'; $this->i18n = $i;
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function sendDraft($chat, $draft_id, $text = '', $mode = 'HTML') {}
    public function send($chat,$text,?int $to = 0,$button = false,$reply = false,$mode = 'HTML',$disable_notification = false) { $this->messages[] = $text; }
    public function warp() {}
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $lost = $this->loseAcknowledgement !== '' && str_contains($cmd,$this->loseAcknowledgement);
        $cmd = str_replace(['/etc/warp','/run/warp-mode','/run/warp-kick','/warp_masque.sh','/warp_fixup.sh'],
            ["$this->root/warp","$this->root/mode","$this->root/kick","$this->root/masque","$this->root/bin/ok"],$cmd);
        $proc = proc_open(['sh','-c',$cmd],[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['file','/dev/null','a']],$pipes,
            $this->root,['PATH'=>"$this->root/bin:/usr/bin:/bin",'STATE'=>$this->root]);
        $out = stream_get_contents($pipes[1]); fclose($pipes[1]); $this->sshFailed = proc_close($proc) !== 0;
        if ($lost) { $this->loseAcknowledgement=''; $this->sshFailed=true; return ''; }
        return $out;
    }
}

$failures = [];
foreach (['none','commit','rollback','lost-registration','lost-cleanup'] as $failure) {
    $dir = sys_get_temp_dir().'/warp-enroll-'.bin2hex(random_bytes(6));
    mkdir("$dir/bin",0700,true); mkdir("$dir/warp",0700);
    try {
        foreach (['pkill','wg','wg-quick','ok'] as $bin) {
            file_put_contents("$dir/bin/$bin","#!/bin/sh\nexit 0\n"); chmod("$dir/bin/$bin",0700);
        }
        file_put_contents("$dir/bin/wgcf", <<<'SH'
#!/bin/sh
case "$1" in
  register) echo fixture > wgcf-account.toml;;
  generate) echo new > wgcf-profile.conf;;
esac
SH);
        chmod("$dir/bin/wgcf",0700);
        file_put_contents("$dir/masque", <<<'SH'
#!/bin/sh
case "$1" in
  register) touch "$STATE/pending";;
  check) test ! -e "$STATE/fail-check";;
  commit|rollback) test ! -e "$STATE/fail-$1" && rm -f "$STATE/pending";;
esac
SH);
        foreach (['wgcf-account.toml','wgcf-profile.conf'] as $f) file_put_contents("$dir/warp/$f",'old');
        $b = new WarpRegistrationFixture($dir);
        $b->setPacConf(['warp_mode'=>'masque','warp'=>'previous','domain'=>'fixture.example']);
        if (in_array($failure,['commit','rollback'],true)) touch("$dir/fail-$failure");
        if ($failure === 'rollback') touch("$dir/fail-check");
        if ($failure === 'lost-registration') $b->loseAcknowledgement = 'sh /warp_masque.sh register';
        if ($failure === 'lost-cleanup') $b->loseAcknowledgement = 'rm -rf /etc/warp/.bak';
        $b->addWarpPlus('');
        clearstatcache();
        if ($failure === 'lost-cleanup') {
            if (empty($b->getPacConf()['warp_registration']['cleanup']) || is_dir("$dir/warp/.bak") || is_file("$dir/kick")) $failures[]='cleanup reply lost';
            $b->pacConfUpdate(static function (&$p) { $p['warpoff'] = 1; });
            $b->warpBackup('drop');
            if (empty($b->getPacConf()['warpoff'])) $failures[]='cleanup overwrote newer disable';
            if (isset($b->getPacConf()['warp_registration']) || !is_file("$dir/kick")) $failures[]='lost cleanup reply can finish';
            continue;
        }
        if ($failure === 'lost-registration') {
            if (is_file("$dir/pending") || is_dir("$dir/warp/.bak") || ($b->getPacConf()['warp']??'')!=='previous'
                || trim(file_get_contents("$dir/warp/wgcf-profile.conf"))!=='old') $failures[]='ambiguous registration restores both accounts';
            continue;
        }
        if ($failure === 'none') {
            if (is_dir("$dir/warp/.bak") || is_file("$dir/pending") || !is_file("$dir/kick") || isset($b->getPacConf()['warp'])) $failures[] = 'successful commit';
            continue;
        }
        if (!is_dir("$dir/warp/.bak") || !is_file("$dir/pending") || is_file("$dir/kick")
            || ($b->getPacConf()['warp'] ?? '') !== 'previous' || empty($b->getPacConf()['warpoff'])
            || str_contains(implode(' ',$b->messages),'previous account restored')) $failures[] = "$failure must keep old account and recovery copy";
        unlink("$dir/fail-$failure");
        $b->warpBackup($failure === 'commit' ? 'drop' : 'restore');
        clearstatcache();
        $restored = $failure === 'rollback';
        if (is_dir("$dir/warp/.bak") || is_file("$dir/pending") || !is_file("$dir/kick") || !empty($b->getPacConf()['warpoff'])
            || isset($b->getPacConf()['warp_registration']) || (($b->getPacConf()['warp'] ?? '') === 'previous') !== $restored
            || (trim(file_get_contents("$dir/warp/wgcf-profile.conf")) === 'old') !== $restored) $failures[] = "retry $failure";
    } finally {
        exec('rm -rf '.escapeshellarg($dir));
    }
}
if ($failures) throw new RuntimeException(implode('; ', $failures));
echo "PASS WARP registration and retry after MASQUE commit and rollback failures\n";
