<?php
// The service boundary is Docker exec in this fixture. The bot itself reads and replaces real ACL YAML.
require $argv[1].'/app/bot.php';
class AdguardClientIdRuntimeBot extends Bot
{
    public function __construct(public string $dir) {
        $this->pac="$dir/pac.json"; $this->adguard="$dir/AdGuardHome.yaml";
        $this->input=['from'=>21,'chat'=>21]; $this->language='en';
    }
    public function withLock(string $name,callable $fn,int $timeout=0,$busy=null) { return $fn(); }
    public function menu($type=false,$arg=false,$return=false) {}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {}
    private function control(string $action): void {
        $socket = stream_socket_client('unix://'.$this->dir.'/control.sock', $code, $error, 3);
        if (!$socket) throw new RuntimeException('AdGuard fixture process control unavailable');
        stream_set_timeout($socket, 15);
        try {
            fwrite($socket, $action."\n");
            if (trim((string)fgets($socket)) !== 'ok') throw new RuntimeException('AdGuard fixture process control failed');
        } finally { fclose($socket); }
    }
    public function stopAd() {
        $this->control('stop');
    }
    public function startAd() {
        $this->control('start');
    }
}
$b=new AdguardClientIdRuntimeBot($argv[2]);
if ($argv[3]==='start') { $b->startAd(); exit; }
$tmp=$b->adguard.'.'.getmypid().'.tmp';
if ($argv[3]==='fault') mkdir($tmp,0700);
try { $b->setAdKey('fixture-new'); } finally { if (is_dir($tmp)) rmdir($tmp); }
$list=$b->adguardConf()['dns']['allowed_clients']??[];
echo json_encode(['menu_new'=>($b->getPacConf()['adguardkey']??'')==='fixture-new','acl_new'=>in_array('fixture-new',$list,true)]),"\n";
