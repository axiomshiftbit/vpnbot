<?php
declare(strict_types=1);
$dir = sys_get_temp_dir() . '/vpnbot-dialog-channels-' . bin2hex(random_bytes(7));
mkdir($dir, 0700);
mkdir("$dir/sessions", 0700);
ini_set('session.use_cookies', '0');
session_save_path("$dir/sessions");
register_shutdown_function(static function () use ($dir) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($dir);
});
foreach (glob(__DIR__ . '/../app/*.php') as $file) {
    if (!in_array(basename($file), ['config.php','debug.php'], true)) copy($file, "$dir/" . basename($file));
}
file_put_contents("$dir/config.php", '<?php $c=["admin"=>[101,202]];');
require "$dir/bot.php";
final class DialogChannelBot extends Bot {
    public array $messages = [], $deletions = [];
    public function __construct(string $dir) { $this->language = 'ru'; $this->hysteriaUsersRoot = $dir; }
    public function getPacConf() { return []; }
    public function getXray() { return ['inbounds'=>[['settings'=>['clients'=>[]]]]]; }
    public function withLock(string $name, callable $fn, int $timeout=0, $busy=null) { return $fn(); }
    public function callbackCheck() {}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {
        $this->messages[] = compact('text','button');
        return ['ok'=>true,'result'=>['message_id'=>50]];
    }
    public function delete($chat,$message) { $this->deletions[] = [$this->transport ? 'panel' : 'telegram', $message]; }
    public function channel(bool $panel, string $version): void {
        $this->transport = $panel ? new stdClass() : null;
        $this->panelActor = $panel ? '202' : null;
        $this->panelGrant = $panel ? $version : '';
    }
    public function press(string $cmd): void {
        $this->input(['callback_query'=>['id'=>'fixture','data'=>$cmd,'from'=>['id'=>202],
            'message'=>['message_id'=>70,'text'=>'','chat'=>['id'=>202,'type'=>'private']]]]);
    }
    public function answerPrompt(string $label): string {
        $this->input(['message'=>['message_id'=>51,'text'=>$label,'from'=>['id'=>202], 'chat'=>['id'=>202,'type'=>'private'],
            'reply_to_message'=>['message_id'=>50]]]);
        return end($this->messages)['button'][0][0]['callback_data'] ?? '';
    }
}
function channelCheck(bool $ok,string $name): void { if (!$ok) throw new RuntimeException($name); }
$bot = new DialogChannelBot("$dir/hy");
$store = $bot->hysteriaUsersStore();
$a = $store->add('First'); $b = $store->add('Second');
$scope = ['clients'=>["hy.$a","hy.$b"],'actions'=>['rename']];
AdminAccess::setPolicy("$dir/config.php", 101, 202, $scope);
$version = AdminAccess::version(AdminAccess::read("$dir/config.php"), 202);
$bot->channel(false, $version); $bot->press("/op rename hy.$a");
$bot->channel(true, $version); $bot->press("/op rename hy.$b");
$panel = $bot->answerPrompt('Panel');
$bot->channel(false, $version); $telegram = $bot->answerPrompt('Telegram');
channelCheck(str_starts_with($panel, '/op apply ') && str_starts_with($telegram, '/op apply '), 'Both same-ID prompts survive');
$bot->press($telegram); $bot->channel(true, $version); $bot->press($panel);
$users = $store->read()['users'];
channelCheck($users[$a]['name'] === 'Telegram' && $users[$b]['name'] === 'Panel', 'Both confirmed changes reach the correct objects');
$bot->channel(false, $version); $bot->press("/op rename hy.$a");
$bot->channel(true, $version); $bot->press("/op rename hy.$b"); $bot->press('/op');
$bot->channel(false, $version);
channelCheck(str_starts_with($bot->answerPrompt('Still pending'), '/op apply '), 'Cancelling in the panel preserves Telegram input');
$bot->press("/op rename hy.$a");
$scope['actions'][] = 'pause';
AdminAccess::setPolicy("$dir/config.php", 101, 202, $scope);
channelCheck(!str_starts_with($bot->answerPrompt('Expired'), '/op apply '), 'Changing the actor version closes prior forms');
echo "admin_dialog_channel_test OK\n";
