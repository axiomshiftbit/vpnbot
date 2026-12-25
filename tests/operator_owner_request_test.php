<?php
declare(strict_types=1);
$dir = sys_get_temp_dir() . '/vpnbot-owner-review-' . bin2hex(random_bytes(7));
mkdir($dir, 0700);
register_shutdown_function(static function () use ($dir) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($dir);
});
foreach (glob(__DIR__ . '/../app/*.php') as $file) {
    if (!in_array(basename($file), ['config.php','debug.php'], true)) copy($file, "$dir/" . basename($file));
}
file_put_contents("$dir/config.php", '<?php $c=["admin"=>[101,202,303]];');
require "$dir/bot.php";
class OwnerRequestFixture extends Bot {
    public array $pacData = [], $messages = [], $direct = [], $sessions = [];
    public function __construct(string $dir) { $this->language = 'ru'; $this->hysteriaUsersRoot = $dir; }
    public function getPacConf() { return $this->pacData; }
    public function setPacConf(array $data) { $this->pacData = $data; return true; }
    public function getXray() { return ['inbounds'=>[['settings'=>['clients'=>[]]]]]; }
    public function withLock(string $name, callable $fn, int $timeout=0, $busy=null) { return $fn(); }
    public function session() { $_SESSION = $this->sessions[$this->input['from']] ?? []; }
    protected function sessionApply(callable $fn) {
        $this->session();
        $result = $fn();
        $this->sessions[$this->input['from']] = $_SESSION;
        return $result;
    }
    public function callbackCheck() {}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {
        $id = count($this->messages) + 1;
        $this->messages[] = compact('chat','text','button','id');
        return ['ok'=>true,'result'=>['message_id'=>$id]];
    }
    protected function operatorDirect(string $recipient, string $text, array $buttons=[]): bool {
        $this->direct[] = [$recipient,$buttons,$text]; return true;
    }
    public function press(int $actor,string $cmd): void {
        $this->input(['callback_query'=>['id'=>'fixture','data'=>$cmd,'from'=>['id'=>$actor],
            'message'=>['message_id'=>1,'text'=>'','chat'=>['id'=>$actor,'type'=>'private']]]]);
    }
    public function submit(int $actor,string $text): void {
        $this->press($actor,'/op request');
        $prompt = end($this->messages)['id'];
        $this->input(['message'=>['message_id'=>42,'text'=>$text,'from'=>['id'=>$actor],
            'chat'=>['id'=>$actor,'type'=>'private'],'reply_to_message'=>['message_id'=>$prompt]]]);
    }
}
function requestCheck(bool $ok, string $case): void { if (!$ok) throw new RuntimeException($case); }
$bot = new OwnerRequestFixture("$dir/hy");
$store = $bot->hysteriaUsersStore();
$a = $store->add('First');
$b = $store->add('Second');
$other = $store->add('Separate');
$scope = ['clients'=>["hy.$a", "hy.$b"]];
AdminAccess::setPolicy("$dir/config.php", 101, 202, $scope);
$bot->submit(202, "pause hy.$a hy.$b\nСогласованное обслуживание");
requestCheck($store->read()['users'][$a]['enabled'], 'Submitting a request has no effect on access');
$notice = end($bot->direct);
requestCheck(is_array($notice) && $notice[0] === '101', 'Owner review reaches the private owner');
$bot->submit(202, "note\nЕщё один вопрос");
requestCheck(str_contains(end($bot->messages)['text'], 'ещё рассматривается') && end($bot->direct) === $notice, 'A second request explains that the first one is pending');
$bot->submit(202, "delete hy.$a\nпричина");
requestCheck(str_contains(end($bot->messages)['text'], 'не распознан'), 'A malformed request explains the format');
$review = $notice[1][0][0]['callback_data'];
$bot->press(101, $review);
$preview = end($bot->messages);
requestCheck(str_contains($preview['text'], "hy.$a") && str_contains($preview['text'], "hy.$b")
    && !str_contains($preview['text'], "hy.$other"), 'Owner sees the exact requested list');
requestCheck(str_contains($preview['text'], 'First') && str_contains($preview['text'], 'Second'), 'Owner sees client names next to the identifiers');
$apply = $preview['button'][0][0]['callback_data'];
$bot->press(101, $apply);
$users = $store->read()['users'];
requestCheck(!$users[$a]['enabled'] && !$users[$b]['enabled'] && $users[$other]['enabled'], 'Owner approved only the listed accounts');
requestCheck(end($bot->direct)[0] === '202' && str_contains(end($bot->direct)[2], 'Согласованное обслуживание'), 'The operator learns that the request was accepted');
$revision = $store->read()['revision'];
$bot->press(101, $apply);
requestCheck($store->read()['revision'] === $revision, 'Owner confirmation is single use');
$bot->submit(202, "resume hy.$a hy.$b\nЗавершено обслуживание");
$notice = end($bot->direct);
$bot->press(101, $notice[1][0][0]['callback_data']);
$apply = end($bot->messages)['button'][0][0]['callback_data'];
AdminAccess::setPolicy("$dir/config.php", 101, 202, []);
$bot->press(101, $apply);
requestCheck(!$store->read()['users'][$a]['enabled'], 'Changed operator policy ends the pending review');
$bot->submit(303, "note\nПроверьте доступность ноды");
requestCheck(end($bot->direct)[0] === '101', 'An operator may ask the owner to review an infrastructure issue');
echo "operator_owner_request_test OK\n";
