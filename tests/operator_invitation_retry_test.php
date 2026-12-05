<?php
declare(strict_types=1);

$worker = ($argv[1] ?? '') === 'claim';
$root = $worker ? $argv[2] : sys_get_temp_dir() . '/vpnbot-invite-retry-' . bin2hex(random_bytes(8));
if (!$worker) {
    mkdir($root, 0700);
    register_shutdown_function(static function () use ($root) {
        $items = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        rmdir($root);
    });
    foreach (glob(__DIR__ . '/../app/*.php') as $file) {
        if (!in_array(basename($file), ['config.php','debug.php'], true)) copy($file, "$root/" . basename($file));
    }
    file_put_contents("$root/config.php", '<?php $c = ["admin"=>[101,202]];');
    mkdir("$root/sessions", 0700);
    file_put_contents("$root/pac.json", json_encode(['access_groups'=>['groups'=>['aaaaaaaaaa'=>['name'=>'Office','bytes'=>0]],'members'=>[]]]));
    file_put_contents("$root/telegram.json", '[]');
}
ini_set('session.use_cookies', '0');
session_save_path("$root/sessions");
require "$root/bot.php";

final class FirstInvitationFixture extends Bot
{
    public array $screens = [];
    public string $responseMode = 'ok';
    public function __construct(public string $root)
    {
        $this->lockDir = $root . '/'; $this->hysteriaUsersRoot = "$root/hy"; $this->language = 'ru';
    }
    public function getPacConf() { return ManagedProtocol::readJson($this->root . '/pac.json'); }
    public function setPacConf(array $data) { ManagedProtocol::writeJson($this->root . '/pac.json', $data); return true; }
    public function getXray() { return ['inbounds'=>[['settings'=>['clients'=>[]]]]]; }
    public function protocolModuleEnabled(string $module): bool { return $module === 'hy'; }
    public function hyPersonalReady(): bool { return true; }
    public function linkHysteria($relay = null, ?string $credential = null) { return 'https://profile.invalid/test'; }
    public function callbackCheck() {}
    public function delete($chat, $message) {}
    public function send($chat, $text, ?int $to=0, $button=false, $reply=false, $mode='HTML', $disable_notification=false)
    {
        $id = count($this->screens) + 1;
        $this->screens[] = compact('id','button');
        return ['ok'=>true,'result'=>['message_id'=>$id]];
    }
    public function request($method, $data, $json_header=0)
    {
        if (!in_array($method, ['sendMessage','editMessageText'], true) || (string) $data['chat_id'] !== '707') throw new LogicException('Unexpected destination');
        return $this->withLock('test-telegram', function () use ($method, $data) {
            $path = "$this->root/telegram.json";
            $cards = ManagedProtocol::readJson($path);
            $id = $method === 'editMessageText' ? (int) $data['message_id'] : count($cards) + 80;
            $profile = str_contains($data['text'], 'profile.invalid');
            if ($profile) file_put_contents("$this->root/profile-attempts", "1\n", FILE_APPEND);
            if ($profile && $this->responseMode === 'refuse') return ['ok'=>false,'error_code'=>503];
            if ($profile && ($cards[$id]['profile'] ?? false)) return ['ok'=>false,'error_code'=>400,'description'=>'Bad Request: message is not modified'];
            $buttons = json_decode($data['reply_markup'] ?? '[]', true);
            if ($profile) usleep(30000);
            $cards[$id] = ['id'=>$id, 'profile'=>$profile, 'command'=>$cards[$id]['command'] ?? $buttons['inline_keyboard'][0][0]['callback_data'] ?? ''];
            ManagedProtocol::writeJson($path, $cards);
            if ($profile && $this->responseMode === 'ack-lost') return ['ok'=>false,'error_code'=>503];
            return ['ok'=>true,'result'=>['message_id'=>$id]];
        });
    }
    public function press(int $person, string $command, int $message=1): void
    {
        $this->input(['callback_query'=>['id'=>'test','data'=>$command,'from'=>['id'=>$person],
            'message'=>['message_id'=>$message,'text'=>'test','chat'=>['id'=>$person,'type'=>'private']]]]);
    }
    public function create(string $name): array
    {
        $this->press(202, '/op create template.office');
        $this->input(['message'=>['message_id'=>100,'text'=>$name,'from'=>['id'=>202],'chat'=>['id'=>202,'type'=>'private'],
            'reply_to_message'=>['message_id'=>end($this->screens)['id']]]]);
        $this->press(202, end($this->screens)['button'][0][0]['callback_data']);
        $cards = ManagedProtocol::readJson("$this->root/telegram.json");
        return end($cards);
    }
    public function claim(array $card, int $person=707): void { $this->press($person, $card['command'], $card['id']); }
    public function pending(array $card): ?array
    {
        $digest = hash('sha256', substr($card['command'], strlen('/opclaim ')));
        return $this->getPacConf()['operator_invites'][$digest] ?? null;
    }
    public function forgetMessageId(array $card): void
    {
        $digest = hash('sha256', substr($card['command'], strlen('/opclaim ')));
        $this->pacConfUpdate(static function (&$pac) use ($digest) { unset($pac['operator_invites'][$digest]['message_id']); });
    }
    public function publishCounters(): void
    {
        $rows = [];
        foreach ($this->hysteriaUsersStore()->read()['users'] as $id => $user) $rows[$id] = ['reset'=>$user['reset'], 'upload'=>0, 'download'=>0];
        if (!is_dir("$this->root/hy/runtime")) mkdir("$this->root/hy/runtime", 0700);
        ManagedProtocol::writeJson("$this->root/hy/runtime/usage.json", ['users'=>$rows]);
    }
    public function completed(): int { return count(array_filter(ManagedProtocol::readJson("$this->root/telegram.json"), static fn($c) => $c['profile'])); }
}
function inviteCheck(bool $value, string $label): void { if (!$value) throw new RuntimeException($label); }
$bot = new FirstInvitationFixture($root);
if ($worker) {
    $card = ManagedProtocol::readJson("$root/telegram.json")[(int) $argv[3]];
    $bot->claim($card);
    exit;
}
$policy = ['groups'=>['aaaaaaaaaa'], 'actions'=>['create'], 'max_days'=>10, 'max_bytes'=>1073741824, 'max_places'=>8,
    'templates'=>['office'=>['group'=>'aaaaaaaaaa','protocol'=>'hy','route'=>'','recipient'=>'707']]];
AdminAccess::setPolicy("$root/config.php", 101, 202, $policy);
$first = $bot->create('First');
$original = $bot->pending($first);
$bot->claim($first);
inviteCheck($original !== null && ($bot->pending($first)['expires'] ?? null) === $original['expires'] && $bot->completed() === 0,
    'A temporarily unavailable profile must retain its invitation and original expiry');
$bot->publishCounters();
$bot->claim($first, 808);
inviteCheck($bot->pending($first) !== null && $bot->completed() === 0, 'Only the assigned private recipient can claim');
$children = [];
for ($i=0; $i<2; $i++) $children[] = proc_open([PHP_BINARY, __FILE__, 'claim', $root, (string) $first['id']], [], $pipes);
foreach ($children as $child) inviteCheck(is_resource($child) && proc_close($child) === 0, 'Ordinary concurrent callback failed');
inviteCheck($bot->completed() === 1 && $bot->pending($first) === null, 'Concurrent claims must complete one invitation');
$bot->claim($first);
inviteCheck($bot->completed() === 1 && count(ManagedProtocol::readJson("$root/telegram.json")) === 1
    && count(file("$root/profile-attempts")) === 1, 'Successful concurrent or repeated claims must submit one profile edit');
foreach (['refuse','ack-lost'] as $mode) {
    $card = $bot->create($mode); $bot->publishCounters();
    $deadline = $bot->pending($card)['expires'];
    $before = $bot->completed(); $bot->responseMode = $mode;
    $bot->claim($card);
    inviteCheck(($bot->pending($card)['expires'] ?? null) === $deadline, 'Unconfirmed delivery must retain the original deadline');
    $bot->responseMode = 'ok'; $bot->claim($card);
    inviteCheck($bot->completed() === $before + 1 && $bot->pending($card) === null, 'A retry confirms the original message');
    inviteCheck(count(ManagedProtocol::readJson("$root/telegram.json")) === $bot->completed(), 'An ambiguous acknowledgement does not duplicate the profile');
}
$legacy = $bot->create('Legacy button'); $bot->publishCounters(); $bot->forgetMessageId($legacy);
$bot->claim($legacy);
inviteCheck($bot->pending($legacy) === null && !empty(ManagedProtocol::readJson("$root/telegram.json")[$legacy['id']]['profile']),
    'Pre-upgrade invitation updates its existing callback card');
$legacyText = $bot->create('Legacy text'); $bot->publishCounters(); $bot->forgetMessageId($legacyText);
$before = $bot->completed();
$bot->input(['message'=>['message_id'=>900,'text'=>$legacyText['command'],'from'=>['id'=>707],'chat'=>['id'=>707,'type'=>'private']]]);
inviteCheck($bot->pending($legacyText) === null && $bot->completed() === $before + 1,
    'Pre-upgrade text claim binds a private card before delivery');
$expired = $bot->create('Expired'); $bot->publishCounters();
$digest = hash('sha256', substr($expired['command'], strlen('/opclaim ')));
$bot->pacConfUpdate(static function (&$pac) use ($digest) { $pac['operator_invites'][$digest]['expires'] = time()-1; });
$before = $bot->completed(); $bot->claim($expired);
inviteCheck($bot->completed() === $before, 'Expiry remains binding after a failed attempt');
$revoked = $bot->create('Revoked'); $bot->claim($revoked); $bot->publishCounters();
AdminAccess::setPolicy("$root/config.php", 101, 202, []);
$bot->claim($revoked);
inviteCheck($bot->completed() === $before, 'Revoked create grant cannot deliver after recovery');
echo "operator_invitation_retry_test OK\n";
