<?php
// Повтор, замена учётной записи между просмотром и захватом замка и старые кнопки.
require_once __DIR__ . '/../app/bot.php';

class ClassicDeleteBot extends Bot
{
    public array $records = [], $buttons = [];
    public bool $replace = false;
    public int $deletions = 0;

    public function __construct(public string $root)
    {
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 1, 'callback_id' => 'test', 'message' => ''];
        $this->language = 'ru';
        require __DIR__ . '/../app/i18n.php';
        $this->i18n = $i;
    }

    public function resetFixture(string $version): void
    {
        $this->records = ['alice' => $version, 'bob' => 'other'];
        file_put_contents("$this->root/alice.crt", $version);
    }

    public function route(string $button): void { $this->input['callback'] = $button; $this->action(); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->buttons = $button; }
    protected function sessionApply(callable $fn) { return $fn(); }
    public function answer($callback_id, $textNotify = false, $notify = false) {}
    public function menu($type = false, $arg = false, $return = false) {}
    public function getPacConf() { return []; }
    public function getClientsTt() { return $this->records; }
    public function getL2tpUsers() { return $this->records; }
    public function getIkev2Users() { return $this->records; }
    public function ovpnPaths() { return ['issued' => $this->root]; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) {
        if ($this->replace && in_array($name, ['trusttunnel', 'ovpn-pki', 'ipsec-users'], true)) $this->resetFixture('new');
        return $fn();
    }
    public function withOvpnPkiLock(callable $fn, int $timeout = 0, $busy = null) { return $this->withLock('ovpn-pki', $fn); }
    protected function ovpnRevokeLocked(string $user): string { $this->deletions++; return 'failed'; }
    public function writeTtCredentials($users) { $this->deletions++; throw new LogicException('stop before service start'); }
    public function updateL2tpUsers(callable $mutate): bool {
        return $this->withLock('ipsec-users', function () use ($mutate) {
            $mutate($this->records);
            if (!isset($this->records['alice'])) $this->deletions++;
            return true;
        });
    }
    public function updateIkev2Users(callable $mutate): bool { return $this->updateL2tpUsers($mutate); }
    public function kickL2tpSession($user) {}
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return []; }
}

$root = sys_get_temp_dir() . '/delete-review-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
    foreach (['delttus', 'delOvpnUser', 'delL2tpUser', 'delIkev2User'] as $cmd) {
        $bot = new ClassicDeleteBot($root);
        $bot->resetFixture('old');
        $bot->route("/$cmd alice");
        $confirm = $bot->buttons[0][0]['callback_data'];
        if (strlen($confirm) > 64) throw new RuntimeException("$cmd callback too long");
        $bot->replace = true;
        try { $bot->route($confirm); } catch (RuntimeException $e) {
            if ($e->getMessage() !== $bot->i18n('confirm stale')) throw $e;
        }
        if ($bot->deletions || $bot->records !== ['alice' => 'new', 'bob' => 'other']) throw new RuntimeException("$cmd stale action");
        $bot->replace = false;
        $bot->resetFixture('old');
        $bot->route($confirm);
        $bot->route("/$cmd alice confirm");
        if ($bot->deletions) throw new RuntimeException("$cmd replayed action");
        $bot->route("/$cmd alice");
        $confirm = $bot->buttons[0][0]['callback_data'];
        try { $bot->route($confirm); } catch (LogicException $e) {
            if ($cmd !== 'delttus' || $e->getMessage() !== 'stop before service start') throw $e;
        }
        $bot->route($confirm);
        if ($bot->deletions !== 1 || !isset($bot->records['bob'])) throw new RuntimeException("$cmd current action");
    }
    echo "OK classic delete\n";
} finally {
    @unlink("$root/alice.crt");
    rmdir($root);
}
