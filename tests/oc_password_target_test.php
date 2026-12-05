<?php

require_once __DIR__ . '/../app/bot.php';

final class OcPasswordTargetFixture extends Bot
{
    public array $accounts = ['alpha', 'bravo'];
    public array $changes = [];
    public array $reply = [];
    public function __construct() {
        $this->language = 'ru';
        $this->input = ['chat'=>1,'username'=>'fixture','callback_id'=>'cb','message_id'=>4];
    }
    public function getClientsOc() { return $this->accounts; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return []; }
    public function stashReply($r, array $state) { $this->reply = $state; }
    public function menu($type = false, $arg = false, $return = false) {}
    public function ocUser($account) {}
    protected function setOcUserPassword(string $user, string $pass, bool $existing = false): bool {
        $this->changes[] = [$user, $existing];
        return true;
    }
}

$bot = new OcPasswordTargetFixture();
// The old interface identified this card by its position. Open the same card in both versions.
$account = method_exists($bot, 'ocAccountId')
    ? (new ReflectionMethod($bot, 'ocAccountId'))->invoke($bot, 'alpha') : 0;
$bot->changeOcPass($account);
if (($bot->reply['callback'] ?? '') !== 'chocpass') throw new RuntimeException('Missing password prompt');
$bot->accounts = ['bravo','alpha'];
$bot->chocpass('fixture-change', ...$bot->reply['args']);
if ($bot->changes !== [['alpha',true]]) throw new RuntimeException('The form must update only the original account');
$bot->accounts = ['bravo'];
$bot->chocpass('fixture-change', ...$bot->reply['args']);
$bot->genOcPass(0);
if (count($bot->changes) !== 1) throw new RuntimeException('Deleted or positional cards cannot change another account');
echo "PASS OpenConnect password target\n";
