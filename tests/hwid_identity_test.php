<?php
// HWID devices belong to the client's real UUID. A new UUID keeps the subscription link,
// so the registry (blocks, enrollment order) moves with it; a disabled client keeps its
// UUID in 'off'. Both the SQLite store and the hwid.json fallback are checked.
require_once __DIR__ . '/../app/bot.php';

class HwidIdentityBot extends Bot
{
    public array $x = [];
    public array $conf = ['hwid_limit_enabled' => 1, 'hwid_device_count' => 2, 'transport' => 'Websocket'];
    public string $text = '';
    public bool $failRestart = false;
    public function __construct(string $dir)
    {
        $this->hwid = $dir . '/hwid.json'; $this->lockDir = $dir . '/';
        $this->input = ['chat' => '1', 'from' => '1', 'message_id' => 1, 'callback_id' => 'cb'];
        $this->x = ['inbounds' => [['settings' => ['clients' => [
            ['email' => 'alice', 'id' => '11111111-1111-4111-8111-111111111111', 'subtoken' => str_repeat('a', 32)],
            ['email' => 'bob', 'id' => '22222222-2222-4222-8222-222222222222', 'subtoken' => str_repeat('b', 32)],
        ]]]]];
    }
    public function getXray() { return $this->x; }
    public function saveXray(array $x): void { $this->x = $x; }
    public function restartXray($x, $norestart = false)
    {
        if ($this->failRestart) return false;
        $x['inbounds'][0]['settings']['clients'] = array_values($x['inbounds'][0]['settings']['clients']);
        $this->x = $x;
        return true;
    }
    public function getPacConf() { return $this->conf; }
    public function setPacConf(array $conf) { $this->conf = $conf; return true; }
    public function captureAccessGroupUsage(): void {}
    protected function withXrayApplyLock(callable $fn) { return $fn(); }
    public function getXrayStats() { throw new XrayStatsUnavailable('test'); }
    protected function userXrLocked($i) {}
    public function xray($page = 0) {}
    public function adguardXrayClients() {}
    public function deleteWarpClient($email) { return true; }
    protected function sessionApply(callable $fn) { return $fn(); }
    public function subRateLimit($sid, $scope = '') {}
    public function subSecurityHeaders() {}
    public function recordSubClient(array $client): void {}
    public function answer($callback_id, $textNotify = false, $notify = false) {}
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->text = (string) $text; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return []; }
    public function index(string $email): int
    {
        foreach ($this->x['inbounds'][0]['settings']['clients'] as $i => $c) if ($c['email'] === $email) return $i;
        throw new RuntimeException('no client');
    }
    public function fetch(string $email, string $hwid): bool
    {
        $_SERVER['HTTP_X_HWID'] = $hwid;
        return @$this->processHwidRequest($this->x['inbounds'][0]['settings']['clients'][$this->index($email)]);
    }
    public function block(string $email, string $hwid): void
    {
        $uid = $this->x['inbounds'][0]['settings']['clients'][$this->index($email)]['id'];
        $this->hwidUpdate(function (array &$s) use ($uid, $hwid) { $s[$uid][$hwid]['blocked'] = true; });
    }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
    public bool $failRegistry = false;
    public function hwidUpdate(callable $fn) { if ($this->failRegistry) throw new RuntimeException('registry down'); return parent::hwidUpdate($fn); }
    public function storeTransaction(callable $fn) { if ($this->failRegistry) throw new RuntimeException('registry down'); return parent::storeTransaction($fn); }
}
final class HwidIdentityJsonBot extends HwidIdentityBot { public function store(): ?PDO { return null; } }

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/hwid-identity-' . bin2hex(random_bytes(4));
$modes = extension_loaded('pdo_sqlite') ? ['sqlite', 'json'] : ['json'];
foreach ($modes as $mode) {
    $make = static function (string $name) use ($root, $mode): HwidIdentityBot {
        $dir = "$root/$mode-$name"; mkdir($dir, 0700, true);
        return $mode === 'json' ? new HwidIdentityJsonBot($dir) : new HwidIdentityBot($dir);
    };
    $old = '11111111-1111-4111-8111-111111111111';

    // A new UUID keeps blocks, slots and enrollment order.
    $bot = $make('regen');
    $bot->fetch('alice', 'DEV-A'); $bot->fetch('alice', 'DEV-B');
    $bot->block('alice', 'DEV-A');
    $bot->call('regenIdXrLocked', $bot->index('alice'));
    $check(!$bot->fetch('alice', 'DEV-A'), "$mode: blocked device refused after a new UUID");
    $check(!isset($bot->getHwidStorage()[$old]), "$mode: no rows left under the old UUID");
    $check($bot->fetch('alice', 'DEV-B') && $bot->fetch('alice', 'DEV-C') && !$bot->fetch('alice', 'DEV-D'), "$mode: limit counts the moved devices");
    $bot->conf['hwid_device_count'] = 1;
    $check($bot->fetch('alice', 'DEV-B') && !$bot->fetch('alice', 'DEV-C'), "$mode: earliest enrolled device keeps access after the move");
    $bot->conf['hwid_device_count'] = 2;

    // A failed Xray apply changes neither the UUID nor the registry.
    $before = $bot->x['inbounds'][0]['settings']['clients'][$bot->index('alice')]['id'];
    $bot->failRestart = true;
    try { $bot->call('regenIdXrLocked', $bot->index('alice')); } catch (Throwable $e) {}
    $bot->failRestart = false;
    $check($bot->x['inbounds'][0]['settings']['clients'][$bot->index('alice')]['id'] === $before && count($bot->getHwidDevicesByUser($before)) === 3,
        "$mode: failed apply keeps the UUID and the registry");

    // A disabled client shows its devices; a new UUID while disabled keeps them.
    $i = $bot->index('alice');
    $bot->call('switchXrLocked', $i, 1);
    $bot->call('hwidUserLocked', $i);
    $check(str_contains($bot->text, 'DEV-B'), "$mode: disabled client lists its devices");
    $bot->call('regenIdXrLocked', $i);
    $bot->call('switchXrLocked', $i, 1);
    $check(!$bot->fetch('alice', 'DEV-A') && $bot->fetch('alice', 'DEV-B'), "$mode: re-enabled client keeps the block after a new UUID");

    // Merge: the older record wins over one already under the target UUID.
    $current = $bot->x['inbounds'][0]['settings']['clients'][$i]['id'];
    $bot->setHwidDevice('33333333-3333-4333-8333-333333333333', 'DEV-A', ['time' => 1]);
    $bot->call('moveHwidUser', $current, '33333333-3333-4333-8333-333333333333');
    $moved = $bot->getHwidDevicesByUser('33333333-3333-4333-8333-333333333333');
    $check(!empty($moved['DEV-A']['blocked']) && count($moved) === 3, "$mode: merge keeps the moved block");

    // Full rotation of every client.
    $bot = $make('all');
    $bot->fetch('bob', 'DEV-X'); $bot->fetch('bob', 'DEV-Y');
    $bot->block('bob', 'DEV-X');
    $bot->call('regenAllXrLocked');
    $check(!$bot->fetch('bob', 'DEV-X') && $bot->fetch('bob', 'DEV-Y') && $bot->fetch('bob', 'DEV-Z') && !$bot->fetch('bob', 'DEV-W'), "$mode: full rotation keeps blocks and slots");

    // A registry that cannot be written after Xray applied the new UUID does not turn the change into a failure.
    if ($mode === 'json' && function_exists('posix_getuid') && posix_getuid() !== 0) {
        $bot = $make('readonly');
        $bot->fetch('alice', 'DEV-A');
        $before = $bot->x['inbounds'][0]['settings']['clients'][$bot->index('alice')]['id'];
        chmod(dirname($bot->hwid), 0500);
        $log = ini_set('error_log', '/dev/null');
        try { $bot->call('regenIdXrLocked', $bot->index('alice')); $ok = true; } catch (Throwable $e) { $ok = false; }
        ini_set('error_log', (string) $log); chmod(dirname($bot->hwid), 0700);
        $check($ok && $bot->x['inbounds'][0]['settings']['clients'][$bot->index('alice')]['id'] !== $before, "$mode: unwritable registry does not fail an applied new UUID");
    }
    // A new UUID for a client without devices writes nothing.
    $bot = $make('nodevices');
    chmod(dirname($bot->hwid), 0500);
    try { $bot->call('regenIdXrLocked', $bot->index('bob')); $ok = !file_exists($bot->hwid); } catch (Throwable $e) { $ok = false; }
    chmod(dirname($bot->hwid), 0700);
    $check($ok, "$mode: new UUID without devices leaves the registry untouched");

    // Аудит 09.12 № 02: перевыпуск оператором переносит привязки и блокировки.
    $bot = $make('operator');
    $bot->fetch('alice', 'DEV-A'); $bot->fetch('alice', 'DEV-B');
    $bot->block('alice', 'DEV-A');
    $i = $bot->index('alice');
    $bot->call('operatorXrayEdit', ['index' => $i, 'id' => ManagedProtocol::xraySource($bot->x['inbounds'][0]['settings']['clients'][$i])], 'replace', null);
    $check($bot->x['inbounds'][0]['settings']['clients'][$bot->index('alice')]['id'] !== $old, "$mode: operator reissue changes the UUID");
    $check(!$bot->fetch('alice', 'DEV-A') && $bot->fetch('alice', 'DEV-B') && !isset($bot->getHwidStorage()[$old]), "$mode: operator reissue keeps the blocked and the allowed device");

    // № 02: временный отказ реестра — перенос в очереди, повтор до проверки подписки.
    $bot = $make('retry');
    $bot->fetch('alice', 'DEV-A'); $bot->fetch('alice', 'DEV-B');
    $bot->block('alice', 'DEV-A');
    $bot->failRegistry = true;
    $log = ini_set('error_log', '/dev/null');
    $bot->call('regenIdXrLocked', $bot->index('alice'));
    ini_set('error_log', (string) $log);
    $bot->failRegistry = false;
    $check(!$bot->fetch('alice', 'DEV-A') && $bot->fetch('alice', 'DEV-B') && !isset($bot->getHwidStorage()[$old]), "$mode: a move that failed is retried before the next subscription check");
    $check(!file_exists(dirname($bot->hwid) . '/hwid_moves.json') || json_decode(file_get_contents(dirname($bot->hwid) . '/hwid_moves.json'), true) === [], "$mode: the retry queue is empty after the retry");

    // Deleting a client removes its devices, also while it is disabled.
    $bot = $make('delete');
    $bot->fetch('alice', 'DEV-A'); $bot->fetch('bob', 'DEV-X');
    $bot->call('switchXrLocked', $bot->index('alice'), 1);
    $bot->delxr($bot->index('alice'), false);
    $bot->delxr($bot->index('bob'), false);
    $check($bot->getHwidStorage() === [], "$mode: deleted clients leave no HWID rows");
}
exec('rm -rf ' . escapeshellarg($root));
echo $failed ? "hwid_identity_test: $failed/$count FAILED\n" : "hwid_identity_test: $count/$count OK\n";
exit($failed ? 1 : 0);
