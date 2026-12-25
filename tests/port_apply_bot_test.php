<?php
// Смена порта без перезапуска проекта — сторона бота: запрос хосту, объединение
// ещё не взятых запросов, ожидание итога и ответ в меню портов.
require_once __DIR__ . '/../app/bot.php';

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };

final class PortApplyBot extends Bot
{
    public array $screens = []; public array $pacConf = []; public $hostStep = null;
    public function __construct(string $dir) { $this->protocolModulesFile = "$dir/protocol-services.json"; $this->portApplyWait = 0; $this->language = 'en'; }
    public function ports(string $notice = '') { $this->screens[] = [$notice, $this->portApplyNotes()]; }
    public function pacConfUpdate(callable $fn) { $fn($this->pacConf); return true; }
}

$root = sys_get_temp_dir() . '/port-apply-bot-' . bin2hex(random_bytes(4));
mkdir($root, 0700);
$status = static fn(array $v) => file_put_contents("$root/port-apply.status.json", json_encode($v));
$request = static fn() => json_decode((string) file_get_contents("$root/port-apply.request.json"), true);
try {
    $b = new PortApplyBot($root);
    $check($b->requestPortApply(['wg', 'php', 'xr']) && $request()['services'] === ['wg'], 'only known services are requested');
    $first = $request()['id'];
    $check(preg_match('~^[0-9a-f]{16}$~', $first) === 1, 'request id is hex');
    $check(substr(sprintf('%o', fileperms("$root/port-apply.request.json")), -3) === '600', 'request file is private');
    $b->requestPortApply(['tt']);
    $check($request()['services'] === ['wg', 'tt'] && $request()['id'] !== $first, 'a request the host has not taken is merged');
    $status(['request' => $request()['id'], 'results' => ['wg' => ['state' => 'applied'], 'tt' => ['state' => 'port_unavailable']], 'at' => time()]);
    $b->requestPortApply(['hy']);
    $check($request()['services'] === ['hy'], 'after the host took a request, the next one starts anew');

    // Меню: применяется / итог.
    [$lines, $restart] = $b->portApplyNotes();
    $check(count($lines) === 1 && str_contains($lines[0], 'Applying: Hysteria') && !$restart, 'pending request: «applying» line');
    $status(['request' => $request()['id'], 'results' => [
        'hy' => ['state' => 'applied'], 'wg' => ['state' => 'port_unavailable'], 'tt' => ['state' => 'rolled_back'],
        'ss' => ['state' => 'inactive'], 'wg1' => ['state' => 'unchanged'], 'ovpn' => ['state' => 'failed']], 'at' => time()]);
    [$lines, $restart] = $b->portApplyNotes();
    $text = implode("\n", $lines);
    $check(str_contains($text, '✅ Hysteria') && str_contains($text, '⚠️ WireGuard: the new port is busy') && str_contains($text, '⚠️ TrustTunnel')
        && str_contains($text, 'ℹ️ Shadowsocks') && str_contains($text, '❌ OpenVPN') && !str_contains($text, 'WireGuard 1'), 'every outcome is explained, unchanged is silent: ' . $text);
    $check($restart === true, 'a failed recreate offers the full restart');
    $status(['request' => $request()['id'], 'results' => ['hy' => ['state' => 'applied']], 'at' => time() - 3600]);
    $check($b->portApplyNotes() === [[], false], 'an old result is not shown');
    $b->language = 'ru'; Lang::$en = false;
    $status(['request' => $request()['id'], 'results' => ['hy' => ['state' => 'port_unavailable']], 'at' => time()]);
    $check(str_contains($b->portApplyNotes()[0][0], 'новый порт занят'), 'Russian text');
    $b->language = 'en'; Lang::$en = true;

    // Ожидание итога: без хоста — «применяется», с хостом — сразу итог.
    $b->screens = [];
    $b->applyPortsNow(['wg']);
    $check(count($b->screens) === 1 && str_contains($b->screens[0][1][0][0] ?? '', 'Applying'), 'host not done in time: the menu says «applying»');
    $b->screens = [];
    $b->portApplyWait = 5;
    $b->screens = [];
    touch("$root/port-apply.status.json", time() - 300);
    $start = microtime(true);
    $b->applyPortsNow(['wg']);
    $check(count($b->screens) === 1 && microtime(true) - $start < 1, 'host loop silent for minutes (stale port status): no wait at all');
    $b->screens = [];
    touch("$root/port-apply.status.json");
    $pid = pcntl_fork();
    if ($pid === 0) { usleep(700000); $id = $request()['id']; $status(['request' => $id, 'results' => ['wg' => ['state' => 'applied']], 'at' => time()]); exit(0); }
    $start = microtime(true);
    $b->applyPortsNow(['wg']);
    pcntl_waitpid($pid, $st);
    $took = microtime(true) - $start;
    $check(count($b->screens) === 2 && str_contains($b->screens[1][1][0][0] ?? '', '✅ WireGuard') && $took < 4, sprintf('host answered: result shown at once (%.1fs)', $took));

    // Восстановление копии меняет порты нескольких служб; хост пересоздаёт их по одной.
    $b->portApplyWait = 1;
    foreach ([['wg'], ['wg', 'wg1', 'hy']] as $services) {
        $status(['request' => $request()['id'], 'results' => []]);
        $b->requestPortApply($services);
        $pid = pcntl_fork();
        if ($pid === 0) {
            usleep(1800000);
            $status(['request' => $request()['id'], 'results' => array_fill_keys($services, ['state' => 'applied']), 'at' => time()]);
            exit(0);
        }
        $confirmed = (new ReflectionMethod(Bot::class, 'backupPortsConfirmed'))->invoke($b);
        pcntl_waitpid($pid, $st);
        $check($confirmed === (count($services) > 1), 'restore waits for the host as long as its services need: ' . implode(',', $services));
    }
    $b->portApplyWait = 0;

    // Запасной путь: запрос не записан — кнопка «Перезапуск».
    $broken = new PortApplyBot("$root/missing");
    $broken->applyPortsNow(['wg']);
    $check(!empty($broken->pacConf['restart']) && str_contains($broken->screens[0][0], 'press Restart'), 'request not written: restart flag and explanation');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "port_apply_bot_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
