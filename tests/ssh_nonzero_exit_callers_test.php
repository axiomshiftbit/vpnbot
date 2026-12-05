<?php
// SSH-2 сделал ненулевой код удалённой команды отказом (sshFailed). Здесь —
// вызовы, где ненулевой код означает ответ, а не сбой: occtl для пользователя
// без сессии, `awg show` без интерфейса, `warp_masque.sh supported` с причиной.
// Команды бота выполняются настоящим sh с подставными occtl/awg и подлинным
// scripts/warp_masque.sh, поэтому коды возврата — настоящие.
require_once __DIR__ . '/../app/bot.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

class NonzeroExitBot extends Bot
{
    public array $sent = [];
    public bool $down = false;
    public function __construct(public string $root, public string $bin) {
        $this->pac = "$root/pac.json"; $this->language = 'ru';
        $this->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => ''];
        require __DIR__ . '/../app/i18n.php'; $this->i18n = $i;
    }
    // Та же семантика, что у Bot::ssh: stdout, код выхода, sshFailed при коде != 0;
    // $down — контейнер недоступен (команда не выполнялась).
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->sshFailed = false; $this->sshExitStatus = null;
        if ($this->down) { $this->sshFailed = true; return ''; }
        $cmd = str_replace('/warp_masque.sh', __DIR__ . '/../scripts/warp_masque.sh', $cmd);
        $p = proc_open(['/bin/sh', '-c', $cmd], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->root, ['PATH' => $this->bin, 'OCCTL_STATE' => "$this->root/online"]);
        $out = stream_get_contents($pipes[1]); stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]);
        $this->sshExitStatus = proc_close($p);
        $this->sshFailed = $this->sshExitStatus !== 0;
        return $out;
    }
    public function getWGType($revert = 0) { return 'awg'; }
    public function getInstanceWG($k = false) { return $k ? '' : 'wg'; }
    protected function ocPasswordPath(): string { return "$this->root/ocserv.passwd"; }
    public function getClientsOc() {
        return array_values(array_map(fn($e) => explode(':', $e)[0], array_filter(explode("\n", file_get_contents($this->ocPasswordPath())))));
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) {
        $f = fopen("$this->root/.lock.$name", 'c'); flock($f, LOCK_EX);
        try { return $fn(); } finally { flock($f, LOCK_UN); fclose($f); }
    }
    public function menu($type = false, $arg = false, $return = false) {}
    public function answer($callback_id, $textNotify = false, $notify = false) {}
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = (string) $text; return []; }
}

$root = sys_get_temp_dir() . '/vpnbot-nonzero-' . bin2hex(random_bytes(6));
$bin = "$root/bin";
mkdir($bin, 0700, true);
$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$stub = static function (string $name, string $body) use ($bin) { file_put_contents("$bin/$name", "#!/bin/sh\n$body\n"); chmod("$bin/$name", 0700); };
foreach (['sh', 'awk', 'cat', 'grep'] as $tool) {
    $path = trim((string) shell_exec('command -v ' . $tool));
    if ($path === '' || !symlink($path, "$bin/$tool")) { echo "FAIL: нет $tool\n"; exit(1); }
}
// occtl как у ocserv: disconnect без сессии — «could not disconnect» и код 1.
// $OCCTL_STATE — подключённые пользователи; файл stuck — сессия не рвётся.
$stub('occtl', <<<'SH'
case "$1 $2" in
  "disconnect user") if grep -qx "$3" "$OCCTL_STATE" 2>/dev/null && [ ! -f "$OCCTL_STATE.stuck" ]; then grep -vx "$3" "$OCCTL_STATE" > "$OCCTL_STATE.new"; cat "$OCCTL_STATE.new" > "$OCCTL_STATE"; echo "user $3 disconnected"; exit 0; fi
                     echo "could not disconnect user '$3'" >&2; exit 1;;
  "show users") echo "id user"; awk '{print "1 " $0}' "$OCCTL_STATE" 2>/dev/null; exit 0;;
esac
exit 1
SH);
try {
    $hash = crypt('synthetic', '$6$' . bin2hex(random_bytes(8)) . '$');
    $seed = static function (array $online, bool $stuck = false) use ($root, $bin, $hash): NonzeroExitBot {
        file_put_contents("$root/ocserv.passwd", "alice:*:$hash\nbob:*:$hash\n");
        file_put_contents("$root/pac.json", json_encode(['ocserv_users' => ['alice' => 'a', 'bob' => 'b']]));
        file_put_contents("$root/online", $online ? implode("\n", $online) . "\n" : '');
        @unlink("$root/online.stuck");
        if ($stuck) touch("$root/online.stuck");
        return new NonzeroExitBot($root, $bin);
    };
    $warned = static fn(NonzeroExitBot $b) => (bool) array_filter($b->sent, fn($t) => str_contains($t, 'активная сессия не завершена'));

    $b = $seed([]);
    $b->deloc(0, $b->ocClientToken('alice'));
    $check($b->getClientsOc() === ['bob'], 'OC: пользователь без сессии удалён');
    $check(!$warned($b), 'OC: удаление пользователя без сессии не сообщает о незавершённой сессии');

    $b = $seed(['alice']);
    $b->deloc(0, $b->ocClientToken('alice'));
    $check(!$warned($b) && trim(file_get_contents("$root/online")) === '', 'OC: сессия подключённого пользователя завершена без предупреждения');

    $b = $seed(['alice'], true);
    $b->deloc(0, $b->ocClientToken('alice'));
    $check($warned($b), 'OC: не завершённая сессия сообщается');

    $b = $seed([]); $b->down = true;
    $b->deloc(0, $b->ocClientToken('alice'));
    $check($warned($b), 'OC: недоступный контейнер сообщается');

    // awg show: без интерфейса код 1 — интерфейс не поднят, правка откатывается.
    $stub('awg', 'echo "Unable to access interface: No such device" >&2; exit 1');
    $b = $seed([]);
    $check($b->awgLinkUp() === false, 'AWG: отсутствующий интерфейс не считается поднятым');
    $stub('awg', 'printf "interface: wg0\n  listening port: 51820\n"');
    $check($b->awgLinkUp() === true, 'AWG: поднятый интерфейс распознан');
    $b->down = true;
    $check($b->awgLinkUp() === true, 'AWG: сбой ssh не откатывает правку');

    // warp_masque.sh supported печатает причину и выходит с кодом 1.
    $b = $seed([]);
    $noContainer = $b->i18n('warp masque no container');
    $reason = $b->warpMasqueSupported();
    $check($reason === $b->i18n('warp masque old image'), 'MASQUE: нехватка утилиты в образе названа точно');
    foreach (['wgcf', 'curl', 'jq', 'openssl'] as $tool) $stub($tool, 'exit 0');
    $stub('warp-socks', 'echo "Xray 26.9.1 (Xray, Penetrates Everything.)"');
    $reason = $b->warpMasqueSupported();
    $check(str_starts_with($reason, $b->i18n('warp masque old core')) && str_contains($reason, '26.9.1'), 'MASQUE: старое ядро названо с версией');
    $stub('warp-socks', 'echo "Xray 26.11.9 (Xray, Penetrates Everything.)"');
    $check($b->warpMasqueSupported() === '', 'MASQUE: подходящий образ поддерживает режим');
    $b->down = true;
    $check($b->warpMasqueSupported() === $noContainer, 'MASQUE: недоступный контейнер назван');

    $source = file_get_contents(__DIR__ . '/../app/bot.php');
    $start = strpos($source, 'public function debug()');
    $body = substr($source, $start, strpos($source, "\n    }\n", $start) - $start);
    $check(str_contains($body, 'AdminAccess::update(') && !str_contains($body, 'file_put_contents'), 'debug меняет config.php через общую атомарную запись');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "ssh_nonzero_exit_callers_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
