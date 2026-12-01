<?php
require_once __DIR__ . '/../app/bot.php';
set_error_handler(static function ($n, $s, $f, $l) { if (error_reporting() & $n) throw new ErrorException($s, 0, $n, $f, $l); return true; });
class ParallelExitBot extends Bot {
    public array $nodes = [], $status = [], $commands = [];
    public string $bin = '';
    public bool $truncate = false;
    public function __construct() {}
    public function getPacConf() { return ['exits' => $this->nodes]; }
    public function exitStatus(): array { return $this->status; }
    protected function exitStatusWrite(string $id, array $status): void { $this->status[$id] = $status; }
    protected function exitIpv6Network(): array { return []; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->commands[] = $cmd; $this->sshFailed = false;
        if ($this->truncate) return "BEGIN aaaaaaa0\nprobe=204 0.1\n";
        $process = proc_open(['/bin/sh', '-c', 'PATH=' . escapeshellarg($this->bin) . ':"$PATH"; ' . $cmd], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[1]); fclose($pipes[2]);
        if (proc_close($process) !== 0 || $err !== '') throw new RuntimeException('fixture shell failed');
        return $out;
    }
}
$checks = 0;
$check = static function ($ok, $message) use (&$checks) { ++$checks; if (!$ok) throw new RuntimeException($message); };
$dir = sys_get_temp_dir() . '/exit-parallel-' . bin2hex(random_bytes(6)); mkdir($dir, 0700);
try {
    file_put_contents($dir . '/curl', <<<'SH'
#!/bin/sh
case " $* " in
 *generate_204*)
    [ -z "${VPNBOT_TEST_CALLS:-}" ] || echo secondary >> "$VPNBOT_TEST_CALLS"
    case "${VPNBOT_TEST_TRACE:-ok}" in both-down) exit 28;; local-port) exit 7;; local-auth) printf 'probe=000 0\nUser was rejected by the SOCKS5 server'; exit 97;; *) printf 'probe=204 0.010';; esac ;;
 *cdn-cgi/trace*)
    [ -z "${VPNBOT_TEST_CALLS:-}" ] || echo primary >> "$VPNBOT_TEST_CALLS"
    case "${VPNBOT_TEST_TRACE:-ok}" in
     captive) printf '<html>login</html>\ntrace=200 0.010\n' ;;
     partial) printf 'ip=203.0.113.10\ntrace=200 0.010\n'; exit 18 ;;
     bad-http) printf 'ip=203.0.113.10\ntrace=503 0.010\n' ;;
     both-down|local-port|local-auth) exit 28 ;;
     *) printf 'ip=203.0.113.10\nloc=ZZ\ntrace=200 0.010\n' ;;
    esac ;;
 *youtube.com*)
    case "${VPNBOT_TEST_YT_CASE:-normal}" in
     normal) printf '"INNERTUBE_CONTEXT_GL":"FI"\n200 ' ;;
     spaces) printf '"INNERTUBE_CONTEXT_GL"\n  :  "RO"\n200 ' ;;
     conflict) printf '"INNERTUBE_CONTEXT_GL":"RU","INNERTUBE_CONTEXT_GL":"FI"\n200 ' ;;
     limited) printf '"INNERTUBE_CONTEXT_GL":"RU"\n429 ' ;;
     partial) printf '"INNERTUBE_CONTEXT_GL":"RU"\n200 '; exit 18 ;;
     invalid) printf '"INNERTUBE_CONTEXT_GL":"ROO"\n200 ' ;;
    esac ;;
 *) exit 1 ;;
esac
SH
    ); chmod($dir . '/curl', 0700);
    $bot = new ParallelExitBot(); $bot->bin = $dir;
    $link = 'vless://11111111-1111-4111-8111-111111111111@node.example.org:443?security=tls&sni=node.example.org&type=tcp&encryption=none';
    $requests = [];
    for ($i = 0; $i < 6; ++$i) { $id = 'aaaaaaa' . $i; $bot->nodes[$id] = ['link' => $link]; $requests[$id] = $i % 2 === 0; }
    $out = $bot->exitProbeMany($requests);
    $check(count($bot->commands) === 2, 'Шесть узлов проверяются двумя пакетами, максимум четыре одновременно');
    foreach ($out as $id => $s) {
        $check($s['ok'] && $s['ip'] === '203.0.113.10', 'Результат собственного процесса привязан к узлу');
        $check(isset($s['full']) === $requests[$id] && isset($s['gl']) === $requests[$id], 'Полная и краткая проверка не смешиваются');
        $check(count($bot->status[$id]['hist']) === 1, 'Одна запись истории на пробу');
    }
    $check(substr_count($bot->commands[0], '2>/dev/null & ') === 4, 'Четыре отдельных процесса первой партии');
    $check(!str_contains($bot->commands[0], '11111111-1111'), 'Ключ подключения не передаётся командой');
    $check(!glob('/tmp/vpnbot-exit-probe.*'), 'Временные результаты удалены');
    $regionBot = clone $bot;
    $calls = $dir . '/calls';
    putenv('VPNBOT_TEST_CALLS=' . $calls);
    foreach (['ok','captive','partial','bad-http','both-down','local-port','local-auth'] as $mode) {
        file_put_contents($calls, '');
        putenv('VPNBOT_TEST_TRACE=' . $mode);
        $sample = $regionBot->exitProbe((string) array_key_first($requests), false);
        $expectedCalls = $mode === 'ok' ? ['primary'] : ['primary','secondary'];
        $check(file($calls, FILE_IGNORE_NEW_LINES) === $expectedCalls, 'Количество запросов: ' . $mode);
        $local = str_starts_with($mode,'local-');
        $check($sample['ok'] === (!$local && $mode !== 'both-down') && isset($sample['ip']) === ($mode === 'ok'), 'Доступность и свежий адрес: ' . $mode);
        $check((($sample['error'] ?? '') === 'xray') === $local, 'Локальная ошибка не приписывается ноде: ' . $mode);
    }
    putenv('VPNBOT_TEST_TRACE'); putenv('VPNBOT_TEST_CALLS'); unlink($calls);
    foreach (['spaces'=>['RO','ok'], 'conflict'=>[null,'conflict'], 'limited'=>[null,'http'],
              'partial'=>[null,'transfer'], 'invalid'=>[null,'missing']] as $case => [$country,$reason]) {
        putenv('VPNBOT_TEST_YT_CASE=' . $case);
        $observed=$regionBot->exitProbe((string) array_key_first($requests),true);
        $check(($observed['gl'] ?? null)===$country && $observed['yt_reason']===$reason, 'Признак страны YouTube: '.$case);
    }
    putenv('VPNBOT_TEST_YT_CASE');
    $bot->truncate = true; $out = $bot->exitProbeMany($requests);
    foreach ($out as $s) $check(!$s['ok'] && $s['error'] === 'xray', 'Оборванный пакет не выдаёт ложный успех');
    foreach ($bot->status as $s) $check(!$s['ok'] && count($s['hist']) === 1, 'Ошибка SSH видна отдельно и не снижает доступность ноды в истории');
} finally { unlink($dir . '/curl'); rmdir($dir); }
echo "exit_probe_parallel_test: $checks OK\n";
