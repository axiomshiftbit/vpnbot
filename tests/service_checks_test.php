<?php
// Кнопка «Доступность сервисов»: разбор ответов, текст, доступ и одна проверка за раз.
require_once __DIR__ . '/../app/bot.php';

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };

final class ServiceChecksBot extends Bot
{
    public array $screens = []; public array $probed = []; public array $fake = [];
    public function __construct(string $dir) { $this->protocolModulesFile = "$dir/protocol-services.json"; $this->language = 'en'; $this->admin = true; $this->input = ['chat' => 1, 'message_id' => 2, 'callback' => '/checks']; }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->screens[] = [$text, $button]; }
    protected function serviceCheckProbe(array $targets): array { $this->probed[] = $targets; return $this->fake; }
    public function realProbe(array $t): array { return parent::serviceCheckProbe($t); }
}

$root = sys_get_temp_dir() . '/service-checks-' . bin2hex(random_bytes(4));
mkdir($root, 0700);
try {
    Lang::$en = true;
    $b = new ServiceChecksBot($root);
    $s = static fn(string $n, array $r) => $b->serviceCheckState($n, $r);
    $check($s('YouTube', ['code' => 204])[0] === 'ok', 'YouTube 204 reachable');
    $check($s('YouTube video', ['code' => 200, 'ttfb' => 3000])[0] === 'limited', 'slow video server is flagged');
    $check($s('Gemini', ['code' => 200, 'body' => '<p>Gemini isn’t available in your country</p>'])[0] === 'limited', 'Gemini geo page with 200');
    $check($s('Gemini', ['code' => 200, 'body' => '<html>Gemini</html>'])[0] === 'ok', 'Gemini page');
    $check($s('OpenAI API', ['code' => 401])[0] === 'ok', 'OpenAI 401 without key is reachable');
    $check($s('OpenAI API', ['code' => 403, 'body' => '{"error":{"code":"unsupported_country_region_territory"}}']) === ['limited', 'not available in the server country'], 'OpenAI unsupported country');
    $check($s('Netflix', ['code' => 404])[1] === 'Netflix is not available in the server country (404)', 'Netflix 404');
    $check($s('Netflix', ['code' => 403])[0] === 'limited', 'Netflix 403');
    $check($s('Telegram API', ['code' => 0, 'errno' => 28]) === ['down', 'no answer (timeout)'], 'timeout');
    $check(str_contains($s('Telegram API', ['code' => 0, 'errno' => 60])[1], 'TLS error'), 'bad certificate is a TLS error, not reachable');
    $check($s('Telegram API', ['code' => 0, 'errno' => 56])[0] === 'down', 'reset');
    // Аудит 09.12 № 22: код до обрыва передачи — не «доступен»; trace только с 200; 403 ChatGPT — не подтверждение работы.
    $check($s('YouTube', ['code' => 200, 'errno' => 28])[0] !== 'ok', 'a code received before a transfer timeout is not reachable');
    $check($s('Gemini', ['code' => 200, 'errno' => 56, 'body' => '<html>'])[0] !== 'ok', 'a page cut off by a reset is not reachable');
    $check($s('trace', ['code' => 503])[0] !== 'ok', 'trace with 503 is not reachable');
    $check($s('trace', ['code' => 200, 'body' => "loc=FI\n"])[0] === 'ok', 'trace with 200 is reachable');
    $check(str_contains($s('ChatGPT', ['code' => 403])[1], 'Cloudflare'), 'ChatGPT 403 is explained as the Cloudflare check page');

    $trace = ['code' => 200, 'body' => "fl=1\nip=203.0.113.7\nloc=FI\ncolo=AMS\nwarp=off\nevil=<b>x</b>\n"];
    $check(ServiceChecksBot::serviceTrace($trace) === ['fl' => '1', 'ip' => '203.0.113.7', 'loc' => 'FI', 'colo' => 'AMS', 'warp' => 'off'], 'trace parsed, odd values dropped');

    $b->fake = ['trace' => $trace, 'YouTube' => ['code' => 204, 'ms' => 40, 'ip' => '2001:db8::1'], 'Gemini' => ['code' => 403, 'ms' => 90],
        'Netflix' => ['code' => 0, 'errno' => 7], 'OpenAI API' => ['code' => 401, 'body' => '<script>']];
    $b->serviceChecks();
    [$text, $buttons] = end($b->screens);
    $check(count($b->screens) === 2 && str_contains($b->screens[0][0], 'Checking'), 'progress is shown before the probe');
    $check(str_contains($text, '🇫🇮 <b>FI</b>, node AMS') && str_contains($text, '<code>203.0.113.7</code>'), 'country, flag, node and address');
    $check(str_contains($text, '🟢 <b>YouTube</b> — reachable (204) · 40 ms · IPv6') && str_contains($text, '🟠 <b>Gemini</b>') && str_contains($text, '🔴 <b>Netflix</b> — could not connect'), 'rows: ' . $text);
    $check(substr_count($text, "\n🟢") + substr_count($text, "\n🟠") + substr_count($text, "\n🔴") + (str_contains($text, "\n\n🟢") ? 0 : 0) >= 6 && !str_contains($text, '<script>'), 'every service has a row, bodies never shown');
    $check(array_keys($b->probed[0]) === [...array_keys(Bot::SERVICE_CHECKS), 'trace'], 'all services and the trace are probed at once');
    foreach ($b->probed[0] as $name => [$url]) $check(str_starts_with($url, 'https://') && !preg_match('~(?:^https://(?:10|127|192\.168|172)\.)~', $url), "$name: fixed public https address");
    $check($buttons[0][0]['callback_data'] === '/checks' && $buttons[1][0]['callback_data'] === '/menu config', 'check again and back');

    $b->fake = []; $b->screens = [];
    $b->serviceChecks();
    $check(str_contains(end($b->screens)[0], 'Cloudflare did not answer') && substr_count(end($b->screens)[0], '🔴') === count(Bot::SERVICE_CHECKS) + 1, 'nothing answered: every row red, country unknown');

    // Одна проверка за раз.
    $lock = fopen("$root/service-checks.lock", 'c'); flock($lock, LOCK_EX);
    $b->screens = []; $b->probed = [];
    $pid = pcntl_fork();
    if ($pid === 0) { $c = new ServiceChecksBot($root); $c->serviceChecks(); exit(str_contains($c->screens[0][0] ?? '', 'already running') && !$c->probed ? 0 : 1); }
    pcntl_waitpid($pid, $st);
    $check(pcntl_wexitstatus($st) === 0, 'a second check while one runs is refused without probing');
    flock($lock, LOCK_UN); fclose($lock);

    $nobody = new ServiceChecksBot($root); $nobody->admin = false;
    $nobody->serviceChecks();
    $check(!$nobody->screens && !$nobody->probed, 'not an admin: nothing');

    // Ограничения настоящего curl без сети: http:// и переадресация запрещены протоколом.
    $real = $b->realProbe(['plain' => ['http://127.0.0.1:9/', [200], false, false], 'trace' => ['https://127.0.0.1:9/', [200], false, true]]);
    $check($real['plain']['code'] === 0 && $real['plain']['errno'] === 1, 'plain http refused by curl (unsupported protocol): ' . json_encode($real['plain']));
    $check($real['trace']['code'] === 0 && $real['trace']['errno'] !== 0, 'unreachable https gives an error');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "service_checks_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
