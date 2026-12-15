<?php
// Кнопка «Доступность сервисов»: разбор ответов, текст, доступ и одна проверка за раз.
require_once __DIR__ . '/../app/bot.php';

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };

final class ServiceChecksBot extends Bot
{
    public array $statuses = [];
    public function exitStatus(): array {return $this->statuses;}
    protected function exitStatusWrite(string $id, array $status): void {$this->statuses[$id] = $status;}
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
    $denied = $s('ChatGPT', ['code' => 403]);
    $check($denied[0] === 'limited' && str_contains($denied[1], '403') && !str_contains($denied[1], 'Cloudflare'), 'ChatGPT HTTP 403 does not identify the reason');
    $exitProbe = new ReflectionMethod(Bot::class, 'exitProbeResult');
    foreach (['FI','XX','ZZ'] as $country) {
        $trace = "ip=192.0.2.24\nloc=$country\n";
        $result = $exitProbe->invoke($b, 'abc12345', [], true, $trace . "trace=200 0.100\nyt=200 0 $country\n", false);
        $check(($result['loc'] ?? null) === (Bot::serviceTrace(['code'=>200, 'body'=>$trace])['loc'] ?? null), 'exit and main country agree');
        $b->statuses['abc12345']['loc'] = $country;
        $check(str_contains($b->exitStatusLine('abc12345', ['enabled'=>true]), "Cloudflare $country") === ($country === 'FI'), 'cached unknown exits stay unknown');
    }

    $trace = ['code' => 200, 'body' => "fl=1\nip=203.0.113.7\nloc=FI\ncolo=AMS\nwarp=off\nevil=<b>x</b>\n"];
    $check(ServiceChecksBot::serviceTrace($trace) === ['fl' => '1', 'ip' => '203.0.113.7', 'loc' => 'FI', 'colo' => 'AMS', 'warp' => 'off'], 'trace parsed, odd values dropped');

    foreach ([['code' => 503], ['errno' => 28], ['code' => 0]] as $failure) {
        $bad = $failure + $trace;
        $check(!ServiceChecksBot::serviceTrace($bad) && !str_contains($b->serviceChecksText(['trace' => $bad]), '🇫🇮'), 'failed trace discarded');
    }
    $check(!str_contains($b->serviceChecksText(['trace' => ['code' => 200]]), 'reachable (200)'), 'no country from malformed trace');
    $check($s('Claude', ['code' => 200, 'body' => '<title>Claude</title>'])[0] === 'ok', 'Claude web page');
    $redirect = 'https://claude.com/app-unavailable-in-region';
    $check($s('Claude', ['code' => 302, 'redirect' => $redirect]) === ['limited', 'not available in the server country'], 'Claude regional redirect');
    foreach ([$redirect . '-other', 'https://example.org/app-unavailable-in-region', 'http://claude.com/app-unavailable-in-region'] as $other) {
        [$kind, $note] = $s('Claude', ['code' => 302, 'redirect' => $other]);
        $check($kind === 'limited' && !str_contains($note, 'country') && !str_contains($note, $other), 'unknown redirect is not proof of a region block');
    }
    foreach ([200, 403] as $code) {
        [$kind, $note] = $s('Claude', ['code' => $code, 'body' => '<script src="/cdn-cgi/challenge-platform/a"></script>']);
        $check($kind === 'limited' && str_contains($note, 'browser'), 'browser challenge cannot prove Claude access');
    }
    $check(!ServiceChecksBot::serviceTrace(['code' => 200, 'body' => "loc=JP\nloc=DE\n"]), 'conflicting trace ignored');
    $check($s('Google', ['code' => 200, 'body' => '<form id="captcha-form">'])[0] === 'limited', 'Google CAPTCHA');
    $check($s('Claude', ['code' => 429])[0] === 'limited' && $s('Claude', ['errno' => 60])[0] === 'down', 'Claude rate limit and TLS');
    $check($s('Google', ['code' => 200])[0] === 'ok' && $s('Google', ['code' => 429])[0] === 'limited', 'Google HTTP status');
    $google = ['code' => 200, 'body' => '<script>window.WIZ_global_data = {"B4pZbd":"DE", "MgUcDb":"DE"};</script>'];
    $yt = ['code' => 200, 'body' => "<script>ytcfg.set({\"INNERTUBE_CONTEXT_GL\"\n : \"JP\", \"gl\":\"GB\"})</script>"];
    $regions = ['Google' => $google, 'YouTube region' => $yt, 'YouTube' => ['code' => 204], 'trace' => $trace];
    $geo = $b->serviceChecksText($regions);
    $check(str_contains($geo, '🇩🇪') && str_contains($geo, '🇯🇵') && str_contains($geo, '🇫🇮') && !str_contains($geo, '🇬🇧'), 'independent Google and YouTube web regions');
    $check(mb_strlen($geo) < 4096 && !str_contains($geo, 'INNERTUBE_') && !str_contains($geo, 'WIZ_global_data'), 'only country codes are rendered');
    $check(substr_count($geo, '<b>YouTube</b>') === 1 && str_contains($geo, 'reachable (204)'), 'region probe separate from connectivity');
    foreach ([['code' => 302], ['code' => 403], ['errno' => 28], ['body' => '"gl":"DE","countryCode":"JP"'],
              ['body' => '"INNERTUBE_CONTEXT_GL":"JP","INNERTUBE_CONTEXT_GL":"DE","B4pZbd":"DE","MgUcDb":"JP"'],
              ['body' => '"INNERTUBE_CONTEXT_GL":"ZZ","MgUcDb":"XX"'],
              ['body' => '"INNERTUBE_CONTEXT_GL":"JP","INNERTUBE_CONTEXT_GL":null,"MgUcDb":"DE","B4pZbd":null']] as $bad) {
        $geo = $b->serviceChecksText(['Google' => $bad + $google, 'YouTube region' => $bad + $yt] + $regions);
        $check(!preg_match('/🇩🇪|🇯🇵|🇽🇽|🇿🇿/', $geo) && substr_count($geo, '🇫🇮') === 1 && substr_count($geo, 'unknown') >= 2, 'unconfirmed regions are unknown');
    }
    $geo = $b->serviceChecksText(['YouTube region' => ['ip' => '2001:db8::7'] + $yt, 'YouTube' => ['ip' => '192.0.2.7', 'code' => 204]] + $regions);
    $check(!str_contains($geo, '🇯🇵'), 'no IPv6 region attributed to IPv4 connectivity');
    $b->language = 'ru'; Lang::$en = false;
    $geo = $b->serviceChecksText($regions);
    $check(str_contains($geo, '🇩🇪') && str_contains($geo, '🇯🇵') && str_contains($geo, 'регион'), 'regions in Russian');
    $b->language = 'en'; Lang::$en = true;

    $b->fake = ['trace' => $trace, 'YouTube' => ['code' => 204, 'ms' => 40, 'ip' => '2001:db8::1'], 'Gemini' => ['code' => 403, 'ms' => 90],
        'Netflix' => ['code' => 0, 'errno' => 7], 'OpenAI API' => ['code' => 401, 'body' => '<script>']];
    $b->input += ['message' => '', 'reply' => false];
    $b->action();
    [$text, $buttons] = end($b->screens);
    $check(count($b->screens) === 2 && str_contains($b->screens[0][0], 'Checking'), 'progress is shown before the probe');
    $check(str_contains($text, '🇫🇮 <b>FI</b>, node AMS') && str_contains($text, '<code>203.0.113.7</code>'), 'country, flag, node and address');
    $check(str_contains($text, '🟢 <b>YouTube</b> — reachable (204) · 40 ms · IPv6') && str_contains($text, '🟠 <b>Gemini</b>') && str_contains($text, '🔴 <b>Netflix</b> — could not connect'), 'rows: ' . $text);
    $check(substr_count($text, "\n🟢") + substr_count($text, "\n🟠") + substr_count($text, "\n🔴") + (str_contains($text, "\n\n🟢") ? 0 : 0) >= 6 && !str_contains($text, '<script>'), 'every service has a row, bodies never shown');
    $check(array_keys($b->probed[0]) === [...array_keys(Bot::SERVICE_CHECKS), 'YouTube region', 'trace'] && isset($b->probed[0]['Claude'], $b->probed[0]['Google']), 'all services and the trace are probed at once');
    foreach (['Google' => 'www.google.com', 'Claude' => 'claude.ai', 'YouTube region' => 'www.youtube.com'] as $name => $host) {
        [$url, $codes, $follow, $read] = $b->probed[0][$name];
        $check(parse_url($url, PHP_URL_HOST) === $host && $codes === [200] && !$follow && $read, "$name checks the official page directly");
    }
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
    $nobody->input += ['message' => '', 'reply' => false];
    $nobody->action();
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
