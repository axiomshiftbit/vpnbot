<?php
// Bot::polling(): пауза и действия после ответа getUpdates.
// 409 из-за вебхука — снять его и сразу повторить (дальше пауза растёт); 409 от
// второго экземпляра — только растущая пауза; 401/404 — 60 с; 429 — retry_after;
// сеть — 3→30 с; одна запись в журнал на серию; описание ошибки не логируется.
require_once __DIR__ . '/../app/bot.php';

class StopBackoffPolling extends Exception {}
class BackoffBot extends Bot
{
    public array $replies = []; public array $sleeps = []; public array $methods = []; public int $updates = 0;
    public function __construct(public string $marker) { $this->api = 'https://127.0.0.1:9/bot'; $this->startMarker = $marker; }
    public function request($method, $data, $json_header = 0)
    {
        $this->methods[] = $method;
        if ($method !== 'getUpdates') return ['ok' => true, 'result' => true];
        if (!$this->replies) throw new StopBackoffPolling();
        return array_shift($this->replies);
    }
    protected function pollSleep(int $seconds): void { $this->sleeps[] = $seconds; }
    public function input($data = false) { $this->updates++; }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/vpnbot-backoff-' . bin2hex(random_bytes(4));
mkdir($root, 0700);
$log = "$root/php.log";
ini_set('error_log', $log);
$run = static function (array $replies) use ($root): BackoffBot {
    $b = new BackoffBot("$root/start-" . bin2hex(random_bytes(3)));
    $b->replies = $replies;
    try { $b->polling(); } catch (StopBackoffPolling $e) {}
    return $b;
};
$webhook = ['ok' => false, 'error_code' => 409, 'description' => "Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first"];
$other = ['ok' => false, 'error_code' => 409, 'description' => 'Conflict: terminated by other getUpdates request; make sure that only one bot instance is running'];
$ok = ['ok' => true, 'result' => []];
$update = ['ok' => true, 'result' => [['update_id' => 7, 'message' => ['text' => '/menu']]]];
try {
    // Чистая функция.
    $s = Bot::pollBackoff(null, 0, null);
    $check($s === ['delay' => 3, 'deleteWebhook' => false, 'error' => 'network'], 'network: first pause 3 s');
    $d = 0; $seen = [];
    for ($i = 0; $i < 6; $i++) { $d = Bot::pollBackoff(false, $d, 'network')['delay']; $seen[] = $d; }
    $check($seen === [3, 6, 12, 24, 30, 30], 'network: pause grows to 30 s and stays: ' . implode(',', $seen));
    $check(Bot::pollBackoff('<html>502</html>', 0, null)['error'] === 'network', 'non-JSON answer counts as no answer');
    $check(Bot::pollBackoff(null, 7, 'code 429')['delay'] === 3, 'network series after another error starts at 3 s');
    $check(Bot::pollBackoff(null, 60, 'code 401')['delay'] === 3, 'network series after 401 starts at 3 s');
    $check(Bot::pollBackoff($ok, 30, 'network') === ['delay' => 0, 'deleteWebhook' => false, 'error' => null], 'success resets the pause');
    $check(Bot::pollBackoff($webhook, 0, null) === ['delay' => 1, 'deleteWebhook' => true, 'error' => 'code 409'], '409 webhook: delete it and retry in 1 s');
    $check(Bot::pollBackoff($webhook, 1, 'code 409')['deleteWebhook'] === true, '409 webhook again (delete failed or webhook set again): delete again');
    $check(Bot::pollBackoff($webhook, 1, 'code 409')['delay'] === 3, '409 webhook persists: pause grows');
    $check(Bot::pollBackoff($webhook, 24, 'code 409')['delay'] === 30, '409 webhook persists: pause capped at 30 s');
    $check(Bot::pollBackoff($other, 0, null) === ['delay' => 3, 'deleteWebhook' => false, 'error' => 'code 409'], '409 second instance: no delete, 3 s');
    $check(Bot::pollBackoff($other, 12, 'code 409')['delay'] === 24, '409 second instance: pause grows');
    foreach ([401 => 'Unauthorized', 404 => 'Not Found'] as $code => $text) {
        $check(Bot::pollBackoff(['ok' => false, 'error_code' => $code, 'description' => $text], 0, null)['delay'] === 60, "$code: pause 60 s");
    }
    $check(Bot::pollBackoff(['ok' => false, 'error_code' => 429, 'parameters' => ['retry_after' => 17]], 0, null)['delay'] === 17, '429: retry_after');
    // Аудит 09.12 № 21: срок Telegram соблюдается; предел — только защита от мусора.
    $check(Bot::pollBackoff(['ok' => false, 'error_code' => 429, 'parameters' => ['retry_after' => 180]], 0, null)['delay'] === 180, '429: retry_after above a minute is honoured');
    $check(Bot::pollBackoff(['ok' => false, 'error_code' => 429, 'parameters' => ['retry_after' => 99999]], 0, null)['delay'] === 3600, '429: an absurd retry_after is capped at an hour');
    $check(Bot::pollBackoff(['ok' => false, 'error_code' => 429], 0, null)['delay'] === 5, '429 without retry_after: 5 s');
    $check(Bot::pollBackoff(['ok' => false, 'error_code' => 500, 'description' => 'Internal'], 0, null)['delay'] === 3, 'other API error: 3 s');
    $check(Bot::pollBackoff(['ok' => false], 0, null)['error'] === 'code 0', 'ok=false without code is an error, not an empty success');

    // Цикл polling.
    $b = $run([$webhook, $update]);
    $check($b->methods === ['getUpdates', 'deleteWebhook', 'getUpdates', 'getUpdates'], 'webhook 409: deleteWebhook once, then polling resumes: ' . implode(',', $b->methods));
    $check($b->updates === 1 && $b->sleeps === [1], 'update after recovery is processed, pause 1 s before retry');
    $check(is_file($b->marker), '/start is written on a Telegram error');

    $b = $run([$webhook, $webhook, $webhook, $ok]);
    $check(count(array_keys($b->methods, 'deleteWebhook', true)) === 3 && $b->sleeps === [1, 3, 6, 1], 'webhook keeps coming back: deleted each time, 1, 3, 6 s: ' . implode(',', $b->sleeps));

    $b = $run([$other, $other, $other, $ok]);
    $check(!in_array('deleteWebhook', $b->methods, true), 'second instance: webhook is not touched');
    $check($b->sleeps === [3, 6, 12, 1], 'second instance: 3, 6, 12 s, then 1 s idle: ' . implode(',', $b->sleeps));

    file_put_contents($log, '');
    $b = $run([false, false, false, $ok]);
    $check($b->sleeps === [3, 6, 12, 1], 'network: 3, 6, 12 s: ' . implode(',', $b->sleeps));
    $text = (string) file_get_contents($log);
    $check(substr_count($text, 'getUpdates: no response') === 1, 'one log line per series of network failures');
    $check(str_contains($text, 'getUpdates: recovered after network'), 'recovery is logged');
    $check(is_file($b->marker), '/start is written when Telegram is unreachable');

    file_put_contents($log, '');
    $b = $run([['ok' => false, 'error_code' => 401, 'description' => 'Unauthorized secret-token-text']]);
    $check($b->sleeps === [60], '401 in the loop: next request after 60 s');
    $text = (string) file_get_contents($log);
    $check(str_contains($text, 'getUpdates error: code 401') && !str_contains($text, 'Unauthorized'), 'only the code is logged, not the description');

    $b = $run([$ok, $ok]);
    $check($b->sleeps === [1, 1] && !in_array('deleteWebhook', $b->methods, true), 'empty long-poll: 1 s, nothing else');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "polling_backoff_test: " . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
