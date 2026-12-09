<?php
// Файл бота из Bot API: обрыв связи и ответ 5xx повторяются, а не обрывают
// восстановление бэкапа с первой же ошибки (SERVER-B, 08.12.2026: curl 35 до
// api.telegram.org, восстановление удалось лишь с третьей попытки).
require_once __DIR__ . '/../app/bot.php';
function telegramFileCheck(bool $ok, string $name): void { if (!$ok) throw new RuntimeException($name); }
class TelegramFileBot extends Bot {
    public array $answers = [];
    public int $calls = 0;
    public function __construct(string $file) { $this->file = $file; }
    public function request($method, $data, $json_header = 0) {
        if ($method !== 'getFile') throw new LogicException('Unexpected API');
        $this->calls++;
        return array_shift($this->answers);
    }
}
$root = sys_get_temp_dir() . '/vpnbot-telegram-file-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$oldLog = ini_set('error_log', "$root/errors.log");
file_put_contents("$root/router.php", <<<'PHP'
<?php
$count = __DIR__ . '/count-' . md5($_SERVER['REQUEST_URI']);
$n = (int) @file_get_contents($count) + 1;
file_put_contents($count, (string) $n);
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (str_ends_with($path, '/flaky.json')) {
    if ($n < 3) { http_response_code(503); exit; }
    echo '{"pac":{}}';
} elseif (str_ends_with($path, '/limited.json')) {
    if ($n < 2) { http_response_code(429); echo '{"ok":false,"error_code":429,"parameters":{"retry_after":2}}'; exit; }
    echo '{"pac":{}}';
} elseif (str_ends_with($path, '/long.json')) {
    http_response_code(429); echo '{"ok":false,"error_code":429,"parameters":{"retry_after":120}}';
} elseif (str_ends_with($path, '/big.json')) {
    echo str_repeat('x', 4096);
} else {
    http_response_code(404);
}
PHP);
$port = 0;
$server = null;
try {
    foreach (range(1, 20) as $try) {
        $port = random_int(20000, 60000);
        $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/router.php"], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $root);
        for ($i = 0; $i < 50; $i++) {
            if ($socket = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1)) { fclose($socket); break 2; }
            usleep(100000);
        }
        proc_terminate($server); $server = null;
    }
    telegramFileCheck($server !== null, 'Тестовый HTTP-сервер запущен');
    $base = "http://127.0.0.1:$port/file/botSYNTHETIC_TOKEN_DO_NOT_LOG/";
    $bot = new TelegramFileBot($base);

    telegramFileCheck($bot->telegramFile('documents/flaky.json', 1024) === '{"pac":{}}', 'Ответ 503 повторяется до успеха');
    telegramFileCheck((int) file_get_contents("$root/count-" . md5('/file/botSYNTHETIC_TOKEN_DO_NOT_LOG/documents/flaky.json')) === 3, 'Ровно три попытки');

    telegramFileCheck($bot->telegramFile('documents/missing.json', 1024) === false, '404 — отказ');
    telegramFileCheck((int) file_get_contents("$root/count-" . md5('/file/botSYNTHETIC_TOKEN_DO_NOT_LOG/documents/missing.json')) === 1, '404 не повторяется');

    // Аудит 09.12 № 21: 429 — повтор не раньше retry_after; слишком долгая пауза — отказ, а не ранний повтор.
    $t = microtime(true);
    telegramFileCheck($bot->telegramFile('documents/limited.json', 1024) === '{"pac":{}}' && microtime(true) - $t >= 1.9, '429: повтор после retry_after');
    $t = microtime(true);
    telegramFileCheck($bot->telegramFile('documents/long.json', 1024) === false && microtime(true) - $t < 10
        && (int) file_get_contents("$root/count-" . md5('/file/botSYNTHETIC_TOKEN_DO_NOT_LOG/documents/long.json')) === 1, '429 с долгим retry_after: отказ без раннего повтора');

    $big = $bot->telegramFile('documents/big.json', 100);
    telegramFileCheck(is_string($big) && strlen($big) === 101, 'Лишний байт сверх предела виден вызывающему');

    // Порт без сервера: обрыв соединения повторяется и заканчивается отказом.
    $closed = new TelegramFileBot("http://127.0.0.1:1/file/botSYNTHETIC_TOKEN_DO_NOT_LOG/");
    telegramFileCheck($closed->telegramFile('documents/a.json', 1024) === false, 'Недоступный сервер — отказ');

    $log = (string) @file_get_contents("$root/errors.log");
    telegramFileCheck(str_contains($log, 'telegramFile: http=404 curl=0 attempts=1'), 'В журнале причина отказа');
    telegramFileCheck(str_contains($log, 'curl=7 attempts=3'), 'Обрыв соединения повторён трижды');
    telegramFileCheck(!str_contains($log, 'SYNTHETIC_TOKEN_DO_NOT_LOG'), 'Адрес с токеном не журналируется');

    // Панельный режим: база — локальное хранилище загрузок.
    file_put_contents("$root/upload.json", '{"ok":1}');
    $panel = new TelegramFileBot("$root/");
    telegramFileCheck($panel->telegramFile('upload.json', 1024) === '{"ok":1}', 'Панель читает файл с диска');
    telegramFileCheck($panel->telegramFile('upload.json', 3) === '{"ok', 'Панель тоже ограничена пределом + 1');

    // getFile: потеря соединения (request() вернул не массив) повторяется,
    // ответ Telegram с ok=false — нет.
    $bot->answers = [null, null, ['ok' => true, 'result' => ['file_path' => 'documents/a.json']]];
    telegramFileCheck(($bot->telegramGetFile('id')['ok'] ?? false) === true && $bot->calls === 3, 'getFile повторяется после обрыва');
    $bot->calls = 0; $bot->answers = [['ok' => false]];
    telegramFileCheck($bot->telegramGetFile('id') === ['ok' => false] && $bot->calls === 1, 'Отказ Telegram не повторяется');
    $bot->calls = 0; $bot->answers = [null, null, null, ['ok' => true]];
    telegramFileCheck($bot->telegramGetFile('id') === null && $bot->calls === 3, 'Не больше трёх попыток getFile');
    echo "telegram file download: ok\n";
} finally {
    if ($server) proc_terminate($server);
    ini_set('error_log', $oldLog === false ? '' : $oldLog);
    array_map('unlink', glob("$root/*"));
    rmdir($root);
}
