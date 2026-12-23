<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
class BackupErrorBot extends Bot {
    public array $messages = [];
    public array $deleted = [];
    public function getWgMsg() { return null; }
    public function delete($chat, $message_id) { $this->deleted[] = $message_id; }
    protected function takeReply($messageId): ?array { return ['callback'=>'importFile','args'=>[],'start_message'=>10]; }
    public array $apiResult = ['ok' => true, 'result' => ['file_path' => 'upload.json']];
    public bool $failProtocols = false;
    public int $applied = 0;
    public function __construct(public string $root, array $translations) {
        $this->lockDir = $root . '/';
        $this->clients = "$root/clients.json"; $this->clients1 = "$root/clients1.json";
        $this->i18n = $translations; $this->language = 'ru'; $this->update = "$root/local.json";
        $this->pac="$root/pac.json"; $this->protocolRoot = $root; $this->file = "$root/"; $this->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => false, 'file_id' => 'synthetic-file'];
    }
    public function request($method, $data, $json_header = 0) { if ($method !== 'getFile') throw new LogicException('Unexpected API'); return $this->apiResult; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->messages[] = $text; }
    public function answer($callback_id, $textNotify = false, $notify = false) { throw new LogicException('Документ не является callback query'); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') {}
    public function importManagedProtocols(array $data, bool $syncUpstreams = true): void { if ($this->failProtocols) throw new RuntimeException('SYNTHETIC_SECRET_DO_NOT_LOG'); $this->applied++; }
    public function cloakNginx() {}
    public function menu($type = false, $arg = false, $return = false) {}
    public function getPacConf() { return ['language' => 'ru', 'limitpage' => 5]; }
}
class BackupWriteErrorBot extends BackupErrorBot {
    public array $commands = [];
    public array $updates = [];
    public int $writeAttempts = 0;
    public bool $lostStopAck = false;
    public bool $lostFirstAck = false;
    public string $adState = 'VPNBOT_AD_ON';
    protected function backupWriteInPlace(string $path, string $body): bool {
        if (++$this->writeAttempts === 1) return false;
        return parent::backupWriteInPlace($path, $body);
    }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->updates[] = $text; }
    public function protocolModuleEnabled(string $service): bool { return in_array($service, ['ss', 'proxy', 'ad'], true); }
    public function controlContainerService(string $container, string $service, string $action): bool {
        $this->commands[] = $container . ':' . $action; return true;
    }
    public function ssh($cmd, $service='wg', $wait=true, $log='/dev/null') {
        if (str_contains($cmd,'VPNBOT_AD_ON')) return $this->adState;
        if (str_contains($cmd,'VPNBOT_AD_STOPPED')) { $this->commands[]='wait-ad'; return $this->lostStopAck ? '' : 'VPNBOT_AD_STOPPED'; }
        $this->commands[]=$cmd; return '';
    }
    public function stopAd() {
        $this->commands[]='stop-ad';
        if ($this->lostFirstAck) throw new RuntimeException('lost stop response');
    }
    public function startAd() { $this->commands[]='start-ad'; }
    public function verifyBackupServices(array $json): array { return []; }
}
function backupCheck(bool $ok, string $name): void { if (!$ok) throw new RuntimeException($name); }
$root = sys_get_temp_dir() . '/vpnbot-backup-errors-' . bin2hex(random_bytes(6)); mkdir($root, 0700);
$oldLog = ini_set('error_log', "$root/errors.log");
try {
    $cases = [
        'invalid_json' => 'broken',
        'telemt' => ['pac' => ['telemt_user_limits' => 'broken']],
        'missing_quota' => ['pac' => ['telemt_users' => ['test' => 'synthetic'], 'telemt_user_limits' => ['test' => ['quota' => 1]]]],
        'trusttunnel' => ['tt' => []],
        'hysteria' => ['hy_users' => ['broken' => true]],
        'protocols' => ['managed_protocols' => ['modules'=>[], 'protocols'=>[]]],
    ];
    foreach ($cases as $name => $data) {
        $b = new BackupErrorBot($root, $i); $b->failProtocols = true;
        file_put_contents("$root/upload.json", is_string($data) ? $data : json_encode($data));
        backupCheck($b->importFile() === false && count($b->messages) === 1 && $b->applied === 0, "$name: видимый отказ без применения");
        backupCheck(str_contains($b->messages[0], 'Восстановление прервано'), "$name: понятное сообщение");
    }
    foreach ([['ok' => false], ['ok' => true, 'result' => []], ['ok' => true, 'result' => ['file_path' => 'missing.json']]] as $response) {
        $b = new BackupErrorBot($root, $i); $b->apiResult = $response;
        backupCheck($b->importFile() === false && count($b->messages) === 1, 'Ошибка получения файла видна');
    }
    // Размер от Telegram не совпал со скачанным: файл не применяется, причина в журнале.
    file_put_contents("$root/upload.json", json_encode(['pac' => []]));
    $b = new BackupErrorBot($root, $i); $b->apiResult = ['ok' => true, 'result' => ['file_path' => 'upload.json', 'file_size' => 5]];
    backupCheck($b->importFile() === false && count($b->messages) === 1 && $b->applied === 0, 'Несовпадение размера видно');
    backupCheck(str_contains((string) file_get_contents("$root/errors.log"), 'stage=file reason=size-mismatch'), 'Причина size-mismatch в журнале');
    // SHA-256 в подписи: неверная сумма останавливает восстановление до любых изменений,
    // верная пропускает файл к следующим проверкам (здесь — к разделу TrustTunnel).
    $body = json_encode(['tt' => []]); file_put_contents("$root/upload.json", $body);
    $b = new BackupErrorBot($root, $i); $b->input['caption'] = 'SHA-256: ' . str_repeat('ab', 32);
    backupCheck($b->importFile() === false && $b->applied === 0 && str_contains($b->messages[0] ?? '', 'Контрольная сумма SHA-256 в подписи не совпадает'), 'Неверная сумма в подписи — отказ');
    backupCheck(str_contains((string) file_get_contents("$root/errors.log"), 'stage=checksum reason=checksum'), 'Причина checksum в журнале');
    $b = new BackupErrorBot($root, $i); $b->input['caption'] = 'SHA-256: ' . strtoupper(hash('sha256', $body));
    backupCheck($b->importFile() === false && !str_contains($b->messages[0] ?? '', 'Контрольная сумма') && str_contains($b->messages[0] ?? '', 'Восстановление прервано'), 'Верная сумма (в любом регистре) пропускает к проверке разделов');
    backupCheck(Bot::backupCaptionSha('бэкап без суммы') === null && Bot::backupCaptionSha('id ' . str_repeat('a', 12)) === null, 'Без суммы в подписи сверки нет');
    // Аудит 09.12 № 23: повреждённая или неоднозначная явная сумма — отказ, а не «суммы нет».
    backupCheck(Bot::backupCaptionSha('SHA-256: ' . str_repeat('a', 63)) === '' && Bot::backupCaptionSha(str_repeat('a', 65)) === ''
        && Bot::backupCaptionSha('SHA-256: ' . str_repeat('a', 64) . ' ' . str_repeat('b', 64)) === '' && Bot::backupCaptionSha('SHA-256:') === '', 'Повреждённая или двойная сумма распознаётся');
    backupCheck(Bot::backupCaptionSha('SHA-256: ' . str_repeat('A', 64)) === str_repeat('a', 64), 'Верная сумма читается');
    $b = new BackupErrorBot($root, $i); $b->input['caption'] = 'SHA-256: ' . substr(hash('sha256', $body), 1);
    backupCheck($b->importFile() === false && $b->applied === 0 && str_contains((string) file_get_contents("$root/errors.log"), 'reason=checksum-format'), 'Сумма без одного символа — отказ до применения');
    $sum = hash('sha256', $body);
    foreach (["SHA-256: bad\nref $sum", "SHA-256: $sum\nSHA-256:", "$sum $sum", "SHA‑256: wrong",
        substr_replace($sum, 'X', 30, 1), substr_replace($sum, ' ', 32, 0), str_repeat('a', 75),
        substr_replace($sum, "\u{200B}", 30, 0), $sum . 'xyz'] as $damaged) {
        backupCheck(Bot::backupCaptionSha($damaged) === '', 'Ошибка ввода не отключает сверку');
    }
    for ($at=0; $at<64; $at++) {
        backupCheck(Bot::backupCaptionSha(substr_replace($sum, 'X', $at, 1)) === '', 'Повреждение в любой позиции');
    }
    foreach ([$sum, 'SHA256=' . strtoupper($sum), Bot::backupCaption($sum, 'Нода 1'), "SHA-256: $sum\n\nНода 1"] as $valid) {
        backupCheck(Bot::backupCaptionSha($valid) === $sum, 'Читается подпись выгрузки и вручную введённая сумма');
    }
    $caption = Bot::backupCaption(str_repeat('c', 64), implode("\n", array_fill(0, 40, str_repeat('н', 60))));
    backupCheck(str_starts_with($caption, 'SHA-256: <code>' . str_repeat('c', 64) . '</code>') && mb_strlen(strip_tags($caption)) <= 1024, 'Подпись: сумма первой и не длиннее 1024');
    backupCheck(Bot::backupCaption(str_repeat('c', 64), '') === 'SHA-256: <code>' . str_repeat('c', 64) . '</code>', 'Подпись без нод — только сумма');
    $utf16 = static fn(string $text) => strlen(mb_convert_encoding(html_entity_decode(strip_tags($text), ENT_QUOTES | ENT_HTML5), 'UTF-16LE', 'UTF-8')) / 2;
    $caption = Bot::backupCaption(str_repeat('c', 64), implode("\n", array_fill(0, 40, '• 📱📱📱 &amp; ' . str_repeat('н', 20))));
    backupCheck($utf16($caption) <= 1024 && $utf16($caption) > 900, 'Эмодзи считаются в единицах UTF-16, как в Telegram');
    $b = new BackupErrorBot($root, $i);
    backupCheck(str_starts_with($b->backupShaNote(str_repeat('d', 64), false), '⚠️') && str_starts_with($b->backupShaNote(str_repeat('d', 64), true), '✅ Контрольная сумма SHA-256 совпала.'), 'Неизвестный файл — предупреждение, совпавшая подпись — успех');
    file_put_contents($b->backupShaFile(), json_encode([['sha' => str_repeat('d', 64), 'time' => 1700000000], ['sha' => 'bad', 'time' => 1]]));
    backupCheck(count($b->backupKnownSha()) === 1 && str_contains($b->backupShaNote(str_repeat('d', 64), false), 'Неизменённый бэкап этого бота от '), 'Известная выгрузка узнаётся, мусор в списке отброшен');
    file_put_contents($b->backupShaFile(), 'broken');
    backupCheck($b->backupKnownSha() === [], 'Повреждённый список не мешает восстановлению');
    $b = new BackupErrorBot($root, $i); $b->input['file_id'] = false;
    backupCheck($b->importFile() === false && count($b->messages) === 1, 'Ответ текстом вместо файла виден');
    $b = new BackupErrorBot($root, $i);
    backupCheck($b->importFile('/etc/passwd') === false && count($b->messages) === 1, 'Произвольный путь не читается');
    $b = new BackupErrorBot($root, $i); $b->failProtocols = true;
    file_put_contents($b->update, json_encode(['managed_protocols' => ['modules'=>[], 'protocols'=>[]]]));
    backupCheck($b->importFile($b->update) === false && !$b->messages, 'selfUpdate сам обрабатывает отказ локальной копии');
    $log = file_get_contents("$root/errors.log");
    backupCheck(str_contains($log, 'stage=protocols RuntimeException') && !str_contains($log, 'SYNTHETIC_SECRET_DO_NOT_LOG'), 'Журнал содержит место ошибки без секрета');
    $b = new BackupErrorBot($root, $i);
    file_put_contents("$root/upload.json", json_encode(['managed_protocols' => ['modules'=>[], 'protocols'=>[]]]));
    backupCheck($b->importFile() === true && $b->applied === 1 && !$b->messages, 'Успешный импорт продолжает работать');
    foreach ([true, false] as $fail) {
        $b = new BackupErrorBot($root, $i); $b->failProtocols = $fail;
        $b->input += ['reply'=>20,'message'=>'']; $b->input['message_id']=30;
        $b->reply();
        backupCheck($b->deleted === [20], 'Документ бэкапа остаётся в чате при успехе и отказе');
        backupCheck(count($b->messages) === ($fail ? 1 : 0), 'reply сообщает об отказе ровно один раз');
    }
    $b = new BackupWriteErrorBot($root, $i);
    $b->lostStopAck = true;
    file_put_contents("$root/upload.json",json_encode(['ad'=>['test'=>'synthetic']]));
    backupCheck($b->importFile()===false && !$b->writeAttempts, 'Без подтверждения остановки файл не трогаем');
    backupCheck($b->commands===['stop-ad','wait-ad','start-ad'], 'После потери ответа возвращаем управление службой');
    $b = new BackupWriteErrorBot($root, $i);
    $b->lostFirstAck = true;
    backupCheck(!$b->importFile() && !$b->writeAttempts && $b->commands===['stop-ad','start-ad'], 'Потеря первого ответа stop');
    foreach (['VPNBOT_AD_OFF'=>1, ''=>0] as $state=>$writes) {
        $b = new BackupWriteErrorBot($root, $i);
        $b->adState = $state;
        backupCheck(!$b->importFile() && $b->writeAttempts===$writes && !$b->commands, 'Не включаем выключенный или непроверенный AdGuard');
    }
    foreach (['ss','sl','ad'] as $section) {
        $b = new BackupWriteErrorBot($root, $i);
        $config = $section === 'ad' ? ['test'=>'synthetic'] : ['server_port'=>8388, 'password'=>'synthetic-new', 'method'=>'chacha20-ietf-poly1305'];
        $path = "$root/" . ($section === 'ss' ? 'ssserver' : 'sslocal') . '.json';
        if ($section !== 'ad') file_put_contents($path, json_encode($config + ['fixture'=>'previous']));
        $before = $section === 'ad' ? null : file_get_contents($path);
        file_put_contents("$root/upload.json",json_encode([$section=>$config]));
        backupCheck($b->importFile()===false && $b->writeAttempts > 0, "$section: отказ именно записи достигнут");
        backupCheck($section === 'ad' ? count($b->messages)===1 : str_contains(implode("\n", $b->updates), '❌ Shadowsocks'), "$section: отказ записи виден");
        $service = $section === 'ss' ? 'ss' : 'proxy';
        backupCheck($b->commands===($section==='ad' ? ['stop-ad','wait-ad','start-ad'] : [$service.':stop',$service.':stop',$service.':start']), "$section: отказ записи не оставляет прежний сервис остановленным");
        if ($section !== 'ad') backupCheck(file_get_contents($path)===$before, "$section: прежний файл сохранён");
    }
    // Сквозной сценарий: файл скачивается по HTTP (первый ответ 503 — повтор), сумма из подписи
    // выгрузки сверяется, ход восстановления начинается с итога сверки.
    file_put_contents("$root/router.php", '<?php $n = "' . $root . '/hits"; $c = (int) @file_get_contents($n) + 1; file_put_contents($n, (string) $c);'
        . ' if ($c === 1) { http_response_code(503); exit; } readfile("' . $root . '/" . basename(parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH)));');
    $port = random_int(20000, 60000);
    $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$root/router.php"], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    for ($try = 0; $try < 50 && !($socket = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1)); $try++) usleep(100000);
    if ($socket) fclose($socket);
    try {
        $flow = static function (string $body, string $caption) use ($root, $i, $port): BackupErrorBot {
            file_put_contents("$root/flow.json", $body); @unlink("$root/hits");
            $b = new class($root, $i) extends BackupErrorBot {
                public array $updates = [];
                public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->updates[] = $text; }
            };
            $b->file = "http://127.0.0.1:$port/file/botSYNTHETIC/";
            $b->apiResult = ['ok' => true, 'result' => ['file_path' => 'documents/flow.json', 'file_size' => strlen($body)]];
            $b->input['caption'] = $caption;
            $b->importFile();
            return $b;
        };
        $body = json_encode(['managed_protocols' => ['modules' => [], 'protocols' => []]]);
        $sha = hash('sha256', $body);
        @unlink((new BackupErrorBot($root, $i))->backupShaFile());
        (Closure::bind(fn() => $this->backupRememberSha($sha, 1700000000), new BackupErrorBot($root, $i), Bot::class))();
        // Администратор копирует строку из подписи выгрузки: HTML-разметку Telegram не показывает.
        $copied = html_entity_decode(strip_tags(Bot::backupCaption($sha, '')));
        $b = $flow($body, $copied);
        backupCheck($b->applied === 1 && (int) file_get_contents("$root/hits") === 2, 'Скачано со второй попытки и применено');
        backupCheck(str_starts_with(end($b->updates), '✅ Контрольная сумма SHA-256 совпала. Неизменённый бэкап этого бота от '), 'Ход восстановления начинается с совпавшей суммы');
        $b = $flow($body, '');
        backupCheck($b->applied === 1 && str_starts_with(end($b->updates), '✅ Неизменённый бэкап этого бота от '), 'Без подписи своя выгрузка узнаётся');
        $edited = json_encode(['managed_protocols' => ['modules' => [], 'protocols' => []], 'pac' => []]);
        $b = $flow($edited, '');
        backupCheck($b->applied === 1 && str_starts_with(end($b->updates), '⚠️ Файл не совпадает ни с одной выгрузкой'), 'Изменённый вручную файл восстанавливается с предупреждением');
        foreach (["SHA-256: bad\\n" . hash('sha256', $edited), substr_replace($sha, 'X', 31, 1)] as $broken) {
            $b = $flow($edited, $broken);
            backupCheck($b->applied === 0 && !$b->updates, 'Повреждённая подпись останавливает импорт до первой записи');
        }
        $b = $flow($edited, $copied);
        backupCheck($b->applied === 0 && !$b->updates && str_contains($b->messages[0] ?? '', 'Контрольная сумма SHA-256 в подписи не совпадает'), 'Изменённый файл со старой подписью не применяется');
    } finally {
        proc_terminate($server);
        // Полное восстановление доходит до DNSTT и создаёт его каталог настроек.
        // Не glob(GLOB_BRACE): на musl (Alpine) в PHP 8.4 такой константы нет.
        foreach (is_dir("$root/dnstt") ? array_diff(scandir("$root/dnstt") ?: [], ['.', '..']) : [] as $name) {
            if (is_file("$root/dnstt/$name")) unlink("$root/dnstt/$name");
        }
        if (is_dir("$root/dnstt")) rmdir("$root/dnstt");
    }
    echo "backup_import_errors_test OK\n";
} finally {
    ini_set('error_log', $oldLog);
    foreach (glob("$root/*") as $p) unlink($p);
    foreach (glob("$root/.lock.*") as $p) unlink($p);
    @unlink("$root/.backup.lock");
    rmdir($root);
}
