<?php
// Настоящий pinBackup, синтетические настройки и транспорт Telegram.
$dir = sys_get_temp_dir() . '/vpnbot-backup-delivery-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
foreach (glob(__DIR__ . '/../app/*.php') as $source) {
    if (!in_array(basename($source), ['config.php', 'debug.php'], true)) copy($source, $dir . '/' . basename($source));
}
file_put_contents("$dir/config.php", '<?php $c = ["admin" => [123]];');
require "$dir/bot.php";
class BackupDeliveryBot extends Bot {
    public array $conf = ['pinbackup' => 10];
    public array $calls = [];
    public array $response = ['ok' => true, 'result' => ['message_id' => 20]];
    public bool $concurrentEdit = false;
    public bool $pinOk = true;
    public bool $saveOk = true;
    public string $snapshot = '{"pac":{"domain":"example.test"}}';
    public string $caption = '';
    public function __construct() { global $dir; $this->pac="$dir/pac.json"; }
    public function getPacConf() { return $this->conf; }
    public function setPacConf($conf) { $this->calls[] = 'save'; if (!$this->saveOk) return false; $this->conf = $conf; return true; }
    public function export() { return $this->snapshot; }
    public function request($method, $data, $json_header = 0) { return ['ok' => false]; }
    public function sendFile($chat, $id_url_cFile, $caption = false, $to = false) {
        if (!$id_url_cFile instanceof CURLStringFile || $id_url_cFile->data !== $this->snapshot) throw new RuntimeException('Содержимое отправки изменилось');
        if ($this->concurrentEdit) $this->conf['domain']='changed-during-send.example';
        $this->caption = (string) $caption;
        $this->calls[] = 'send'; return $this->response;
    }
    public function pinAdmin($pin, $unpin = false) { $this->calls[] = ($unpin ? 'unpin:' : 'pin:') . $pin; return ['ok' => $this->pinOk]; }
}
function deliveryCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
try {
    foreach ([['ok'=>false], ['ok'=>true], ['ok'=>true, 'result'=>['message_id'=>'bad']]] as $response) {
        $b = new BackupDeliveryBot; $b->response = $response;
        deliveryCheck($b->pinBackup() === false && $b->calls === ['send'] && $b->conf['pinbackup'] === 10, 'Отказ API сохраняет прежнюю копию');
    }
    $b = new BackupDeliveryBot; $b->snapshot = 'broken';
    deliveryCheck($b->pinBackup() === false && !$b->calls, 'Повреждённый экспорт не отправляется');
    // Что именно мешает копии, видит администратор; внутренние ошибки остаются только в журнале.
    foreach ([[Bot::BACKUP_REFUSED, "\nНода «a&amp;b» занята"], [0, '']] as [$code, $shown]) {
        $b = new class($code) extends BackupDeliveryBot {
            public array $said = [];
            public function __construct(public int $code) { parent::__construct(); $this->language = 'ru'; $this->i18n = ['backup create failed' => ['ru' => 'Нет копии.']]; $this->input = ['chat' => 1, 'from' => 1, 'message' => '', 'callback' => '/export', 'callback_id' => '1', 'message_id' => 1]; }
            public function export() { throw new RuntimeException('Нода «a&b» занята', $this->code); }
            public function send($chat, $text, ...$rest) { $this->said[] = $text; return ['ok' => true]; }
        };
        deliveryCheck($b->pinBackup() === false && !$b->calls, 'Отказ до отправки');
        $b->action();
        deliveryCheck($b->said === ['Нет копии.' . $shown], 'Причина в ответе на «Сохранить»: ' . json_encode($b->said, JSON_UNESCAPED_UNICODE));
    }
    $b = new BackupDeliveryBot; $b->saveOk = false;
    deliveryCheck($b->pinBackup() === false && $b->calls === ['send','save'], 'Отказ записи не открепляет прежнюю копию');
    $b = new BackupDeliveryBot; $b->pinOk = false;
    deliveryCheck($b->pinBackup() === true && $b->calls === ['send','save','pin:20'], 'Доставленный файл сохранён даже при отказе закрепления');
    $b = new BackupDeliveryBot;
    deliveryCheck($b->pinBackup("$dir/local.json") === true && $b->calls === ['send','save','pin:20','unpin:10'], 'Сначала доставка и закрепление, затем открепление');
    deliveryCheck(file_get_contents("$dir/local.json") === $b->snapshot && (fileperms("$dir/local.json") & 0777) === 0600, 'Локальная копия полная и закрыта');
    $sha = hash('sha256', $b->snapshot);
    deliveryCheck(str_starts_with($b->caption, "SHA-256: <code>$sha</code>"), 'Подпись к бэкапу начинается с SHA-256 файла');
    deliveryCheck(array_column($b->backupKnownSha(), 'sha') === [$sha] && (fileperms("$dir/backup_sha256.json") & 0777) === 0600, 'Сумма выгрузки запомнена в закрытом файле');
    deliveryCheck(str_contains($b->backupShaNote($sha, false), 'Неизменённый бэкап этого бота от '), 'Известная выгрузка узнаётся без подписи');
    $b = new BackupDeliveryBot;
    deliveryCheck($b->pinBackup("$dir/missing/local.json") === false && !$b->calls, 'Отказ локальной копии останавливает обновление');
    $b = new BackupDeliveryBot; $b->snapshot = json_encode(['pac'=>['large'=>str_repeat('x', 20 * 1024 * 1024)]]);
    deliveryCheck($b->pinBackup() === false && !$b->calls, 'Копия сверх лимита скачивания Telegram не отправляется');
    unset($b);
    $b = new BackupDeliveryBot;
    $b->conf += ['backup'=>date('Y-m-d H:i:s', time()-3600).'/1 day', 'last_backup_time'=>1];
    $b->response = ['ok'=>false]; $b->checkBackup();
    deliveryCheck($b->conf['last_backup_time'] === 1, 'Неуспешная доставка не отмечается выполненной в расписании');
    $b->response = ['ok'=>true,'result'=>['message_id'=>20]]; $before = time(); $b->checkBackup();
    deliveryCheck($b->conf['last_backup_time'] >= $before && $b->conf['pinbackup'] === 20, 'Повтор расписания сохраняет время успеха и новый pin');
    $calls = $b->calls; $b->checkBackup();
    deliveryCheck($b->calls === $calls, 'Успешная плановая копия не отправляется повторно в тот же период');
    // Плановая копия не создаётся: о коротком сбое бот молчит, о долгом пишет один раз за период и называет причину.
    $late = new class extends BackupDeliveryBot {
        public array $said = []; public bool $reachable = true;
        public function __construct() { parent::__construct(); $this->language = 'ru'; }
        public function export() { if ($this->snapshot === '') throw new RuntimeException('Нода «a&b» занята', Bot::BACKUP_REFUSED); return $this->snapshot; }
        protected function deliverAdminNotice(string $text): bool { if ($this->reachable) $this->said[] = $text; return $this->reachable; }
    };
    $late->snapshot = ''; $late->conf += ['last_backup_time' => 1, 'backup' => date('Y-m-d H:i:s', time() - 300) . '/1 day'];
    $late->checkBackup();
    deliveryCheck($late->said === [], 'Короткий сбой плановой копии не беспокоит администратора');
    $late->conf['backup'] = date('Y-m-d H:i:s', time() - 3600) . '/1 day';
    $late->reachable = false; $late->checkBackup();
    $late->reachable = true; $late->checkBackup(); $late->checkBackup();
    deliveryCheck(count($late->said) === 1 && str_contains($late->said[0], 'Плановый бэкап не создан') && str_ends_with($late->said[0], "\nНода «a&amp;b» занята"),
        'Долгий сбой: одно доставленное сообщение с причиной');
    deliveryCheck($late->conf['last_backup_time'] === 1, 'Сообщение не отмечает копию выполненной');
    $late->conf['backup_notice_time'] -= 86400; $late->checkBackup();
    deliveryCheck(count($late->said) === 2, 'В следующем периоде бот сообщает снова');
    $late->snapshot = json_encode(['large' => str_repeat('x', 20 * 1024 * 1024)]); $late->conf['backup_notice_time'] = 0; $late->checkBackup();
    deliveryCheck(str_contains($late->said[2] ?? '', '20 МБ'), 'Причина — слишком большая копия');
    $late->snapshot = '{"pac":{}}'; $late->response = ['ok' => false]; $late->conf['backup_notice_time'] = 0; $late->checkBackup();
    deliveryCheck(str_contains($late->said[3] ?? '', 'Telegram не принял файл'), 'Причина — Telegram не принял файл');
    $late->response = ['ok' => true, 'result' => ['message_id' => 20]]; $late->conf['backup_notice_time'] = 0; $late->checkBackup();
    deliveryCheck(count($late->said) === 4 && $late->conf['last_backup_time'] > 1, 'Созданная копия отмечается без сообщения');
    $b = new BackupDeliveryBot; $b->concurrentEdit=true;
    deliveryCheck($b->pinBackup() && $b->conf['domain']==='changed-during-send.example', 'Отправка не затирает параллельные изменения настроек');
    echo "backup_delivery_test OK\n";
} finally {
    foreach (glob("$dir/*") as $file) unlink($file);
    @unlink("$dir/.backup.lock");
    rmdir($dir);
}
