<?php
// make restore / restore-check (app/restore.php, BackupCli): тот же путь
// восстановления, что у файла из Telegram, ход — в stdout, отказы — в stderr
// с кодом 1, неверные аргументы — код 2. --check ничего не применяет.
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/BackupCli.php';
require __DIR__ . '/../app/i18n.php';
set_error_handler(static function ($level, $message, $file, $line) { if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line); return true; });

$checks = 0;
function check(bool $condition, string $label): void { global $checks; $checks++; if (!$condition) { fwrite(STDERR, "FAIL: $label\n"); exit(1); } }

const SECRET = 'SYNTHETIC_SECRET_DO_NOT_PRINT';

class CliBot extends BackupCli
{
    public bool $failProtocols = false;
    public bool $writeModules = false;
    public int $applied = 0;
    public function __construct(public string $root, array $translations, string $language = 'ru')
    {
        $this->lockDir = $root . '/';
        $this->clients = "$root/clients.json"; $this->clients1 = "$root/clients1.json";
        $this->i18n = $translations; $this->language = $language; Lang::$en = $language === 'en';
        $this->key = '1234567890:' . SECRET; $this->update = "$root/update.json"; $this->pac = "$root/pac.json"; $this->protocolRoot = "$root/protocols";
        $this->cliOut = fopen('php://memory', 'w+'); $this->cliErr = fopen('php://memory', 'w+');
    }
    public function request($method, $data, $json_header = 0) { throw new LogicException("CLI не обращается к Telegram: $method"); }
    public function getWgMsg() { return null; }
    public function importManagedProtocols(array $data, bool $syncUpstreams = true): void {
        if ($this->failProtocols) throw new RuntimeException(SECRET);
        if ($this->writeModules) (new ProtocolModules($this->protocolModulesFile))->setMany($data['modules']);
        $this->applied++;
    }
    public function syncManagedUpstreams(): void {}
    public function cloakNginx() {}
    public function menu($type = false, $arg = false, $return = false) { throw new LogicException('CLI не показывает меню'); }
    public function getPacConf() { return ['language' => $this->language, 'limitpage' => 5]; }
    public array $sshWaited = [];
    public bool $sshReady = true;
    public function waitForSshService(string $service, int $timeout = 30): bool { $this->sshWaited[] = $service; return $this->sshReady; }
    public function run(array $args, string $stdin): array
    {
        $in = fopen('php://memory', 'w+'); fwrite($in, $stdin); rewind($in);
        $code = $this->cli($args, $in);
        rewind($this->cliOut); rewind($this->cliErr);
        return [$code, stream_get_contents($this->cliOut), stream_get_contents($this->cliErr)];
    }
}

// Состояние хоста, которое меняется между чтениями: каждое следующее чтение отдаёт следующий ответ.
final class HostStatus
{
    public static array $answers = [];
    public $context;
    private string $body = '';
    public function stream_open(string $path): bool
    {
        $this->body = json_encode(str_ends_with($path, '.status.json') ? array_shift(self::$answers) : ProtocolModules::DEFAULTS);
        return true;
    }
    public function stream_read(): string { [$body, $this->body] = [$this->body, '']; return $body; }
    public function stream_eof(): bool { return $this->body === ''; }
    public function stream_stat(): array { return []; }
    public function url_stat(): array { return ['mode' => 0100600]; }
}

$root = sys_get_temp_dir() . '/vpnbot-backup-cli-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
ini_set('error_log', "$root/errors.log");
$leftovers = static fn() => glob(sys_get_temp_dir() . '/vpnbot-restore-*') ?: [];
$before = $leftovers();
try {
    $good = json_encode(['managed_protocols' => ['modules' => [], 'protocols' => []]]);

    // Неверные аргументы: подсказка и код 2, ввод не читается.
    foreach ([['--force'], ['backup.json'], ['--check', '--check']] as $args) {
        [$code, $out, $err] = (new CliBot($root, $i))->run($args, $good);
        check($code === 2 && $out === '' && str_contains($err, 'make restore FILE='), 'аргументы ' . implode(' ', $args));
    }
    [$code, , $err] = (new CliBot($root, $i, 'en'))->run(['-h'], '');
    check($code === 2 && !preg_match('~[а-яё]~iu', $err), 'подсказка на английском');

    // Не копия бота: код 1, понятная причина, ничего не применено.
    foreach (['' => 'пусто', 'broken' => 'не JSON', '[]' => 'пустой массив', '{"other":1}' => 'чужой JSON',
        '{"pac":"x"}' => 'неверный раздел', '{"wg":{"clients":[]}}' => 'неполный WireGuard',
        str_repeat(' ', Bot::BACKUP_MAX_BYTES) . '{"pac":{}}' => 'больше предела'] as $stdin => $label) {
        $b = new CliBot($root, $i);
        [$code, $out, $err] = $b->run([], (string) $stdin);
        check($code === 1 && $b->applied === 0 && str_contains($err, 'Восстановление прервано') && str_contains($err, 'JSON'), "$label: отказ");
    }

    // --check: разделы перечислены, ничего не применено.
    $b = new CliBot($root, $i);
    [$code, $out, $err] = $b->run(['--check'], json_encode(['pac' => [], 'xray' => [], 'unknown' => 1]));
    check($code === 0 && $err === '' && trim($out) === 'Разделы копии: pac, xray' && $b->applied === 0, '--check');

    $sr = ['pac'=>[], 'shadowrocket'=>[], 'shadowrocket_draft'=>['new.conf'=>"[Rule]\nFINAL,DIRECT\n"],
        'shadowrocket_online'=>['period'=>'off','sources'=>[]]];
    [$code, $out, $err] = (new CliBot($root, $i))->run(['--check'], json_encode($sr));
    check($code===0 && $err==='' && str_starts_with($out,'Разделы копии: pac, shadowrocket, shadowrocket_draft, shadowrocket_online') && !str_contains($out,'new.conf') && str_contains($out,'нет персональных ссылок'), 'проверка показывает разделы Shadowrocket без содержимого');
    unset($sr['shadowrocket_draft']);
    [$code, $out, $err] = (new CliBot($root, $i))->run(['--check'], json_encode($sr));
    check($code===0 && $err==='' && str_contains($out,'текущий черновик будет удалён'), 'предупреждение до восстановления старой копии');
    $sr['shadowrocket_draft']['new.conf'] = ['sha256'=>str_repeat('0',64)];
    [$code, $out, $err] = (new CliBot($root, $i))->run(['--check'], json_encode($sr));
    check($code===1 && $out==='' && $err!=='', 'неверная ссылка на рабочий файл отклонена при проверке');

    // Восстановление: ход построчно, без повторов, итог, код 0, временный файл удалён.
    $b = new CliBot($root, $i);
    [$code, $out, $err] = $b->run([], $good);
    $lines = explode("\n", trim($out));
    check($code === 0 && $err === '' && $b->applied === 1, 'восстановление: код 0');
    check($lines[0] === 'Разделы копии: managed_protocols' && end($lines) === '✅ Восстановление завершено.', 'восстановление: разделы и итог');
    check(count($lines) === count(array_unique($lines)), 'восстановление: строки не повторяются');
    check($leftovers() === $before, 'временный файл удалён');

    // Отказ применения: код 1, этап назван, текст исключения не печатается.
    $b = new CliBot($root, $i); $b->failProtocols = true;
    [$code, $out, $err] = $b->run([], $good);
    check($code === 1 && str_contains($err, 'Восстановление прервано') && !str_contains($out . $err, SECRET), 'отказ применения');
    check(!str_contains((string) file_get_contents("$root/errors.log"), SECRET), 'журнал без текста исключения');
    check($leftovers() === $before, 'временный файл удалён и после отказа');

    // Чужая операция бэкапа держит блокировку: восстановление не начинается.
    $lock = fopen("$root/.backup.lock", 'c'); flock($lock, LOCK_EX);
    $b = new CliBot($root, $i);
    [$code, , $err] = $b->run([], $good);
    check($code === 1 && $b->applied === 0 && $err !== '', 'занятая блокировка');
    flock($lock, LOCK_UN); fclose($lock);

    // update() получает весь список этапов — печатаются только новые строки.
    $b = new CliBot($root, $i);
    $b->update(0, 0, 'a'); $b->update(0, 0, "a\nb"); $b->update(0, 0, "a\nb\n<b>c &amp; d</b>"); $b->send(0, '<code>e</code>');
    rewind($b->cliOut);
    check(stream_get_contents($b->cliOut) === "a\nb\nc & d\ne\n", 'вывод хода');

    // Копия старого формата на новой установке (только TeleMT) возвращает набор по умолчанию.
    $b = new CliBot($root, $i); $b->protocolModulesFile = "$root/protocol-services.json";
    $fresh = array_map(static fn($k) => $k === 'telemt', array_combine(array_keys(ProtocolModules::DEFAULTS), array_keys(ProtocolModules::DEFAULTS)));
    file_put_contents($b->protocolModulesFile, json_encode($fresh));
    $b->restoreLegacyModules(['dnstt' => []]);
    check(json_decode(file_get_contents($b->protocolModulesFile), true) === $fresh, 'частичная копия не трогает модули');
    $b->restoreLegacyModules(['pac' => [], 'managed_protocols' => ['modules' => [], 'protocols' => []]]);
    check(json_decode(file_get_contents($b->protocolModulesFile), true) === $fresh, 'новый формат переключает модули сам');
    $b->restoreLegacyModules(['pac' => [], 'wg' => []]);
    check((new ProtocolModules($b->protocolModulesFile))->read() === ProtocolModules::DEFAULTS, 'полная копия старого формата — набор по умолчанию');
    $b->protocolModulesFile = "$root/missing/protocol-services.json";
    $b->restoreLegacyModules(['pac' => []]);
    check(!file_exists($b->protocolModulesFile), 'без файла (уже по умолчанию) ничего не пишется');
    check(str_contains(file_get_contents(__DIR__ . '/../app/bot.php'), '$this->restoreLegacyModules($json)'), 'restoreBackup вызывает restoreLegacyModules');

    // Восстановление ждёт, пока обработчик хоста применит включённые копией модули.
    $b = new CliBot($root, $i); $b->protocolModulesFile = "$root/mods/protocol-services.json"; @mkdir("$root/mods", 0700);
    file_put_contents($b->protocolModulesFile, json_encode($fresh));
    $before = $b->protocolModulesSnapshot();
    // Предел с запасом: занятый диск задерживает и сами файлы, ожидание длилось бы всю минуту.
    $t = microtime(true);
    check($b->waitProtocolModulesApplied($before, 60) && microtime(true) - $t < 30, 'без изменений — сразу');
    check(!$b->waitProtocolModulesApplied(null, 5), 'повреждённый файл до восстановления — отказ без ложного успеха');
    file_put_contents($b->protocolModulesFile, json_encode(ProtocolModules::DEFAULTS));
    $t = microtime(true);
    check(!$b->waitProtocolModulesApplied($before, 60) && microtime(true) - $t < 30, 'нет файла состояния — обработчик не работал, не ждём');
    $status = "$root/mods/protocol-services.status.json";
    file_put_contents($status, json_encode(['ok' => false, 'settings' => $fresh, 'errors' => ['oc' => 'operation_pending']]));
    $t = microtime(true);
    check(!$b->waitProtocolModulesApplied($before, 2) && microtime(true) - $t >= 1.5, 'не применено — ждёт до предела');
    // Подтверждение поступило во время последнего интервала опроса: при первом чтении его нет, при втором есть.
    stream_wrapper_register('host', HostStatus::class);
    HostStatus::$answers = [['ok' => false, 'settings' => $fresh], ['ok' => true, 'settings' => ProtocolModules::DEFAULTS]];
    $late = new CliBot($root, $i); $late->protocolModulesFile = 'host://mods/protocol-services.json';
    check($late->waitProtocolModulesApplied($before, 1) && !HostStatus::$answers, 'подтверждение в последнем интервале принято');
    file_put_contents($status, json_encode(['ok' => false, 'settings' => array_replace(ProtocolModules::DEFAULTS, ['ss' => false]), 'errors' => ['ss' => 'operation_failed']]));
    $b->sshWaited = [];
    check(!$b->waitProtocolModulesApplied($before, 5), 'отказ модуля завершает ожидание ошибкой');
    check($b->sshWaited === [], 'терминальная ошибка не выдаётся за готовность контейнеров');
    file_put_contents($status, json_encode(['ok' => true, 'settings' => ProtocolModules::DEFAULTS, 'errors' => []]));
    check($b->waitProtocolModulesApplied($before, 5), 'подтверждённое включение успешно');
    check($b->sshWaited === ['oc', 'ovpn', 'tt', 'hy', 'ss', 'dnstt', 'ipsec'], 'ждёт SSH только впервые включённых сервисов');

    // Флаг IPsec остаётся включённым, но контейнер отсутствует при двух выключенных дочерних протоколах.
    $idle = array_replace(ProtocolModules::DEFAULTS, ['ikev2' => false, 'l2tp' => false]);
    foreach (['ikev2', 'l2tp'] as $child) {
        $active = array_replace($idle, [$child => true]);
        $b->sshWaited = [];
        file_put_contents($b->protocolModulesFile, json_encode($active));
        file_put_contents($status, json_encode(['ok' => true, 'settings' => $active]));
        check($b->waitProtocolModulesApplied($idle, 1) && $b->sshWaited === ['ipsec'], "$child starts shared IPsec");
        $b->sshReady = false;
        check(!$b->waitProtocolModulesApplied($idle, 1), "$child cannot restore before IPsec is ready");
        // Смена состава при работающем IPsec тоже меняет окружение контейнера.
        check(!$b->waitProtocolModulesApplied(ProtocolModules::DEFAULTS, 1), "IPsec readiness after turning off one child");
        $b->sshReady = true;
        $b->sshWaited = [];
        file_put_contents($b->protocolModulesFile, json_encode(ProtocolModules::DEFAULTS));
        file_put_contents($status, json_encode(['ok' => true, 'settings' => ProtocolModules::DEFAULTS]));
        check($b->waitProtocolModulesApplied($active, 1) && $b->sshWaited === ['ipsec'], "IPsec readiness after restoring both");
        $b->sshWaited = [];
        file_put_contents($b->protocolModulesFile, json_encode($idle));
        file_put_contents($status, json_encode(['ok' => true, 'settings' => $idle]));
        check($b->waitProtocolModulesApplied($active, 1) && !$b->sshWaited, "$child stopped shared IPsec");
    }

    // Общий импорт также обязан сообщить об отказе выключения контейнера.
    foreach (['missing', 'failed', 'applied'] as $case) {
        $b = new CliBot($root, $i); $b->writeModules = true;
        $b->protocolModulesFile = "$root/protocol-services.json";
        file_put_contents($b->protocolModulesFile, json_encode(ProtocolModules::DEFAULTS));
        $status = "$root/protocol-services.status.json";
        if ($case === 'missing') @unlink($status);
        else file_put_contents($status, json_encode(['ok' => $case === 'applied',
            'settings' => array_replace(ProtocolModules::DEFAULTS, ['ss' => $case !== 'applied']),
            'errors' => $case === 'failed' ? ['ss' => 'operation_failed'] : []]));
        [$code, $out] = $b->run([], json_encode(['managed_protocols' => ['modules' => ['ss' => false], 'protocols' => []]]));
        check($code === ($case === 'applied' ? 0 : 1), "$case: CLI учитывает результат host worker");
        if ($case !== 'applied') check(str_contains($out, '❌ ss:') && !str_contains($out, '✅ Восстановление завершено.'), "$case: имя модуля и неполный итог");
    }

    // При повторе настройки уже записаны, хотя Docker ещё не запустил контейнер.
    $call = json_encode(['managed_protocols' => ['modules' => ['call' => true], 'protocols' => []]]);
    $wanted = array_replace(ProtocolModules::DEFAULTS, ['call' => true]);
    file_put_contents("$root/protocol-services.json", json_encode(ProtocolModules::DEFAULTS));
    foreach (['failed', 'retry', 'missing', 'recovered'] as $case) {
        $b = new CliBot($root, $i); $b->writeModules = true;
        $b->protocolModulesFile = "$root/protocol-services.json";
        if ($case === 'missing') unlink($status);
        else file_put_contents($status, json_encode($case === 'recovered' ? ['ok'=>true, 'settings'=>$wanted]
            : ['ok'=>false, 'settings'=>ProtocolModules::DEFAULTS, 'errors'=>['call'=>'operation_failed']]));
        [$code, $out] = $b->run([], $call);
        if ($case === 'recovered') check($code === 0 && str_contains($out, '✅'), 'После запуска контейнера повтор работает');
        else check($code === 1 && str_contains($out, '❌ call:') && !str_contains($out, '✅'), "$case: настройки без подтверждения запуска");
    }
    $b = new CliBot($root, $i); $b->protocolModulesFile = "$root/protocol-services.json";
    $b->sshWaited = [];
    file_put_contents($status, json_encode(['ok'=>false, 'settings'=>ProtocolModules::DEFAULTS, 'errors'=>['call'=>'operation_pending']]));
    check(!$b->waitProtocolModulesApplied($wanted, 0, ['call'=>true]), 'Повтор не принимает незавершённый запуск за успех');

    // До появления переключателей полная копия с pac возвращала набор по умолчанию.
    $runLegacy = static function () use ($root, $i) {
        $b = new class($root, $i) extends CliBot {
            public function verifyBackupServices(array $json): array { return []; }
            public function setUpstreamDomainOcserv($domain) { return true; }
            public function setUpstreamDomainNaive($domain) { return true; }
            public function dnsttStart() { return true; }
        };
        $b->protocolModulesFile = "$root/protocol-services.json";
        return $b->run([], json_encode(['pac'=>[]]));
    };
    file_put_contents("$root/protocol-services.json", json_encode($fresh));
    file_put_contents($status, json_encode(['ok'=>false, 'settings'=>$fresh, 'errors'=>['ss'=>'operation_failed']]));
    foreach (['initial', 'retry'] as $case) {
        [$code, $out] = $runLegacy();
        check($code === 1 && str_contains($out, '❌ ss:') && !str_contains($out, '✅'), "Старая копия: $case");
    }
    file_put_contents($status, json_encode(['ok'=>true, 'settings'=>ProtocolModules::DEFAULTS]));
    [$code, $out] = $runLegacy();
    check($code === 0 && str_contains($out, '✅'), 'Старая копия после восстановления модуля');
    unlink($status);
    unlink("$root/protocol-services.json");
    [$code, $out] = $runLegacy();
    check($code === 0 && !is_file("$root/protocol-services.json"), 'Старая установка без переключателей');

    // Старая копия с выведенным модулем принимается без упоминания о нём.
    $retired = json_encode(['managed_protocols'=>['modules'=>['snolc'=>true], 'protocols'=>[]]]);
    foreach ([['--check'], []] as $args) {
        $b = new CliBot($root, $i);
        [$code, $out] = $b->run($args, $retired);
        check($code === 0 && stripos($out, 'snolc') === false && $b->applied === (int)!$args,
            'Старый флаг выведенного модуля принимается без сообщения о нём');
    }

    // Список разделов один для меню и CLI.
    $src = file_get_contents(__DIR__ . '/../app/bot.php');
    check(str_contains($src, 'array_intersect(array_keys($json), self::BACKUP_SECTIONS)'), 'restoreBackup использует BACKUP_SECTIONS');
    $restore = file_get_contents(__DIR__ . '/../app/restore.php');
    check(str_contains($restore, "PHP_SAPI !== 'cli'") && !str_contains($restore, 'debug.php'), 'restore.php только для CLI, без debug.php (он читает stdin)');
    $make = file_get_contents(__DIR__ . '/../makefile');
    check(str_contains($make, 'exec -T php php /app/restore.php <') && str_contains($make, 'exec -T php php /app/restore.php --check <'), 'make restore / restore-check');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo "backup_cli_test: $checks checks OK\n";
