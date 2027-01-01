<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return true;
});

class TelemtLimitsBot extends Bot
{
    public array $conf = [], $screen = [], $prompt = [], $locks = [], $calls = [], $apiFixture = [];
    public string $root, $toml = '';
    public bool $image = true, $stateEnabled = true, $failReady = false, $failWrite = false;
    public int $starts = 0, $tomlTime = 0;
    protected function telemtTomlTime(): int { return $this->tomlTime; }
    public string $version = '3.5.17';
    public function telemtVersion(): string { return $this->version; }
    public function __construct(string $root, array $strings) {
        $this->root = $root; $this->i18n = $strings; $this->language = 'ru'; $this->admin = true;
        $this->ip = '203.0.113.10'; $this->key = 'fixture'; $this->protocolModulesFile = "$root/modules.json";
        $this->conf = ['telemt_users' => ['alice' => str_repeat('ab',16), 'bob' => str_repeat('cd',16)], 'telemt_web' => 0];
        $this->input = ['chat' => 1, 'message_id' => 2, 'callback_id' => 3, 'callback' => '', 'message' => ''];
    }
    public function getPacConf() { return $this->conf; }
    public function setPacConf(array $conf) { $this->conf = $conf; return true; }
    public function getWgMsg() { return null; }
    public function getPorts() { return ['telemt' => ['port' => 8443, 'enable' => true]]; }
    public function telemtQuotaPath(): string { return "$this->root/quota.json"; }
    public function telemtWriteServiceState(bool $enabled): void { $this->stateEnabled = $enabled; }
    public function telemtWriteToml(string $toml): void {
        if ($this->failWrite) { $this->failWrite = false; throw new RuntimeException('fixture write'); }
        $this->toml = $toml;
    }
    public function telemtWebRefresh(bool $was): void {}
    public function telemtUsers($relay = '', int $page = 0, string $notice = '') { $this->screen = ['text'=>'users','buttons'=>[]]; }
    public function telemtApiFetch(array $paths): array { return $this->apiFixture; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) {
        if (in_array($name, $this->locks, true)) throw new RuntimeException('recursive lock: ' . $name);
        $this->locks[] = $name;
        try { return $fn(); } finally { array_pop($this->locks); }
    }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->calls[] = $cmd; $this->sshFailed = false;
        if (str_starts_with($cmd, Bot::TELEMT_RUN)) { $this->starts++; return ''; }
        if (!$this->image) return '';
        if (str_contains($cmd, 'telemt_state.py ready') && $this->failReady) { $this->failReady = false; return ''; }
        if (preg_match("~telemt_state.py reset '([^']*)'~", $cmd, $m)) {
            $name = base64_decode($m[1]);
            $state = $this->telemtQuotaRead([]);
            $state['users'][$name] = ['used_bytes' => 0, 'last_reset_epoch_secs' => time()];
            $state['last_reset_epoch_secs'] = time(); $this->telemtQuotaWrite($state);
        }
        if (str_contains($cmd, 'telemt_state.py prepare')) {
            $state = $this->telemtQuotaRead($this->conf);
            $state['users'] = array_intersect_key($state['users'], $this->conf['telemt_users']);
            foreach ($this->conf['telemt_users'] as $name => $_) $state['users'][$name] ??= ['used_bytes'=>0,'last_reset_epoch_secs'=>0];
            $this->telemtQuotaWrite($state);
        }
        return 'TELEMT_STATE_OK';
    }
    public function update($chat, $message, $text, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->screen = ['text'=>$text,'buttons'=>$button]; }
    public function send($chat, $text, $reply_to_message_id = false, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return ['result'=>['message_id'=>55]]; }
    public function stashReply($response, array $state) { $this->prompt = $state; }
    public function click(string $callback): void { $this->input['callback'] = $callback; $this->action(); }
}

$root = sys_get_temp_dir() . '/vpnbot-telemt-limits-' . bin2hex(random_bytes(6)); mkdir($root, 0700);
$checks = 0;
$check = static function (bool $ok, string $message) use (&$checks): void { $checks++; if (!$ok) throw new RuntimeException($message); };
$reject = static function (callable $fn, string $message) use ($check): void {
    try { $fn(); } catch (RuntimeException $error) { $check(true, $message); return; }
    $check(false, $message);
};
try {
    $b = new TelemtLimitsBot($root, $i);
    $fresh = new TelemtLimitsBot($root . '/fresh', $i);
    $fresh->telemtQuotaWrite(['last_reset_epoch_secs'=>0, 'users'=>[]]);
    $check($fresh->telemtQuotaRead([])['users'] === [], 'Восстановление на новой установке создаёт каталог расхода');
    unlink($fresh->telemtQuotaPath()); rmdir($root . '/fresh');
    foreach (['0'=>0, '10'=>10737418240, '0.5'=>536870912, '0,5'=>536870912, '0.000001'=>1074, '1000000'=>1073741824000000] as $input => $bytes) {
        $check($b->telemtParseLimit('quota', (string) $input) === $bytes, 'GiB: ' . $input);
    }
    foreach (['-1','1e3','NaN','INF','1 GiB','1,000.5','.5','0.0000001','1000000.1','999999999999999999','','+1','1/2'] as $input) $reject(fn()=>$b->telemtParseLimit('quota',$input), 'Некорректная квота: ' . $input);
    foreach (['0'=>0,'1'=>1,'1000'=>1000] as $input=>$expected) $check($b->telemtParseLimit('ips',(string)$input)===$expected, 'IP: '.$input);
    foreach (['-1','1.5','1,5','1001','1e2','+1','abc',''] as $input) $reject(fn()=>$b->telemtParseLimit('ips',$input),'Некорректный IP: '.$input);
    $toml = $b->telemtToml();
    $check(!str_contains($toml, '[access.user_data_quota]') && !str_contains($toml, '[access.user_max_unique_ips]'), 'Нет ограничений по умолчанию');
    $b->restartTelemt();
    $fp = hash('sha256', $b->conf['telemt_users']['alice']);
    $b->telemtChangeLimit('alice', 'quota', 1073741824, $fp);
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 0, 'Включение квоты начинает новый период');
    $check(str_contains($b->toml, "[access.user_data_quota]\n\"alice\" = 1073741824"), 'Точная квота в байтах');
    $check(str_contains($b->toml, "[server.api]\nenabled = true") && str_contains($b->toml, 'read_only = true'), 'API включён без beobachten и только для чтения');
    $state = $b->telemtQuotaRead($b->conf); $state['users']['alice']['used_bytes'] = 777; $state['users']['bob']['used_bytes'] = 888; $b->telemtQuotaWrite($state);
    $b->telemtChangeLimit('alice', 'quota', 500, $fp);
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 777, 'Снижение квоты сохраняет расход');
    $b->telemtChangeLimit('alice', 'ips', 2, $fp);
    $check(str_contains($b->toml, "[access.user_max_unique_ips]\n\"alice\" = 2"), 'Индивидуальный IP лимит');
    $check(str_contains($b->toml, 'user_max_unique_ips_mode = "active_window"'), 'Лимит одновременных IP');
    $before = $b->starts; $b->telemtChangeLimit('alice','ips',2,$fp);
    $check($before === $b->starts, 'Повтор значения не переподключает пользователей');
    $beforeConf = $b->conf;
    $reject(fn()=>$b->telemtChangeLimit('alice','ips',1001,$fp),'Валидация прямого вызова');
    $check($beforeConf === $b->conf, 'Ошибка не меняет PAC');
    $b->image = false;
    $reject(fn()=>$b->telemtChangeLimit('alice','ips',3,$fp),'Старый образ отклонён');
    $check($beforeConf === $b->conf && $before === $b->starts,'Старый образ не меняет ограничения');
    $b->image = true; $b->failReady = true;
    $reject(fn()=>$b->telemtChangeLimit('alice','ips',3,$fp),'Ошибка готовности видна вызывающему');
    $check($beforeConf === $b->conf && str_contains($b->toml, "\"alice\" = 2"), 'Настройки и TOML восстановлены после отказа');
    $check($b->stateEnabled, 'Откат восстановил разрешение запуска');
    $b->failWrite = true;
    $reject(fn()=>$b->telemtChangeLimit('alice','ips',3,$fp),'Ошибка записи TOML видна');
    $check($beforeConf === $b->conf,'Ошибка TOML не меняет PAC');
    $b->admin = false; $b->telemtChangeLimit('alice','quota',0,$fp); $b->admin = true;
    $check($beforeConf === $b->conf,'Неадминистратор не меняет лимиты');
    $card = $b->telemtUserCallback('alice', 999999, 'fixture-relay');
    $b->conf['telemt_relays']['fixture-relay'] = ['address'=>'relay.example'];
    $b->click($card . ' limits');
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits exhausted')), 'Исчерпанная квота видна в меню');
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits snapshot')), 'Недоступная API не выдаётся за текущие данные');
    foreach ($b->screen['buttons'] as $row) foreach ($row as $button) $check(strlen($button['callback_data']) <= 64, 'Callback <=64');
    $help = '';
    foreach ($b->screen['buttons'] as $row) if (str_starts_with($row[0]['callback_data'], '/menuhelp telemt_limits ')) $help = $row[0]['callback_data'];
    $check($help !== '', 'Кнопка справки на экране лимитов');
    $b->click($help);
    $check(end($b->screen['buttons'])[0]['callback_data'] === $card . ' limits','Справка возвращает в того же пользователя/relay');
    foreach (['ru', 'en'] as $language) {
        $b->language = $language;
        for ($page = 0; $page <= 4; $page++) {
            $b->click(str_replace(' 0 ', ' ' . $page . ' ', $help));
            $check($b->messageTextLength($b->screen['text']) <= 4096, 'Справка укладывается в Telegram');
            foreach ($b->screen['buttons'] as $row) foreach ($row as $button) $check(strlen($button['callback_data']) <= 64, 'Справка: callback <=64');
        }
    }
    $b->language = 'ru';
    $b->click($card . ' quota');
    $check($b->prompt['callback'] === 'telemtLimitReply' && $b->prompt['args'] === ['alice',999999,'fixture-relay','quota',$fp], 'Промпт сохраняет полный контекст и отпечаток');
    $b->telemtLimitReply('ошибка', ...$b->prompt['args']);
    $check(str_contains($b->screen['text'], '❌') && ($b->conf['telemt_user_limits']['alice']['quota'] === 500), 'Ошибка ввода видна без изменения');
    $b->apiFixture = ['/v1/stats/users/quota'=>['users'=>[['username'=>'alice','used_bytes'=>777,'last_reset_epoch_secs'=>5]]], '/v1/stats/users/active-ips'=>[['username'=>'alice','active_ips'=>['127.0.0.1','::1']]]];
    $b->click($card . ' limits');
    $check(!str_contains($b->screen['text'], $b->i18n('telemt limits snapshot')) && str_contains($b->screen['text'], 'активных IP: 2'), 'Текущие счётчики расхода и IP');
    // ── Периодический сброс квоты (TeleMT 3.5.15+) ───────────────────────────
    $labels = array_map(fn($row) => $row[0]['text'], $b->screen['buttons']);
    $check(in_array($b->i18n('telemt limits period button'), $labels, true) && str_contains($b->screen['text'], $b->i18n('telemt limits period') . ': ' . $b->i18n('off')), 'Кнопка и строка периода при заданной квоте');
    $b->click($card . ' period');
    $choices = array_map(fn($row) => $row[0]['callback_data'], array_slice($b->screen['buttons'], 0, 4));
    $key = substr($fp, 0, 8);
    $check($choices === array_map(fn($p) => "$card period-$p-$key", ['off','daily','weekly','monthly']) && str_starts_with($b->screen['buttons'][0][0]['text'], '✅'), 'Экран выбора: четыре варианта, отмечен текущий');
    foreach ($b->screen['buttons'] as $row) foreach ($row as $button) $check(strlen($button['callback_data']) <= 64, 'Период: callback <=64');
    $check(strlen(str_replace(' 999999 ', ' 999999 ', $choices[3])) <= 64, 'Самая длинная кнопка периода укладывается в 64 байта');
    $starts = $b->starts; $used = $b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'];
    $b->click($choices[3]);
    $check($b->conf['telemt_user_limits']['alice']['period'] === 'monthly' && str_contains($b->toml, "[access.user_quota_periods]\n\"alice\" = \"monthly\""), 'Период сохранён и попал в TOML');
    $check($b->starts === $starts + 1 && $b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === $used, 'Включение периода не обнуляет расход');
    $b->apiFixture['/v1/stats/users/quota']['users'][0] += ['quota_period'=>'monthly','active_quota_period'=>'monthly','quota_next_reset_epoch_secs'=>1798761600,'quota_schedule_state'=>'active'];
    $b->click($card . ' limits');
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits period monthly') . ' · ' . $b->i18n('telemt limits period next') . ': 2027-01-01 00:00 UTC'), 'Дата следующего сброса от ядра');
    $b->apiFixture['/v1/stats/users/quota']['users'][0]['quota_schedule_state'] = 'error';
    $b->click($card . ' limits');
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits period state error')), 'Ошибка расписания видна');
    $b->apiFixture['/v1/stats/users/quota']['users'][0]['quota_schedule_state'] = 'active';
    $starts = $b->starts; $b->click($choices[3]);
    $check($b->starts === $starts, 'Повтор того же периода не переподключает');
    // Устаревшая кнопка: пользователь пересоздан с другим секретом.
    $stale = str_replace("-$key", '-00000000', $choices[1]);
    $b->click($stale);
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits stale')) && $b->conf['telemt_user_limits']['alice']['period'] === 'monthly', 'Чужой отпечаток не меняет период');
    // Ядро старше 3.5.15: включать период нельзя, таблицы в TOML нет.
    @mkdir($root . '/old', 0700);
    $old = new TelemtLimitsBot($root . '/old', $i); $old->version = '3.5.14';
    $old->conf = $b->conf; $old->telemtQuotaWrite($b->telemtQuotaRead($b->conf));
    $check(!str_contains($old->telemtToml(), 'user_quota_periods'), 'Старое ядро не получает неизвестную таблицу');
    $old->telemtUserLimits('alice');
    $check(str_contains($old->screen['text'], $old->i18n('telemt limits period need core'))
        && !str_contains($old->screen['text'], $old->i18n('telemt limits period monthly')), 'При откате ядра недоступный период отмечен в карточке');
    $reject(fn() => $old->telemtChangeLimit('alice', 'period', 'daily', $fp), 'Старое ядро: период не включается');
    $check($old->conf['telemt_user_limits']['alice']['period'] === 'monthly', 'Отказ не меняет PAC');
    unlink($old->telemtQuotaPath()); rmdir($root . '/old');
    // Без квоты период не включается и в TOML не попадает; выбор сохраняется.
    $reject(fn() => $b->telemtChangeLimit('bob', 'period', 'daily', hash('sha256', $b->conf['telemt_users']['bob'])), 'Период без квоты отклонён');
    foreach ([1, 'yearly'] as $value) {
        try { $b->telemtChangeLimit('alice', 'period', $value, $fp); $check(false, 'Неверный тип периода принят'); }
        catch (LogicException $error) { $check(true, 'Неверное значение периода в прямом вызове — ошибка программы'); }
    }
    foreach (['yearly', 1, ''] as $value) {
        $bad = $b->conf; $bad['telemt_user_limits']['alice']['period'] = $value;
        $reject(fn() => $b->telemtToml($bad), 'Неверный импортированный период отклонён: ' . var_export($value, true));
    }
    $noQuota = $b->conf; $noQuota['telemt_user_limits']['alice']['quota'] = 0;
    $check(!str_contains($b->telemtToml($noQuota), 'user_quota_periods'), 'Без квоты таблицы периодов нет');
    // Файл расхода с календарём ядра читается; испорченный календарь — отказ.
    $state = $b->telemtQuotaRead($b->conf);
    $state['users']['alice'] += ['quota_period' => 'monthly', 'period_cursor_epoch_secs' => 1793000000];
    $b->telemtQuotaWrite($state);
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['period_cursor_epoch_secs'] === 1793000000, 'Календарь ядра сохраняется в файле расхода');
    foreach ([['quota_period' => 'yearly'], ['quota_period' => null], ['period_cursor_epoch_secs' => -1], ['period_cursor_epoch_secs' => '5']] as $broken) {
        $bad = $state; $bad['users']['alice'] = $broken + $bad['users']['alice'];
        $reject(fn() => $b->telemtQuotaWrite($bad), 'Испорченный календарь отклонён: ' . json_encode($broken));
    }
    $b->click($choices[0]);
    $check(!isset($b->conf['telemt_user_limits']['alice']['period']) && !str_contains($b->toml, 'user_quota_periods'), 'Выключение периода убирает таблицу');
    $b->click($card . ' reset');
    $confirm = $b->screen['buttons'][0][0]['callback_data'];
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 777, 'Сброс требует подтверждения');
    $b->click($confirm);
    $state = $b->telemtQuotaRead($b->conf);
    $check($state['users']['alice']['used_bytes'] === 0 && $state['users']['bob']['used_bytes'] === 888, 'Подтверждение сбрасывает только выбранного');
    $check($b->conf['telemt_user_limits']['alice'] === ['quota'=>500,'ips'=>2], 'Сброс сохраняет оба лимита');
    $b->conf['telemt_users']['alice'] = str_repeat('ef',16);
    $rotatedConf = $b->conf; $rotatedStarts = $b->starts;
    $b->click($confirm);
    $check($b->conf === $rotatedConf && $b->starts === $rotatedStarts, 'Старое подтверждение после ротации не меняет новую учётную запись');
    $reject(fn()=>$b->telemtChangeLimit('alice','quota',0,$fp), 'Старый ответ после ротации отвергнут');
    $fp = hash('sha256',$b->conf['telemt_users']['alice']);
    $b->telemtChangeLimit('alice','quota',0,$fp);
    $check(!str_contains($b->toml,'[access.user_data_quota]'), 'Безлимит опускает таблицу quota');
    $b->telemtChangeLimit('alice','ips',0,$fp);
    $check(!str_contains($b->toml,'[access.user_max_unique_ips]'), 'Выключение IP опускает таблицу');
    $check(str_contains($b->toml,"[server.api]\nenabled = true") && str_contains($b->toml, 'read_only = true'), 'API остаётся для учёта подключений, но только на чтение');
    $b->telemtChangeLimit('alice','quota',1000,$fp);
    $backup = $b->telemtBackupSnapshot();
    $check($backup['pac'] === $b->conf && $backup['telemt_quota']['users']['bob']['used_bytes'] === 888,'Согласованная резервная копия');
    $backup['telemt_quota']['users']['alice']['used_bytes'] = 123;
    $b->telemtQuotaRestore($backup['telemt_quota'], $backup['pac']);
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 123,'Восстановленный расход не затирается старым процессом');
    foreach (json_decode(file_get_contents(__DIR__ . '/telemt_period_cases.json'), true) as [$extra, $valid]) {
        $candidate = $backup['telemt_quota'];
        $candidate['users']['alice'] = $extra + ['used_bytes' => 123, 'last_reset_epoch_secs' => 1];
        try { $b->telemtValidateQuotaState($candidate, $backup['pac']); $accepted = true; }
        catch (RuntimeException) { $accepted = false; }
        $check($accepted === $valid, 'Совместимость календаря с помощником TeleMT');
    }
    $missing = $backup['telemt_quota']; unset($missing['users']['alice']);
    $reject(fn()=>$b->telemtQuotaRestore($missing,$backup['pac']),'Неполная копия отклонена');
    $check($b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 123,'Отказ копии сохраняет расход');
    foreach ([false,'100',-1,1.5] as $value) {
        $bad = $b->conf; $bad['telemt_user_limits']['alice']['quota'] = $value;
        $reject(fn()=>$b->telemtToml($bad),'Невалидная импортированная квота не становится безлимитом');
    }
    // [access.user_source_deny] (TeleMT 3.5.17+): канонический CIDR, до 32, только новое ядро.
    foreach (['198.51.100.7' => ['198.51.100.7/32'], '198.51.100.77/24' => ['198.51.100.0/24'],
              '2001:DB8:0:0::1/32, 198.51.100.0/24 198.51.100.0/24' => ['2001:db8::/32', '198.51.100.0/24'],
              '2001:db8::5' => ['2001:db8::5/128'], '-' => []] as $input => $expected) {
        $check($b->telemtParseDeny((string) $input) === $expected, 'Запрет подсетей: ' . $input);
    }
    foreach (['', '0.0.0.0/0', '198.51.100.0/33', '2001:db8::/129', '198.51.100.0/-1', 'example.test', '198.51.100.0/24;drop',
              'fe80::1%eth0', '::ffff:198.51.100.1/120', '"198.51.100.1"', implode(' ', array_map(static fn($n) => "198.51.100.$n", range(1, 33)))] as $input) {
        $reject(fn()=>$b->telemtParseDeny($input), 'Некорректный запрет подсетей: ' . substr($input, 0, 30));
    }
    foreach (['::ffff:c633:6401/120', '::c633:6401/120'] as $input) {
        $net = Bot::telemtCidr($input);
        $check($net === null || Bot::telemtCidr($net) === $net, 'Повторный разбор после форматирования IPv6 системой');
    }
    $fpBob = hash('sha256', $b->conf['telemt_users']['bob']);
    $b->click($b->telemtUserCallback('bob', 0, '', 'limits'));
    $labels = array_column(array_merge(...$b->screen['buttons']), 'text');
    $check(in_array($b->i18n('telemt limits deny'), $labels, true), 'Кнопка запрета подсетей в лимитах');
    $b->click($b->telemtUserCallback('bob', 0, '', 'deny'));
    $check(($b->prompt['callback'] ?? '') === 'telemtLimitReply' && $b->prompt['args'][3] === 'deny', 'Ввод запрета подсетей');
    $starts = $b->starts;
    $b->telemtLimitReply('198.51.100.9/24 2001:db8::/48', 'bob', 0, '', 'deny', $fpBob);
    $check($b->conf['telemt_user_limits']['bob']['deny'] === ['198.51.100.0/24', '2001:db8::/48'], 'Запрет сохранён канонически');
    $check(str_contains($b->toml, "[access.user_source_deny]\n\"bob\" = [\"198.51.100.0/24\", \"2001:db8::/48\"]"), 'Таблица user_source_deny в TOML');
    $check(substr_count($b->toml, '[access.user_source_deny]') === 1 && strpos($b->toml, '[access.user_source_deny]') < strpos($b->toml, '[[upstreams]]'), 'Таблица внутри [access], до upstreams');
    $check($b->starts === $starts + 1, 'Применение перезапускает TeleMT: наблюдатель файла запрет не подхватывает');
    $check(str_contains($b->screen['text'], '198.51.100.0/24') && str_contains($b->screen['text'], $b->i18n('telemt limits deny list')), 'Список виден в меню');
    $b->telemtLimitReply('bad', 'bob', 0, '', 'deny', $fpBob);
    $check($b->conf['telemt_user_limits']['bob']['deny'] === ['198.51.100.0/24', '2001:db8::/48'] && str_contains($b->screen['text'], '❌'), 'Ошибка ввода не меняет запрет');
    $bad = $b->conf; $bad['telemt_user_limits']['bob']['deny'] = ['198.51.100.9/24'];
    $reject(fn()=>$b->telemtToml($bad), 'Неканонический запрет из импорта отклонён');
    $bad['telemt_user_limits']['bob']['deny'] = ['198.51.100.0/24', '198.51.100.0/24'];
    $reject(fn()=>$b->telemtToml($bad), 'Повтор подсети из импорта отклонён');
    $b->version = '3.5.16';
    $check(!str_contains($b->telemtToml(), 'user_source_deny'), 'Старое ядро не получает неизвестную таблицу');
    $reject(fn()=>$b->telemtChangeLimit('alice', 'deny', ['198.51.100.0/24'], hash('sha256', $b->conf['telemt_users']['alice'])), 'Новый запрет требует TeleMT 3.5.17');
    $b->click($b->telemtUserCallback('bob', 0, '', 'limits'));
    $check(str_contains($b->screen['text'], $b->i18n('telemt limits deny need core')), 'Предупреждение о старом ядре в меню');
    $b->telemtChangeLimit('bob', 'deny', [], $fpBob);
    $check(!isset($b->conf['telemt_user_limits']['bob']['deny']) && !str_contains($b->toml, 'user_source_deny'), 'Снятие запрета на старом ядре разрешено');
    // Скорость, соединения и срок: таблицы ядра есть с 3.5.0, поэтому и на старом ядре (3.5.16) пишутся.
    foreach (['20' => 20000000, '0,5' => 500000, '0.1' => 100000, '10000' => 10000000000, '0' => 0] as $input => $expected) {
        $check($b->telemtParseLimit('rate', (string) $input) === $expected, 'Скорость: ' . $input);
    }
    foreach (['', '-1', '10001', '0,05', '1e3', '20 Мбит', '10000.1'] as $input) $reject(fn()=>$b->telemtParseLimit('rate', $input), 'Некорректная скорость: ' . $input);
    foreach (['0' => 0, '50' => 50, '10000' => 10000] as $input => $expected) $check($b->telemtParseLimit('conns', (string) $input) === $expected, 'Соединения: ' . $input);
    foreach (['', '-1', '10001', '1.5'] as $input) $reject(fn()=>$b->telemtParseLimit('conns', $input), 'Некорректное число соединений: ' . $input);
    $check($b->telemtParseLimit('until', '0') === 0 && $b->telemtParseLimit('until', '2099-01-31 18:00') === strtotime('2099-01-31 18:00')
        && $b->telemtParseLimit('until', '31.01.2099 18:00') === strtotime('2099-01-31 18:00'), 'Срок: снятие и дата');
    $check(abs($b->telemtParseLimit('until', '30') - time() - 30 * 86400) <= 2, 'Срок: число дней');
    foreach (['', '2020-01-01', '2030', '20300131', '2099-02-31', '2099-01-31 25:00', '31.02.2099', 'завтра', '+1 day', 'чушь', '-5'] as $input) $reject(fn()=>$b->telemtParseLimit('until', $input), 'Некорректный срок: ' . $input);
    $until = strtotime('2099-01-31 18:00');
    foreach (['rate' => '20', 'conns' => '50', 'until' => '2099-01-31 18:00'] as $field => $input) {
        $b->click($b->telemtUserCallback('bob', 0, '', $field));
        $check(($b->prompt['callback'] ?? '') === 'telemtLimitReply' && $b->prompt['args'][3] === $field, 'Ввод: ' . $field);
        $starts = $b->starts;
        $b->telemtLimitReply($input, 'bob', 0, '', $field, $fpBob);
        $check($b->starts === $starts + 1, 'Применение перезапускает TeleMT: ' . $field);
    }
    $check(str_contains($b->toml, "[access.user_rate_limits]\n\"bob\" = { up_bps = 20000000, down_bps = 20000000 }"), 'Таблица скорости');
    $check(str_contains($b->toml, "[access.user_max_tcp_conns]\n\"bob\" = 50"), 'Таблица соединений');
    $check(str_contains($b->toml, "[access.user_expirations]\n\"bob\" = \"" . gmdate('Y-m-d\TH:i:s\Z', $until) . '"'), 'Таблица сроков в UTC');
    foreach (['user_rate_limits', 'user_max_tcp_conns', 'user_expirations'] as $table) {
        $check(substr_count($b->toml, "[access.$table]") === 1 && strpos($b->toml, "[access.$table]") < strpos($b->toml, '[[upstreams]]'), "Одна таблица $table внутри [access]");
    }
    $b->click($b->telemtUserCallback('bob', 0, '', 'limits'));
    $check(str_contains($b->screen['text'], '20 Мбит/с') && str_contains($b->screen['text'], $b->i18n('telemt limits conns') . ': 50') && str_contains($b->screen['text'], '31.01.2099'), 'Лимиты видны в меню');
    foreach ($b->screen['buttons'] as $row) foreach ($row as $button) $check(strlen($button['callback_data']) <= 64, 'Лимиты: callback <=64');
    $starts = $b->starts; $kept = $b->conf;
    foreach (['rate' => 'x', 'conns' => 'x', 'until' => '2020-01-01'] as $field => $input) {
        $b->telemtLimitReply($input, 'bob', 0, '', $field, $fpBob);
        $check($b->conf === $kept && $b->starts === $starts && str_contains($b->screen['text'], '❌'), 'Ошибка ввода ничего не меняет: ' . $field);
    }
    $kept = $b->conf; $b->conf['telemt_user_limits']['bob']['until'] = time() - 60;
    $check(str_contains($b->telemtToml(), '[access.user_expirations]'), 'Истёкший срок не превращается в бессрочный доступ');
    // Ядро сверяет срок только при входе: открытые соединения закрывает отметка user_enabled.
    $off = "[access.user_enabled]\n\"bob\" = false\n";
    $b->toml = ''; $starts = $b->starts; $b->tomlTime = time() - 3600; $b->telemtCloseExpired();
    $check(str_contains($b->toml, $off) && $b->starts === $starts && $b->locks === [], 'Истёкший срок: пользователь выключен в конфигурации без перезапуска ядра');
    $b->toml = ''; $b->tomlTime = time() - 60; $b->telemtCloseExpired();
    $check($b->toml === '', 'Отметка уже записана: файл не переписывается');
    $check(in_array('telemtCloseExpired', Bot::CRON_ACCESS, true), 'Закрытие истёкших стоит в быстрой группе cron');
    $b->tomlTime = 0; $b->telemtCloseExpired();
    $check($b->toml === '', 'Ядро ещё не настроено: cron файл не создаёт');
    $b->tomlTime = time() - 3600; $b->failWrite = true; $log = ini_set('error_log', '/dev/null'); $b->telemtCloseExpired(); ini_set('error_log', (string) $log); $b->telemtCloseExpired();
    $check(str_contains($b->toml, $off), 'Отказ записи: следующий проход повторяет');
    $b->conf['telemt_user_limits']['bob']['until'] = time() + 60; $b->toml = ''; $b->telemtCloseExpired();
    $check($b->toml === '' && !str_contains($b->telemtToml(), 'user_enabled'), 'До срока и после продления пользователь включён');
    $b->conf = $kept;
    foreach (['rate' => 1.5, 'conns' => '50', 'until' => -1] as $field => $value) {
        $bad = $b->conf; $bad['telemt_user_limits']['bob'][$field] = $value;
        $reject(fn()=>$b->telemtToml($bad), 'Неверный импортированный лимит отклонён: ' . $field);
    }
    foreach (['rate', 'conns', 'until'] as $field) $b->telemtChangeLimit('bob', $field, 0, $fpBob);
    $check(!preg_match('~user_rate_limits|user_max_tcp_conns|user_expirations~', $b->toml), 'Снятые лимиты убирают таблицы');
    // Дробление ServerHello: только Fake-TLS, только ядро 3.5.18+, по умолчанию выключено.
    $frag = static fn(string $toml): array => [substr_count($toml, 'client_mss = "tspu"'), substr_count($toml, 'client_mss_bulk = "1400"'), substr_count($toml, 'client_mss_prefix = "server-hello"')];
    $tls = $b->conf; $tls['telemt_mode'] = 'tls'; $b->version = '3.5.18';
    $check($frag($b->telemtToml($tls)) === [0, 0, 0], 'Дробление по умолчанию выключено');
    $tls['telemt_fragment'] = 1; $toml = $b->telemtToml($tls);
    $check($frag($toml) === [1, 1, 1], 'Дробление включает все три ключа');
    $check(strpos($toml, 'client_mss_prefix') > strpos($toml, "[server]\n") && strpos($toml, 'client_mss_prefix') < strpos($toml, '[server.api]')
        && strpos($toml, 'client_mss = ') > strpos($toml, '[[server.listeners]]'), 'Ключи дробления в своих таблицах');
    foreach (['classic', 'secure'] as $mode) $check($frag($b->telemtToml(['telemt_mode' => $mode] + $tls)) === [0, 0, 0], "Дробление не действует в режиме $mode");
    $b->version = '3.5.17';
    $check($frag($b->telemtToml($tls)) === [0, 0, 0], 'Старое ядро не получает неизвестный ключ');
    $b->version = '3.5.17';
    $b->language = 'en';
    $b->click($b->telemtUserCallback('bob', 0, '', 'limits'));
    $check(str_contains($b->screen['text'], 'Blocked source networks'), 'Английский текст');
    $b->language = 'ru';
    $b->telemtDelUser('alice');
    $check(!isset($b->conf['telemt_user_limits']['alice']) && !isset($b->telemtQuotaRead($b->conf)['users']['alice']), 'Удаление очищает метаданные и расход');
    $b->conf['telemt_user_limits']['alice'] = ['quota'=>1,'ips'=>1];
    $b->telemtUserAdd('alice');
    $check(!isset($b->conf['telemt_user_limits']['alice']) && $b->telemtQuotaRead($b->conf)['users']['alice']['used_bytes'] === 0,'Повторное имя не наследует ограничения/расход');
    echo "telemt_limits_test: $checks OK\n";
} finally {
    foreach (glob("$root/*") as $path) unlink($path);
    rmdir($root);
}
