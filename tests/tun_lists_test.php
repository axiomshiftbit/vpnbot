<?php

// Списки tun: приложения и процессы в подписках mihomo и sing-box, импорт
// российских приложений. Маршрут на настоящих ядрах проверяет стенд
// routes_cores; здесь — состав выдачи и меню.
putenv('VPNBOT_ROUTES_FIXTURE_ONLY=1');
require __DIR__ . '/routes_behavior_test.php';

set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return false;
});

class TunListsBot extends RoutesBehaviorBot
{
    public array $answers = [];
    public array $download = [];
    public function __construct()
    {
        parent::__construct();
        $this->language = 'ru';
        foreach (['sing', 'clash'] as $type) $this->templates[$type] = json_decode(file_get_contents(__DIR__ . "/../config/$type.json"), true);
    }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
    public function datHttpGet(string $url, array $validators, int $max, int $timeout, ?string $sink = null): array { return $this->download; }
    public function profile(string $type): array
    {
        $_GET = ['t' => $type, 's' => 'routes-test'];
        $text = $this->subscription(true);
        return $type === 'cl' ? yaml_parse($text) : json_decode($text, true);
    }
}

$checks = 0;
$check = static function (bool $ok, string $label) use (&$checks): void {
    $checks++;
    if (!$ok) throw new RuntimeException($label);
};
$bot = new TunListsBot();
$plain = ['cl' => $bot->profile('cl'), 'si' => $bot->profile('si')];

// ── Процессы ───────────────────────────────────────────────────────────────
$bot->conf['tunprocess'] = ['chrome.exe' => true, 'off.exe' => false, 'Helper (Renderer)' => true, 'a,b+' => true, '123' => true];
$bot->conf['tunprocessmode'] = 1;
$cl = $bot->profile('cl');
$rules = ['PROCESS-NAME,chrome.exe', 'PROCESS-NAME-REGEX,^Helper \x28Renderer\x29$', 'PROCESS-NAME-REGEX,^a\x2Cb\x2B$', 'PROCESS-NAME,123'];
$check(array_slice($cl['rules'], 0, 4) === array_map(fn($r) => "$r,DIRECT", $rules), 'mihomo, кроме этих: правила первыми, выключенная запись пропущена');
$check(array_slice($cl['rules'], 4) === $plain['cl']['rules'], 'mihomo: правила шаблона сохранены');
$check(!isset($cl['tun']['exclude-process']) && !isset($cl['tun']['include-process']) && $cl['tun'] === $plain['cl']['tun'], 'mihomo: несуществующие поля TUN не выдаются');
$si = $bot->profile('si');
$at = array_search('hijack-dns', array_column($plain['si']['route']['rules'], 'action'), true) + 1;
$check($at >= 1 && $si['route']['rules'][$at] === ['process_name' => ['chrome.exe', 'Helper (Renderer)', 'a,b+', '123'], 'outbound' => 'direct'], 'sing-box, кроме этих: правило сразу после перехвата DNS');
$rest = $si['route']['rules']; array_splice($rest, $at, 1);
$check($rest === $plain['si']['route']['rules'] && $si['outbounds'] === $plain['si']['outbounds'], 'sing-box: остальные правила и выходы сохранены');

unset($bot->conf['tunprocessmode']);
$cl = $bot->profile('cl');
$check($cl['rules'][0] === 'NOT,((OR,((' . implode('),(', $rules) . '),(PROCESS-PATH-REGEX,^$),(PROCESS-PATH-REGEX,app_process[0-9]*$)))),DIRECT'
    && array_slice($cl['rules'], 1) === $plain['cl']['rules'], 'mihomo, только эти: неопознанный процесс идёт по обычным правилам');
$si = $bot->profile('si');
$check($si['route']['rules'][$at] === ['type' => 'logical', 'mode' => 'and', 'rules' => [['process_path_regex' => ['.']],
    ['process_name' => ['chrome.exe', 'Helper (Renderer)', 'a,b+', '123'], 'invert' => true]], 'outbound' => 'direct'], 'sing-box, только эти: правило для опознанных процессов');

// Шаблоны без перехвата DNS, правил и прямого выхода; свой тег; отключённый поиск процессов.
$template = $bot->templates;
$bot->templates['clash']['find-process-mode'] = 'off';
$bot->templates['sing']['outbounds'][1]['tag'] = 'мимо';
$bot->templates['sing']['route'] = ['rules' => [['action' => 'sniff'], ['domain' => 'x.test', 'outbound' => 'мимо']]];
$check($bot->profile('cl')['find-process-mode'] === 'strict', 'mihomo: поиск процесса включается, когда список задан');
$si = $bot->profile('si');
$check($si['route']['rules'][1]['outbound'] === 'мимо' && $si['route']['rules'][2]['domain'] === 'x.test', 'sing-box: тег прямого выхода — из шаблона, место — после sniff');
unset($bot->templates['sing']['outbounds'][1], $bot->templates['sing']['route']);
$si = $bot->profile('si');
$check(count($si['route']['rules']) === 1 && end($si['outbounds']) === ['type' => 'direct', 'tag' => $si['route']['rules'][0]['outbound']], 'sing-box: шаблон без маршрутов и прямого выхода');
$bot->templates = $template;
foreach ([[], false, null, '', ['off.exe' => false]] as $empty) {
    $bot->conf['tunprocess'] = $bot->conf['tunpackage'] = $empty;
    foreach ([0, 1] as $mode) {
        $bot->conf['tunprocessmode'] = $bot->conf['tunpackagemode'] = $mode;
        $check($bot->profile('cl') === $plain['cl'] && $bot->profile('si') === $plain['si'], 'Пустой список не меняет профиль');
    }
}

// ── Приложения ─────────────────────────────────────────────────────────────
$bot->conf['tunpackage'] = ['org.telegram.messenger' => true, 'com.off' => false];
$bot->templates['clash']['tun']['exclude-package'] = $bot->templates['sing']['inbounds'][0]['exclude_package'] = ['com.old'];
foreach (['include', 'exclude'] as $mode => $word) {
    $bot->conf['tunpackagemode'] = $mode;
    $other = $mode ? 'include' : 'exclude';
    $tun = $bot->profile('cl')['tun'];
    $check($tun["$word-package"] === ['org.telegram.messenger'] && !isset($tun["$other-package"]), "mihomo: $word-package без противоположного списка");
    $in = $bot->profile('si')['inbounds'];
    $check($in[0]["{$word}_package"] === ['org.telegram.messenger'] && !isset($in[0]["{$other}_package"]) && $in[1] === $plain['si']['inbounds'][1], "sing-box: {$word}_package только у входа TUN");
}
$bot->templates = $template;
$x = $bot->profile('s');
$bot->conf['tunpackage'] = [];
$check($x === $bot->profile('s'), 'Xray JSON не зависит от списков TUN');

// ── Импорт российских приложений ───────────────────────────────────────────
$yaml = static fn(array $names) => ['ok' => true, 'body' => yaml_emit(['tun' => ['exclude-package' => $names]])];
unset($bot->conf['tunpackagemode'], $bot->conf['tunpackage']);
$bot->download = $yaml(['ru.bank.app', 'com.shop', 'bad name', '../x', 'одно', 'single', 5, ['x'], "ru.a.b\nru.c"]);
$bot->tunRuApps();
$check($bot->conf['tunpackage'] === ['com.shop' => true, 'ru.bank.app' => true] && $bot->conf['tunpackagemode'] === 1, 'Импорт в пустой список: только верные имена, режим «кроме этих»');
$bot->conf['tunpackage'] = ['com.shop' => false, 'my.app' => true, 'ru.bank.app' => true];
$bot->download = $yaml(['ru.bank.app', 'com.shop', 'my.app', 'ru.new.app']);
$bot->tunRuApps();
$check($bot->conf['tunpackage'] === ['com.shop' => false, 'my.app' => true, 'ru.bank.app' => true, 'ru.new.app' => true], 'Повторный импорт не включает отключённое');
$menu = json_encode(end($bot->updates), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
$check(str_contains($menu, '/tunRuApps off') && str_contains($menu, '· 3'), 'В меню есть удаление импортированного');
$state = $bot->conf;
unset($bot->conf['tunpackage']['com.shop']);
$bot->tunpackage();
$check(str_contains(json_encode(end($bot->updates), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), '· 2'), 'Удалённая вручную запись не считается импортированной');
$bot->conf['tunpackage'] = [];
$bot->tunpackage();
$check(!str_contains(json_encode(end($bot->updates), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 'tunRuApps off'), 'После «удалить всё» кнопки удаления нет');
$bot->conf = $state;
$bot->tunRuApps(true);
$check($bot->conf['tunpackage'] === ['my.app' => true] && !isset($bot->conf['tunpackageru']), 'Удаление оставляет записи, добавленные вручную');
$bot->conf['tunpackagemode'] = 0;
$before = $bot->conf;
$bot->tunRuApps();
$check($bot->conf === $before && str_contains(end($bot->answers), 'только эти'), 'Режим «только эти» с записями: импорт отклонён с объяснением');
foreach ([['ok' => false, 'err' => 'x'], ['ok' => true, 'body' => "tun: [\n"], ['ok' => true, 'body' => '<html></html>'], $yaml([]), ['ok' => true, 'body' => 'tun: 5']] as $bad) {
    $bot->conf = ['tunpackagemode' => 1] + $before;
    $bot->download = $bad;
    $state = $bot->conf;
    $bot->tunRuApps();
    $check($bot->conf === $state && str_contains(end($bot->answers), 'Не удалось'), 'Ошибка загрузки не меняет список');
}

$bot->conf['tunpackage'] = ['a.b' => true, 'c.d' => false];
$bot->tun();
[$text, $buttons] = end($bot->updates);
$check(str_contains(json_encode($buttons, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), ' · 1/2') && str_contains($text, 'Xray JSON'), 'Меню: активно/всего и где действует список');
echo "tun_lists_test OK: $checks checks\n";
