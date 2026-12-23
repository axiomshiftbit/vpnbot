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
// У программы без .exe второе правило: в Linux после обновления на ходу она видна как «имя (deleted)».
$rules = ['PROCESS-NAME,chrome.exe', 'PROCESS-NAME-REGEX,^Helper \x28Renderer\x29$', 'PROCESS-NAME-REGEX,^Helper \x28Renderer\x29 \x28deleted\x29$',
    'PROCESS-NAME-REGEX,^a\x2Cb\x2B$', 'PROCESS-NAME-REGEX,^a\x2Cb\x2B \x28deleted\x29$', 'PROCESS-NAME,123', 'PROCESS-NAME-REGEX,^123 \x28deleted\x29$'];
$check($cl['rules'][0] === 'RULE-SET, block, REJECT' && array_slice($cl['rules'], 1, 7) === array_map(fn($r) => "$r,DIRECT", $rules), 'mihomo, кроме этих: сразу после block, выключенная запись пропущена');
$check([$cl['rules'][0], ...array_slice($cl['rules'], 8)] === $plain['cl']['rules'], 'mihomo: правила шаблона сохранены');
$check(!isset($cl['tun']['exclude-process']) && !isset($cl['tun']['include-process']) && $cl['tun'] === $plain['cl']['tun'], 'mihomo: несуществующие поля TUN не выдаются');
$si = $bot->profile('si');
$at = array_key_first(array_filter($plain['si']['route']['rules'], static fn($r) => ($r['rule_set'] ?? null) === ['block'])) + 1;
$check($at > array_search('hijack-dns', array_column($plain['si']['route']['rules'], 'action'), true) && $si['route']['rules'][$at] === ['process_name' => ['chrome.exe', 'Helper (Renderer)', 'a,b+', '123'], 'outbound' => 'direct'], 'sing-box, кроме этих: правило сразу после block');
$rest = $si['route']['rules']; array_splice($rest, $at, 1);
$check($rest === $plain['si']['route']['rules'] && $si['outbounds'] === $plain['si']['outbounds'], 'sing-box: остальные правила и выходы сохранены');

unset($bot->conf['tunprocessmode']);
$cl = $bot->profile('cl');
// Путь без косой черты: процесс не определён или Android с root, где вместо пути — имя пакета.
$check($cl['rules'][1] === 'NOT,((OR,((' . implode('),(', $rules) . '),(PROCESS-PATH-REGEX,^[^/\\\\:]*$),(PROCESS-PATH-REGEX,app_process[0-9]*$)))),DIRECT'
    && [$cl['rules'][0], ...array_slice($cl['rules'], 2)] === $plain['cl']['rules'], 'mihomo, только эти: неопознанный процесс идёт по обычным правилам');
foreach (['' => true, 'com.android.chrome' => true, 'netd' => true, ':System' => false, '/usr/bin/curl' => false, 'C:\\Windows\\curl.exe' => false] as $path => $unknown) {
    $check((preg_match('~^[^/\\\\:]*$~D', $path) === 1) === $unknown, "Неопознанный путь процесса: «{$path}»");
}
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
    $cl = $bot->profile('cl');
    $tun = $cl['tun'];
    $check($tun["$word-package"] === ['org.telegram.messenger'] && !isset($tun["$other-package"]), "mihomo: $word-package без противоположного списка");
    // Clash Meta for Android и FlClash поле tun из подписки не берут: тот же отбор правилом.
    $check($cl['rules'][0] === 'RULE-SET, block, REJECT' && $cl['rules'][1] === ($mode ? 'PROCESS-NAME,org.telegram.messenger,DIRECT'
        : 'AND,((PROCESS-PATH-REGEX,^$),(PROCESS-NAME-REGEX,.),(NOT,((OR,((PROCESS-NAME,org.telegram.messenger)))))),DIRECT')
        && [$cl['rules'][0], ...array_slice($cl['rules'], 2)] === $plain['cl']['rules'], "mihomo: $word-package повторён правилом после block");
    $in = $bot->profile('si')['inbounds'];
    $check($in[0]["{$word}_package"] === ['org.telegram.messenger'] && !isset($in[0]["{$other}_package"]) && $in[1] === $plain['si']['inbounds'][1], "sing-box: {$word}_package только у входа TUN");
}
$bot->templates = $template;

// ── Приоритет block: список и внешние rule-set сильнее списков TUN ──────────
$bot->conf['tunprocess'] = ['chrome.exe' => true];
$bot->conf['tunpackage'] = [];
$bot->conf['rulessetlist'] = array_fill_keys(['block:1h:https://rs.test/b.yaml', 'reject:1h:https://rs.test/r.srs', 'block:1h:https://rs.test/b.srs',
    'REJECT-DROP:1h:https://rs.test/drop.yaml', 'direct:1h:https://rs.test/d.yaml', 'direct:1h:https://rs.test/d.srs', 'proxy:1h:https://rs.test/p.yaml'], true);
$isBlock = static fn($r) => is_string($r) ? preg_match('~^RULE-SET, (?:block|rs-[a-f0-9]{16}), REJECT(?:-DROP)?$~', $r) === 1
    : ($r['action'] ?? '') === 'reject' && in_array('block', $r['rule_set'] ?? [], true) && count($r['rule_set']) === 3;
$isTun = static fn($r) => str_contains(is_string($r) ? $r : json_encode($r), 'chrome.exe');
$first = static fn(array $rules, callable $is) => array_key_first(array_filter($rules, $is));
$bundled = [['clash', 'cl', $template['clash']], ['sing', 'si', $template['sing']]];
foreach (glob(__DIR__ . '/../config/templates/*/*.json') as $file) $bundled[] = [$type = basename(dirname($file)), $type === 'clash' ? 'cl' : 'si', json_decode(file_get_contents($file), true)];
$check(count($bundled) >= 6, 'Проверяются все штатные шаблоны mihomo и sing-box');
foreach ($bundled as [$type, $format, $body]) {
    $bot->templates[$type] = $body;
    $list = static fn(array $c): array => $format === 'cl' ? $c['rules'] : $c['route']['rules'];
    foreach ([0, 1] as $mode) {
        $bot->conf['tunprocessmode'] = $mode;
        $rules = $list($bot->profile($format));
        [$block, $tun] = [$first($rules, $isBlock), $first($rules, $isTun)];
        // До списков TUN допустимы только блокировка, перехват DNS и разбор адреса.
        $route = $first($rules, static fn($r) => is_string($r) ? preg_match('~,\s*REJECT(?:-DROP)?$~', $r) !== 1 : isset($r['outbound']) && empty($r['port']));
        $check($block !== null && $block < $tun && $route === $tun, "$type: block раньше списков TUN, списки TUN раньше выбора выхода");
        if ($format === 'cl') $check(count(array_filter(array_slice($rules, 0, $tun), $isBlock)) === 3, 'mihomo: внешние block и REJECT-DROP тоже раньше списков TUN');
    }
    $bot->conf['tunprocess'] = [];
    $rules = $list($bot->profile($format));
    $check($first($rules, $isBlock) < $first($rules, static fn($r) => is_string($r) ? preg_match('~^RULE-SET,.*, (?!REJECT)~', $r) === 1
        : isset($r['outbound'], $r['rule_set'])), "$type: без списков TUN block раньше списков, выбирающих выход");
    $bot->conf['tunprocess'] = ['chrome.exe' => true];
}
$bot->templates = $template;
unset($bot->conf['rulessetlist'], $bot->conf['tunprocessmode']);
$bot->conf['tunprocess'] = [];
$bot->conf['tunpackage'] = ['org.telegram.messenger' => true];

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
$check(str_contains(json_encode($buttons, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), ' · 1/2') && str_contains($text, 'Xray JSON')
    && str_contains($text, '<b>block</b> сильнее') && str_contains($text, 'Karing'), 'Меню: активно/всего, где действует список и что сильнее');
echo "tun_lists_test OK: $checks checks\n";
