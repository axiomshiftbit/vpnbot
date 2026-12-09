<?php

// Поиск по спискам маршрутов: фильтр до постраничности, кнопки по хешу записи,
// «Удалить всё» скрыта при фильтре, ответ на запрос возвращает в тот же экран.

require_once __DIR__ . '/../app/bot.php';

$failed = 0;
$total = 0;
function searchCheck(bool $ok, string $what): void
{
    global $failed, $total;
    $total++;
    if (!$ok) { echo "FAIL: $what\n"; $failed++; }
}

if (!function_exists('idn_to_utf8')) {
    echo "list_search_test: SKIP (intl)\n";
    exit(0);
}

class ListSearchBot extends Bot
{
    public array $pacFake = [];
    public array $sent = [];
    public array $stashed = [];
    public array $screens = [];

    public function getPacConf() { return $this->pacFake; }
    public function i18n(string $menu): string { return $menu; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false)
    {
        $this->sent[] = [$text, $reply];
        return ['result' => ['message_id' => 7]];
    }
    public function stashReply($r, array $state) { $this->stashed[] = $state; }
    protected function sessionApply(callable $fn) { return $fn(); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML')
    {
        $this->screens[] = [$text, $button];
    }
}

$bot = (new ReflectionClass(ListSearchBot::class))->newInstanceWithoutConstructor();
$bot->language = 'ru';
$bot->limit = 5;
$bot->input = ['chat' => 1, 'message_id' => 5, 'username' => 'admin', 'from' => 1];
$_SESSION = [];

$list = ['vk.com' => true, 'domain:vkontakte.ru' => true, 'full:xn--e1afmkfd.xn--p1ai' => true, 'keyword:VKVideo' => false];
foreach (range(1, 9) as $i) $list["site$i.example"] = true;
$bot->pacFake = ['blocklist' => $list];

$callbacks = static function (array $data): array {
    $out = [];
    foreach ($data as $row) foreach ($row as $button) $out[] = $button['callback_data'] ?? '';
    return $out;
};
$hash = static fn(string $key): string => 'k' . substr(hash('sha256', $key), 0, 20);

// Без фильтра: кнопка поиска, «Удалить всё» на месте.
[$data, $text] = $bot->listPac('blocklist', 0, 'xtlsblock');
$cb = $callbacks($data);
searchCheck(in_array('/listSearch blocklist xtlsblock', $cb, true), 'the search button opens the prompt for this list and screen');
searchCheck(in_array('/deleteAll blocklist', $cb, true), 'delete all is shown without a filter');
searchCheck(!preg_grep('~^🔍~u', $text), 'no filter line without a filter');

// Запрос фразы: ответ уходит в listSearchDo с типом и экраном.
$bot->listSearch('blocklist', 'xtlsblock');
searchCheck(count($bot->sent) === 1 && $bot->sent[0][1] !== false, 'the prompt asks for a reply');
searchCheck(($bot->stashed[0]['callback'] ?? '') === 'listSearchDo' && $bot->stashed[0]['args'] === ['blocklist', 'xtlsblock'], 'the reply returns to the same list screen');

// Фильтр без учёта регистра, по ключу и по подписи (IDN развёрнут).
$bot->listSearchDo('VK', 'blocklist', 'xtlsblock');
searchCheck(($_SESSION['listfilter']['blocklist'] ?? null) === 'VK', 'the phrase is kept in the dialog session');
[$screenText, $screenButtons] = end($bot->screens);
$cb = $callbacks($screenButtons);
searchCheck(in_array('/changeblocklist ' . $hash('vk.com') . ' 0', $cb, true)
    && in_array('/changeblocklist ' . $hash('domain:vkontakte.ru') . ' 0', $cb, true)
    && in_array('/changeblocklist ' . $hash('keyword:VKVideo') . ' 0', $cb, true), 'matching entries keep their hash buttons');
searchCheck(!in_array('/changeblocklist ' . $hash('site1.example') . ' 0', $cb, true), 'other entries are hidden');
searchCheck(str_contains($screenText, 'найдено 3 из 13'), 'the screen says how many entries were found');
searchCheck(!in_array('/deleteAll blocklist', $cb, true), 'delete all is hidden while filtering');
searchCheck(in_array('/listSearchDel blocklist xtlsblock', $cb, true), 'the reset button is shown');
$bot->listSearchDo('пример', 'blocklist', 'xtlsblock');
searchCheck(in_array('/changeblocklist ' . $hash('full:xn--e1afmkfd.xn--p1ai') . ' 0', $callbacks(end($bot->screens)[1]), true), 'an IDN entry is found by its readable name');

// Постраничность — по отфильтрованному списку.
$bot->listSearchDo('example', 'blocklist', 'xtlsblock');
[$data] = $bot->listPac('blocklist', 1, 'xtlsblock');
$items = array_filter($callbacks($data), static fn($c) => str_starts_with($c, '/changeblocklist '));
searchCheck(count($items) === 4 && in_array('/xtlsblock 0', $callbacks($data), true), 'nine matches give two pages of five and four');

// Ничего не найдено: записей нет, сброс и экспорт остаются.
$bot->listSearchDo('nothing-here', 'blocklist', 'xtlsblock');
[$screenText, $screenButtons] = end($bot->screens);
$cb = $callbacks($screenButtons);
searchCheck(str_contains($screenText, 'найдено 0 из 13') && in_array('/listSearchDel blocklist xtlsblock', $cb, true)
    && in_array('/exportList blocklist', $cb, true) && !preg_grep('~^/changeblocklist ~', $cb), 'an empty result keeps reset and export, no entries');

// Сброс: «-», пустая строка и кнопка ✖.
$bot->listSearchDo('-', 'blocklist', 'xtlsblock');
searchCheck(!isset($_SESSION['listfilter']['blocklist']), '“-” resets the search');
$bot->listSearchDo('vk', 'blocklist', 'xtlsblock');
$bot->listSearchDo('   ', 'blocklist', 'xtlsblock');
searchCheck(!isset($_SESSION['listfilter']['blocklist']), 'an empty phrase resets the search');
$bot->listSearchDo('vk', 'blocklist', 'xtlsblock');
$bot->listSearchDel('blocklist', 'xtlsblock');
searchCheck(!isset($_SESSION['listfilter']['blocklist']) && in_array('/deleteAll blocklist', $callbacks(end($bot->screens)[1]), true), 'the reset button shows the whole list again');

// Фраза очищается от управляющих символов и ограничена по длине.
$bot->listSearchDo("a\x01b" . str_repeat('c', 100), 'blocklist', 'xtlsblock');
searchCheck(($_SESSION['listfilter']['blocklist'] ?? '') === 'a b' . str_repeat('c', 61), 'control characters are replaced and the phrase is cut to 64 characters');
$bot->listSearchDel('blocklist', 'xtlsblock');

// Фильтр своего списка не задевает другие.
$bot->pacFake['warplist'] = ['vk.com' => true, 'example.org' => true];
$bot->listSearchDo('org', 'warplist', 'xtlswarp');
[$data] = $bot->listPac('blocklist', 0, 'xtlsblock');
searchCheck(in_array('/deleteAll blocklist', $callbacks($data), true), 'a filter of one list does not apply to another');
$bot->listSearchDel('warplist', 'xtlswarp');

// Чужой экран не вызывается: тип и экран сверяются по таблице.
$screens = count($bot->screens);
$sent = count($bot->sent);
$bot->listSearch('blocklist', 'deleteAll');
$bot->listSearchDo('x', 'blocklist', 'menu');
$bot->listSearchDel('nolist', 'xtlsblock');
searchCheck(count($bot->screens) === $screens && count($bot->sent) === $sent && empty($_SESSION['listfilter']), 'unknown list or screen does nothing');

// Каждый экран из таблицы существует и принимает номер страницы.
foreach (Bot::LIST_SEARCH_MENUS as $type => $menus) {
    foreach ($menus as $menu) searchCheck(method_exists(Bot::class, $menu) && (new ReflectionMethod(Bot::class, $menu))->getNumberOfRequiredParameters() === 0, "$menu exists for $type");
}

// Маршрут кнопок в диспетчере.
$source = file_get_contents(__DIR__ . '/../app/bot.php');
$routes = [];
foreach (explode("\n", $source) as $line) {
    if (preg_match('#preg_match\\(\x27(~\\^/listSearch(?:Del)? [^\x27]+)\x27#', $line, $m)) $routes[] = $m[1];
}
searchCheck(count($routes) === 2, 'the dispatcher has routes for search and reset');
foreach (['/listSearch blocklist xtlsblock' => 0, '/listSearchDel rulessetlist xtlsrulesset' => 1, '/listSearch includelist pacMenu' => 0] as $callback => $want) {
    $hit = array_keys(array_filter($routes, static fn($r) => preg_match($r, $callback) === 1));
    searchCheck($hit === [$want] && strlen($callback) <= 64, "exactly one route accepts $callback");
}

// Аудит 09.12 № 31: список false из принятого бэкапа открывается пустым, без TypeError.
$bot->pacFake['packagelist'] = false;
try { [$data] = $bot->listPac('packagelist', 0, 'xtlsapp'); $ok = in_array('/importList packagelist', $callbacks($data), true); }
catch (Throwable $e) { $ok = false; }
searchCheck($ok, 'audit 31: a false list from an accepted backup opens as an empty list');
unset($bot->pacFake['packagelist']);

// № 32: при фильтре экспорт и объединение дублей подписаны как действия над всем списком.
$bot->pacFake['blocklist'] += ['domain:vk.com' => true];
$bot->listSearchDo('nothing-here', 'blocklist', 'xtlsblock');
$labels = array_column(array_merge(...end($bot->screens)[1]), 'text', 'callback_data');
searchCheck(str_contains($labels['/exportList blocklist'] ?? '', 'всего списка'), 'audit 32: export under a filter says it exports the whole list');
$bot->listSearchDo('vk', 'blocklist', 'xtlsblock');
$labels = array_column(array_merge(...end($bot->screens)[1]), 'text', 'callback_data');
$dedupe = current(array_filter(array_keys($labels), static fn($c) => str_starts_with($c, '/dedupeList blocklist')));
searchCheck($dedupe !== false && str_contains($labels[$dedupe], 'во всём списке') && str_contains($labels['/exportList blocklist'] ?? '', 'всего списка'), 'audit 32: dedupe under a filter says it merges the whole list');
$bot->listSearchDel('blocklist', 'xtlsblock');
unset($bot->pacFake['blocklist']['domain:vk.com']);

// № 33: экраны, бравшие только кнопки, показывают полную фразу и «найдено N из M».
$bot->pacFake += ['tunpackage' => ['org.telegram.messenger' => true, 'com.example.app' => true], 'packagelist' => ['org.telegram.messenger' => true],
    'processlist' => ['Telegram.exe' => true], 'subnetlist' => ['10.0.0.0/8' => true], 'tunprocess' => ['Telegram' => true]];
$bot->pacFake['includelist'] = ['telegram.org' => true];
$bot->pacFake['hashbot'] = 'testhash';
$phrase = 'telegram-very-long-phrase-for-search';
foreach (['tunpackage' => 'tunpackage', 'packagelist' => 'xtlsapp', 'processlist' => 'xtlsprocess', 'subnetlist' => 'xtlssubnet', 'tunprocess' => 'tunprocess', 'includelist' => 'pacMenu'] as $type => $menu) {
    $bot->listSearchDo($phrase, $type, $menu);
    searchCheck(str_contains(end($bot->screens)[0], "Поиск «{$phrase}»: найдено 0 из "), "audit 33: $menu shows the full phrase and the count");
    $bot->listSearchDel($type, $menu);
}

// Английский интерфейс.
$bot->language = 'en';
$bot->listSearchDo('vk', 'blocklist', 'xtlsblock');
searchCheck(str_contains(end($bot->screens)[0], '3 of 13 found') && !preg_match('~\p{Cyrillic}~u', implode(' ', array_column(array_merge(...end($bot->screens)[1]), 'text'))), 'English text and buttons');
$bot->listSearchDel('blocklist', 'xtlsblock');

echo "list_search_test: " . ($total - $failed) . "/$total passed\n";
exit($failed ? 1 : 0);
