<?php

putenv('VPNBOT_ROUTES_FIXTURE_ONLY=1');
require __DIR__ . '/routes_behavior_test.php';
require __DIR__ . '/../app/updatepac.php';
require_once __DIR__ . '/../app/exclude_pattern.php';

function routeCheck(bool $ok, string $case): void
{
    if (!$ok) throw new RuntimeException($case);
}

$bot = new RoutesBehaviorBot();
$bot->conf['includelist'] = ['old.example' => false, 'domain:two.example' => false];
$bot->addExternalFilter('data://text/plain,domain:old.example%0Atwo.example%0Aadded.example');
routeCheck($bot->conf['includelist'] === [
    'added.example' => true, 'domain:two.example' => false, 'old.example' => false,
], 'Внешний список включил локально выключенные записи');
$pacFile = tempnam(sys_get_temp_dir(), 'old-lists-');
try {
    $reader = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
    $reader->pac = $pacFile;
    foreach ([false, '', null, []] as $empty) {
        $copy = ['includelist' => $empty, 'blocklist' => $empty, 'tunprocess' => $empty];
        $bot->conf = $bot->preserveBackupSettings($copy, []);
        routeCheck($bot->conf['blocklist'] === [] && $bot->conf['tunprocess'] === [], 'Пустые списки при восстановлении');
        $bot->addInclude('one.example', 'includelist');
        $bot->addExternalFilter('data://text/plain,two.example');
        routeCheck($reader->setPacConf($bot->conf) && count($reader->getPacConf()['includelist']) === 2, 'Повторная загрузка после редактирования');
        file_put_contents($pacFile, json_encode($copy));
        routeCheck($reader->getPacConf()['includelist'] === [], 'Старая уже установленная копия');
    }
} finally {
    unlink($pacFile);
}
$bot = new RoutesBehaviorBot();
$bot->addInclude("full: example.com, keyword: reddit\r\ndomain: vk.com regexp:^two  words{1,3}  end$", 'includelist');
routeCheck(array_keys($bot->conf['includelist']) === [
    'domain:vk.com', 'full:example.com', 'keyword:reddit', 'regexp:^two  words{1,3}  end$',
], 'Пробелы изменили тип правила или содержимое regexp');
foreach (['full:example..', 'domain:192.0.2.1', 'domain:-bad.example', 'full:' . str_repeat('x', 64) . '.test',
    'ext:bad/name.dat:tag', 'ext:bad.txt:tag', 'ext:a.dat:@attr', 'ext:a.dat:!tag', 'ext:a.dat:a:b',
    'extip:a.dat:!', 'extip:a.dat:tag@attr'] as $bad) {
    routeCheck(!$bot->routeListEntryValid('blocklist', $bad), 'Принята ошибочная запись ' . $bad);
}
foreach (['ext:dlc.dat:github', 'ext:dlc.dat:geolocation-!cn@ads', 'extip:zkeenip.dat:akamai', 'extip:geoip.dat:!cn'] as $ext) {
    routeCheck($bot->routeListEntryValid('warplist', $ext) && !$bot->routeListEntryValid('includelist', $ext),
        'Неправильная область применения ' . $ext);
}
foreach (['one.dat:http://example.test/one', 'bad..file.dat:https://example.test/one',
    'two.dat:https://user@example.test/two', 'three.dat:https://example.test/three#fragment'] as $bad) {
    routeCheck(!$bot->routeListEntryValid('datlist', $bad), 'Принят неверный источник');
}
$bot->conf['includelist']['ext:dlc.dat:github'] = false;
routeCheck(!$bot->changeRouteList('includelist', function (&$list) { $list['ext:dlc.dat:github'] = true; }),
    'Старая несовместимая запись включилась');

$bot->file = tempnam(sys_get_temp_dir(), 'routes-');
try {
    file_put_contents($bot->file, "\xEF\xBB\xBFfull:example.com;1\rFULL:example.com;0\rdomain:vk.com;1\r");
    $bot->importListFile('', 'includelist');
    $expected = ['domain:vk.com' => true, 'full:example.com' => true];
    routeCheck($bot->conf['includelist'] === $expected, 'Импорт BOM/CR и дублей');
    foreach (["other.test;1\n\xff\n", "other.test;1\n\0\n", "  \n"] as $file) {
        file_put_contents($bot->file, $file);
        $bot->importListFile('', 'includelist');
        routeCheck($bot->conf['includelist'] === $expected, 'Повреждённый файл заменил действующий список');
    }
    file_put_contents($bot->file, "domain:vk.com, full:example.com keyword:reddit\nregexp:^a  b{1,2}$");
    $bot->importListFile('', 'includelist');
    routeCheck(array_keys($bot->conf['includelist']) === [
        'domain:vk.com', 'full:example.com', 'keyword:reddit', 'regexp:^a  b{1,2}$',
    ], 'Разделители в текстовом файле расходятся с ручным вводом');
    file_put_contents($bot->file, "DLC.DAT:https://example.test/List.dat;0\n");
    $bot->importListFile('', 'datlist');
    routeCheck($bot->conf['datlist'] === ['dlc.dat:https://example.test/List.dat' => false], 'Регистр имени файла или URL');
} finally {
    unlink($bot->file);
}

$rules = $acl = [];
foreach (['full:example.com', 'domain:vk.com', 'keyword:Reddit', 'regexp:^ads[0-9]{1,3}\.ru$',
          '192.0.2.4', '10.23.100.0/24', '2001:db8:8::/48'] as $entry) {
    $acl[] = pacAddRule($bot, $rules, $entry);
}
routeCheck(in_array('10.23.100.0/24', $acl, true), 'Потеряна маска сети в ACL');
foreach (['https://example.com:443/a', 'vk.com:8443', 'sub.vk.com.', 'a.reddit.test', 'https://ads23.ru/',
    'http://10.23.100.37/', '192.0.2.4', 'https://[2001:db8:8::2]/'] as $url) {
    routeCheck($bot->pacUrlMatches($url, $acl), 'Пропущено совпадение ' . $url);
}
foreach (['https://other.test/reddit', 'https://www.example.com/', 'notvk.com', 'vk.com.other.test',
          '192.0.2.40', '10.23.101.42', '2001:db8:9::2'] as $url) {
    routeCheck(!$bot->pacUrlMatches($url, $acl), 'Лишнее совпадение ' . $url);
}
routeCheck($bot->splitRouteInput('ext: dlc.dat:github extip: zkeenip.dat:akamai') ===
    ['ext:dlc.dat:github', 'extip:zkeenip.dat:akamai'], 'Пробел после ext');
$zones = excludePattern(['example.com']);
routeCheck(pacAddRule($bot, $rules, 'domain:foo.example.com', $zones) === null, 'Не сработало исключение');
foreach (['domain:notexample.com', 'full:example.com.other.test', 'keyword:example.com'] as $key) {
    routeCheck(pacAddRule($bot, $rules, $key, $zones) !== null, 'Лишнее исключение ' . $key);
}
echo "PASS routes, import, PAC and ACL\n";
