<?php

putenv('VPNBOT_ROUTES_FIXTURE_ONLY=1');
require __DIR__ . '/routes_behavior_test.php';
require __DIR__ . '/../app/updatepac.php';
require_once __DIR__ . '/../app/exclude_pattern.php';

function pcCheck(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}

$dir = sys_get_temp_dir() . '/pac-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$bot = new RoutesBehaviorBot();
$load = ['/'];
$text = '';
try {
    // A завершилась после Б. Старая версия не может затереть новую или воскресить очищенную.
    $old = ['includelist' => ['older.example' => true]];
    $bot->conf = $old;
    $before = generatePacFiles($old);
    $new = ['includelist' => ['newer.example' => true], 'reverselist' => ['reverse.example' => true]];
    $bot->conf = $new;
    $after = generatePacFiles($new);
    pcCheck(publishPacFiles($dir, $new, $after), 'не опубликован новый комплект');
    pcCheck(!publishPacFiles($dir, $old, $before), 'устаревшая генерация');
    foreach (['pac', 'mpac', 'rpac'] as $name) pcCheck(file_get_contents("$dir/$name") === $after[$name], "неверная версия $name");
    $bot->conf = [];
    file_put_contents("$dir/rmpac", 'stale');
    pcCheck(publishPacFiles($dir, [], generatePacFiles([])), 'не сняты последние правила');
    pcCheck(!publishPacFiles($dir, $new, $after) && count(scandir($dir)) === 2, 'очистка отменена запоздалым генератором');
    // Обратный порядок и препятствие записи одного из файлов.
    $bot->conf = $old;
    pcCheck(publishPacFiles($dir, $old, $before), 'не принята первая версия');
    mkdir("$dir/rpac");
    $bot->conf = $new;
    try {
        publishPacFiles($dir, $new, $after);
        pcCheck(false, 'не замечена ошибка записи');
    } catch (RuntimeException $e) {
        pcCheck($e->getMessage() !== 'не замечена ошибка записи', $e->getMessage());
    }
    foreach (['pac', 'mpac'] as $name) pcCheck(file_get_contents("$dir/$name") === $before[$name], "смешаны версии $name");
    rmdir("$dir/rpac");
    pcCheck(publishPacFiles($dir, $new, $after) && count(scandir($dir)) === 5, 'публикация после сбоя');
} finally {
    foreach (array_diff(scandir($dir), ['.', '..']) as $f) is_dir("$dir/$f") ? rmdir("$dir/$f") : unlink("$dir/$f");
    rmdir($dir);
}
echo "OK PAC generation\n";
