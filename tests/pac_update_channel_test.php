<?php
// Пересборка PAC идёт отдельным процессом. Из веб-панели (рабочий каталог —
// app/panel) он не находил updatepac.php: список менялся, PAC и экран — нет.
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/panel/PanelTransport.php';

final class PacUpdateBot extends Bot
{
    public function __construct() { $this->input = ['chat' => '7', 'message_id' => 12, 'callback_id' => "a'b"]; }
}

$root = sys_get_temp_dir() . '/vpnbot-pac-update-' . bin2hex(random_bytes(6));
mkdir("$root/bin", 0700, true);
// Вместо PHP — команда, которая записывает свои аргументы по одному в строке.
file_put_contents("$root/bin/php", "#!/bin/sh\nfor a; do printf '%s\\n' \"\$a\"; done > '$root/args.tmp'\nmv '$root/args.tmp' '$root/args'\n");
chmod("$root/bin/php", 0700);
$path = getenv('PATH'); $cwd = getcwd();
putenv("PATH=$root/bin:$path");
$run = static function (Bot $bot) use ($root): array {
    @unlink("$root/args");
    $bot->pacUpdate();
    for ($i = 0; $i < 100 && !is_file("$root/args"); $i++) { usleep(50000); clearstatcache(); }
    return is_file("$root/args") ? explode("\n", substr((string) file_get_contents("$root/args"), 0, -1)) : [];
};
$failed = 0;
$check = static function (bool $ok, string $name) use (&$failed): void { if (!$ok) { $failed++; echo "FAIL: $name\n"; } };
try {
    chdir(__DIR__ . '/../app/panel');
    $bot = new PacUpdateBot();
    $args = $run($bot);
    $check(($args[0] ?? '') === realpath(__DIR__ . '/../app') . '/updatepac.php' && is_file($args[0]), 'сценарий находится из любого рабочего каталога');
    $check(array_slice($args, 1) === ['start', '7', '12', "a'b", '', ''], 'Telegram: чат, сообщение и кнопка передаются как есть');
    $bot->transport = new PanelTransport(new PanelStore("$root/feed"), '7');
    $check(($run($bot)[6] ?? '') === "$root/feed", 'панель: ответ уходит в её ленту');
} finally {
    chdir($cwd); putenv("PATH=$path");
    exec('rm -rf ' . escapeshellarg($root));
}
echo 'pac_update_channel_test: 3 checks, ' . $failed . " failed\n";
exit($failed ? 1 : 0);
