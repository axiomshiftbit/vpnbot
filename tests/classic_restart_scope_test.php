<?php
// Классические протоколы: действие с одним пользователем не должно трогать остальных,
// перезапуск не должен оставлять доступ в ядре, а меню не должно обещать закрытый порт.
require_once __DIR__ . '/../app/bot.php';

final class ClassicScopeBot extends Bot
{
    public array $commands = [], $restarts = [], $sent = [];
    public bool $serviceUp = true, $kicked = true, $saved = true;
    public string $dir;
    public function __construct(string $dir) { $this->dir = $dir; $this->language = 'ru'; $this->input = ['chat' => 1, 'message_id' => 2]; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->commands[] = $cmd;
        $this->sshFailed = !$this->serviceUp;
        if (str_starts_with($cmd, 'occtl show users')) return "      id     user    vhost             ip\n      17    bravo  default     10.250.1.2\n" . ($this->kicked ? '' : "      18    alpha  default     10.250.1.3\n");
        return '';
    }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = $text; return []; }
    protected function saveOcPassword(string $user, ?string $pass, bool $existing = false): bool { return $this->saved; }
    public function restartOcserv($conf, bool $syncCamouflage = true) { $this->restarts[] = $conf; return true; }
    protected function composeOverridePath(): string { return $this->dir . '/compose'; }
    public function portApplyFile(string $name): string { return $this->dir . "/$name.json"; }
    public function getOvpnPort() { return 1194; }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$dir = sys_get_temp_dir() . '/classic-scope-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
try {
    // OpenConnect: пароль читается при входе, работающую службу не перезапускаем.
    $bot = new ClassicScopeBot($dir);
    $check($bot->call('setOcUserPassword', 'alpha', 'x', false) && !$bot->restarts, 'новый пользователь не перезапускает ocserv');
    $check(!preg_grep('~disconnect|terminate|pkill~', $bot->commands), 'новый пользователь никого не отключает');
    $bot->commands = [];
    $check($bot->call('setOcUserPassword', 'alpha', 'x', true) && !$bot->restarts, 'смена пароля не перезапускает ocserv');
    $check(count(preg_grep('~^occtl disconnect user \'alpha\'~', $bot->commands)) === 1, 'после смены пароля отключается именно этот пользователь');
    $bot->kicked = false;
    $bot->call('setOcUserPassword', 'alpha', 'x', true);
    // Без /config/ocserv.conf (локальный запуск) вместо перезапуска приходит сообщение об отказе.
    $check(count($bot->restarts) + count($bot->sent) === 1, 'неотключённый сеанс закрывается перезапуском');
    $bot = new ClassicScopeBot($dir); $bot->serviceUp = false;
    $bot->call('setOcUserPassword', 'alpha', 'x', false);
    $check(count($bot->restarts) + count($bot->sent) === 1, 'неработающая служба запускается, либо о ней сообщается');
    $bot = new ClassicScopeBot($dir); $bot->saved = false;
    $check(!$bot->call('setOcUserPassword', 'alpha', 'x', false) && !$bot->commands && $bot->sent, 'несохранённый пароль не меняет сеансы');

    // Порты OpenVPN и IPsec: без публикации Docker меню не показывает их рабочими.
    $bot = new ClassicScopeBot($dir);
    $check($bot->call('dockerPortClosed', 'ovpn', 1194), 'без override порт не опубликован');
    $check(str_contains($bot->call('ovpnPortLabel', true), 'port unavailable'), 'меню говорит, что порт закрыт');
    file_put_contents("$dir/compose", "services:\n  ovpn:\n    ports:\n      - '1194:1194/udp'\n");
    $check(!$bot->call('dockerPortClosed', 'ovpn', 1194) && str_contains($bot->call('ovpnPortLabel', true), '1194'), 'опубликованный порт показан как прежде');
    $check($bot->call('dockerPortClosed', 'ipsec', 500), 'IPsec проверяется отдельно');
    unlink("$dir/compose");
    file_put_contents("$dir/firewall.json", '{"state":"manual"}');
    $check(!$bot->call('dockerPortClosed', 'ovpn', 1194) && !$bot->call('dockerPortClosed', 'ipsec', 500), 'ручной DNAT хоста: предупреждений нет');

    // Отметки контейнеров в UTC показываются по времени сервера.
    $zone = date_default_timezone_get();
    date_default_timezone_set('Europe/Moscow');
    $check($bot->call('serverTime', "2026-12-24 22:30:05 UP c1\nтекст 2026-12-24 22:30:05\n2026-06-01 00:00:00 DOWN c1")
        === "2026-12-25 01:30:05 UP c1\nтекст 2026-12-24 22:30:05\n2026-06-01 03:00:00 DOWN c1", 'переводится только отметка в начале строки');
    $check($bot->call('serverTime', '') === '', 'пустой журнал остаётся пустым');
    date_default_timezone_set($zone);
} finally {
    foreach (glob("$dir/*") ?: [] as $file) @unlink($file);
    @rmdir($dir);
}
echo $failed ? "classic restart scope: $failed из $count FAILED\n" : "classic restart scope: PASS ($count)\n";
exit($failed ? 1 : 0);
