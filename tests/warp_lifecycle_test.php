<?php
require_once __DIR__ . '/../app/bot.php';

class WarpLifecycleBot extends Bot
{
    public array $commands = [];
    public string $fail = '';
    public bool $transportFailure = false;
    public bool $failWrite = false;
    public bool $concurrentEdit = false;
    public function __construct(public string $root) {
        $this->pac = "$root/pac.json";
        $this->input = ['chat' => 1, 'message_id' => 1];
        $this->language = 'ru';
        require __DIR__ . '/../app/i18n.php';
        $this->i18n = $i;
    }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) {
        $f = fopen("$this->root/$name.lock", 'c'); flock($f, LOCK_EX);
        try { return $fn(); } finally { flock($f, LOCK_UN); fclose($f); }
    }
    public function setPacConf(array $conf) { return !$this->failWrite && parent::setPacConf($conf); }
    public function warpClientDir($email) { return "$this->root/warp/clients/" . sha1($email); }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') {
        $this->commands[] = $cmd;
        $this->sshFailed = $this->transportFailure;
        if ($this->transportFailure || ($this->fail === 'busy' && str_contains($cmd, 'warp_fixup.sh down'))) return '';
        if ($this->concurrentEdit) {
            $this->concurrentEdit = false;
            $this->withLock('pac', function () {
                $p = $this->getPacConf(); $p['parallel'] = 'saved'; $this->setPacConf($p);
            });
        }
        $cmd = strtr($cmd, [
            '/etc/warp' => "$this->root/warp", '/run/warp-mode' => "$this->root/mode", '/run/warp-kick' => "$this->root/kick",
            '/warp_fixup.sh' => realpath(__DIR__ . '/../scripts/warp_fixup.sh'),
            '/warp_probe.sh' => realpath(__DIR__ . '/../scripts/warp_probe.sh'),
        ]);
        $env = getenv(); $env['PATH'] = "$this->root/bin:" . $env['PATH'];
        $env['WARP_TEST_ROOT'] = $this->root; $env['WARP_TEST_FAIL'] = $this->fail;
        $env['WGCF_CONF'] = "$this->root/warp/wgcf-profile.conf";
        $p = proc_open(['sh', '-c', $cmd], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'a']], $pipes, null, $env);
        fclose($pipes[0]); $out = stream_get_contents($pipes[1]); fclose($pipes[1]); proc_close($p);
        return $out;
    }
    public array $sent = [];
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = [$text, $button]; return []; }
    public function sendDraft($chat, $draft_id, $text = '', $mode = 'HTML') {}
    public ?bool $shownReady = null;
    public function warp() { $this->shownReady = is_file("$this->root/mode"); }
    // Сторож: увидел сигнал — запустил прокси и поставил отметку.
    protected function warpPause(int $seconds): void { if (is_file("$this->root/kick")) file_put_contents("$this->root/mode", "wireguard\n"); }
}

$root = sys_get_temp_dir() . '/vpnbot-warp-lifecycle-' . bin2hex(random_bytes(6));
mkdir($root, 0700); mkdir("$root/bin"); mkdir("$root/warp");
$fake = <<<'SH'
#!/bin/sh
name=${0##*/}
printf '%s %s\n' "$name" "$1" >> "$WARP_TEST_ROOT/calls"
case "$name:$1" in
  pkill:*) exit 0;;
  ip:*)
    case "$*" in
      *'addr show'*) echo '1: wgcf-profile inet 192.0.2.2/32 scope global wgcf-profile';;
      *'route show'*) echo 'default dev wgcf-profile scope link';;
      *'route get'*)
        if [ "$WARP_TEST_FAIL" = policy ] && ! grep -q ORIGINAL "$WGCF_CONF"; then exit 1; fi
        echo '1.1.1.1 dev wgcf-profile';;
    esac; exit 0;;
  curl:*)
    case "$*" in *'--interface if!wgcf-profile'*) ;; *) exit 1 ;; esac
    if [ "$WARP_TEST_FAIL" = trace ]; then echo warp=off; else echo warp=plus; fi; exit 0;;
  # Ожидание рукопожатия считает секундами; остальные паузы настоящие.
  sleep:1) exit 0;;
  sleep:*) exec /bin/sleep "$@";;
  wg:show)
    test -f "$WARP_TEST_ROOT/up" || exit 1
    # Рукопожатие есть, только если «сервер» отвечает.
    # handshake — молчит только новый аккаунт; handshake-all — сервер недоступен вовсе.
    if [ "$3" = fwmark ]; then echo 0xca6c; exit 0; fi
    if [ "$3" = latest-handshakes ]; then
      case "$WARP_TEST_FAIL" in
        handshake-all) ;;
        handshake) if grep -q ORIGINAL "$WARP_TEST_ROOT/warp/wgcf-profile.conf"; then echo "PEER $(date +%s)"; fi;;
        *) echo "PEER $(date +%s)";;
      esac
    fi
    exit 0;;
  wg-quick:down) rm -f "$WARP_TEST_ROOT/up"; exit 0;;
  wg-quick:up)
    if [ "$WARP_TEST_FAIL" = up ] && ! grep -q ORIGINAL "$WARP_TEST_ROOT/warp/wgcf-profile.conf"; then exit 1; fi
    touch "$WARP_TEST_ROOT/up"; exit 0;;
  wgcf:*)
    if [ "$WARP_TEST_FAIL" = "$1" ]; then echo failed >&2; exit 1; fi
    case "$1" in
      register) if [ "$WARP_TEST_FAIL" = license ]; then echo "account = NEW" >wgcf-account.toml; exit 0; fi
        sleep 0.2; test ! -s wgcf-account.toml || exit 1; printf 'license_key = "FREE"\naccount = "NEW"\n' > wgcf-account.toml;;
      update) test -s wgcf-account.toml || exit 1;;
      generate)
        test -s wgcf-account.toml || exit 1
        printf '[Interface]\nPrivateKey = %s\nAddress = 192.0.2.2/32\n[Peer]\nPublicKey = %s\nEndpoint = engage.cloudflareclient.com:2408\nAllowedIPs = 0.0.0.0/0\n' \
            "$(printf '%032d' 1 | base64)" "$(printf '%032d' 2 | base64)" > wgcf-profile.conf
        if [ "$WARP_TEST_FAIL" = profile ]; then sed -i '/^AllowedIPs/d' wgcf-profile.conf; fi;;
    esac;;
esac
SH;
foreach (['wgcf', 'wg-quick', 'wg', 'pkill', 'sleep', 'ip', 'curl'] as $name) { file_put_contents("$root/bin/$name", $fake); chmod("$root/bin/$name", 0700); }
$failures = []; $checks = 0;
$check = function ($ok, $name) use (&$failures, &$checks) { $checks++; if (!$ok) $failures[] = $name; };
$remove = function ($path) use (&$remove) {
    if (is_dir($path)) { foreach (array_diff(scandir($path), ['.', '..']) as $f) $remove("$path/$f"); rmdir($path); }
    elseif (file_exists($path)) unlink($path);
};
$template = "[Interface]\nListenPort = 51820\nPrivateKey = " . base64_encode(str_repeat('F',32)) . "\nAddress = 192.0.2.2/32\n[Peer]\nPublicKey = " . base64_encode(str_repeat('P',32)) . "\nEndpoint = engage.example.test:2408\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n";
$original = "# ORIGINAL\n" . $template;
$paid = "# PAID\n" . $template;
$reset = function (bool $off = true) use ($root, $remove, $original) {
    $remove("$root/warp"); mkdir("$root/warp");
    foreach (['up', 'calls'] as $f) @unlink("$root/$f");
    $b = new WarpLifecycleBot($root);
    $b->setPacConf(['warp' => 'OLD-LICENSE', 'domain' => 'example.test'] + ($off ? ['warpoff' => 1] : []));
    file_put_contents("$root/warp/wgcf-account.toml", 'ORIGINAL ACCOUNT');
    file_put_contents("$root/warp/wgcf-profile.conf", $original);
    if (!$off) touch("$root/up");
    return $b;
};
try {
    foreach ([true, false] as $off) {
        foreach (['register', 'license', 'update', 'generate', 'profile', 'up', 'handshake', 'policy', 'trace'] as $fail) {
            if ($off && in_array($fail, ['up', 'handshake', 'policy', 'trace'], true)) continue;
            $b = $reset($off); $b->fail = $fail; $b->addWarpPlus('NEW-LICENSE');
            $check($b->getPacConf()['warp'] === 'OLD-LICENSE', "$fail: прежняя лицензия сохранена");
            $check(!empty($b->getPacConf()['warpoff']) === $off, "$fail: прежний переключатель сохранён");
            $check(is_file("$root/up") === !$off, "$fail: восстановлено прежнее состояние туннеля");
            $check(file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT'
                && file_get_contents("$root/warp/wgcf-profile.conf") === $original, "$fail: оба файла восстановлены");
        }
        foreach (['NEW-LICENSE', ''] as $key) {
            $b = $reset($off); $b->concurrentEdit = true; $b->addWarpPlus($key);
            $check(($b->getPacConf()['warp'] ?? '') === $key, 'Успешная смена free/plus');
            $check(is_file("$root/up") === !$off && !empty($b->getPacConf()['warpoff']) === $off, 'Смена ключа сохраняет off/on');
            $check(($b->getPacConf()['parallel'] ?? '') === 'saved', 'Сохранено параллельное изменение pac');
        }
    }
    $b = $reset(); touch("$root/up"); $b->fail = 'handshake-all'; $b->offWarp();
    $check(!empty($b->getPacConf()['warpoff']) && !is_file("$root/up"), 'Оставшийся интерфейс не доказывает готовность');
    $b = $reset(); $b->addWarpPlus('');
    $check(!str_contains(file_get_contents("$root/calls"), 'curl '), 'При выключенном WARP не проверяем канал');
    foreach (["2001:db8::2/128, 192.0.2.2/32", "2001:db8::2/128\nAddress = 192.0.2.2/32"] as $mixed) {
        $check(($b->parseWarpProfile(str_replace('192.0.2.2/32', $mixed, $template))['ip'] ?? '') === '192.0.2.2', 'В шаблоне IPv4 даже при IPv6 первым');
    }
    foreach (['2001:db8::2/128', '192.0.2.2/33', '192.0.2.2/32, 192.0.2.3/32'] as $bad) {
        $check($b->parseWarpProfile(str_replace('192.0.2.2/32', $bad, $template)) === false, 'Для шаблона необходим один корректный IPv4');
    }
    // --- включение: настоящее рукопожатие, а не код возврата wg-quick
    $b = $reset(); $b->offWarp();
    $check(empty($b->getPacConf()['warpoff']) && is_file("$root/up"), 'Включение при отвечающем сервере');
    $check($b->shownReady === true, 'Экран открывается после запуска прокси и не показывает «off»');
    $kicks = static fn(WarpLifecycleBot $b) => array_keys(array_filter($b->commands, static fn($c) => str_contains($c, 'touch /run/warp-kick')));
    // The bot brings the tunnel up through the shared warp_fixup.sh up.
    $ups = array_keys(array_filter($b->commands, static fn($c) => str_contains($c, 'warp_fixup.sh up')));
    $check(count($kicks($b)) === 1, 'После включения сторож будится один раз');
    $check($ups && max($ups) < $kicks($b)[0], 'Сторож будится после подъёма туннеля');
    $b = $reset(); $b->fail = 'handshake-all'; $b->offWarp();
    $check(!empty($b->getPacConf()['warpoff']) && !is_file("$root/up"), 'Без рукопожатия переключатель остаётся выключенным, интерфейс убран');
    $check(!$kicks($b), 'Без рукопожатия сторож не будится');
    $b = $reset(false); $b->offWarp();
    $check(!empty($b->getPacConf()['warpoff']) && !is_file("$root/up") && !$kicks($b), 'Выключение останавливает туннель и не будит сторож');
    $b = $reset(false); $b->addWarpPlus('NEW-LICENSE');
    $check(count($kicks($b)) === 1, 'После смены ключа сторож будится');
    $b = $reset(false); $b->fail = 'handshake-all'; $b->addWarpPlus('NEW-LICENSE');
    $check(!empty($b->getPacConf()['warpoff']) && !is_file("$root/up") && $b->getPacConf()['warp'] === 'OLD-LICENSE'
        && file_get_contents("$root/warp/.bak/wgcf-account.toml") === 'ORIGINAL ACCOUNT', 'Сервер недоступен и при откате: WARP выключен, копия прежнего аккаунта сохранена');
    // WireGuard закрыт, администратор перешёл на MASQUE: возврат завершается без рукопожатия.
    $b->pacConfUpdate(static function (&$p) { $p['warp_mode'] = 'masque'; });
    $b->warpBackup('restore');
    $check(!isset($b->getPacConf()['warp_registration']) && empty($b->getPacConf()['warpoff']) && !is_dir("$root/warp/.bak") && !is_file("$root/up"),
        'После перехода на MASQUE прежний аккаунт возвращается без WireGuard');
    // Копия файлов осталась на другом сервере.
    $b = $reset(); $b->pacConfUpdate(static function (&$p) { $p['warp_registration'] = ['off' => 1, 'masque' => false, 'registered' => false, 'key' => '', 'decision' => 'restore']; });
    $b->warpBackup('restore');
    $check(!isset($b->getPacConf()['warp_registration']) && file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT', 'Без копии операция завершается, рабочие файлы не тронуты');
    // Том пуст: поднимать нечего, но операция не должна запирать «set key».
    $b = $reset(); foreach (['conf', 'toml'] as $ext) array_map('unlink', glob("$root/warp/wgcf-*.$ext"));
    $b->pacConfUpdate(static function (&$p) { $p['warpoff'] = 1; $p['warp_registration'] = ['off' => null, 'masque' => false, 'registered' => false, 'key' => '', 'decision' => 'restore']; });
    $b->warpBackup('restore');
    $check(!isset($b->getPacConf()['warp_registration']) && empty($b->getPacConf()['warpoff']) && count($kicks($b)) === 1, 'Пустой том: операция завершается, сторож регистрирует аккаунт сам');
    // Сторож держит блокировку дольше ожидания: аккаунт не тронут, WARP остаётся включённым.
    $b = $reset(false); $b->fail = 'busy'; $b->addWarpPlus('NEW-LICENSE');
    $check(!isset($b->getPacConf()['warp_registration']) && empty($b->getPacConf()['warpoff']) && !is_dir("$root/warp/.bak") && $b->getPacConf()['warp'] === 'OLD-LICENSE'
        && file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT' && count($kicks($b)) === 1, 'WARP занят: прежний аккаунт и включённое состояние сохранены');
    $merged = $b->preserveBackupSettings(['warpoff' => 1, 'warp_registration' => ['off' => null, 'decision' => 'restore']], []);
    $check(!isset($merged['warp_registration']) && !isset($merged['warpoff']), 'Смена аккаунта не переносится бэкапом, возвращается прежнее состояние WARP');
    $merged = $b->preserveBackupSettings(['warp' => 'NEW', 'warpoff' => 1, 'warp_registration' => ['off' => null, 'decision' => 'commit', 'key' => 'NEW', 'cleanup' => true]], []);
    $check(!isset($merged['warp_registration']) && $merged['warpoff'] === 1 && $merged['warp'] === 'NEW', 'Настройки уже применены: позднее выключение WARP попадает в копию');
    $merged = $b->preserveBackupSettings(['warp' => 'OLD', 'warpoff' => 1, 'warp_registration' => ['off' => null, 'decision' => 'commit', 'key' => 'NEW']], []);
    $check($merged['warp'] === 'NEW' && !isset($merged['warpoff']), 'Подтверждённый новый ключ попадает в копию вместе с новыми файлами');
    // Повторное нажатие прежней кнопки не переключает обратно.
    $b = $reset(false); $b->offWarp('on');
    $check(empty($b->getPacConf()['warpoff']) && is_file("$root/up") && !$b->commands, 'Повторное «включить» не выключает WARP');
    // Диск заполнен: копия не создаётся, рабочий аккаунт не меняется.
    $b = $reset(); file_put_contents("$root/bin/cp", "#!/bin/sh\nfor a in \"\$@\"; do last=\$a; done; : > \"\$last\"; exit 1\n"); chmod("$root/bin/cp", 0700);
    $b->addWarpPlus('NEW-LICENSE'); unlink("$root/bin/cp");
    $check(!glob("$root/warp/.bak*") && file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT', 'Неполная копия не остаётся под видом прежнего аккаунта');
    // --- незавершённая смена ключа: копия прежнего аккаунта осталась
    $stale = function (bool $off) use ($reset, $root, $paid) {
        $b = $reset($off); mkdir("$root/warp/.bak", 0700);
        file_put_contents("$root/warp/.bak/wgcf-account.toml", 'PAID ACCOUNT'); file_put_contents("$root/warp/.bak/wgcf-profile.conf", $paid);
        return $b;
    };
    $b = $stale(true); $b->addWarpPlus('NEW-LICENSE');
    $check(file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT' && file_get_contents("$root/warp/.bak/wgcf-account.toml") === 'PAID ACCOUNT'
        && $b->getPacConf()['warp'] === 'OLD-LICENSE' && !str_contains((string) @file_get_contents("$root/calls"), 'wgcf'), 'Оставшаяся копия: смена ключа не начинается, копия цела');
    $check(count($b->sent) === 1 && str_contains($b->sent[0][0], 'оборвалась') && array_column($b->sent[0][1][0], 'callback_data') === ['/warpBackup restore', '/warpBackup drop'], 'Оставшаяся копия: объяснение и две кнопки');
    foreach ([true, false] as $off) {
        $b = $stale($off); $b->warpBackup('restore');
        $check(file_get_contents("$root/warp/wgcf-account.toml") === 'PAID ACCOUNT' && file_get_contents("$root/warp/wgcf-profile.conf") === $paid && !is_dir("$root/warp/.bak"), 'Возврат из копии: оба файла возвращены, копия убрана');
        $check(is_file("$root/up") === !$off && !empty($b->getPacConf()['warpoff']) === $off, 'Возврат из копии сохраняет on/off');
    }
    $b = $stale(false); $b->fail = 'handshake-all'; $b->warpBackup('restore');
    $check(is_dir("$root/warp/.bak") && file_get_contents("$root/warp/.bak/wgcf-account.toml") === 'PAID ACCOUNT', 'Возврат не удался: копия сохранена');
    $b = $stale(true); unlink("$root/warp/.bak/wgcf-profile.conf"); $b->warpBackup('restore');
    $check(file_get_contents("$root/warp/wgcf-account.toml") === 'PAID ACCOUNT' && file_get_contents("$root/warp/wgcf-profile.conf") === $original, 'Возврат трогает только файлы, которые есть в копии');
    $b = $stale(true); $b->warpBackup('drop');
    $check(!is_dir("$root/warp/.bak") && file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT', 'Удаление копии не трогает текущий аккаунт');
    $b->addWarpPlus('NEW-LICENSE');
    $check($b->getPacConf()['warp'] === 'NEW-LICENSE', 'После удаления копии ключ снова можно менять');
    $b = $reset(); $b->warpBackup('restore');
    $check(file_get_contents("$root/warp/wgcf-account.toml") === 'ORIGINAL ACCOUNT' && !str_contains((string) @file_get_contents("$root/calls"), 'wg-quick'), 'Копии нет: кнопка ничего не делает');
    $b = $reset(); $b->addWarpPlus('invalid key');
    $check(!$b->commands, 'Некорректный ключ отклонён до изменения сервера');
    $b = $reset(); $b->transportFailure = true; $b->offWarp();
    $check(!empty($b->getPacConf()['warpoff']), 'Ошибка SSH не включает переключатель');
    $b = $reset(); $b->failWrite = true;
    try { $b->offWarp(); } catch (RuntimeException $e) {}
    $check(!is_file("$root/up"), 'Ошибка записи настроек не оставляет включённый туннель');
    $b = $reset(); $dir = $b->warpClientDir('incomplete'); mkdir($dir, 0700, true);
    file_put_contents("$dir/wgcf-account.toml", 'EXISTING ACCOUNT');
    $check(is_array($b->warpClientProfile('incomplete')), 'Неполный аккаунт восстанавливается без повторной регистрации');
    $check(file_get_contents("$dir/wgcf-account.toml") === 'EXISTING ACCOUNT', 'Восстановление сохраняет зарегистрированный аккаунт');
    $b = $reset(); $b->fail = 'generate';
    $check($b->warpClientProfile('retry') === false, 'Ошибка генерации не выдаёт профиль');
    $check(is_file($b->warpClientDir('retry') . '/wgcf-account.toml'), 'Ошибка генерации сохраняет аккаунт для повтора');
    // Пауза после неудачи: следующая выдача подписки не ходит по SSH и не
    // обращается к Cloudflare, пока не истечёт WARP_CLIENT_RETRY.
    $b = new WarpLifecycleBot($root); $b->commands = [];
    $check($b->warpClientProfile('retry') === false && !$b->commands, 'В паузе после неудачи нет ни SSH, ни повторной регистрации');
    $check((int) file_get_contents($b->warpClientDir('retry') . '.retry') - time() <= Bot::WARP_CLIENT_RETRY, 'Пауза ограничена');
    file_put_contents($b->warpClientDir('retry') . '.retry', (string) (time() - 1));
    $b = new WarpLifecycleBot($root);
    $check(is_array($b->warpClientProfile('retry')), 'Повтор генерации использует сохранённый аккаунт');
    $check(!is_file($b->warpClientDir('retry') . '.retry'), 'Удачный повтор снимает отметку паузы');
    $b = $reset(); $b->fail = 'update';
    $check($b->warpClientProfile('plus-failure') === false, 'Ошибка применения WARP+ не выдаёт free-профиль молча');
    $profile = "[Interface]\nPrivateKey = KEY\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = PEER\nEndpoint = ENDPOINT\n";
    foreach (['missing-port', ':2408', 'host:0', 'host:65536', 'host:abc', '[not-ipv6]:2408'] as $endpoint) {
        $check($b->parseWarpProfile(str_replace('ENDPOINT', $endpoint, $profile)) === false, "Повреждённый endpoint отклонён: $endpoint");
    }
    $check(is_array($b->parseWarpProfile(str_replace('ENDPOINT', '[2606:4700::1]:2408', $profile))), 'IPv6 endpoint разобран');
    $b = $reset(); $b->setPacConf([]); $dir = $b->warpClientDir('free-retry'); mkdir($dir, 0700, true);
    file_put_contents("$dir/wgcf-account.toml", 'EXISTING ACCOUNT');
    $check(is_array($b->warpClientProfile('free-retry')), 'Неполный бесплатный аккаунт восстанавливается без регистрации');
    if (function_exists('pcntl_fork')) {
        $b = $reset();
        $pid = pcntl_fork();
        if ($pid === 0) exit(is_array($b->warpClientProfile('concurrent')) ? 0 : 1);
        $ok = is_array($b->warpClientProfile('concurrent'));
        pcntl_waitpid($pid, $status);
        $check($ok && pcntl_wexitstatus($status) === 0, 'Параллельные запросы получают один готовый профиль');
        $check(substr_count(file_get_contents("$root/calls"), 'wgcf register') === 1, 'На клиента регистрируется ровно одно устройство');
        $b = $reset();
        $pid = pcntl_fork();
        if ($pid === 0) exit(is_array($b->warpClientProfile('delete-race')) ? 0 : 1);
        $deadline = microtime(true) + 3;
        while (!str_contains((string) @file_get_contents("$root/calls"), 'wgcf register') && microtime(true) < $deadline) usleep(10000);
        $b->deleteWarpClient('delete-race'); pcntl_waitpid($pid, $status);
        $check(pcntl_wexitstatus($status) === 0 && !is_dir($b->warpClientDir('delete-race')),
            'Удаление ждёт генерацию и не оставляет заново созданный профиль');
    }
} finally { $remove($root); }
foreach ($failures as $failure) echo "FAIL: $failure\n";
echo 'warp_lifecycle: ' . ($checks - count($failures)) . "/$checks\n";
exit($failures ? 1 : 0);
