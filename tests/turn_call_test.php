<?php
// TURN (vk-turn-proxy) и Call (whitelist-bypass): бот пишет только файлы в
// config/turn и config/call, а контейнеры читают их сами. Проверяется, что
// записи атомарны и с нужными правами, ввод проверяется, меню и маршруты
// согласованы, а копия несёт назначение и устройства без cookies.
require_once __DIR__ . '/../app/bot.php';

final class TurnCallBot extends Bot
{
    public array $updates = [];
    public array $sent = [];
    public array $files = [];
    public array $pacConf = [];
    public function __construct(string $dir)
    {
        $this->protocolModulesFile = "$dir/config/protocol-services.json";
        $this->pac = "$dir/config/pac.json";
        $this->backupComposeFile = "$dir/compose"; $this->backupEnvFile = "$dir/.env";
        $this->compose = "$dir/compose";
        $this->admin = true; $this->language = 'ru'; $this->ip = '203.0.113.7';
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 10, 'callback_id' => 'x', 'username' => 'audit'];
        $this->portApplyWait = 0;
        // Список портов задаёт конструктор Bot: берём его оттуда же (без Telegram).
        preg_match("~\\\$this->ports = \\[(.*?)\\];~s", file_get_contents(__DIR__ . '/../app/bot.php'), $m);
        preg_match_all("~'([a-z0-9]+)'\\s*=> '([0-9]+(?:/udp)?)'~", $m[1], $rows, PREG_SET_ORDER);
        $this->ports = array_column($rows, 2, 1);
    }
    public string $compose;
    protected function composeOverridePath(): string { return $this->compose; }
    public function getPacConf() { return $this->pacConf; }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->updates[] = [$text, $button ?: []]; return ['ok' => true]; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = $text; return ['ok' => true, 'result' => ['message_id' => 99]]; }
    public function stashReply($r, array $state) { $this->stashed = $state; }
    public array $stashed = [];
    public function telegramGetFile(string $id): ?array { return isset($this->files[$id]) ? ['ok' => true, 'result' => ['file_path' => $id, 'file_size' => strlen($this->files[$id])]] : null; }
    public function telegramFile(string $path, int $max): string|false { return substr($this->files[$path] ?? '', 0, $max + 1); }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
    public function lastButtons(): array { return array_merge(...array_values(end($this->updates)[1])); }
    public function lastText(): string { return end($this->updates)[0]; }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/turn-call-' . bin2hex(random_bytes(4));
mkdir("$root/config", 0700, true);
$bot = new TurnCallBot($root);
$mode = static fn(string $path) => fileperms($path) & 0777;

// ── TURN: назначение ──────────────────────────────────────────────────────
$check(($bot->ports['turn'] ?? '') === '56000/udp', 'TURN is in the port list of the bot');
$check($bot->turnTarget() === 'wg', 'TURN defaults to WireGuard without a file');
$bot->turnSetTarget('wg1');
$check(trim(file_get_contents("$root/config/turn/target")) === 'wg1' && $mode("$root/config/turn/target") === 0644, 'target written readable for the container');
$check($bot->turnTarget() === 'wg1' && !glob("$root/config/turn/.target.*"), 'target applied atomically, no temporary file left');
$bot->turnSetTarget('../etc');
$check($bot->turnTarget() === 'wg1', 'unknown destination is ignored');
file_put_contents("$root/config/turn/target", "garbage\n");
$check($bot->turnTarget() === 'wg', 'garbage in the file means WireGuard');
$bot->admin = false; $bot->turnSetTarget('wg1'); $bot->admin = true;
$check($bot->turnTarget() === 'wg', 'only the administrator changes the destination');

// ── TURN: порт ────────────────────────────────────────────────────────────
file_put_contents("$root/compose", "services:\n  tt:\n    ports: !override\n    - 9555:8443/tcp\n");
$bot->turnEnsurePort();
$compose = yaml_parse_file("$root/compose");
$check(($compose['services']['turn']['ports'] ?? null) === ['56000:56000/udp'], 'first enable publishes 56000/udp');
$check(str_contains(file_get_contents("$root/compose"), 'ports: !override') && $compose['services']['tt']['ports'] === ['9555:8443/tcp'], 'other services and !override are kept');
$ports = $bot->getPorts();
$check((string) $ports['turn']['port'] === '56000' && $ports['turn']['enable'] === true, 'port menu sees the TURN publication');
file_put_contents("$root/compose", "services:\n  turn:\n    ports:\n    - 57000:56000/udp\n");
$bot->turnEnsurePort();
$check(yaml_parse_file("$root/compose")['services']['turn']['ports'] === ['57000:56000/udp'], 'an existing TURN publication is not replaced');
$check((string) $bot->getPorts()['turn']['port'] === '57000', 'custom TURN port is reported');
$check(in_array('turn', Bot::PORT_APPLY_SERVICES, true), 'TURN port changes are applied without a full restart');
$bot->compose = "$root/missing-dir/compose";
try { $bot->turnEnsurePort(); $refused = false; } catch (RuntimeException) { $refused = true; }
$check($refused && !file_exists("$root/missing-dir"), 'an unwritable override refuses enabling instead of a silent warning');
$bot->compose = "$root/compose";

// ── TURN: меню ────────────────────────────────────────────────────────────
$bot->turnMenu();
$callbacks = array_column($bot->lastButtons(), 'callback_data');
$check(in_array('/changePort turn', $callbacks, true) && in_array('/turnTarget wg1', $callbacks, true) && in_array('/protocolModules', $callbacks, true), 'TURN menu: port, destination, back to protocols');
$check(str_contains($bot->lastText(), '203.0.113.7:57000'), 'TURN menu shows the address for the client');
$bot->language = 'en'; $bot->turnMenu(); $bot->language = 'ru';
$check(str_contains($bot->lastText(), 'Address for the client') && !preg_match('~[А-Яа-я]~u', $bot->lastText()), 'TURN menu in English has no Russian text');

// ── Call: настройки и устройства ──────────────────────────────────────────
$conf = $bot->callConfig();
$check($conf === ['platform' => 'vk', 'resources' => 'moderate', 'devices' => []], 'call defaults: VK, no devices');
$bot->callDeviceAdd('Phone 1');
$conf = $bot->callConfig();
$check(count($conf['devices']) === 1 && preg_match('~\A[0-9a-f]{8}\z~', $conf['devices'][0]['id']) && $conf['devices'][0]['name'] === 'Phone 1', 'device added with a random id');
$check($mode("$root/config/call/call.json") === 0600 && !glob("$root/config/call/.call.json.*"), 'call settings written 0600, atomically');
foreach (['', str_repeat('a', 33), '<b>x</b>', "a\nb", '-lead'] as $bad) $bot->callDeviceAdd($bad);
$check(count($bot->callConfig()['devices']) === 1 && str_contains(end($bot->sent), 'не добавлено'), 'invalid device names are refused with a message');
for ($i = 2; $i <= 20; $i++) $bot->callDeviceAdd("Device $i");
$check(count($bot->callConfig()['devices']) === TurnCallBot::CALL_DEVICES_MAX, 'at most 16 devices');
$before = array_column($bot->callConfig()['devices'], 'id');
$bot->callSetPlatform('telemost');
$after = $bot->callConfig();
$check($after['platform'] === 'telemost' && !array_intersect($before, array_column($after['devices'], 'id')), 'new platform: calls are created anew');
$bot->callSetPlatform('zoom');
$check($bot->callConfig()['platform'] === 'telemost', 'unknown platform is ignored');
$first = $after['devices'][0]['id'];
$bot->callDeviceDelete($first);
$check(!in_array($first, array_column($bot->callConfig()['devices'], 'id'), true) && count($bot->callConfig()['devices']) === 15, 'device deleted');
file_put_contents("$root/config/call/call.json", json_encode(['platform' => 'evil', 'devices' => [['id' => 'zz', 'name' => 'x'], ['id' => 'abcdef01', 'name' => 'ok'], 'abcdef02', ['id' => 'abcdef03', 'name' => "bad\n"]]]));
$check($bot->callConfig() === ['platform' => 'vk', 'resources' => 'moderate', 'devices' => [['id' => 'abcdef01', 'name' => 'ok']]], 'damaged settings are read safely');

// ── Call: ссылки ──────────────────────────────────────────────────────────
mkdir("$root/config/call/state", 0700, true);
file_put_contents("$root/config/call/state/abcdef01.link", "https://vk.com/call/join/abc_DEF-123\n");
$check($bot->callLink('abcdef01') === 'https://vk.com/call/join/abc_DEF-123', 'call link is shown');
file_put_contents("$root/config/call/state/abcdef01.link", "javascript:alert(1)");
$check($bot->callLink('abcdef01') === '', 'only https and wbstream links are shown');
file_put_contents("$root/config/call/state/abcdef01.link", "https://vk.com/<script>");
$check($bot->callLink('abcdef01') === '', 'markup in a link is refused');
$check($bot->callLink('../../pac') === '', 'link id is validated');

// ── Call: cookies ─────────────────────────────────────────────────────────
$valid = json_encode([['name' => 'remixsid', 'value' => 'v', 'domain' => '.vk.com', 'secure' => true, 'nested' => ['x' => 1]]]);
$normal = TurnCallBot::callCookiesNormalize($valid);
$check($normal !== null && json_decode($normal, true) === [['name' => 'remixsid', 'value' => 'v', 'domain' => '.vk.com', 'secure' => true]], 'cookies keep only scalar fields');
$check(TurnCallBot::callCookiesNormalize(json_encode(['cookies' => json_decode($valid, true)])) !== null, 'cookies wrapped in {"cookies": …} are accepted');
foreach (['', 'not json', '{}', '[]', json_encode([['name' => '', 'value' => 'v']]), json_encode([['value' => 'v']]),
          json_encode(array_fill(0, 501, ['name' => 'a', 'value' => 'b'])), str_repeat(' ', TurnCallBot::CALL_COOKIES_MAX + 1)] as $bad) {
    $check(TurnCallBot::callCookiesNormalize($bad) === null, 'malformed cookies are refused: ' . substr($bad, 0, 20));
}
$bot->callCookiesPrompt();
$check(($bot->stashed['callback'] ?? '') === 'callCookiesUpload' && ($bot->stashed['args'] ?? null) === ['vk'], 'cookies prompt remembers the platform');
$params = (new ReflectionMethod(Bot::class, 'callCookiesUpload'))->getParameters();
$check(count($params) === 2 && $params[1]->getName() === 'platform', 'reply handler takes the message text first, as reply() calls it');
$bot->files['f1'] = $valid; $bot->input['file_id'] = 'f1';
$bot->callCookiesUpload('', 'vk');
$check(is_file("$root/config/call/cookies-vk.json") && $mode("$root/config/call/cookies-vk.json") === 0600, 'cookies saved 0600');
$check(!str_contains(implode("\n", $bot->sent), 'remixsid') && !str_contains(implode("\n", array_column($bot->updates, 0)), 'remixsid'), 'cookie content never reaches the chat');
$check($bot->callCookiesPresent('vk') && str_contains($bot->lastText(), 'загружены'), 'menu reports uploaded cookies');
$bot->files['f2'] = 'not json'; $bot->input['file_id'] = 'f2';
$bot->callCookiesUpload('', 'vk');
$check(str_contains(end($bot->sent), 'не сохранены') && json_decode(file_get_contents("$root/config/call/cookies-vk.json"), true)[0]['name'] === 'remixsid', 'a bad file does not replace saved cookies');
unset($bot->input['file_id']);
$bot->callCookiesUpload('text instead of a file', 'vk');
$check(str_contains(end($bot->sent), 'не сохранены'), 'a text answer is refused');
$bot->callCookiesUpload('', '../x');
$check(!glob("$root/config/call/cookies-..*") && !file_exists("$root/config/x"), 'platform of the upload is validated');
$bot->callCookiesDelete();
$check(!glob("$root/config/call/cookies-*.json"), 'cookies deleted');

// ── Call: меню ────────────────────────────────────────────────────────────
$bot->callMenu();
$callbacks = array_column($bot->lastButtons(), 'callback_data');
foreach (['/callPlatform vk', '/callPlatform telemost', '/callPlatform wbstream', '/callCookies', '/callCookiesDelete', '/callDevice', '/callDeviceDelete abcdef01', '/call', '/protocolModules'] as $want) {
    $check(in_array($want, $callbacks, true), "call menu offers $want");
}
$bot->language = 'en'; $bot->callMenu(); $bot->language = 'ru';
$check(!preg_match('~[А-Яа-я]~u', $bot->lastText()), 'call menu in English has no Russian text');

// ── Маршруты: каждая кнопка меню TURN и call доходит до обработчика ───────
$source = file_get_contents(__DIR__ . '/../app/bot.php');
preg_match_all("#case (?:preg_match\\('(~\\^/(?:turn|call)[^']*)'|\\\$this->input\\['callback'\\] === '(/(?:turn|call)[A-Za-z]*)')#", $source, $routes, PREG_SET_ORDER);
$patterns = array_filter(array_column($routes, 1));
$exact = array_filter(array_column($routes, 2));
$bot->turnMenu(); $all = array_column($bot->lastButtons(), 'callback_data');
$bot->callMenu(); $all = array_merge($all, array_column($bot->lastButtons(), 'callback_data'));
foreach (array_unique($all) as $callback) {
    if (!preg_match('~^/(turn|call)~', $callback)) continue;
    $routed = in_array($callback, $exact, true) || array_filter($patterns, static fn($p) => preg_match($p, $callback));
    $check((bool) $routed, "button $callback has a route");
}

// ── Меню протоколов: настройки у включённых TURN и call ───────────────────
$modules = new ProtocolModules($bot->protocolModulesFile);
$modules->toggle('turn'); $modules->toggle('call');
$bot->protocolModulesMenu();
$callbacks = array_column($bot->lastButtons(), 'callback_data');
$check(in_array('/turn', $callbacks, true) && in_array('/call', $callbacks, true) && in_array('/protocolModules turn', $callbacks, true), 'enabled TURN and call have a settings button');
$modules->toggle('call');
$bot->protocolModulesMenu();
$check(!in_array('/call', array_column($bot->lastButtons(), 'callback_data'), true), 'disabled call has no settings button');
$check(ProtocolModules::DEFAULTS['turn'] === false && ProtocolModules::DEFAULTS['call'] === false, 'TURN and call are off by default');

// ── Резервная копия ───────────────────────────────────────────────────────
$bot->protocolRoot = "$root/config/protocols";
$modules->setMany(['turn' => false, 'call' => false]);
$exported = $bot->exportManagedProtocols()['modules'];
$check(!array_key_exists('turn', $exported) && !array_key_exists('call', $exported) && array_key_exists('masque', $exported),
    'disabled TURN and call stay out of the module copy (versions before them accept it)');
$modules->setMany(['turn' => true]);
$exported = $bot->exportManagedProtocols()['modules'];
$check(($exported['turn'] ?? null) === true && !array_key_exists('call', $exported), 'an enabled TURN is saved');
$modules->setMany(['turn' => true, 'call' => true]);
$bot->importManagedProtocols(['modules' => array_diff_key(ProtocolModules::DEFAULTS, ['turn' => 1, 'call' => 1]), 'protocols' => []], false);
$check($modules->read()['turn'] === false && $modules->read()['call'] === false, 'a copy without TURN and call turns them off on restore');
$bot->importManagedProtocols(['modules' => ['turn' => true] + ProtocolModules::DEFAULTS, 'protocols' => []], false);
$check($modules->read()['turn'] === true && $modules->read()['call'] === false, 'a copy with TURN restores it');
$modules->setMany(['turn' => false, 'call' => false]);
$paths = $bot->backupExtraPaths(false);
$check(($paths['turn/target'] ?? '') === "$root/config/turn/target" && ($paths['call/call.json'] ?? '') === "$root/config/call/call.json", 'backup carries the TURN destination and call devices');
$check(!array_filter(array_keys($paths), static fn($n) => str_contains($n, 'cookies')), 'cookies are not part of the backup');
file_put_contents("$root/compose", "services:\n  wg:\n    ports:\n    - 51999:51820/udp\n");
$check(!array_key_exists('turn', $bot->backupPorts()['services']), 'unset TURN port stays out of the copy (older versions accept it)');
file_put_contents("$root/compose", "services:\n  turn:\n    ports:\n    - 57000:56000/udp\n");
$ports = $bot->backupPorts();
$check($ports['services']['turn'] === ['57000:56000/udp'], 'custom TURN port is in the copy');
try { $bot->call('validateBackupPorts', $ports); $ok = true; } catch (Throwable $e) { $ok = false; }
$check($ok, 'a copy with the TURN port validates');

exec('rm -rf ' . escapeshellarg($root));
echo "turn_call_test: " . ($count - $failed) . "/$count passed\n";
exit($failed ? 1 : 0);
