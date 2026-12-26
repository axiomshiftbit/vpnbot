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
    public function pacConfUpdate(callable $fn) { $fn($this->pacConf); return true; }
    public array $uploads = [];
    public array $qrs = [];
    public function upload($name, $code, $chat = false, $caption = false) { $this->uploads[] = [$name, $code]; return ['ok' => true]; }
    public function sendQr($name, $code, $title = false) { $this->qrs[] = [$name, $code, $title]; }
    public array $wgClients = [[], []];
    public function readClients(): array { return $this->wgClients[$this->getInstanceWG(1) ? 1 : 0]; }
    public function createConfig($data) { return "[Interface]\nPrivateKey = KEY\nAddress = 10.0.0.2/32\nDNS = 10.10.0.5\nMTU = 1350\n\n[Peer]\nPublicKey = PUB\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example:51820"; }
    public function protocolModulesMenu(): void { $this->updates[] = ['MODULES', []]; }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/turn-call-' . bin2hex(random_bytes(4));
mkdir("$root/config", 0700, true);
$bot = new TurnCallBot($root);
$mode = static fn(string $path) => fileperms($path) & 0777;
// Обработчики TURN и call работают только у включённого модуля.
(new ProtocolModules($bot->protocolModulesFile))->setMany(['turn' => true, 'call' => true]);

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
$check(in_array('/turnPort', $callbacks, true) && in_array('/turnTarget wg1', $callbacks, true) && in_array('/menu', $callbacks, true), 'TURN menu: port, destination, back to the main menu');
foreach (['/turnLink', '/turnClients 0', '/turnHelp 0', '/turnHelp 2', '/turn'] as $want) $check(in_array($want, $callbacks, true), "TURN menu offers $want");
$check(str_contains($bot->lastText(), '203.0.113.7:57000'), 'TURN menu shows the address for the client');
$bot->language = 'en'; $bot->turnMenu(); $bot->language = 'ru';
$check(str_contains($bot->lastText(), 'Client command') && !preg_match('~[А-Яа-я]~u', $bot->lastText()), 'TURN menu in English has no Russian text');

// ── TURN: порт из меню TURN ───────────────────────────────────────────────
$bot->turnPortPrompt();
$check(($bot->stashed['callback'] ?? '') === 'turnPortSave', 'TURN port prompt waits for the answer');
$bot->updates = [];
$bot->turnPortSave('57001');
$check(yaml_parse_file("$root/compose")['services']['turn']['ports'] === ['57001:56000/udp'], 'TURN port changed from the TURN menu');
$check(str_contains($bot->lastText(), 'TURN · VK') && !str_contains(implode("\n", array_column($bot->updates, 0)), 'Settings -> Ports') && !$bot->portsReturnTurn, 'after the change the TURN menu is shown, not the port list');
$bot->turnPortSave('57000');
$check((string) $bot->getPorts()['turn']['port'] === '57000', 'TURN port restored');

// ── TURN: ссылка на звонок, профили клиентов ─────────────────────────────
$check(TurnCallBot::turnVkLinkValid('https://vk.com/call/join/AbC_d-123456') && !TurnCallBot::turnVkLinkValid('https://evil.example/call/join/AbCdefgh1')
    && !TurnCallBot::turnVkLinkValid('https://vk.com/call/join/abc<b>defgh') && !TurnCallBot::turnVkLinkValid("https://vk.com/call/join/abcdefgh\n"), 'only VK call links are accepted');
$bot->turnLinkSave('https://vk.ru/call/join/AbC_d-123456');
$check($bot->turnVkLink() === 'https://vk.com/call/join/AbC_d-123456' && str_contains($bot->turnCommand(), '-vk-link https://vk.com/call/join/AbC_d-123456'), 'call link saved and put into the client command');
$check(str_contains($bot->turnCommand(), '-peer 203.0.113.7:57000') && str_contains($bot->turnCommand(), '-listen 127.0.0.1:9000'), 'client command uses the server IP, the TURN port and the local listener');
$bot->turnLinkSave('javascript:alert(1)');
$check($bot->turnVkLink() === 'https://vk.com/call/join/AbC_d-123456' && str_contains(end($bot->sent), 'не сохранена'), 'a bad link is refused and the old one stays');
$bot->turnLinkDelete();
$check($bot->turnVkLink() === '' && str_contains($bot->turnCommand(), 'ССЫЛКА_НА_ЗВОНОК'), 'call link deleted, the command shows a placeholder');
$bot->wgClients = [[['interface' => ['## name' => 'Phone']], ['interface' => ['## name' => 'Off'], '# off' => true]], [['interface' => ['## name' => 'Second']]]];
$profile = $bot->turnProfile(0, 0);
$check($profile['name'] === 'Phone' && str_contains($profile['conf'], "Endpoint = 127.0.0.1:9000") && str_contains($profile['conf'], 'MTU = 1280')
    && !str_contains($profile['conf'], '51820') && str_contains($profile['conf'], 'AllowedIPs = 0.0.0.0/0, ::/0') && str_contains($profile['conf'], 'PrivateKey = KEY'), 'TURN profile: local endpoint, MTU 1280, the same key and routes');
$novk = $bot->turnProfile(0, 0, true)['conf'];
preg_match('~AllowedIPs = (.*)~', $novk, $m);
$nets = array_map('trim', explode(',', $m[1]));
$check(in_array('::/0', $nets, true) && !in_array('0.0.0.0/0', $nets, true) && count($nets) === 21, 'profile without VK keeps IPv6 and splits IPv4 around the VK range');
$inside = static function (string $ip, array $nets): bool {
    foreach ($nets as $n) {
        if (!str_contains($n, '.')) continue;
        [$a, $p] = explode('/', $n); $mask = $p ? (0xFFFFFFFF << (32 - $p)) & 0xFFFFFFFF : 0;
        if ((ip2long($ip) & $mask) === (ip2long($a) & $mask)) return true;
    }
    return false;
};
// Границы диапазона VK вычисляются из константы: литералы публичных адресов
// в репозитории запрещает ci_scan_layers_test (кроме известных).
$vkBase = ip2long(explode('/', TurnCallBot::TURN_VK_RANGE)[0]);
$vkLast = $vkBase + 4095;
$ok = true;
foreach ([$vkBase, $vkLast, $vkBase + 2058] as $n) $ok = $ok && !$inside(long2ip($n), $nets);
foreach ([long2ip($vkBase - 1), long2ip($vkLast + 1), '1.1.1.1', '8.8.8.8', '255.255.255.255', '0.0.0.0', '10.10.0.5'] as $ip) $ok = $ok && $inside($ip, $nets);
for ($i = 0; $i < 2000; $i++) { $ip = long2ip(random_int(0, 0xFFFFFFFF)); $vk = (ip2long($ip) & 0xFFFFF000) === $vkBase; $ok = $ok && ($inside($ip, $nets) !== $vk); }
$check($ok, 'the split covers every IPv4 address except the VK range');
// Ожидаемое разбиение — из ipaddress.address_exclude Python, на частных сетях.
$check(TurnCallBot::cidrExclude(['192.168.0.0/16', '10.20.40.0/24', '10.0.0.0/8'], '10.20.32.0/20') === ['192.168.0.0/16', '10.0.0.0/12', '10.16.0.0/14', '10.20.0.0/19', '10.20.48.0/20', '10.20.64.0/18', '10.20.128.0/17', '10.21.0.0/16', '10.22.0.0/15', '10.24.0.0/13', '10.32.0.0/11', '10.64.0.0/10', '10.128.0.0/9'],
    'exclusion keeps disjoint nets, drops nets inside the range and splits the containing one');
$check($bot->turnProfile(0, 9) === null && $bot->turnProfile(1, 0)['name'] === 'Second', 'profiles come from the chosen WireGuard, a missing index gives nothing');
$tagOf = static fn(int $wg, int $i) => TurnCallBot::turnClientTag($bot->wgClients[$wg][$i]);
$bot->turnClient(0, 1, $tagOf(0, 1));
$check(str_contains($bot->lastText(), 'выключен'), 'a disabled client is marked');
$bot->turnSendProfile(0, 0, true, false, $tagOf(0, 0));
$check(end($bot->uploads)[0] === 'tn-Phone.conf' && str_contains(end($bot->uploads)[1], long2ip($vkLast + 1) . '/20'), 'profile file without VK is sent');
$bot->turnSendProfile(0, 0, false, true, $tagOf(0, 0));
$check(str_contains(end($bot->qrs)[1], 'Endpoint = 127.0.0.1:9000'), 'profile QR is sent');
$bot->turnTarget() === 'wg' || $bot->turnSetTarget('wg');
$bot->turnClients(0);
$cb = array_column($bot->lastButtons(), 'callback_data');
$check(in_array('/turnClient 0 0 ' . $tagOf(0, 0), $cb, true) && in_array('/turnClient 0 1 ' . $tagOf(0, 1), $cb, true) && in_array('/turn', $cb, true), 'client list opens profiles of the destination and returns to TURN');
$bot->wgClients[0] = array_fill(0, 25, ['interface' => ['## name' => 'C']]);
$bot->turnClients(2);
$cb = array_column($bot->lastButtons(), 'callback_data');
$check(in_array('/turnClient 0 24 ' . $tagOf(0, 24), $cb, true) && in_array('/turnClients 1', $cb, true) && !in_array('/turnClient 0 9 ' . $tagOf(0, 9), $cb, true), 'client list is paged');
$bot->turnClient(0, 24, $tagOf(0, 24));
$check(in_array('/turnClients 2', array_column($bot->lastButtons(), 'callback_data'), true), 'a profile returns to its page');
$dockerfile = static fn(string $f, string $arg) => preg_match("~ARG $arg=(\\S+)~", file_get_contents(__DIR__ . "/../dockerfile/$f"), $m) ? $m[1] : '';
$check($dockerfile('turn.dockerfile', 'TURN_VERSION') === TurnCallBot::TURN_VERSION && $dockerfile('call.dockerfile', 'CALL_VERSION') === TurnCallBot::CALL_VERSION, 'versions in the menus match the images');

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

// ── Call: состояние устройства, новая ссылка, ресурсы ────────────────────
file_put_contents("$root/config/call/state/abcdef01.link", "https://vk.com/call/join/abc_DEF-123\n");
$check($bot->callDeviceState('abcdef01') === 'ready', 'a device with a link is ready');
file_put_contents("$root/config/call/state/abcdef01.out", "\n  CALL CREATED\n  join_link: x\nSTATUS:AUTH_ERROR:SESSION_EXPIRED\n");
$check($bot->callDeviceState('abcdef01') === 'auth_expired', 'expired cookies are reported');
file_put_contents("$root/config/call/state/abcdef01.out", "STATUS:AUTH_ERROR:INVALID_CREDENTIALS\n", FILE_APPEND);
$check($bot->callDeviceState('abcdef01') === 'auth_invalid', 'a rejected login is reported');
file_put_contents("$root/config/call/state/abcdef01.out", "\n  CALL CREATED\n", FILE_APPEND);
$check($bot->callDeviceState('abcdef01') === 'ready', 'a later successful start clears the error');
file_put_contents("$root/config/call/state/abcdef01.out", str_repeat('x', 200000) . "STATUS:AUTH_ERROR:SESSION_EXPIRED\n");
$check($bot->callDeviceState('abcdef01') === 'auth_expired', 'a large output is read from its tail');
file_put_contents("$root/config/call/state/abcdef01.out", "== start\n  CALL CREATED\n" . str_repeat('x', 140000) . "\n== exit 0\n");
$check($bot->callDeviceState('abcdef01') === 'creating', 'a truncated run does not fall back to a saved link');
file_put_contents("$root/config/call/state/abcdef01.out", "== start\n== supervised\nCALL CREATED\n");
touch("$root/config/call/state/abcdef01.out", time() - 90);
clearstatcache();
$check($bot->callDeviceState('abcdef01') === 'creating', 'a stale supervisor heartbeat cannot confirm a live call');
touch("$root/config/call/state/abcdef01.out");
clearstatcache();
$check($bot->callDeviceState('abcdef01') === 'ready', 'an active but silent creator stays ready');
$check($bot->callDeviceState('../../x') === 'creating', 'device id is validated');
$bot->callSetResources('unlimited');
$check($bot->callConfig()['resources'] === 'unlimited', 'resources mode is saved');
$bot->callSetResources('custom');
$check($bot->callConfig()['resources'] === 'unlimited', 'unknown resources mode is ignored');
$bot->callDeviceMenu('abcdef01');
$cb = array_column($bot->lastButtons(), 'callback_data');
$check(in_array('/callRenew abcdef01', $cb, true) && in_array('/callDeviceDelete abcdef01', $cb, true) && in_array('/call', $cb, true), 'device menu: new link, delete, back to Call');
$check(!in_array('/callQr abcdef01', $cb, true) && str_contains($bot->lastText(), 'cookies'), 'without cookies the device shows no link and no QR');
$bot->callDeviceRenew('abcdef01');
$devices = $bot->callConfig()['devices'];
$check(count($devices) === 1 && $devices[0]['name'] === 'ok' && $devices[0]['id'] !== 'abcdef01', 'new link: same device, new call id');
$renewed = $devices[0]['id'];
$bot->callDeviceRenew('ffffffff');
$check($bot->callConfig()['devices'][0]['id'] === $renewed, 'renewing an unknown device changes nothing');
$bot->callDeviceMenu('ffffffff');
$check(str_contains($bot->lastText(), 'Call · whitelist-bypass'), 'an unknown device opens the Call menu');
$check(str_contains(file_get_contents(__DIR__ . '/../scripts/start_call.sh'), '"$bin" "$@" > "$pipe" 2>&1 &'), 'the container passes both creator streams through the filter');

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
$bot->callCookiesDelete('vk');
$check(!glob("$root/config/call/cookies-*.json"), 'cookies deleted');

// ── Call: меню ────────────────────────────────────────────────────────────
$bot->callMenu();
$callbacks = array_column($bot->lastButtons(), 'callback_data');
foreach (['/callPlatform vk', '/callPlatform telemost', '/callPlatform wbstream', '/callCookies', '/callCookiesDelete vk', '/callDevice', "/callDev $renewed", '/callResources moderate', '/callHelp 0', '/callHelp 3', '/call', '/menu'] as $want) {
    $check(in_array($want, $callbacks, true), "call menu offers $want");
}
$bot->language = 'en'; $bot->callMenu(); $bot->language = 'ru';
$check(!preg_match('~[А-Яа-я]~u', $bot->lastText()), 'call menu in English has no Russian text');

// ── Маршруты: каждая кнопка меню TURN и call доходит до обработчика ───────
$source = file_get_contents(__DIR__ . '/../app/bot.php');
preg_match_all("#case (?:preg_match\\('(~\\^/(?:turn|call)[^']*)'|\\\$this->input\\['callback'\\] === '(/(?:turn|call)[A-Za-z]*)')#", $source, $routes, PREG_SET_ORDER);
$patterns = array_filter(array_column($routes, 1));
$exact = array_filter(array_column($routes, 2));
$bot->wgClients[0] = [['interface' => ['## name' => 'Phone']]];
$all = [];
foreach ([fn() => $bot->turnMenu(), fn() => $bot->turnClients(0), fn() => $bot->turnClient(0, 0, TurnCallBot::turnClientTag($bot->wgClients[0][0])), fn() => $bot->turnHelp(0),
          fn() => $bot->callMenu(), fn() => $bot->callDeviceMenu($renewed), fn() => $bot->callHelp(0)] as $open) {
    $open(); $all = array_merge($all, array_column($bot->lastButtons(), 'callback_data'));
}
foreach (array_unique($all) as $callback) {
    if (!preg_match('~^/(turn|call)~', $callback)) continue;
    $routed = in_array($callback, $exact, true) || array_filter($patterns, static fn($p) => preg_match($p, $callback));
    $check((bool) $routed, "button $callback has a route");
}

// ── Строки главного меню ──────────────────────────────────────────────────
file_put_contents("$root/config/protocol-services.status.json", json_encode(['settings' => ['turn' => true, 'call' => true], 'ok' => true, 'errors' => []]));
$cols = $bot->turnCallMenuColumns();
$check(count($cols[0]) === 2 && count($cols[1]) === 2 && str_contains($cols[0][0], 'TURN') && str_contains($cols[1][0], '57000') && str_contains($cols[0][1], 'Call'), 'main menu shows TURN with its port and Call');
$check($bot->turnCallState('turn') === 'ok', 'the module state comes from the management service report');
file_put_contents("$root/config/protocol-services.status.json", json_encode(['settings' => ['turn' => true, 'call' => false], 'ok' => false, 'errors' => ['call' => 'port_unavailable']]));
$check($bot->turnCallState('call') === 'port_unavailable' && $bot->turnCallState('turn') === 'ok', 'an error of one module does not mark the other');
$bot->callMenu();
$check(str_contains($bot->lastText(), 'порт занят'), 'the Call menu shows the reason the container did not start');
file_put_contents("$root/config/protocol-services.status.json", json_encode(['settings' => ['turn' => false], 'ok' => true, 'errors' => ['turn' => 'operation_pending']]));
$check($bot->turnCallState('turn') === 'pending', 'a module not applied yet is pending');
unlink("$root/config/protocol-services.status.json");
$modules = new ProtocolModules($bot->protocolModulesFile);
$modules->setMany(['turn' => false]);
$check(count($bot->turnCallMenuColumns()[0]) === 1, 'a disabled module has no main menu line');
$modules->setMany(['turn' => true]);

// ── Справка: разделы, длина, язык, возврат ───────────────────────────────
foreach (['turn' => count(TurnCallHelp::turn(fn($r, $e) => $r, TurnCallBot::TURN_VERSION, TurnCallBot::TURN_VK_RANGE)), 'call' => count(TurnCallHelp::call(fn($r, $e) => $r, TurnCallBot::CALL_VERSION))] as $module => $pages) {
    $check($pages >= 6, "$module help has at least six sections");
    foreach (['ru', 'en'] as $lang) {
        $bot->language = $lang;
        for ($i = 0; $i < $pages; $i++) {
            $module === 'turn' ? $bot->turnHelp($i) : $bot->callHelp($i);
            $text = $bot->lastText(); $cb = array_column($bot->lastButtons(), 'callback_data');
            $check(mb_strlen(strip_tags($text)) < 4000 && strlen($text) < 4096 * 2, "$module help $i ($lang) fits one message");
            $check($lang === 'ru' || !preg_match('~[А-Яа-я]~u', $text), "$module help $i in English has no Russian text");
            $check(in_array("/$module", $cb, true) && count(array_filter($cb, static fn($c) => str_starts_with($c, "/{$module}Help "))) === $pages, "$module help $i: table of contents and back to the module menu");
            preg_match_all('~</?([a-z]+)[^>]*>~', $text, $tags);
            $balanced = true; foreach (['b', 'code', 'i'] as $t) $balanced = $balanced && substr_count($text, "<$t>") === substr_count($text, "</$t>");
            $check(!array_diff($tags[1], ['b', 'code', 'i']) && $balanced && !preg_match('~<(?![/a-z])~', $text), "$module help $i uses only balanced Telegram tags");
        }
    }
    $bot->language = 'ru';
}
$bot->turnHelp(99);
$check(str_contains($bot->lastText(), '(6/6)'), 'a page beyond the end shows the last section');

// ── Главное меню: кнопки только у включённых модулей ─────────────────────
$modules = new ProtocolModules($bot->protocolModulesFile);
$rows = [[['text' => 'T', 'callback_data' => '/turn'], ['text' => 'C', 'callback_data' => '/call']]];
$check(array_column($bot->filterProtocolButtons($rows)[0] ?? [], 'callback_data') === ['/turn', '/call'], 'main menu shows TURN and Call buttons when enabled');
$modules->setMany(['call' => false]);
$check(array_column($bot->filterProtocolButtons($rows)[0] ?? [], 'callback_data') === ['/turn'], 'disabled Call has no main menu button');
$bot->updates = []; $bot->callMenu(); $bot->callDeviceAdd('Late');
$check(array_column($bot->updates, 0) === ['MODULES', 'MODULES'] && !in_array('Late', array_column($bot->callConfig()['devices'], 'name'), true), 'a disabled module opens the switches and changes nothing');
$modules->setMany(['call' => true]);
$source = file_get_contents(__DIR__ . '/../app/bot.php');
$check(str_contains($source, "['text' => '🛰 TURN · VK', 'callback_data' => '/turn']") && str_contains($source, "['text' => '📞 Call', 'callback_data' => '/call']"), 'main menu has the TURN and Call buttons');
$check(!str_contains(file_get_contents(__DIR__ . '/../app/BotProtocols.php'), '"/$key"]'), 'the switch list no longer duplicates the settings');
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

// ── Аудит 09.12 ───────────────────────────────────────────────────────────
(new ProtocolModules($bot->protocolModulesFile))->setMany(['turn' => true, 'call' => true]);
// № 06: кнопка профиля привязана к клиенту, а не к индексу; чужое назначение отвергается.
$bot->turnTarget() === 'wg' || $bot->turnSetTarget('wg');
$bot->wgClients[0] = [['interface' => ['## name' => 'Anna', 'Address' => '10.0.0.2/32']], ['interface' => ['## name' => 'Boris', 'Address' => '10.0.0.3/32']], ['interface' => ['## name' => 'Clara', 'Address' => '10.0.0.4/32']]];
$bot->turnClients(0);
$boris = current(array_filter(array_column($bot->lastButtons(), 'callback_data'), static fn($c) => str_starts_with($c, '/turnClient 0 1')));
$check((bool) preg_match('~\A/turnClient 0 1 [0-9a-f]{8}\z~', (string) $boris), 'audit 06: a profile button carries a client fingerprint');
$tag = substr((string) $boris, -8);
array_shift($bot->wgClients[0]);
$bot->uploads = [];
try { $bot->turnSendProfile(0, 1, false, false, $tag); } catch (Throwable) {}
$check(!$bot->uploads || !str_contains(end($bot->uploads)[0], 'Clara'), 'audit 06: a stale button does not send the next client');
try { $bot->turnClient(0, 1, $tag); } catch (Throwable) {}
$check(!str_contains($bot->lastText(), 'Clara'), 'audit 06: a stale button does not open the next client');
$bot->turnSetTarget('wg1');
$bot->uploads = [];
$bot->wgClients[1] = [['interface' => ['## name' => 'Wg1only', 'Address' => '10.1.0.2/32']]];
try { $bot->turnSendProfile(0, 0, false, false, $tag); } catch (Throwable) {}
$check(!$bot->uploads, 'audit 06: a button of the previous TURN destination sends nothing');
$bot->turnSetTarget('wg');

// № 05: файл ссылки с несколькими строками (creator дописывает при каждом запуске).
file_put_contents("$root/config/call/state/abcdef01.link", "https://vk.com/call/join/abc_DEF-123\nhttps://vk.com/call/join/abc_DEF-123\n");
$check($bot->callLink('abcdef01') === 'https://vk.com/call/join/abc_DEF-123', 'audit 05: the link survives a restart that appended it again');
file_put_contents("$root/config/call/state/abcdef01.link", "https://vk.com/call/join/old_one-1\nhttps://vk.com/call/join/new_one-2\n");
$check($bot->callLink('abcdef01') === 'https://vk.com/call/join/new_one-2', 'audit 05: the latest valid line is the link, as in the supervisor');

// № 25: состояние — по текущему запуску creator, а не по наличию ссылки.
file_put_contents("$root/config/call/state/abcdef01.out", "== start\n  CALL CREATED\n  join_link: <link>\n== exit 1\n");
$check($bot->callDeviceState('abcdef01') !== 'ready', 'audit 25: a stopped creator is not ready even with a saved link');
file_put_contents("$root/config/call/state/abcdef01.out", "== start\n  CALL CREATED\n== exit 1\n== start\n");
$check($bot->callDeviceState('abcdef01') === 'creating', 'audit 25: a new run without CALL CREATED is still being created');
file_put_contents("$root/config/call/state/abcdef01.out", "== start\nSTATUS:AUTH_ERROR:SESSION_EXPIRED\n== exit 1\n== start\n  CALL CREATED\n");
$check($bot->callDeviceState('abcdef01') === 'ready', 'audit 25: the current run decides, an old error is history');

// Длинные ссылки остаются доступны в карточках, список помещается в одно сообщение.
$many = [];
$longLink = 'https://example.test/' . str_repeat('a', 230);
for ($i = 1; $i <= TurnCallBot::CALL_DEVICES_MAX; $i++) {
    $id = sprintf('%08x', $i);
    $many[] = ['id' => $id, 'name' => str_repeat('Я', 32)];
    file_put_contents("$root/config/call/state/$id.link", $longLink);
}
file_put_contents("$root/config/call/call.json", json_encode(['platform'=>'vk', 'devices'=>$many]));
file_put_contents("$root/config/call/cookies-vk.json", "[]\n");
$bot->callMenu();
$check(mb_strlen(strip_tags($bot->lastText())) <= 4096 && substr_count($bot->lastText(), '✅') >= 16, 'long call list fits Telegram and shows device status');
$bot->callDeviceMenu($id);
$check(str_contains($bot->lastText(), $longLink), 'device card keeps the complete link');
file_put_contents("$root/config/call/call.json", json_encode(['platform'=>[], 'devices'=>[]]));
try { $fallback = $bot->callConfig()['platform']; } catch (TypeError) { $fallback = null; }
$check($fallback === 'vk', 'invalid platform shape does not break the Call menu');

// № 24: удаление cookies затрагивает только выбранную платформу.
foreach (['vk', 'telemost'] as $pl) file_put_contents("$root/config/call/cookies-$pl.json", "[]\n");
file_put_contents("$root/config/call/call.json", json_encode(['platform' => 'vk', 'devices' => []]));
foreach (['telemost', ''] as $stale) {
    $bot->callCookiesDelete($stale);
    $check($bot->callCookiesPresent('vk') && $bot->callCookiesPresent('telemost'), 'stale or legacy delete only refreshes the Call menu');
}
$bot->callCookiesDelete('vk');
$check(!is_file("$root/config/call/cookies-vk.json") && is_file("$root/config/call/cookies-telemost.json"), 'audit 24: only the cookies of the chosen platform are deleted');
@unlink("$root/config/call/cookies-telemost.json");

// № 04: бот не утверждает, что удалил сообщение с файлом, если Telegram отказал.
$bot->files['f3'] = $valid; $bot->input['file_id'] = 'f3';
$bot->replyMessageDeleted = false;
$bot->callCookiesUpload('', 'vk');
$check(!str_contains(end($bot->sent), 'удалено из чата') && str_contains(end($bot->sent), 'не удалось удалить'), 'audit 04: a failed delete is reported, not claimed as done');
$bot->replyMessageDeleted = true;
$bot->callCookiesUpload('', 'vk');
$check(str_contains(end($bot->sent), 'удалено из чата'), 'audit 04: a confirmed delete is reported');
unset($bot->input['file_id']);

// № 19: изменения call.json идут под одним замком: параллельный писатель ждёт.
$lock = "$root/config/call/.call.lock";
$ready = "$root/locked";
$holder = proc_open([PHP_BINARY, '-r', '$h = fopen($argv[1], "c"); flock($h, LOCK_EX); touch($argv[2]); usleep(800000);', $lock, $ready], [], $pipes);
for ($i = 0; $i < 100 && !is_file($ready); $i++) usleep(20000);
$t = microtime(true);
$bot->callDeviceAdd('Racer');
$waited = microtime(true) - $t;
proc_close($holder);
$check($waited > 0.5, 'audit 19: a call settings change waits for the lock of another writer');

exec('rm -rf ' . escapeshellarg($root));
echo "turn_call_test: " . ($count - $failed) . "/$count passed\n";
exit($failed ? 1 : 0);
