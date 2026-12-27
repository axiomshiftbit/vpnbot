<?php
// Аудит WireGuard/AmneziaWG 26.12.2026: каждая проверка падает на коде до исправлений.
require_once __DIR__ . '/../app/bot.php';

final class WgAuditBot extends Bot
{
    public array $commands = []; public array $screens = []; public array $answers = []; public array $files = []; public array $notes = [];
    public array $buttons = []; public int $applied = 0; public string $breakOn = ''; public bool $link = true;
    public function __construct(public string $root)
    {
        [$this->pac, $this->clients, $this->clients1] = ["$root/pac.json", "$root/clients.json", "$root/clients1.json"];
        $this->xrayConf = "$root/xray.json"; $this->protocolModulesFile = "$root/protocol-services.json"; $this->backupEnvFile = "$root/.env"; file_put_contents("$root/.env", "TTPORT=2443\n");
        $this->language = 'ru'; $this->ip = '192.0.2.1'; $this->wg = 0; $this->mtu = 1350; $this->dns = '1.1.1.1';
        $this->ports = ['wg' => '51820/udp', 'wg1' => '51820/udp', 'hy' => '443/udp'];
        $this->input = ['chat' => 1, 'message_id' => 1, 'callback_id' => 'synthetic', 'from' => 1];
    }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
    protected function composeOverridePath(): string { return "$this->root/compose.yml"; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function awgSupports3(): ?bool { return true; }
    public function awgSupports31(): ?bool { return true; }
    public array $menus = [];
    public function menu($type = false, $arg = false, $return = false) { $this->menus[] = "$type $arg"; }
    protected function administrativeConfig(): array { return ['admin' => [1]]; }
    public function press(string $callback): void { $this->input['callback'] = $callback; $this->input['message'] = ''; $this->action(); }
    public function subnet($wgpage = 0, $page = 0, $openconnect = 0) {}
    public function notifyAdmins(string $text): void { $this->notes[] = $text; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->screens[] = $text; $this->buttons = $button ?: []; return ['ok' => true]; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->screens[] = $text; return ['result' => ['message_id' => 2]]; }
    public function ports(string $notice = '') { $this->screens[] = $notice; }
    public function applyPortsNow(array $services): void { $this->applied++; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = false; $this->commands[] = $cmd;
        if ($this->breakOn !== '' && str_contains($cmd, $this->breakOn)) throw new RuntimeException('synthetic break');
        $conf = "$this->root/" . ($service === 'wg1' ? 'wg1' : 'wg0') . '.conf';
        if ($cmd === 'cat /etc/wireguard/wg0.conf') return (string) file_get_contents($conf);
        if (str_contains($cmd, 'VPNBOT_WG_SAVED')) { file_put_contents($conf, $this->sshInputData); return 'VPNBOT_WG_SAVED'; }
        if (str_contains($cmd, 'genpsk')) return base64_encode(random_bytes(32));
        if (str_contains($cmd, ' show wg0 peers')) {
            preg_match_all('~^PublicKey\s*=\s*(.+)$~m', (string) file_get_contents($conf), $m);
            return implode("\n", $m[1]) . "\nVPNBOT_WG_PEERS_READY\n";
        }
        if (str_ends_with($cmd, ' show wg0 2>/dev/null; true')) return $this->link ? 'interface: wg0' : '';
        return str_contains($cmd, 'VPNBOT_WG_READY') ? 'VPNBOT_WG_READY' : 'up';
    }
    public function seed(int $count, array $pac = []): void
    {
        $clients = $peers = [];
        for ($i = 0; $i < $count; $i++) {
            $address = '10.0.' . (1 + intdiv($i, 250)) . '.' . ($i % 250 + 2) . '/32';
            $clients[] = ['interface' => ['PrivateKey' => base64_encode(hash('sha256', "p$i", true)), 'Address' => $address, '## name' => "client $i"],
                'peers' => [['PublicKey' => base64_encode(str_repeat('s', 32)), 'AllowedIPs' => '0.0.0.0/0', 'PersistentKeepalive' => 20]]];
            $peers[] = ['PublicKey' => base64_encode(hash('sha256', "u$i", true)), 'AllowedIPs' => $address, '## name' => "client $i"];
        }
        $this->setPacConf(['domain' => ''] + $pac);
        file_put_contents($this->clients, json_encode($clients)); file_put_contents($this->clients1, '[]');
        file_put_contents("$this->root/compose.yml", yaml_emit(['services' => ['wg' => ['ports' => ['51820:51820/udp']], 'wg1' => ['ports' => ['51821:51820/udp']]]]));
        file_put_contents("$this->root/wg0.conf", $this->createConfig(['interface' => ['PrivateKey' => base64_encode(str_repeat('k', 32)), 'Address' => '10.0.0.1/16', 'ListenPort' => 51820], 'peers' => $peers]));
    }
    /** Пользователи VLESS: [email, номер привязанного клиента WireGuard или null, выключен]. */
    public function vless(array $users): void
    {
        $clients = $this->readClients();
        file_put_contents($this->xrayConf, json_encode(['inbounds' => [['protocol' => 'vless', 'settings' => ['clients' => array_map(fn($u) => ['id' => $u[0], 'email' => $u[0]]
            + ($u[1] === null ? [] : ['awg' => is_int($u[1]) ? $clients[$u[1]]['interface']['PrivateKey'] : $u[1]]) + ($u[2] ? ['off' => $u[0]] : []), $users)]]]]));
    }
    /** Состояние клиентов: 'on', 'off' или 'vless', и совпадает ли с ним сервер. */
    public function states(): string
    {
        $live = $this->readConfig()['peers']; $out = [];
        foreach ($this->readClients() as $n => $c) {
            $out[] = $state = empty($c['# off']) ? 'on' : ($c['# off'] === 'vless' ? 'vless' : 'off');
            if (isset($live[$n]['PublicKey']) !== ($state === 'on')) return "сервер расходится с клиентом $n";
        }
        return implode(' ', $out);
    }
    public function conf(): string { return (string) file_get_contents("$this->root/wg0.conf"); }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/wg-audit-' . bin2hex(random_bytes(6)); mkdir($root, 0700);
$b = new WgAuditBot($root);
// Поля, попавшие не в свою секцию: у выключенного пира закомментированы все строки, включая «# [Peer]».
$foreign = static function (string $conf): array {
    $section = ''; $bad = [];
    foreach (explode("\n", $conf) as $line) {
        if (preg_match('~^\[(\w+)\]~', $line, $m)) $section = $m[1];
        elseif (str_starts_with($line, '# [Peer]')) $section = 'off';
        elseif (preg_match('~^(PresharedKey|PublicKey|AllowedIPs)\s*=~', $line) && $section !== 'Peer') $bad[] = $line;
    }
    return $bad;
};
try {
    // Первый клиент на паузе и смена режима: PSK без «# » оказывался в [Interface], и awg отвергал весь файл.
    $b->seed(3); $b->switchClient(0); $b->switchAmnezia(silent: true);
    $check($foreign($b->conf()) === [] && substr_count($b->conf(), "\nPresharedKey") === 2 && str_contains($b->conf(), '# PresharedKey'), 'режим AWG при клиенте на паузе: лишних полей нет');
    $b->switchClient(0);
    $psk = $b->readClients()[0]['peers'][0]['PresharedKey'] ?? '';
    $check($psk !== '' && substr_count($b->conf(), "\nPresharedKey = $psk") === 3, 'после паузы у клиента действующий PSK');
    $b->switchClient(0); $b->switchAmnezia(silent: true); $b->switchClient(0);
    $check(!str_contains($b->conf(), 'PresharedKey'), 'возврат в WireGuard: включённый клиент без чужого PSK');
    $broken = $b->createConfig(['interface' => ['ListenPort' => 51820], 'peers' => [['# PublicKey' => 'x', '# AllowedIPs' => '10.0.1.2/32', 'PresharedKey' => 'y']]]);
    $check($foreign($broken) === [], 'конфиг, испорченный прежней версией, исправляется при записи');

    // Конфиг на 150 клиентов: команду длиннее ~34 КБ libssh2 не отправляет.
    $b->seed(150, ['amnezia' => 1]); $b->switchAmnezia(apply: true, silent: true); $b->commands = [];
    $b->switchClient(5);
    $check(strlen(base64_encode($b->conf())) > 34000 && max(array_map('strlen', $b->commands)) < 4000 && !empty($b->readClients()[5]['# off']), 'большой конфиг передаётся через stdin');

    // Кнопка паузы с состоянием: повторное нажатие не включает клиента обратно.
    $b->seed(2); $b->switchClient(0, 'off'); $b->switchClient(0, 'off');
    $check(!empty($b->readClients()[0]['# off']), 'двойное нажатие «выключить» оставляет клиента выключенным');

    $b->press($b->call('wgClientButton', $b->readClients()[1], '/switchClient 1_0_off'));
    $check(!empty($b->readClients()[1]['# off']) && $b->menus === ['client 1_0'], 'кнопка паузы выключает клиента и открывает его карточку');
    $b->press($b->call('wgClientButton', $b->readClients()[1], '/switchClient 1_0'));
    $check(!empty($b->readClients()[1]['# off']) && count($b->menus) === 2, 'кнопка из старой карточки ничего не меняет');
    unset($b->input['callback']);
    // Обработчики кнопок берут из разобранной команды только то, что в шаблоне есть.
    preg_match_all('#case preg_match\(\'~(.*?)~\w*\', [^\n]*\):\n(.*?)\n\s*break;#s', file_get_contents(__DIR__ . '/../app/bot.php'), $routes, PREG_SET_ORDER);
    $missing = [];
    foreach ($routes as [, $pattern, $body]) {
        preg_match_all('#\(\?P?<(\w+)>#', $pattern, $groups); preg_match_all("#\\\$m\['(\w+)'\](?! \?\?)#", $body, $used);
        foreach (array_diff($used[1], $groups[1]) as $name) $missing[] = "$pattern: $name";
    }
    $check(count($routes) > 500 && $missing === [], 'группы команд: ' . implode('; ', $missing));

    // Ротация 2.0 не трогает параметры, без которых клиенты теряют связь.
    $keys = $b->generateAmneziaKeys('standard_2');
    $new  = $b->call('amneziaKeysRotated', $keys, 'standard_2');
    $decoys = array_flip(['I1', 'I2', 'I3', 'I4', 'I5']);
    $check(array_diff_key($keys, $decoys) === array_diff_key($new, $decoys) && $new !== $keys, 'ротация 2.0: меняются только пакеты-приманки');
    $own = ['I1' => '<b 0xdeadbeef><r 40>'] + $keys;
    $check($b->call('amneziaKeysRotated', $own, 'standard_2')['I1'] === $own['I1'], 'ротация не заменяет I1, заданный вручную');
    $hpk = ['HeaderProtectionKey' => base64_encode(random_bytes(32)), 'S3' => 30, 'S4' => 20, 'H1' => 1, 'H2' => 2, 'H3' => 3, 'H4' => 4] + $b->generateAmneziaKeys('standard_3');
    $new = $b->call('amneziaKeysRotated', $hpk, 'standard_3');
    $check($new['HeaderProtectionKey'] !== $hpk['HeaderProtectionKey'] && [$new['S1'], $new['S2'], $new['Jc']] === [$hpk['S1'], $hpk['S2'], $hpk['Jc']]
        && [(string) $new['H1'], (string) $new['H4']] === ['1', '4'], 'ротация 3.0: новый HeaderProtectionKey, остальное прежнее');
    $b->seed(1, ['amnezia' => 1, 'amnezia_keys' => $hpk, 'amnezia_tpl' => 'standard_3', 'presharedkey' => base64_encode(str_repeat('p', 32))]);
    $b->screens = []; $b->rotateAmneziaJunk(false, 0);
    $check($b->getPacConf()['amnezia_keys']['HeaderProtectionKey'] === $hpk['HeaderProtectionKey'] && str_contains($b->screens[0] ?? '', 'отключатся'), 'ротация, отключающая клиентов, спрашивает подтверждение');

    // Кнопки Amnezia из старого меню на обычном WireGuard: режим не меняется, клиенты остаются на связи.
    $b->seed(1); $b->selectWG(0); [$conf, $pac] = [$b->conf(), $b->getPacConf()];
    foreach ([fn() => $b->applyAmneziaTemplate('standard_2', 0), fn() => $b->setAmneziaI1Value('<r 40>', 0, 0)] as $n => $act) {
        $b->screens = []; $act();
        $check($b->conf() === $conf && $b->getPacConf() === $pac && str_contains(implode($b->screens), 'Amnezia выключена'), "настройка Amnezia в режиме WireGuard не применяется ($n)");
    }

    // Генератор: у пакета данных не может быть размера пакета рукопожатия.
    $clash = 0;
    for ($i = 0; $i < 1500; $i++) {
        $k = $b->generateAmneziaKeys(['standard_2', 'aggressive_2', 'mobile_2', 'standard_3', 'aggressive_3', 'mobile_3'][$i % 6]);
        foreach (['S1' => 148, 'S2' => 92, 'S3' => 64] as $s => $size) {
            $left = (int) $k[$s] + $size - (int) $k['S4'] - 32;
            if ($left >= 0 && $left % 16 === 0) $clash++;
        }
        foreach (['H1', 'H2', 'H3', 'H4'] as $h) if (isset($k[$h])) foreach (explode('-', (string) $k[$h]) as $edge) if ($edge > 2147483647) $clash++;
    }
    $check($clash === 0, "генератор: совпадений размеров и заголовков вне int32 — $clash");

    // Снятие header protection: размеры снова должны различаться, какими бы ни были прежние S.
    $clash = 0;
    for ($i = 0; $i < 600; $i++) {
        $k = $b->call('amneziaKeysRotated', $b->generateAmneziaKeys('standard_3'), 'standard_3');
        if ($i % 2) $k = Bot::enforceHeaderProtection(['RandomTrailers' => 'on'] + $k);
        unset($k['RandomTrailers']);
        $k = $b->amneziaKeysForVersion($k, 2, 'standard_2');
        if ($k['S1'] === $k['S2'] || !$b->call('awgDataSizesOk', $k) || !Bot::awgPacketSizesOk($k)) $clash++;
    }
    $check($clash === 0, "3.0 → 2.0: совпадений размеров — $clash");

    // Смена версии набора, созданного прежним ботом с любыми S: клиентам всё равно нужны новые конфиги.
    $clash = 0;
    for ($i = 0; $i < 600; $i++) {
        $k = array_replace($b->generateAmneziaKeys('classic_1'), ['S1' => random_int(15, 64), 'S2' => random_int(15, 64)]);
        if ($k['S1'] === $k['S2']) continue;
        foreach ([$b->amneziaKeysForVersion($k, 2, 'standard_2'), $b->amneziaKeysForVersion(['S3' => random_int(0, 64), 'S4' => random_int(0, 32)] + $k, 1, 'classic_1')] as $new) {
            if ($new['S1'] === $new['S2'] || !$b->call('awgDataSizesOk', $new) || !Bot::awgPacketSizesOk($new)) $clash++;
        }
    }
    $check($clash === 0, "1.x ↔ 2.0: совпадений размеров — $clash");
    // Повторное нажатие действующей версии не меняет набор: иначе выданные конфиги
    // теряли связь (у набора 1.x с совпадением размеров подбирались новые S1/S2).
    $changed = 0;
    for ($n = 0; $n < 200; $n++) {
        foreach ([1 => 'classic_1', 2 => 'standard_2', 3 => 'standard_3'] as $ver => $tpl) {
            $k = $b->generateAmneziaKeys($tpl, fn() => 'fixture');
            if ($ver === 1) $k['S1'] = $k['S2'] === 28 ? 44 : 28;
            if ($ver === 2) $k = array_replace($k, ['S1' => 58, 'S2' => 38, 'S3' => 35, 'S4' => 18]);
            if ($b->amneziaKeysForVersion($k, $ver, $tpl, fn() => 'fixture') != $k) $changed++;
        }
    }
    $check($changed === 0, "повторный выбор той же версии изменил набор: $changed");
    // Стенд 26.12: с первым набором отдача через Mihomo висит, со вторым работает.
    $check($b->call('awgSizesCollide', ['S1' => 58, 'S2' => 38, 'S3' => 35, 'S4' => 18])
        && !$b->call('awgSizesCollide', ['S1' => 58, 'S2' => 39, 'S3' => 35, 'S4' => 18])
        && !$b->call('awgSizesCollide', ['S1' => 58, 'S2' => 38, 'S3' => 35, 'S4' => 18, 'HeaderProtectionKey' => 'x']), 'предупреждение о наборе, с которым Mihomo теряет пакеты');

    // Обрыв «reset obf-keys» до записи конфига: настройки остаются теми же, что на сервере.
    $b->seed(1); $b->selectWG(0); $b->switchAmnezia(silent: true); $before = $b->getPacConf()['amnezia_keys'];
    $b->breakOn = 'genpsk'; try { $b->resetAmnezia(0); } catch (Throwable $e) {} $b->breakOn = '';
    $check(($b->getPacConf()['amnezia_keys'] ?? null) === $before, 'обрыв сброса не оставляет настройки без набора');
    $b->link = false; $b->resetAmnezia(0); $b->link = true;
    $check($b->getPacConf()['amnezia_keys'] === $before && str_contains($b->conf(), "S1 = {$before['S1']}\n"), 'сервер отверг новый набор: возвращён прежний');
    $b->resetAmnezia(0); $after = $b->getPacConf()['amnezia_keys'];
    $check($after !== $before && str_contains($b->conf(), "S1 = {$after['S1']}\n") && $b->readClients()[0]['interface']['S1'] == $after['S1'], 'сброс: новый набор у сервера и клиентов');

    // RandomTrailers без полей 3.0: клиент Mihomo обязан получить version 3.
    $mihomo = Bot::amneziaKeysForMihomo(['S1' => 20, 'S2' => 20, 'S3' => 20, 'S4' => 20, 'RandomTrailers' => 'on'], true);
    $check(($mihomo['version'] ?? 0) === 3 && ($mihomo['random-trailers'] ?? false) === true, 'RandomTrailers в подписке Mihomo');

    // Имя файла — это имя интерфейса: до 15 знаков, у разных клиентов разное.
    $names = [];
    foreach (['iPhone of Alexandra', 'iPhone of Alexander', 'Телефон', 'Планшет', '<b>x', '', 'home'] as $i => $name) $names[] = Bot::tunnelFileName($name, '10.0.1.' . ($i + 2) . '/32');
    $check(count(array_unique($names)) === count($names) && !array_filter($names, fn($n) => !preg_match('~^[a-zA-Z0-9_=+.-]{1,15}$~D', $n)) && end($names) === 'home', 'имена файлов: ' . implode(' ', $names));
    $client = $b->createConfig(['interface' => ['PrivateKey' => 'x', 'Address' => '10.0.1.2/32', 'RandomTrailers' => 'off', 'DisableCookies' => 'on'], 'peers' => []]);
    $check(!str_contains($client, 'RandomTrailers') && str_contains($client, 'DisableCookies = on'), 'клиентский конфиг: значение по умолчанию не пишется');

    // AllowedIPs: слово вместо сети отвергалось ядром и запирало инстанс.
    $check($b->call('allowedIpsList', '0.0.0.0/0, home') === null && $b->call('allowedIpsList', "10.1.0.0/24\n10.2.0.0/24") === '10.1.0.0/24, 10.2.0.0/24', 'AllowedIPs проверяются до записи');

    // Подсеть: номер мог достаться другой сети.
    $b->pacConfUpdate(function (&$c) { $c['subnets'] = ['10.7.0.0/24', '10.8.0.0/24']; });
    $token = $b->call('subnetToken', '10.8.0.0/24'); $b->answers = [];
    $b->subnetDelete(0, 0, 0, 0, $token);
    $check(array_values($b->getPacConf()['subnets']) === ['10.7.0.0/24', '10.8.0.0/24'] && count($b->answers) === 1, 'старая кнопка не удаляет чужую подсеть');
    $b->subnetDelete(0, 1, 0, 0, $token);
    $check(array_values($b->getPacConf()['subnets']) === ['10.7.0.0/24'], 'подсеть удаляется своей кнопкой');

    // Порт: занятый другой службой не принимаем, отклонённый хостом возвращаем.
    $published = fn() => array_map(fn($p) => $p['port'], $b->getPorts());
    $b->seed(1); $b->screens = []; $b->setPort('51821', 'wg');
    $check($published()['wg'] === 51820 && $b->applied === 0 && str_contains($b->screens[0], 'wg1'), 'порт второго инстанса не принят');
    $b->setPort('40000', 'wg');
    file_put_contents("$root/port-apply.request.json", json_encode(['id' => 'a1', 'services' => ['wg'], 'at' => time()]));
    $result = fn(string $id, int $want) => file_put_contents("$root/port-apply.status.json", json_encode(['request' => $id, 'at' => time(),
        'results' => ['wg' => ['state' => 'port_unavailable', 'ports' => [['', 51820, 51820, 'udp']], 'want' => [['', $want, 51820, 'udp']]]]]));
    $result('a0', 40000); $b->restoreRejectedPorts(); $check($published()['wg'] === 40000, 'чужой итог порт не меняет');
    $result('a1', 41000); $b->restoreRejectedPorts(); $check($published()['wg'] === 40000, 'отказ прежнему порту не отменяет новый');
    $result('a1', 40000); $b->restoreRejectedPorts(); $check($published()['wg'] === 51820 && $published()['wg1'] === 51821, 'отклонённый порт возвращён в настройки');
    // Порт освободили и записали снова (повтор восстановления копии): прежний отказ его не отменяет.
    $b->setPort('40000', 'wg'); $result('a1', 40000);
    touch("$root/compose.yml", time() + 5); $b->restoreRejectedPorts(); $check($published()['wg'] === 40000, 'отказ, полученный до новой записи, не действует');
    touch("$root/compose.yml", time()); $b->restoreRejectedPorts();
    $b->setPort('9777', 'tt');
    file_put_contents("$root/port-apply.status.json", json_encode(['request' => 'a1', 'at' => time(), 'results' => ['tt' => ['state' => 'rolled_back',
        'ports' => [['', 2443, 8443, 'tcp'], ['', 2443, 8443, 'udp']], 'want' => [['', 9777, 8443, 'tcp'], ['', 9777, 8443, 'udp']]]]]));
    $b->restoreRejectedPorts();
    $check(str_contains((string) file_get_contents("$root/compose.yml"), '2443:8443/udp') && !str_contains((string) file_get_contents("$root/compose.yml"), '9777')
        && str_contains((string) file_get_contents("$root/.env"), 'TTPORT=2443'), 'отклонённый порт TrustTunnel возвращён вместе с .env');
    // Другой адрес привязки и выключенный модуль порт не занимают.
    $wg1 = ['127.0.0.2:51821:51820/udp'];
    $check(!ComposePorts::uses($wg1, 51821, ['udp'], ['127.0.0.1:51820:51820/udp']) && ComposePorts::uses($wg1, 51821, ['udp'], ['51820:51820/udp'])
        && ComposePorts::uses(['[::]:51821:51820/udp'], 51821, ['udp'], ['127.0.0.1:51820:51820/udp']) && !ComposePorts::uses($wg1, 51821, ['tcp']), 'адреса привязки сравниваются');
    file_put_contents("$root/compose.yml", yaml_emit(['services' => ['wg' => ['ports' => ['51820:51820/udp']], 'turn' => ['ports' => ['56000:56000/udp']]]]));
    file_put_contents("$root/protocol-services.json", json_encode(['turn' => false] + ProtocolModules::DEFAULTS)); $b->setPort('56000', 'wg');
    $check($published()['wg'] === 56000, 'порт выключенного TURN свободен');

    // Журнал подключений: новые адреса вытесняют старые, одинаковые имена не смешиваются.
    $twins = [['PublicKey' => 'a', '## name' => 'phone', 'AllowedIPs' => '10.0.1.2/32'], ['PublicKey' => 'b', '## name' => 'phone', 'AllowedIPs' => '10.0.1.3/32'], ['PublicKey' => 'c', '## name' => 'tv', 'AllowedIPs' => '10.0.1.4/32']];
    $check([$b->call('wgLogName', $twins[0], $twins), $b->call('wgLogName', $twins[1], $twins), $b->call('wgLogName', $twins[2], $twins)] === ['phone (10.0.1.2)', 'phone (10.0.1.3)', 'tv'], 'ключ журнала у одинаковых имён');
    // Диапазон keepalive, принятый прежней версией для набора 2.0, приложениям без 3.0 не выдаётся.
    $b->selectWG(0); $b->pacConfUpdate(function (&$c) use ($b) { $c['amnezia_keys'] = $b->generateAmneziaKeys('standard_2'); $c['amnezia_keepalive'] = '20-30'; });
    $two = $b->awgKeepalive(); $b->pacConfUpdate(function (&$c) use ($b) { $c['amnezia_keys'] = $b->generateAmneziaKeys('standard_3'); });
    $check([$two, $b->awgKeepalive()] === [20, '20-30'], 'диапазон keepalive — только для набора 3.0');

    // Удаление клиента: сначала вопрос, необратимое действие — отдельной кнопкой.
    foreach ([0, 1] as $inst) {
        $b->seed(3); if ($inst) { copy($b->clients, $b->clients1); copy("$root/wg0.conf", "$root/wg1.conf"); file_put_contents($b->clients, '[]'); }
        $b->input['callback'] = ''; $b->selectWG($inst); $b->vless([['ivan', 1, false]]);
        $names = fn() => implode(' ', array_map(fn($c) => $c['interface']['## name'], $b->readClients()));
        $delete = array_values(array_filter(array_merge(...$b->getClient(1, 0)['data']), fn($x) => str_contains($x['callback_data'] ?? '', ':/delete ')))[0]['callback_data'];
        $b->screens = []; $b->press($delete);
        $ask = array_column(array_merge(...$b->buttons), 'callback_data');
        $check($names() === 'client 0 client 1 client 2' && str_contains($b->screens[0], 'client 1') && str_contains($b->screens[0], 'ivan') && count($ask) === 2
            && max(array_map('strlen', $ask)) <= 64, "wg$inst: первое нажатие только спрашивает");
        $b->menus = []; $b->press($ask[1]);
        $check($names() === 'client 0 client 1 client 2' && $b->menus === ['client 1_0'], "wg$inst: отмена возвращает в карточку");
        $b->press($ask[0]);
        $check($names() === 'client 0 client 2' && count($b->readConfig()['peers']) === 2, "wg$inst: подтверждение удаляет выбранного клиента");
        // Номер занял другой клиент: ни вопрос, ни подтверждение из старого экрана его не трогают.
        $b->answers = $b->screens = []; $b->press($delete); $b->press($ask[0]);
        $check($names() === 'client 0 client 2' && count($b->answers) === 2 && $b->screens === [], "wg$inst: устаревшие кнопки не удаляют соседа");
    }
    unset($b->input['callback']); $b->selectWG(0);

    // «Весь трафик» забирает и IPv6; сервер остаётся на IPv4.
    // Значения строк Address и AllowedIPs профиля по порядку.
    $b->seed(3); $lines = fn(int $n) => preg_match_all('~^(?:Address|AllowedIPs) = (.*)$~m', $b->createConfig($b->readClients()[$n]), $m) ? $m[1] : [];
    $check($lines(0) === ['fd76:706e:6273::a00:102/128', '10.0.1.2/32', '0.0.0.0/0, ::/0'], 'профиль с IPv6: ' . implode(' | ', $lines(0)));
    $check($lines(1)[0] !== $lines(0)[0], 'у каждого клиента свой адрес IPv6');
    $check(!str_contains($b->conf(), ':/') && !str_contains((string) file_get_contents($b->clients), '::/0'), 'на сервере и в списке клиентов IPv6 нет');
    $b->setIps('0.0.0.0/0', 1, 0, null, true);
    $check($lines(1) === ['10.0.1.3/32', '0.0.0.0/0'], 'весь трафик, только IPv4');
    $b->switchClient(1); $b->switchClient(1); $check(count($lines(1)) === 2, 'пауза не меняет выбор IPv4');
    $b->press($b->call('wgClientButton', $b->readClients()[1], '/changeIps all_1_0')); $check(count($lines(1)) === 3, 'кнопка «весь трафик» возвращает IPv6');
    $b->press($b->call('wgClientButton', $b->readClients()[1], '/changeIps v4_1_0')); $check(count($lines(1)) === 2, 'кнопка «весь трафик, только IPv4»');
    unset($b->input['callback']);
    $b->setIps('10.1.0.0/24', 2, 0); $check($lines(2) === ['10.0.1.4/32', '10.1.0.0/24'], 'выборочные сети без IPv6');
    $b->pacConfUpdate(function (&$c) { $c['mtu'] = 1279; }); $check(count($lines(0)) === 2, 'при MTU ниже 1280 IPv6 не добавляется');
    $b->pacConfUpdate(function (&$c) { $c['mtu'] = 1280; }); $check(count($lines(0)) === 3, 'при MTU 1280 добавляется');
    $b->switchAmnezia(silent: true);
    $link = substr($b->getAmneziaShortLink($b->readClients()[0]), 6);
    $app = json_decode(json_decode(gzuncompress(substr(base64_decode(strtr($link, '-_', '+/')), 4)), true)['containers'][0]['awg']['last_config'], true);
    $check($app['allowed_ips'] === ['0.0.0.0/0', '::/0'] && $app['client_ip'] === '10.0.1.2/32' && str_contains($app['config'], 'fd76:'), 'ссылка AmneziaVPN: IPv6 в маршрутах, адрес IPv4 прежний');
    $b->switchAmnezia(silent: true);

    // Пользователь VLESS выключен — клиент WireGuard закрыт, включён — открыт.
    $b->seed(4); $b->vless([['ivan', 0, true], ['olga', 1, false], ['petr', null, true]]); $b->notes = []; $b->syncVlessWireguard();
    $check($b->states() === 'vless on on on' && count($b->notes) === 1 && str_contains($b->notes[0], 'client 0 — ivan'), 'закрыт только клиент выключенного пользователя: ' . $b->states());
    $b->commands = $b->notes = []; $b->syncVlessWireguard();
    $check($b->notes === [] && !preg_grep('~VPNBOT_WG_SAVED~', $b->commands), 'повторный проход ничего не применяет');
    $b->input['callback_id'] = 'x'; $b->answers = []; $b->switchClient(0, 'on');
    $check($b->states() === 'vless on on on' && str_contains($b->answers[0] ?? '', 'ivan') && str_contains($b->getClient(0, 0)['text'], 'ivan'), 'кнопка «вкл» не обходит пользователя VLESS');
    $b->vless([['ivan', 0, false], ['olga', 1, false]]); $b->syncVlessWireguard();
    $check($b->states() === 'on on on on' && $foreign($b->conf()) === [], 'возврат пользователя включает клиента');
    // Ручная пауза остаётся ручной.
    $b->switchClient(1, 'off'); $b->vless([['olga', 1, true]]); $b->syncVlessWireguard(); $b->vless([['olga', 1, false]]); $b->syncVlessWireguard();
    $check($b->states() === 'on off on on', 'ручную паузу пользователь VLESS не снимает: ' . $b->states());
    // Привязка исчезла: доступ сам не возвращается, но включить клиента можно.
    $b->vless([['ivan', 0, true]]); $b->syncVlessWireguard(); $b->vless([['ivan', null, true]]); $b->syncVlessWireguard();
    $check($b->states() === 'vless off on on', 'снятая привязка не включает клиента');
    $b->switchClient(0, 'on'); $check($b->states() === 'on off on on', 'без привязки кнопка работает');
    // Собственный срок клиента сильнее: истёкший во время паузы не включается.
    $b->vless([['ivan', 0, true], ['olga', 2, true]]); $b->syncVlessWireguard();
    $list = $b->readClients(); $list[0]['interface']['## time'] = date('Y-m-d H:i:s', time() - 5); $b->saveClients($list);
    $b->timerClient('+1 day', 2); $check($b->states() === 'vless off vless on', 'новый срок не включает клиента при выключенном пользователе: ' . $b->states());
    $b->shutdownClient(); $b->vless([['ivan', 0, false], ['olga', 2, false]]); $b->syncVlessWireguard();
    $check($b->states() === 'off off on on' && !empty($b->readClients()[2]['interface']['## time']) && str_contains($b->conf(), '## time = '), 'истёкший клиент закрыт, действующий срок сохранён: ' . $b->states());
    // Срок истёк между двумя шагами одного прохода cron: пользователь такого клиента не возвращает.
    $b->seed(1); $list = $b->readClients(); $list[0]['interface']['## time'] = date('Y-m-d H:i:s', time() - 2); $b->saveClients($list);
    $b->vless([['ivan', 0, true]]); $b->syncVlessWireguard(); $b->shutdownClient(); $b->vless([['ivan', 0, false]]); $b->syncVlessWireguard();
    $check($b->states() === 'off', 'истёкший в середине прохода клиент остаётся закрытым: ' . $b->states());
    // Оба инстанса, PSK и отказ сервера.
    $b->seed(2); $b->switchAmnezia(silent: true); copy($b->clients, $b->clients1); copy("$root/wg0.conf", "$root/wg1.conf");
    $list = $b->readClients(); foreach ($list as &$one) $one['interface']['PrivateKey'] .= '1'; unset($one); file_put_contents($b->clients1, json_encode($list));
    $b->vless([['ivan', 0, true], ['olga', $list[1]['interface']['PrivateKey'], true]]); $b->syncVlessWireguard();
    $second = function () use ($b) { $b->wg = 1; $s = $b->states(); $b->wg = 0; return $s; };
    $check($b->states() === 'vless on' && $second() === 'on vless' && $b->wg === 0, 'второй инстанс: ' . $b->states() . ' / ' . $second());
    $b->breakOn = 'VPNBOT_WG_SAVED'; $b->vless([['ivan', 0, false], ['olga', $list[1]['interface']['PrivateKey'], true]]); $b->syncVlessWireguard(); $b->breakOn = '';
    $b->shutdownClient(); $b->syncVlessWireguard();
    $check($b->states() === 'on on' && substr_count($b->conf(), "\nPresharedKey") === 2 && $second() === 'on vless', 'после отказа сервера следующий проход завершает включение: ' . $b->states());
    file_put_contents($b->xrayConf, '{'); $b->syncVlessWireguard(); $check($b->states() === 'on on', 'нечитаемый xray.json ничего не меняет');
    @unlink($b->xrayConf);

    // Новый MAC перезапущенного контейнера бот и Xray узнают из ARP-запроса до старта tun2socks.
    $start = file_get_contents(__DIR__ . '/../scripts/start_wg.sh');
    $check(preg_match('~^for n in [\d ]+; do ping -c 1 -W 1 php; ping -c 1 -W 1 xr; sleep 2; done >/dev/null 2>&1 &$~m', $start, $m, PREG_OFFSET_CAPTURE)
        && $m[0][1] < strpos($start, 'tun2socks --device'), 'start_wg.sh сообщает новый MAC боту и Xray');
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
echo 'wg_amnezia_audit_test: ' . ($count - $failed) . "/$count\n";
exit($failed ? 1 : 0);
