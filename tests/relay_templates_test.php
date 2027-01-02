<?php
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/i18n.php';

set_error_handler(static function ($level, $message, $file, $line) {
    if (error_reporting() & $level) throw new ErrorException($message, 0, $level, $file, $line);
    return false;
});
$checks = 0;
function rtCheck(bool $ok, string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException($label);
    $checks++;
}

class RelayTemplatesBot extends Bot {
    public array $answers = [];
    public int $queries = 0;
    public array $xr = [];
    public array $tpl = [];
    public function __construct(string $root) {
        $this->pac = "$root/pac.json";
        $this->xrayConf = "$root/xray.json";
        $this->protocolRoot = "$root/protocols";
        $this->protocolModulesFile = "$root/modules.json";
        $this->ip = '192.0.2.1'; $this->language = 'ru';
        $this->i18n = $GLOBALS['i'];
    }
    protected function resolveRelayIpv4(string $host): array|false { $this->queries++; return $this->answers[$host] ?? false; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { throw new RuntimeException('Unexpected SSH'); }
    public function getXray() { return $this->xr; }
    public function getXrayStats() { return []; }
    public function subRateLimit($sid, $scope = '') {}
    public function processHwidRequest(array $client, bool $htmlPreview = false) { return true; }
    public function getHashBot($notset = false) { return 'fixture'; }
    public function subDomain(array $pac): string { return 'vpn.example.test'; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
    public function flagName(string $name, string|array $hosts, bool $cacheOnly = true): string { return $name; }
    public function subscriptionCompatibilityError(array $xr, array $pac, string $type): string { return ''; }
    public function smuxActive(?array $p = null): bool { return false; }
    public function subTemplate(string $template, string $type, array $pac) { return $this->tpl; }
    public array $files = [];
    public function sendFile($chat, $file, $caption = false, $to = false) { $this->files[] = $file; }
    public array $updated = [];
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->updated[] = [$text, $button]; return ['ok' => true]; }
    public function getDomain($cdn = false) { return 'vpn.example.test'; }
}

$root = sys_get_temp_dir() . '/vpnbot-relay-tpl-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
    $bot = new RelayTemplatesBot($root);
    $bot->ensureDefaultTemplates();
    $pac = $bot->getPacConf();
    rtCheck(count($pac['singtemplates']) === 3 && count($pac['clashtemplates']) === 1, 'Чистая установка получает четыре шаблона');
    rtCheck(empty($pac['defaultsingtemplate']) && empty($pac['defaultclashtemplate']), 'Установка не меняет активный шаблон');
    $pac['singtemplates']['15_direct'] = ['custom' => true];
    unset($pac['singtemplates']['15_relay']);
    $pac['defaultsingtemplate'] = base64_encode('15_direct');
    $bot->setPacConf($pac);
    (new RelayTemplatesBot($root))->ensureDefaultTemplates();
    rtCheck($bot->getPacConf() === $pac, 'Перезапуск сохраняет правки, удаление и выбор');
    unset($pac['installed_templates']);
    $bot->setPacConf($pac);
    (new RelayTemplatesBot($root))->ensureDefaultTemplates();
    rtCheck($bot->getPacConf()['singtemplates']['15_direct'] === ['custom' => true], 'Обновление сохраняет одноимённый пользовательский шаблон');

    $pac = $bot->getPacConf();
    $pac['relays'] = [
        'one' => ['address' => 'RELAY.example.test:443', 'awg_address' => '192.0.2.10', 'np_address' => 'relay.example.test'],
        'two' => ['hy_address' => '[2001:db8::1]:443', 'anytls_address' => 'other.example.test', 'name' => 'ignored.example.test'],
    ];
    $bot->setPacConf($pac);
    $bot->answers = ['relay.example.test' => ['192.0.2.11', '192.0.2.12', '192.0.2.11']];
    $bot->resolveRelayHosts();
    rtCheck($bot->queries === 2, 'Домены всех каналов разрешаются по одному разу');
    $bot->resolveRelayHosts();
    rtCheck($bot->queries === 2, 'TTL ограничивает обращения DNS');
    rtCheck((fileperms("$root/relay.dns.json") & 0777) === 0600, 'Кеш адресов закрыт правами 0600');
    $data = $bot->relayTemplateData($pac);
    rtCheck($data['domains'] === ['relay.example.test', 'other.example.test'], 'Только адресные поля каналов, без дублей');
    rtCheck($data['hosts']['relay.example.test'] === ['192.0.2.11', '192.0.2.12'], 'Все IPv4 домена');
    $idn = $bot->relayTemplateData(['relays' => ['idn' => ['address' => 'relay.xn--p1ai']]]);
    rtCheck($idn['domains'] === ['relay.xn--p1ai'], 'Допустимый в меню IDN в форме Punycode попадает в шаблон');
    rtCheck(in_array('2001:db8::1/128', $data['ips'], true) && in_array('192.0.2.10/32', $data['ips'], true), 'IPv4 и IPv6 CIDR');
    $bot->time_relaydns = 0; $bot->answers = []; $bot->resolveRelayHosts();
    rtCheck($bot->relayTemplateData($pac) === $data, 'Сбой DNS сохраняет последний ответ');
    $pac['relays'] = []; $bot->setPacConf($pac);
    rtCheck($bot->relayTemplateData($pac) === ['hosts' => [], 'ips' => [], 'domains' => []], 'Удаление relay действует даже до обновления кеша');
    $bot->time_relaydns = 0; $bot->resolveRelayHosts();
    rtCheck(json_decode(file_get_contents("$root/relay.dns.json"), true) === [], 'Кеш удалённых relay очищается');
    foreach (['{broken', 'null', '42', '"bad"'] as $broken) {
        file_put_contents("$root/relay.dns.json", $broken);
        rtCheck($bot->relayTemplateData($pac)['ips'] === [], 'Повреждённый кеш не роняет подписку');
    }

    $template = ['dns' => ['hosts' => ['~relay_hosts~' => '', 'relay.example.test' => ['192.0.2.99']]],
        'routing' => ['rules' => [['type' => 'field', 'ip' => ['~relay_ips~'], 'outboundTag' => 'proxy'],
            ['type' => 'field', 'domain' => ['fixed.example.test', '~relay_domains~'], 'outboundTag' => 'proxy']]],
        'rules' => ['IP-CIDR,~relay_ips~,PROXY,no-resolve', 'DOMAIN,~relay_domains~,PROXY', 'MATCH,DIRECT']];
    $expanded = Bot::expandRelayPlaceholders($template, $data);
    rtCheck($expanded['dns']['hosts']['relay.example.test'] === ['192.0.2.99'], 'Явная запись hosts приоритетнее автоматической');
    rtCheck(in_array('IP-CIDR6,2001:db8::1/128,PROXY,no-resolve', $expanded['rules'], true), 'Mihomo использует IP-CIDR6');
    rtCheck(!str_contains(json_encode($expanded), '~relay_'), 'Плейсхолдеры раскрыты в ключах и значениях');
    $empty = Bot::expandRelayPlaceholders($template, ['hosts' => [], 'ips' => [], 'domains' => []]);
    rtCheck(count($empty['routing']['rules']) === 1 && $empty['routing']['rules'][0]['domain'] === ['fixed.example.test'], 'Пустое условие удаляет правило, смешанное сохраняется');
    rtCheck($empty['rules'] === ['MATCH,DIRECT'], 'Пустые строковые правила удаляются');

    $pac = array_fill_keys(['includelist', 'blocklist', 'warplist', 'processlist', 'packagelist', 'subnetlist', 'rulessetlist'], [])
        + ['domain' => 'vpn.example.test', 'outbound' => 'proxy', 'transport' => 'Websocket', 'xray' => 'fixture'];
    $client = ['id' => Bot::xrayUuid(), 'subtoken' => bin2hex(random_bytes(16)), 'email' => 'fixture'];
    $bot->xr = ['inbounds' => [['settings' => ['clients' => [$client]], 'streamSettings' => ['network' => 'ws']]]];
    foreach ([[], ['relay' => ['address' => '192.0.2.10', 'np_address' => 'relay.example.test']]] as $relays) {
        $pac['relays'] = $relays; $bot->setPacConf($pac);
        foreach (glob(__DIR__ . '/../config/templates/*/*.json') as $file) {
            $bot->tpl = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
            $format = basename(dirname($file)) === 'sing' ? 'si' : 'clj';
            $_GET = ['s' => $client['subtoken'], 't' => $format];
            $result = $bot->subscription(true);
            if ($relays) {
                $bot->xr['inbounds'][0]['settings']['clients'][0]['operator_route'] = 'relay';
                $_GET = ['s'=>$client['subtoken'], 't'=>$format, 'relay'=>'relay'];
                $assigned = json_decode($bot->subscription(true), true, 512, JSON_THROW_ON_ERROR);
                $local = 0;
                foreach ($assigned['route']['rule_set'] ?? $assigned['rule-providers'] ?? [] as $item) {
                    $path = parse_url($item['url'] ?? '', PHP_URL_PATH);
                    if (!str_starts_with($path, '/pacfixture/')) continue;
                    $request = unserialize(base64_decode(strtr(substr($path, strlen('/pacfixture/')), '-_', '+/')), ['allowed_classes'=>false]);
                    rtCheck(($request['relay'] ?? '') === 'relay', 'Local rules use the assigned relay');
                    $local++;
                }
                rtCheck($local > 0, 'Local rules exercised for ' . basename($file));
                unset($bot->xr['inbounds'][0]['settings']['clients'][0]['operator_route']);
            }
            if ($output = getenv('VPNBOT_TEST_OUTPUT')) {
                if (!is_dir($output)) mkdir($output, 0700, true);
                file_put_contents($output . '/' . (empty($relays) ? 'empty-' : 'relay-') . basename($file), $result);
            }
            $conf = json_decode($result, true, 512, JSON_THROW_ON_ERROR);
            rtCheck(is_array($conf) && !str_contains($result, '~relay_'), basename($file) . ': полная выдача без SSH и нераскрытых relay');
            $order = array_filter($bot->tpl['route']['rules'] ?? [], static fn($rule) => isset($rule['clash_mode']));
            $block = array_filter($bot->tpl['route']['rules'] ?? [], static fn($rule) => in_array('block', array_column($rule['createruleset'] ?? [], 'name'), true));
            rtCheck(!$order || array_key_last($block) < array_key_first($order), basename($file) . ': block действует и в режимах WARP и GLOBAL');
            foreach ($conf['route']['rules'] ?? [] as $rule) {
                rtCheck($rule !== ['outbound' => 'proxy'], 'Нет безусловного proxy из пустого списка relay');
            }
            $bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full'] = 'aabbccdd';
            $_GET = ['s' => $client['subtoken'], 't' => $format];
            $strict = json_decode($bot->subscription(true), true, 512, JSON_THROW_ON_ERROR);
            // Контейнер создан без адреса сервера (перезагрузка раньше сети): профиль без строгого DNS не выдаём.
            $bot->ip = '';
            $missing = $bot->subscription(true);
            ob_start();
            $bot->subscription();
            $body = ob_get_clean();
            rtCheck($missing === '' && http_response_code() === 503 && str_starts_with($body, 'Строгий DNS не собран')
                && !str_contains($body, $client['id']) && !str_contains($body, 'fixture'), basename($file) . ': без адреса сервера — 503 с причиной, без профиля');
            http_response_code(200);
            $bot->ip = '192.0.2.1';
            unset($bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full']);
            if ($format === 'clj') {
                $dns = $strict['dns'];
                rtCheck(count($dns['nameserver']) === 1 && str_starts_with($dns['nameserver'][0], 'https://vpn.example.test/dns-queryfixture/doh-')
                    && $dns['nameserver'] === $dns['direct-nameserver'] && $dns['nameserver'] === $dns['proxy-server-nameserver']
                    && !isset($dns['fallback']) && !isset($dns['nameserver-policy']) && $strict['hosts']['vpn.example.test'] === '192.0.2.1',
                    'Полный Mihomo использует только доверенный AdGuard и статический адрес для TLS');
                rtCheck(!empty($conf['dns']['fallback']), 'Обычный профиль сохраняет прежнюю политику резерва');
            } else {
                foreach ($strict['dns']['servers'] as $server) {
                    rtCheck($server['type'] === 'hosts' || ($server['type'] === 'https' && $server['server'] === 'vpn.example.test'
                        && str_starts_with($server['path'], '/dns-queryfixture/doh-')), 'Полный sing-box разрешает имена только через AdGuard');
                }
                foreach ($strict['route']['rule_set'] as $set) {
                    rtCheck(($set['http_client']['domain_resolver'] ?? null) === 'vpnbot-full-dns-hosts',
                        'Список контроллера в полной подписке использует известный адрес');
                }
            }
            if ($output) file_put_contents($output . '/full-' . (empty($relays) ? 'empty-' : 'relay-') . basename($file), json_encode($strict, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            if (basename($file) === '15_relay.json') {
                $cidrs = array_merge(...array_map(static fn($r) => $r['ip_cidr'] ?? [], $conf['route']['rules']));
                rtCheck(in_array('192.0.2.1/32', $cidrs, true), '15_relay: IP своего сервера идёт через outbound');
                $hosts = array_values(array_filter($conf['dns']['servers'], static fn($x) => ($x['type'] ?? '') === 'hosts'))[0]['predefined'];
                rtCheck(empty($relays) ? !in_array('192.0.2.10/32', $cidrs, true) : in_array('192.0.2.10/32', $cidrs, true), '15_relay: адреса relay из раздела Relay');
                rtCheck(isset($hosts['vpn.example.test']) && !array_filter(array_keys($hosts), static fn($k) => str_contains($k, '~')), '15_relay: hosts без плейсхолдеров');
            }
        }
        $bot->tpl = json_decode(file_get_contents(__DIR__ . '/../config/v2ray.json'), true);
        $bot->tpl['routing']['rules'][] = ['type' => 'field', 'ip' => ['~relay_ips~'], 'outboundTag' => '~outbound~'];
        $_GET = ['s' => $client['subtoken'], 't' => 's'];
        $result = $bot->subscription(true);
        if ($output = getenv('VPNBOT_TEST_OUTPUT')) file_put_contents($output . '/' . (empty($relays) ? 'empty-' : 'relay-') . 'xray.json', $result);
        rtCheck(is_array(json_decode($result, true)) && !str_contains($result, '~relay_'), 'Xray origin и relay-подстановка');
        $bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full'] = 'aabbccdd';
        $strict = json_decode($bot->subscription(true),true,flags:JSON_THROW_ON_ERROR);
        unset($bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full']);
        rtCheck($strict['dns']['hosts']['vpn.example.test'] === '192.0.2.1' && $strict['dns']['disableFallback']
            && $strict['routing']['rules'][0]['inboundTag'] === ['vpnbot-full-doh'] && $strict['routing']['rules'][1]['port'] === 53, 'Полный Xray использует центральный DNS');
        if ($output) file_put_contents($output . '/full-' . (empty($relays) ? 'empty-' : 'relay-') . 'xray.json', json_encode($strict));
        $bot->setPacConf(['transport' => 'trojan-grpc'] + $pac);
        $bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full'] = 'aabbccdd';
        $trojan = json_decode($bot->subscription(true), true, flags:JSON_THROW_ON_ERROR);
        $proxies = array_column($trojan['outbounds'], null, 'tag');
        $carrier = $proxies['vpnbot-full-dns']['streamSettings']['sockopt']['dialerProxy'];
        rtCheck($proxies[$carrier]['protocol'] === 'trojan', 'DNS полного профиля использует назначенный Trojan gRPC');
        if ($output) file_put_contents($output . '/full-' . (empty($relays) ? 'empty-' : 'relay-') . 'trojan-xray.json', json_encode($trojan));
        unset($bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full']);
        $bot->setPacConf($pac);
    }
    // ♻️ — вернуть штатный шаблон вместо старой копии с вписанными адресами.
    rtCheck(Bot::bundledTemplate('sing', '15_relay') === json_decode(file_get_contents(__DIR__ . '/../config/templates/sing/15_relay.json'), true), 'Штатный шаблон читается');
    foreach ([['sing', '../pac'], ['sing', 'missing'], ['other', '15_relay'], ['sing', '']] as [$type, $name]) rtCheck(Bot::bundledTemplate($type, $name) === null, "Нет штатного: $type/$name");
    $pac = $bot->getPacConf();
    $bot->tpl = Bot::bundledTemplate('sing', '15_direct');
    $pac['relays'] = ['relay' => ['address' => 'relay.example.test']];
    $bot->setPacConf($pac);
    $bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full'] = 'aabbccdd';
    foreach ([[], ['192.0.2.11']] as $addresses) {
        file_put_contents("$root/relay.dns.json", json_encode(['relay.example.test' => ['ips' => $addresses]]));
        $_GET = ['s' => $client['subtoken'], 't' => 'si', 'relay' => 'relay'];
        $relayed = json_decode($bot->subscription(true), true, flags: JSON_THROW_ON_ERROR);
        $primary = array_values(array_filter($relayed['outbounds'], static fn($out) => ($out['tag'] ?? '') === 'proxy'))[0];
        rtCheck($primary['server'] === 'relay.example.test' && ($primary['domain_resolver'] === 'vpnbot-full-dns-hosts') === (bool) $addresses,
            'Для выбранного relay используется его закреплённый адрес только при наличии записи');
    }
    unset($bot->xr['inbounds'][0]['settings']['clients'][0]['exit_full']);
    $old = Bot::bundledTemplate('sing', '15_relay');
    $old['dns']['servers'][3]['predefined'] = ['~domain~' => '~ip~', 'relay.example.test' => '192.0.2.10'];
    $pac['singtemplates'] = ['15_relay' => $old, 'mine' => ['custom' => true]];
    $bot->setPacConf($pac);
    $bot->input = ['chat' => 1, 'message_id' => 2, 'callback_id' => 3];
    $bot->templates('sing');
    $rows = end($bot->updated)[1];
    $resets = array_merge(...array_map(static fn($row) => array_values(array_filter(array_column($row, 'callback_data'), static fn($c) => str_starts_with((string) $c, '/resetTemplate'))), $rows));
    rtCheck($resets === ['/resetTemplate sing ' . base64_encode('15_relay')], 'Кнопка ♻️ только у изменённой копии штатного шаблона');
    $route = '~^/resetTemplate (sing|clash) ([A-Za-z0-9+/=]{1,40})( yes)?$~D';
    rtCheck(str_contains(file_get_contents(__DIR__ . '/../app/bot.php'), "preg_match('$route'") && preg_match($route, $resets[0] . ' yes') === 1, 'Маршрут кнопки');
    $bot->resetTemplate('sing', base64_encode('15_relay'));
    [$text, $buttons] = end($bot->updated);
    rtCheck($bot->getPacConf()['singtemplates']['15_relay'] === $old && str_contains($text, '⚠') && $buttons[0][0]['callback_data'] === $resets[0] . ' yes', 'Сначала подтверждение, шаблон не тронут');
    $bot->resetTemplate('sing', base64_encode('15_relay'), true);
    $after = $bot->getPacConf();
    rtCheck($after['singtemplates']['15_relay'] === Bot::bundledTemplate('sing', '15_relay') && $after['singtemplates']['mine'] === ['custom' => true], 'Заменён только этот шаблон');
    rtCheck(!str_contains(json_encode($after['singtemplates']['15_relay']), 'relay.example.test'), 'Вписанные адреса ушли');
    $bot->templates('sing');
    rtCheck(!str_contains(json_encode(end($bot->updated)[1]), '/resetTemplate'), 'После замены кнопки нет');
    $bot->resetTemplate('sing', base64_encode('mine'), true);
    rtCheck($bot->getPacConf()['singtemplates']['mine'] === ['custom' => true], 'Свой шаблон без штатного не заменяется');

    $long = 'Домашний профиль ☁️';
    $raw = '{"settings":{},"rules":[],"numeric":{"0":{}}}';
    rtCheck($bot->saveTemplate($long,'v2ray',$raw)['status'], 'Save long template');
    $bot->templates('v2ray');
    $commands = array_column(array_merge(...end($bot->updated)[1]), 'callback_data');
    rtCheck(max(array_map('strlen',$commands)) <= 64, 'Unicode callbacks fit Telegram');
    $download = array_values(preg_grep('~^/downloadTemplate ~', $commands))[0];
    $handle = explode(' ', $download, 3)[2];
    $bot->downloadTemplate('v2ray', $handle);
    rtCheck(json_decode($bot->files[0]->data) == json_decode($raw), 'Preserve map and array shape');
    $bot->defaultTemplate('v2ray', $handle);
    rtCheck($bot->getPacConf()['defaultv2raytemplate'] === base64_encode($long), 'Stable compact handle selects template');
    $bot->delTemplate('v2ray', $handle);
    $bot->downloadTemplate('v2ray', $handle);
    rtCheck(count($bot->files) === 1, 'Stale button cannot export null');

    file_put_contents("$root/pac.json", '{broken');
    try { (new RelayTemplatesBot($root))->ensureDefaultTemplates(); rtCheck(false, 'Повреждённый pac должен отклоняться'); }
    catch (RuntimeException $e) { rtCheck(file_get_contents("$root/pac.json") === '{broken', 'Повреждённый конфиг не затирается'); }
} finally {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($root);
    restore_error_handler();
}
echo "relay_templates_test OK ($checks)\n";
