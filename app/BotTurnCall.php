<?php

require_once __DIR__ . '/TurnCallHelp.php';

/**
 * TURN (vk-turn-proxy) и Call (whitelist-bypass creator). Бот только пишет
 * файлы в config/turn и config/call; контейнеры читают их сами (Docker API у
 * бота нет). Включение и выключение — общие выключатели модулей.
 */
trait BotTurnCall
{
    public const CALL_PLATFORMS = ['vk' => 'VK', 'telemost' => 'Telemost', 'wbstream' => 'WB Stream'];
    public const CALL_DEVICES_MAX = 16;
    public const CALL_COOKIES_MAX = 262144;
    public const CALL_UID = 65534;
    public const CALL_RESOURCES = ['moderate', 'default', 'unlimited'];
    // Версии из dockerfile/turn.dockerfile и call.dockerfile (сверяет тест).
    public const TURN_VERSION = 'v1.8.3';
    public const CALL_VERSION = 'v0.5.3';
    // Диапазон серверов звонков VK, который README vk-turn-proxy предлагает
    // исключить из AllowedIPs, если сам клиент нельзя вывести из туннеля.
    public const TURN_VK_RANGE = '155.212.192.0/20';
    public const TURN_LISTEN = '127.0.0.1:9000';
    public const TURN_MTU = 1280;
    public const TURN_PAGE = 10;

    private function turnDir(): string { return dirname($this->protocolModulesFile) . '/turn'; }
    private function callDir(): string { return dirname($this->protocolModulesFile) . '/call'; }

    public function turnTarget(): string
    {
        return trim((string) @file_get_contents($this->turnDir() . '/target')) === 'wg1' ? 'wg1' : 'wg';
    }

    /** Состояние модуля по отчёту службы управления: off, ok, pending или код ошибки. */
    public function turnCallState(string $key): string
    {
        if (!$this->protocolModuleEnabled($key)) return 'off';
        $status = $this->protocolModulesStatus();
        $error = (string) ($status['errors'][$key] ?? '');
        if ($error !== '' && $error !== 'operation_pending') return $error;
        return ($status['settings'][$key] ?? null) === true && $error === '' ? 'ok' : 'pending';
    }

    private function turnCallStateText(string $key): string
    {
        $state = $this->turnCallState($key);
        return match ($state) {
            'ok' => '🟢 ' . $this->t('работает', 'running'),
            'off' => '🔴 ' . $this->t('выключен', 'off'),
            'pending' => '⏳ ' . $this->t('запускается: служба управления применяет настройки, при первом включении скачивается образ', 'starting: the management service is applying the settings; the image is pulled on first start'),
            default => '⚠️ ' . $this->protocolModuleErrorText($state),
        };
    }

    /** Меню отдельного модуля открывается только у включённого, иначе — выключатели. */
    private function turnCallOpen(string $key): bool
    {
        if (!$this->admin) return false;
        if ($this->protocolModuleEnabled($key)) return true;
        $this->protocolModulesMenu();
        return false;
    }

    public function turnVkLink(): string
    {
        $link = (string) ($this->getPacConf()['turn_vk_link'] ?? '');
        return self::turnVkLinkValid($link) ? $link : '';
    }

    public static function turnVkLinkValid(string $link): bool
    {
        return preg_match('~\Ahttps://(?:m\.)?vk\.(?:com|ru)/call/join/[A-Za-z0-9_-]{8,128}\z~D', $link) === 1;
    }

    /** Адрес для -peer: IP, а не домен — до подключения DNS под белыми списками может не работать. */
    private function turnPeer(): string
    {
        $port = $this->getPorts()['turn'] ?? ['enable' => false, 'port' => 56000];
        return $this->ip . ':' . $port['port'];
    }

    public function turnCommand(): string
    {
        $link = $this->turnVkLink() ?: $this->t('ССЫЛКА_НА_ЗВОНОК', 'CALL_LINK');
        return 'client -peer ' . $this->turnPeer() . ' -vk-link ' . $link . ' -listen ' . self::TURN_LISTEN;
    }

    /** Строки главного меню: состояние и порт TURN, состояние и число устройств Call. */
    public function turnCallMenuColumns(): array
    {
        $columns = [[], []];
        if ($this->protocolModuleEnabled('turn')) {
            $port = $this->getPorts()['turn'] ?? ['enable' => false, 'port' => 56000];
            $columns[0][] = $this->i18n($this->turnCallState('turn') === 'ok' ? 'on' : 'off') . ' TURN';
            $columns[1][] = $this->i18n($port['enable'] ? 'on' : 'off') . ($port['enable'] ? ' ' . $port['port'] : ' port unavailable');
        }
        if ($this->protocolModuleEnabled('call')) {
            $conf = $this->callConfig();
            $ready = 0;
            if ($this->callCookiesPresent($conf['platform'])) foreach ($conf['devices'] as $d) $ready += $this->callDeviceState($d['id']) === 'ready';
            $columns[0][] = $this->i18n($this->turnCallState('call') === 'ok' ? 'on' : 'off') . ' Call';
            $columns[1][] = $this->i18n($ready ? 'on' : 'off') . " $ready/" . count($conf['devices']) . $this->t(' устр.', ' dev.');
        }
        return $columns;
    }

    public function turnMenu(): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $port = $this->getPorts()['turn'] ?? ['enable' => false, 'port' => 56000];
        $target = $this->turnTarget();
        $instance = $target === 'wg1' ? 1 : 0;
        $link = $this->turnVkLink();
        $text = ['<b>🛰 TURN · VK</b> (vk-turn-proxy ' . self::TURN_VERSION . ')'];
        $text[] = $this->t('Туннель WireGuard через TURN-серверы звонков VK: оператор видит только соединение с VK. Подробнее — «Справка».',
            'A WireGuard tunnel through the TURN servers of VK calls: the operator sees only a connection to VK. Details: “Help”.');
        $lines = [$this->t('Состояние: ', 'State: ') . $this->turnCallStateText('turn')];
        $lines[] = $port['enable']
            ? $this->t('Порт: ', 'Port: ') . '<code>' . self::esc($this->turnPeer()) . '</code> (UDP)'
            : '⚠️ ' . $this->t('Порт не опубликован: клиенты не подключатся. Задайте порт.', 'The port is not published: clients cannot connect. Set a port.');
        $lines[] = $this->t('Назначение: ', 'Destination: ') . ($instance ? 'WireGuard 1' : 'WireGuard')
            . ($this->turnWgAmnezia($instance) ? ' (AmneziaWG)' : '') . $this->t(', клиентов: ', ', clients: ') . count($this->turnClientsOf($instance));
        $lines[] = $this->t('Ссылка на звонок VK: ', 'VK call link: ') . ($link !== '' ? '<code>' . self::esc($link) . '</code>' : '❌ ' . $this->t('не задана — подставьте свою в команду клиента', 'not set; put your own into the client command'));
        $text[] = implode("\n", $lines);
        $text[] = $this->t('Команда клиента:', 'Client command:') . "\n<code>" . self::esc($this->turnCommand()) . '</code>';
        $buttons = [
            [['text' => $this->t('Порт: ', 'Port: ') . ($port['enable'] ? $port['port'] : $this->t('не опубликован', 'not published')), 'callback_data' => '/turnPort'],
             ['text' => $this->t('Назначение: ', 'Destination: ') . ($instance ? 'WireGuard 1' : 'WireGuard'), 'callback_data' => '/turnTarget ' . ($instance ? 'wg' : 'wg1')]],
            [['text' => '🔗 ' . $this->t('Ссылка на звонок', 'Call link'), 'callback_data' => '/turnLink']],
        ];
        if ($link !== '') $buttons[1][] = ['text' => '🗑 ' . $this->t('Удалить ссылку', 'Delete link'), 'callback_data' => '/turnLinkDelete'];
        $buttons[] = [['text' => '👥 ' . $this->t('Профили клиентов', 'Client profiles'), 'callback_data' => '/turnClients 0']];
        $buttons[] = [['text' => '📖 ' . $this->t('Справка', 'Help'), 'callback_data' => '/turnHelp 0'],
            ['text' => '📱 ' . $this->t('Как подключить', 'How to connect'), 'callback_data' => '/turnHelp 2']];
        $buttons[] = [['text' => '🔄 ' . $this->t('Обновить', 'Refresh'), 'callback_data' => '/turn'], ['text' => $this->i18n('back'), 'callback_data' => '/menu']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    public function turnPortPrompt(): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $r = $this->send($this->input['chat'], $this->t('Новый UDP-порт TURN: 1024–65535. Откройте его и в firewall. Для отмены нажмите «Назад».', 'New TURN UDP port: 1024–65535. Open it in the firewall too. Tap Back to cancel.'),
            $this->input['message_id'], reply: '1024–65535');
        $this->stashReply($r, ['start_message' => $this->input['message_id'], 'callback' => 'turnPortSave', 'args' => []]);
    }

    public function turnPortSave($port): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $this->portsReturnTurn = true;
        try { $this->setPort($port, 'turn'); } finally { $this->portsReturnTurn = false; }
    }

    public function turnLinkPrompt(): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $r = $this->send($this->input['chat'], $this->t('Ссылка на звонок VK вида https://vk.com/call/join/… Создайте звонок в любом аккаунте VK и не завершайте его «для всех». Ссылка подставляется в команду клиента и в инструкции.',
            'A VK call link like https://vk.com/call/join/… Create a call in any VK account and do not end it “for everyone”. The link goes into the client command and the instructions.'),
            $this->input['message_id'], reply: 'https://vk.com/call/join/…');
        $this->stashReply($r, ['start_message' => $this->input['message_id'], 'callback' => 'turnLinkSave', 'args' => []]);
    }

    public function turnLinkSave($link): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $link = preg_replace('~\Ahttps://vk\.ru/~', 'https://vk.com/', trim((string) $link));
        if (!self::turnVkLinkValid($link)) {
            $this->send($this->input['chat'], '⚠️ ' . $this->t('Ссылка не сохранена: нужна ссылка на звонок VK вида https://vk.com/call/join/…', 'The link was not saved: a VK call link like https://vk.com/call/join/… is needed.'));
        } else {
            $this->pacConfUpdate(function (&$conf) use ($link) { $conf['turn_vk_link'] = $link; });
        }
        $this->turnMenu();
    }

    public function turnLinkDelete(): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $this->pacConfUpdate(function (&$conf) { unset($conf['turn_vk_link']); });
        $this->turnMenu();
    }

    private function turnWgAmnezia(int $instance): bool
    {
        return !empty($this->getPacConf()[($instance ? 'wg1_' : '') . 'amnezia']);
    }

    /** Клиенты выбранного WireGuard: индекс — тот же, что в меню WireGuard. */
    public function turnClientsOf(int $instance): array
    {
        $prev = $this->wg;
        $this->wg = $instance;
        try { $clients = $this->readClients(); } finally { $this->wg = $prev; }
        return array_filter($clients, static fn($c) => is_array($c) && is_array($c['interface'] ?? null));
    }

    /**
     * Отпечаток клиента для кнопок: удаление более раннего клиента
     * перенумеровывает массив, и старая кнопка по одному индексу выдала бы
     * чужой профиль с его ключом. 32 бита SHA-256 записи клиента.
     */
    public static function turnClientTag(array $client): string
    {
        return substr(hash('sha256', json_encode($client['interface'] ?? null)), 0, 8);
    }

    /** Профиль клиента для TURN: Endpoint — локальный клиент vk-turn-proxy, MTU 1280. */
    public function turnProfile(int $instance, int $index, bool $noVk = false, ?string $tag = null): ?array
    {
        // Кнопка прежнего назначения TURN (wg ↔ wg1) не выдаёт профиль.
        if ($tag !== null && ($instance ? 'wg1' : 'wg') !== $this->turnTarget()) return null;
        $prev = $this->wg;
        $this->wg = $instance;
        try {
            $client = $this->readClients()[$index] ?? null;
            if (!is_array($client) || !is_array($client['interface'] ?? null)) return null;
            if ($tag !== null && !hash_equals(self::turnClientTag($client), $tag)) return null;
            $conf = $this->createConfig($client);
            $name = $this->getName($client['interface']);
        } finally {
            $this->wg = $prev;
        }
        $out = []; $mtu = false;
        foreach (preg_split('~\R~', $conf) as $line) {
            if (preg_match('~\A(#\s*)?Endpoint\s*=~', $line, $m)) $line = ($m[1] ?? '') . 'Endpoint = ' . self::TURN_LISTEN;
            elseif (preg_match('~\AMTU\s*=~', $line)) { $line = 'MTU = ' . self::TURN_MTU; $mtu = true; }
            elseif ($noVk && preg_match('~\A(#\s*)?AllowedIPs\s*=\s*(.*)\z~', $line, $m)) {
                $line = ($m[1] ?? '') . 'AllowedIPs = ' . implode(', ', self::cidrExclude(explode(',', $m[2]), self::TURN_VK_RANGE));
            }
            $out[] = $line;
        }
        if (!$mtu && ($i = array_search('[Interface]', $out, true)) !== false) array_splice($out, $i + 1, 0, ['MTU = ' . self::TURN_MTU]);
        return ['name' => $name, 'conf' => implode(PHP_EOL, $out), 'off' => !empty($client['# off'])];
    }

    /** IPv4-сети из списка за вычетом одной сети; IPv6 и прочее — без изменений. */
    public static function cidrExclude(array $nets, string $exclude): array
    {
        $mask = static fn(int $p): int => $p === 0 ? 0 : (0xFFFFFFFF << (32 - $p)) & 0xFFFFFFFF;
        [$eip, $ep] = explode('/', $exclude) + [1 => '32'];
        $ep = (int) $ep;
        $e = ip2long($eip) & $mask($ep);
        $out = [];
        foreach ($nets as $net) {
            $net = trim($net);
            if ($net === '') continue;
            if (!preg_match('~\A([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/([0-9]{1,2}))?\z~D', $net, $m) || ip2long($m[1]) === false || (int) ($m[2] ?? 32) > 32) {
                $out[] = $net;
                continue;
            }
            $p = (int) ($m[2] ?? 32);
            $base = ip2long($m[1]) & $mask($p);
            if ($p >= $ep) {
                if (($base & $mask($ep)) !== $e) $out[] = $net;
                continue;
            }
            if (($e & $mask($p)) !== $base) { $out[] = $net; continue; }
            $parts = [];
            for ($i = $p + 1; $i <= $ep; $i++) $parts[(($e & $mask($i)) ^ (1 << (32 - $i))) & $mask($i)] = $i;
            ksort($parts);
            foreach ($parts as $address => $prefix) $out[] = long2ip($address) . "/$prefix";
        }
        return $out;
    }

    public function turnClients(int $page = 0): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $instance = $this->turnTarget() === 'wg1' ? 1 : 0;
        $clients = $this->turnClientsOf($instance);
        $pages = max(1, (int) ceil(count($clients) / self::TURN_PAGE));
        $page = max(0, min($page, $pages - 1));
        $text = [$this->t('<b>TURN · профили клиентов</b>', '<b>TURN · client profiles</b>'),
            $this->t('Клиенты ', 'Clients of ') . ($instance ? 'WireGuard 1' : 'WireGuard') . $this->t(' — назначения TURN. Профиль TURN — тот же ключ, но Endpoint ', ', the TURN destination. A TURN profile has the same key, but Endpoint ')
            . self::TURN_LISTEN . $this->t(' и MTU ', ' and MTU ') . self::TURN_MTU . $this->t('. Новых клиентов добавляйте в меню WireGuard.', '. Add new clients in the WireGuard menu.')];
        if (!$clients) $text[] = $this->t('Клиентов нет.', 'No clients.');
        $buttons = [];
        foreach (array_slice($clients, $page * self::TURN_PAGE, self::TURN_PAGE, true) as $index => $client) {
            $buttons[] = [['text' => (!empty($client['# off']) ? '⏸ ' : '') . $this->getName($client['interface']), 'callback_data' => "/turnClient $instance $index " . self::turnClientTag($client)]];
        }
        if ($pages > 1) {
            $nav = [];
            if ($page > 0) $nav[] = ['text' => '←', 'callback_data' => '/turnClients ' . ($page - 1)];
            $nav[] = ['text' => ($page + 1) . " / $pages", 'callback_data' => "/turnClients $page"];
            if ($page < $pages - 1) $nav[] = ['text' => '→', 'callback_data' => '/turnClients ' . ($page + 1)];
            $buttons[] = $nav;
        }
        $buttons[] = [['text' => $this->i18n('wg_title') . ($instance ? ' 1' : ''), 'callback_data' => "/changeWG $instance"], ['text' => $this->i18n('back'), 'callback_data' => '/turn']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    public function turnClient(int $instance, int $index, string $tag): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $profile = $this->turnProfile($instance, $index, false, $tag);
        if ($profile === null) { $this->turnClients(0); return; }
        $text = ['<b>TURN · ' . self::esc($profile['name']) . '</b>'];
        if ($profile['off']) $text[] = '⏸ ' . $this->t('Клиент выключен в меню WireGuard: подключиться он не сможет.', 'The client is off in the WireGuard menu: it cannot connect.');
        if ($this->turnWgAmnezia($instance)) $text[] = $this->t('Назначение работает как AmneziaWG: импортируйте профиль в AmneziaWG или AmneziaVPN.', 'The destination runs AmneziaWG: import the profile into AmneziaWG or AmneziaVPN.');
        $text[] = '<pre>' . self::esc($profile['conf']) . '</pre>';
        $text[] = $this->t("1. Импортируйте профиль.\n2. Запустите клиент vk-turn-proxy:", "1. Import the profile.\n2. Start the vk-turn-proxy client:")
            . "\n<code>" . self::esc($this->turnCommand()) . "</code>\n"
            . $this->t('3. Выведите приложение клиента из туннеля (исключения WireGuard) и включите WireGuard. Если исключения недоступны — профиль «без VK»: диапазон ', '3. Exclude the client app from the tunnel (WireGuard exclusions) and turn WireGuard on. Without exclusions use the “without VK” profile: the range ')
            . self::TURN_VK_RANGE . $this->t(' идёт мимо туннеля.', ' bypasses the tunnel.');
        $buttons = [
            [['text' => '📄 ' . $this->t('Файл', 'File'), 'callback_data' => "/turnDl $instance $index 0 $tag"], ['text' => '🔳 QR', 'callback_data' => "/turnQr $instance $index 0 $tag"]],
            [['text' => '📄 ' . $this->t('Файл без VK', 'File without VK'), 'callback_data' => "/turnDl $instance $index 1 $tag"], ['text' => '🔳 ' . $this->t('QR без VK', 'QR without VK'), 'callback_data' => "/turnQr $instance $index 1 $tag"]],
            [['text' => '📖 ' . $this->t('Справка', 'Help'), 'callback_data' => '/turnHelp 1'], ['text' => $this->i18n('back'), 'callback_data' => '/turnClients ' . intdiv($index, self::TURN_PAGE)]],
        ];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    public function turnSendProfile(int $instance, int $index, bool $noVk, bool $qr, string $tag): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $profile = $this->turnProfile($instance, $index, $noVk, $tag);
        if ($profile === null) { $this->turnClients(0); return; }
        $address = preg_match('~^Address = (\S+)~m', $profile['conf'], $m) ? $m[1] : '';
        $file = self::tunnelFileName($profile['name'], $address, $noVk ? 'tn-' : 't-');
        if ($qr) $this->sendQr($file, $profile['conf'], self::esc($profile['name']) . ' · TURN' . ($noVk ? $this->t(' без VK', ' without VK') : ''));
        else $this->upload("$file.conf", $profile['conf']);
    }

    /** Раздел справки с оглавлением: кнопка текущего раздела отмечена, «Назад» — в меню модуля. */
    private function turnCallHelpPage(string $module, array $pages, int $page): void
    {
        $page = max(0, min($page, count($pages) - 1));
        [$title, $body] = $pages[$page];
        $name = $module === 'turn' ? 'TURN · VK' : 'Call · whitelist-bypass';
        $text = '<b>' . $name . $this->t(' · справка', ' · help') . ' · ' . $title . '</b> (' . ($page + 1) . '/' . count($pages) . ")\n\n" . $body;
        $buttons = [];
        foreach ($pages as $i => $p) $buttons[] = ['text' => ($i === $page ? '• ' : '') . $p[0], 'callback_data' => '/' . $module . 'Help ' . $i];
        $buttons = array_chunk($buttons, 2);
        $buttons[] = [['text' => $this->i18n('back'), 'callback_data' => '/' . $module]];
        $this->update($this->input['chat'], $this->input['message_id'], $text, $buttons);
    }

    public function turnHelp(int $page = 0): void
    {
        if (!$this->turnCallOpen('turn')) return;
        $this->turnCallHelpPage('turn', TurnCallHelp::turn(fn($ru, $en) => $this->t($ru, $en), self::TURN_VERSION, self::TURN_VK_RANGE), $page);
    }

    public function callHelp(int $page = 0): void
    {
        if (!$this->turnCallOpen('call')) return;
        $this->turnCallHelpPage('call', TurnCallHelp::call(fn($ru, $en) => $this->t($ru, $en), self::CALL_VERSION), $page);
    }

    public function turnSetTarget(string $target): void
    {
        if (!$this->turnCallOpen('turn') || !in_array($target, ['wg', 'wg1'], true)) return;
        $dir = $this->turnDir();
        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) throw new RuntimeException('turn directory');
        // Содержимое не секретное: контейнер (nobody) только читает его.
        $tmp = "$dir/.target." . bin2hex(random_bytes(6));
        if (file_put_contents($tmp, "$target\n") !== strlen("$target\n") || !chmod($tmp, 0644) || !rename($tmp, "$dir/target")) {
            @unlink($tmp);
            throw new RuntimeException('turn target');
        }
        $this->turnMenu();
    }

    /** Публикация по умолчанию при первом включении модуля, как у wg: без порта TURN бесполезен. */
    public function turnEnsurePort(): void
    {
        $f = $this->composeOverridePath();
        // Неразборчивый файл — отказ до записи (исключение): иначе пропали бы соседние разделы.
        [$c, $overrides] = $snapshot = $this->composeOverrideRead($f);
        // Решает ключ ports, а не наличие раздела: раздел с одним restart
        // публикации не даёт. Явный пустой список — решение администратора.
        if (is_array($c['services']['turn'] ?? null) && array_key_exists('ports', $c['services']['turn'])) return;
        $c['services']['turn']['ports'] = ['56000:56000/udp'];
        // Порт не записан — модуль не включаем: TURN без публикации бесполезен.
        try { $this->composeOverrideWrite($f, $c, $overrides, $snapshot); }
        catch (RuntimeException $error) { throw new RuntimeException('turn port', 0, $error); }
    }

    // ── Call ────────────────────────────────────────────────────────────────

    public function callConfig(): array
    {
        $raw = @file_get_contents($this->callDir() . '/call.json');
        $conf = is_string($raw) ? json_decode($raw, true) : null;
        $conf = is_array($conf) ? $conf : [];
        $devices = [];
        foreach (is_array($conf['devices'] ?? null) ? $conf['devices'] : [] as $d) {
            if (is_array($d) && is_string($d['id'] ?? null) && preg_match('~\A[0-9a-f]{8}\z~', $d['id'])
                && is_string($d['name'] ?? null) && self::callNameValid($d['name'])) $devices[] = ['id' => $d['id'], 'name' => $d['name']];
        }
        return ['platform' => is_string($conf['platform'] ?? null) && isset(self::CALL_PLATFORMS[$conf['platform']]) ? $conf['platform'] : 'vk',
            'resources' => in_array($conf['resources'] ?? null, self::CALL_RESOURCES, true) ? $conf['resources'] : 'moderate',
            'devices' => array_slice($devices, 0, self::CALL_DEVICES_MAX)];
    }

    public static function callNameValid(string $name): bool
    {
        return preg_match('~\A[\p{L}\p{N}][\p{L}\p{N} ._-]{0,31}\z~u', $name) === 1;
    }

    /** Файл для контейнера: 0600, владелец nobody (контейнер работает от него). */
    private function callWrite(string $name, string $body): void
    {
        $dir = $this->callDir();
        if (!is_dir($dir) && !@mkdir($dir, 0750, true)) throw new RuntimeException('call directory');
        $old = umask(0077);
        try {
            $tmp = "$dir/.$name." . bin2hex(random_bytes(6));
            if (file_put_contents($tmp, $body) !== strlen($body)) { @unlink($tmp); throw new RuntimeException('call write'); }
            // posix в образе php нет: свежий файл принадлежит действующему uid процесса.
            // От root без chown контейнер (nobody) не прочтёт файл 0600.
            if (fileowner($tmp) === 0 && !chown($tmp, self::CALL_UID)) { @unlink($tmp); throw new RuntimeException('call write'); }
            if (!rename($tmp, "$dir/$name")) { @unlink($tmp); throw new RuntimeException('call write'); }
        } finally {
            umask($old);
        }
    }

    private function callSave(array $conf): void
    {
        $this->callWrite('call.json', json_encode($conf, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n");
    }

    /**
     * Чтение, изменение и запись call.json под одним замком: запросы
     * администратора идут параллельно, и без замка последняя запись вернула бы
     * удалённое устройство или потеряла добавленное. $fn меняет копию и
     * возвращает результат; файл пишется, только если копия изменилась.
     */
    private function callUpdate(callable $fn): mixed
    {
        $dir = $this->callDir();
        if (!is_dir($dir) && !@mkdir($dir, 0750, true)) throw new RuntimeException('call directory');
        $lock = @fopen("$dir/.call.lock", 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('call lock');
        try {
            $conf = $this->callConfig();
            $before = $conf;
            $result = $fn($conf);
            if ($conf !== $before) $this->callSave($conf);
            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function callLink(string $id): string
    {
        if (!preg_match('~\A[0-9a-f]{8}\z~', $id)) return '';
        // creator дописывает ссылку при каждом запуске: как и start_call.sh,
        // берём последнюю корректную строку (файл между запусками — одна строка).
        $file = $this->callDir() . "/state/$id.link";
        $size = (int) @filesize($file);
        $raw = (string) @file_get_contents($file, false, null, max(0, $size - 4096), 4096);
        foreach (array_reverse(preg_split('~\R~', $raw)) as $line) {
            if (preg_match('~\A(?:https://|wbstream://)[A-Za-z0-9._\~:/?#=&%+-]{1,255}\z~', $line)) return $line;
        }
        return '';
    }

    public function callCookiesPresent(string $platform): bool
    {
        return isset(self::CALL_PLATFORMS[$platform]) && @filesize($this->callDir() . "/cookies-$platform.json") > 0;
    }

    /**
     * Состояние creator устройства по его выводу (start_call.sh пишет stdout в
     * state/<id>.out): последняя запись решает — звонок создан или платформа
     * отвергла cookies.
     */
    public function callDeviceState(string $id): string
    {
        if (!preg_match('~\A[0-9a-f]{8}\z~', $id)) return 'creating';
        $tail = '';
        $size = 0;
        $file = $this->callDir() . "/state/$id.out";
        if (is_file($file) && ($h = @fopen($file, 'rb'))) {
            $size = (int) @filesize($file);
            // Файл до 64 КиБ плюс строка «== exit»: запас, чтобы не отрезать отметку запуска.
            if ($size > 131072) fseek($h, -131072, SEEK_END);
            $tail = (string) stream_get_contents($h, 131072);
            fclose($h);
        }
        // start_call.sh отмечает границы запуска: «== start» и «== exit <код>».
        // Решает текущий запуск; после его выхода сохранённая ссылка не значит «готово».
        $run = ($start = strrpos($tail, "== start\n")) !== false ? substr($tail, $start) : $tail;
        $auth = strrpos($run, 'STATUS:AUTH_ERROR:');
        $created = strrpos($run, 'CALL CREATED');
        $exit = strrpos($run, "\n== exit ");
        if ($auth !== false && ($created === false || $auth > $created)) {
            return str_starts_with(substr($run, $auth + 18, 19), 'INVALID_CREDENTIALS') ? 'auth_invalid' : 'auth_expired';
        }
        if ($exit !== false || ($start === false && $size > 131072) || ($start !== false && $created === false)) return 'creating';
        if (str_starts_with($run, "== start\n== supervised\n") && (int) @filemtime($file) < time() - 30) return 'creating';
        // Без отметок (вывод прежней версии) — как раньше, по ссылке.
        return $this->callLink($id) !== '' ? 'ready' : 'creating';
    }

    private function callStateText(string $state): string
    {
        return match ($state) {
            'ready' => '✅',
            'auth_invalid' => '❌ ' . $this->t('платформа отвергла вход', 'the platform rejected the login'),
            'auth_expired' => '❌ ' . $this->t('cookies истекли', 'cookies expired'),
            'no_cookies' => '❌ ' . $this->t('нет cookies — загрузите их, без них звонок не создаётся', 'no cookies; upload them, without them no call is created'),
            default => '⏳ ' . $this->t('звонок создаётся', 'the call is being created'),
        };
    }

    public function callMenu(): void
    {
        if (!$this->turnCallOpen('call')) return;
        $conf = $this->callConfig();
        $p = $conf['platform'];
        $text = ['<b>📞 Call · whitelist-bypass</b> (' . self::CALL_VERSION . ')'];
        $text[] = $this->t('Туннель через видеозвонок: сервер входит в звонок участником, телефон пользователя — вторым. Трафик выходит в интернет с адреса сервера. Подробнее — «Справка».',
            'A tunnel through a video call: the server joins the call as a participant, the user phone joins as the second one. Traffic leaves to the internet from the server address. Details: “Help”.');
        $cookies = $this->callCookiesPresent($p);
        $text[] = implode("\n", [
            $this->t('Состояние: ', 'State: ') . $this->turnCallStateText('call'),
            $this->t('Платформа: ', 'Platform: ') . self::CALL_PLATFORMS[$p],
            'Cookies: ' . ($cookies ? '✅ ' . $this->t('загружены', 'uploaded') : '❌ ' . $this->t('нет — звонки не создаются', 'none, calls are not created')),
            $this->t('Ресурсы: ', 'Resources: ') . $conf['resources'],
        ]);
        $lines = []; $compact = []; $auth = false;
        foreach ($conf['devices'] as $i => $d) {
            $state = $cookies ? $this->callDeviceState($d['id']) : 'no_cookies';
            $auth = $auth || str_starts_with($state, 'auth_');
            $link = $state === 'ready' ? $this->callLink($d['id']) : '';
            $prefix = ($i + 1) . '. ' . self::esc($d['name']) . ': ';
            $compact[] = $status = $prefix . $this->callStateText($state);
            $lines[] = $link !== '' ? $prefix . '<code>' . self::esc($link) . '</code>' : $status;
        }
        // При 16 длинных ссылках список превышает предел одного сообщения Telegram.
        if (mb_strlen(implode("\n", $lines)) > 3200) {
            $lines = $compact;
            $text[] = $this->t('Откройте устройство, чтобы получить ссылку.', 'Open a device to get its link.');
        }
        $text[] = $lines ? implode("\n", $lines) : $this->t('Устройств нет. Добавьте устройство — сервер создаст для него звонок.', 'No devices. Add a device and the server creates a call for it.');
        if ($auth) $text[] = '⚠️ ' . $this->t('Войдите в аккаунт в десктопном Creator заново, выгрузите cookies (Export Cookies) и загрузите их сюда.', 'Log in again in the desktop Creator, export the cookies (Export Cookies) and upload them here.');
        $buttons = [[]];
        foreach (self::CALL_PLATFORMS as $key => $label) $buttons[0][] = ['text' => ($key === $p ? '✅ ' : '') . $label, 'callback_data' => "/callPlatform $key"];
        $buttons[] = [['text' => $this->t('Загрузить cookies', 'Upload cookies'), 'callback_data' => '/callCookies'],
            ['text' => $this->t('Удалить cookies ', 'Delete cookies of ') . self::CALL_PLATFORMS[$p], 'callback_data' => "/callCookiesDelete $p"]];
        foreach (array_chunk($conf['devices'], 2) as $chunk) {
            $buttons[] = array_map(fn($d) => ['text' => '📱 ' . $d['name'], 'callback_data' => "/callDev {$d['id']}"], $chunk);
        }
        $row = [];
        if (count($conf['devices']) < self::CALL_DEVICES_MAX) $row[] = ['text' => '+ ' . $this->t('устройство', 'device'), 'callback_data' => '/callDevice'];
        $next = self::CALL_RESOURCES[(array_search($conf['resources'], self::CALL_RESOURCES, true) + 1) % count(self::CALL_RESOURCES)];
        $row[] = ['text' => $this->t('Ресурсы: ', 'Resources: ') . $conf['resources'], 'callback_data' => "/callResources $next"];
        $buttons[] = $row;
        $buttons[] = [['text' => '📖 ' . $this->t('Справка', 'Help'), 'callback_data' => '/callHelp 0'],
            ['text' => '📱 ' . $this->t('Как подключить', 'How to connect'), 'callback_data' => '/callHelp 3']];
        $buttons[] = [['text' => '🔄 ' . $this->t('Обновить', 'Refresh'), 'callback_data' => '/call'], ['text' => $this->i18n('back'), 'callback_data' => '/menu']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    private function callDeviceFind(string $id): ?array
    {
        foreach ($this->callConfig()['devices'] as $d) if ($d['id'] === $id) return $d;
        return null;
    }

    public function callDeviceMenu(string $id): void
    {
        if (!$this->turnCallOpen('call')) return;
        $device = $this->callDeviceFind($id);
        if ($device === null) { $this->callMenu(); return; }
        $conf = $this->callConfig();
        $state = $this->callCookiesPresent($conf['platform']) ? $this->callDeviceState($id) : 'no_cookies';
        $link = $state === 'ready' ? $this->callLink($id) : '';
        $text = ['<b>📞 ' . self::esc($device['name']) . '</b> · ' . self::CALL_PLATFORMS[$conf['platform']]];
        $text[] = $link !== ''
            ? $this->t('Ссылка на звонок:', 'Call link:') . "\n<code>" . self::esc($link) . '</code>'
            : $this->callStateText($state);
        $text[] = $this->t('Вставьте ссылку в приложение whitelist-bypass (Main → Paste или скан QR → Save call → Connect). Ссылка работает как пропуск: звонок обслуживает одного участника, и тот, кто узнал ссылку, может подключиться вместо владельца. Если ссылка утекла — «Новая ссылка».',
            'Put the link into the whitelist-bypass app (Main → Paste or scan the QR → Save call → Connect). The link works like a pass: the call serves one participant, and anyone who learns the link can connect instead of the owner. If it leaked, use “New link”.');
        $buttons = [];
        if ($link !== '') $buttons[] = [['text' => '🔳 QR', 'callback_data' => "/callQr $id"]];
        $buttons[] = [['text' => '🔁 ' . $this->t('Новая ссылка', 'New link'), 'callback_data' => "/callRenew $id"], ['text' => '❌ ' . $this->i18n('delete'), 'callback_data' => "/callDeviceDelete $id"]];
        $buttons[] = [['text' => '🔄 ' . $this->t('Обновить', 'Refresh'), 'callback_data' => "/callDev $id"], ['text' => $this->i18n('back'), 'callback_data' => '/call']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    /** Новый id — новый звонок: creator прежнего id останавливается, его ссылку start_call.sh удаляет. */
    public function callDeviceRenew(string $id): void
    {
        if (!$this->turnCallOpen('call')) return;
        $new = $this->callUpdate(static function (array &$conf) use ($id) {
            $new = $id;
            foreach ($conf['devices'] as $i => $d) if ($d['id'] === $id) $conf['devices'][$i]['id'] = $new = bin2hex(random_bytes(4));
            return $new;
        });
        $new !== $id ? $this->callDeviceMenu($new) : $this->callMenu();
    }

    public function callQr(string $id): void
    {
        if (!$this->turnCallOpen('call')) return;
        $device = $this->callDeviceFind($id);
        $ready = $device && $this->callCookiesPresent($this->callConfig()['platform']) && $this->callDeviceState($id) === 'ready';
        $link = $ready ? $this->callLink($id) : '';
        if ($link === '') { $this->callMenu(); return; }
        $this->sendQr('call-' . $id, $link, self::esc($device['name']) . ' · whitelist-bypass');
    }

    public function callSetResources(string $mode): void
    {
        if (!$this->turnCallOpen('call') || !in_array($mode, self::CALL_RESOURCES, true)) return;
        $this->callUpdate(static function (array &$conf) use ($mode) { $conf['resources'] = $mode; });
        $this->callMenu();
    }

    public function callSetPlatform(string $platform): void
    {
        if (!$this->turnCallOpen('call') || !isset(self::CALL_PLATFORMS[$platform])) return;
        $this->callUpdate(static function (array &$conf) use ($platform) {
            if ($conf['platform'] === $platform) return;
            // Ссылки прежней платформы для новой не годятся: звонки создаются заново.
            foreach ($conf['devices'] as $i => $d) $conf['devices'][$i]['id'] = bin2hex(random_bytes(4));
            $conf['platform'] = $platform;
        });
        $this->callMenu();
    }

    public function callDevicePrompt(): void
    {
        if (!$this->turnCallOpen('call')) return;
        $r = $this->send($this->input['chat'], $this->t('Имя устройства (до 32 символов: буквы, цифры, пробел, . _ -)', 'Device name (up to 32 characters: letters, digits, space, . _ -)'),
            $this->input['message_id'], reply: $this->t('имя устройства', 'device name'));
        $this->stashReply($r, ['start_message' => $this->input['message_id'], 'callback' => 'callDeviceAdd', 'args' => []]);
    }

    public function callDeviceAdd($name): void
    {
        if (!$this->turnCallOpen('call')) return;
        $name = trim((string) $name);
        $added = self::callNameValid($name) && $this->callUpdate(static function (array &$conf) use ($name) {
            if (count($conf['devices']) >= self::CALL_DEVICES_MAX) return false;
            $conf['devices'][] = ['id' => bin2hex(random_bytes(4)), 'name' => $name];
            return true;
        });
        if (!$added) {
            $this->send($this->input['chat'], '⚠️ ' . $this->t('Устройство не добавлено: неверное имя или уже 16 устройств.', 'The device was not added: invalid name or already 16 devices.'));
            $this->callMenu();
            return;
        }
        $this->callMenu();
    }

    public function callDeviceDelete(string $id): void
    {
        if (!$this->turnCallOpen('call')) return;
        $this->callUpdate(static function (array &$conf) use ($id) {
            $conf['devices'] = array_values(array_filter($conf['devices'], static fn($d) => $d['id'] !== $id));
        });
        $this->callMenu();
    }

    public function callCookiesPrompt(): void
    {
        if (!$this->turnCallOpen('call')) return;
        $p = $this->callConfig()['platform'];
        $file = ['vk' => 'cookies-vk.json', 'telemost' => 'cookies-yandex.json', 'wbstream' => 'cookies-wbstream.json'][$p];
        $r = $this->send($this->input['chat'], $this->t("Отправьте файл $file из архива cookies.zip десктопного Creator (до 256 КиБ). Содержимое не показывается; файл проходит через Telegram, и сообщение с ним бот попробует удалить из чата — если не выйдет, предупредит.",
            "Send the file $file from the cookies.zip archive of the desktop Creator (up to 256 KiB). The content is not shown; the file passes through Telegram, and the bot tries to delete the message with it from the chat; if that fails, it warns you."),
            $this->input['message_id'], reply: 'cookies');
        $this->stashReply($r, ['start_message' => $this->input['message_id'], 'callback' => 'callCookiesUpload', 'args' => [$p]]);
    }

    /** Cookies: только JSON-список cookie (или {"cookies": [...]}), только скалярные поля; содержимое не выводится. */
    public static function callCookiesNormalize(string $raw): ?string
    {
        if ($raw === '' || strlen($raw) > self::CALL_COOKIES_MAX) return null;
        $json = json_decode($raw, true, 8);
        if (is_array($json) && !array_is_list($json) && is_array($json['cookies'] ?? null)) $json = $json['cookies'];
        if (!is_array($json) || !array_is_list($json) || !$json || count($json) > 500) return null;
        $result = [];
        foreach ($json as $cookie) {
            if (!is_array($cookie) || !is_string($cookie['name'] ?? null) || !is_string($cookie['value'] ?? null)
                || $cookie['name'] === '' || strlen($cookie['name']) > 256 || strlen($cookie['value']) > 8192) return null;
            $result[] = array_filter($cookie, static fn($v, $k) => is_string($k) && strlen($k) <= 32 && (is_scalar($v) || $v === null), ARRAY_FILTER_USE_BOTH);
        }
        return json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    }

    /** Ответ на запрос cookies: обработчик ответа передаёт текст сообщения первым, платформу — из запроса. */
    public function callCookiesUpload($text, string $platform): void
    {
        if (!$this->turnCallOpen('call') || !isset(self::CALL_PLATFORMS[$platform])) return;
        $body = null;
        if (!empty($this->input['file_id']) && ($r = $this->telegramGetFile((string) $this->input['file_id']))
            && !empty($r['ok']) && is_string($path = $r['result']['file_path'] ?? null) && (int) ($r['result']['file_size'] ?? 0) <= self::CALL_COOKIES_MAX) {
            // В адресе файла — токен бота: telegramFile() его не журналирует.
            $raw = $this->telegramFile($path, self::CALL_COOKIES_MAX);
            $body = is_string($raw) ? self::callCookiesNormalize($raw) : null;
        }
        if ($body === null) {
            $this->send($this->input['chat'], '⚠️ ' . $this->t('Cookies не сохранены: нужен JSON-файл cookies из Creator до 256 КиБ.', 'Cookies were not saved: a cookies JSON file from Creator up to 256 KiB is needed.'));
        } else {
            $this->callWrite("cookies-$platform.json", $body);
            // reply() удаляет сообщение с файлом до вызова; Telegram может отказать.
            $this->send($this->input['chat'], $this->replyMessageDeleted
                ? '✅ ' . $this->t('Cookies сохранены, сообщение с файлом удалено из чата.', 'Cookies saved; the message with the file was deleted from the chat.')
                : '⚠️ ' . $this->t('Cookies сохранены, но сообщение с файлом не удалось удалить из чата: удалите его сами — в нём действующий сеанс аккаунта.',
                    'Cookies saved, but the message with the file could not be deleted from the chat: delete it yourself, it holds a live account session.'));
        }
        $this->callMenu();
    }

    public function callCookiesDelete(string $platform): void
    {
        if (!$this->turnCallOpen('call')) return;
        // Старое меню без платформы и кнопки прошлой платформы только обновляют меню.
        $p = $this->callConfig()['platform'];
        if ($platform !== $p) { $this->callMenu(); return; }
        $file = $this->callDir() . "/cookies-$p.json";
        if (is_file($file) && !@unlink($file)) {
            $this->send($this->input['chat'], '⚠️ ' . $this->t('Не удалось удалить cookies ', 'Could not delete the cookies of ') . self::CALL_PLATFORMS[$p] . '.');
        }
        $this->callMenu();
    }
}
