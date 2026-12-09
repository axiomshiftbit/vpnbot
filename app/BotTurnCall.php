<?php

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

    private function turnDir(): string { return dirname($this->protocolModulesFile) . '/turn'; }
    private function callDir(): string { return dirname($this->protocolModulesFile) . '/call'; }

    public function turnTarget(): string
    {
        return trim((string) @file_get_contents($this->turnDir() . '/target')) === 'wg1' ? 'wg1' : 'wg';
    }

    public function turnMenu(): void
    {
        if (!$this->admin) return;
        $port = $this->getPorts()['turn'] ?? ['enable' => false, 'port' => 56000];
        $target = $this->turnTarget();
        $address = ($this->getPacConf()['domain'] ?? '') ?: $this->ip;
        $text = [$this->t('Настройки → Протоколы → TURN · VK', 'Settings → Protocols → TURN · VK')];
        $text[] = $this->t('Клиент подключается к TURN-серверам звонков VK по ссылке на звонок, VK пересылает поток на этот сервер, отсюда — в WireGuard. Нужен клиент vk-turn-proxy на устройстве.',
            'The client connects to the TURN servers of VK calls using a call link; VK forwards the stream to this server and on to WireGuard. The device needs a vk-turn-proxy client.');
        $text[] = $port['enable']
            ? $this->t('Адрес для клиента: ', 'Address for the client: ') . '<code>' . self::esc("$address:{$port['port']}") . '</code> (UDP)'
            : '⚠️ ' . $this->t('Порт не опубликован: клиенты не подключатся. Задайте порт.', 'The port is not published: clients cannot connect. Set a port.');
        $text[] = $this->t('Назначение: ', 'Destination: ') . ($target === 'wg1' ? 'WireGuard 1' : 'WireGuard');
        $text[] = $this->t("Настройка клиента:\n1. В профиле WireGuard этого сервера замените Endpoint на <code>127.0.0.1:9000</code>, MTU 1280.\n2. Клиент vk-turn-proxy: <code>client -peer АДРЕС:ПОРТ -vk-link ССЫЛКА_НА_ЗВОНОК -listen 127.0.0.1:9000</code>, приложение клиента — в исключения WireGuard.\nСсылку на звонок VK создаёт любой аккаунт VK; звонок не завершайте «для всех».",
            "Client setup:\n1. In the WireGuard profile of this server set Endpoint to <code>127.0.0.1:9000</code>, MTU 1280.\n2. The vk-turn-proxy client: <code>client -peer ADDRESS:PORT -vk-link CALL_LINK -listen 127.0.0.1:9000</code>; exclude the client app from WireGuard.\nAny VK account can create the call link; do not end the call “for everyone”.");
        $buttons = [
            [['text' => $this->t('Порт: ', 'Port: ') . ($port['enable'] ? $port['port'] : $this->t('не опубликован', 'not published')), 'callback_data' => '/changePort turn']],
            [['text' => $this->t('Назначение: ', 'Destination: ') . ($target === 'wg1' ? 'WireGuard 1' : 'WireGuard'), 'callback_data' => '/turnTarget ' . ($target === 'wg1' ? 'wg' : 'wg1')]],
            [['text' => $this->i18n('back'), 'callback_data' => '/protocolModules']],
        ];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    public function turnSetTarget(string $target): void
    {
        if (!$this->admin || !in_array($target, ['wg', 'wg1'], true)) return;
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
        $content = is_file($f) ? file_get_contents($f) : '';
        $c = $content !== '' ? (yaml_parse($content) ?: []) : [];
        if (array_key_exists('turn', $c['services'] ?? [])) return;
        $overrides = $this->detectComposeOverrides($content);
        $c['services']['turn']['ports'] = ['56000:56000/udp'];
        $body = $this->emitComposeWithOverrides($c, $overrides);
        // Порт не записан — модуль не включаем: TURN без публикации бесполезен.
        if (@file_put_contents($f, $body) !== strlen($body)) throw new RuntimeException('turn port');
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
        return ['platform' => isset(self::CALL_PLATFORMS[$conf['platform'] ?? '']) ? $conf['platform'] : 'vk',
            'resources' => 'moderate', 'devices' => array_slice($devices, 0, self::CALL_DEVICES_MAX)];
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

    public function callLink(string $id): string
    {
        if (!preg_match('~\A[0-9a-f]{8}\z~', $id)) return '';
        $link = trim((string) @file_get_contents($this->callDir() . "/state/$id.link", false, null, 0, 512));
        return preg_match('~\A(?:https://|wbstream://)[A-Za-z0-9._\~:/?#=&%+-]{1,256}\z~', $link) ? $link : '';
    }

    public function callCookiesPresent(string $platform): bool
    {
        return isset(self::CALL_PLATFORMS[$platform]) && @filesize($this->callDir() . "/cookies-$platform.json") > 0;
    }

    public function callMenu(): void
    {
        if (!$this->admin) return;
        $conf = $this->callConfig();
        $p = $conf['platform'];
        $text = [$this->t('Настройки → Протоколы → Call · whitelist-bypass', 'Settings → Protocols → Call · whitelist-bypass')];
        $text[] = $this->t('Туннель через звонок: сервер входит в звонок как участник, телефон пользователя (приложение whitelist-bypass, joiner) — вторым. Трафик пользователя выходит в интернет с адреса этого сервера. Одна ссылка — одно устройство.',
            'A tunnel through a call: the server joins the call as a participant, the user phone (whitelist-bypass app, joiner) joins as the second one. The user traffic leaves to the internet from this server address. One link serves one device.');
        $text[] = '⚠️ ' . $this->t('Нужен вход в аккаунт платформы (файл cookies из десктопного Creator, кнопка Export Cookies). Платформа может заблокировать аккаунт за звонки с адреса дата-центра: используйте отдельный аккаунт. Cookies хранятся только на сервере, не показываются и не входят в резервную копию.',
            'A platform account login is needed (the cookies file from the desktop Creator, Export Cookies button). The platform may ban an account for calls from a data-centre address: use a separate account. Cookies stay on the server only; they are never shown and are not included in backups.');
        $text[] = $this->t('Платформа: ', 'Platform: ') . self::CALL_PLATFORMS[$p] . ' · cookies: '
            . ($this->callCookiesPresent($p) ? '✅ ' . $this->t('загружены', 'uploaded') : '❌ ' . $this->t('нет — звонки не создаются', 'none, calls are not created'));
        $lines = [];
        foreach ($conf['devices'] as $i => $d) {
            $link = $this->callLink($d['id']);
            $lines[] = ($i + 1) . '. ' . self::esc($d['name']) . ': ' . ($link !== '' ? '<code>' . self::esc($link) . '</code>' : '⏳ ' . $this->t('ссылка создаётся', 'the link is being created'));
        }
        $text[] = $lines ? implode("\n", $lines) : $this->t('Устройств нет. Добавьте устройство — сервер создаст для него звонок.', 'No devices. Add a device and the server creates a call for it.');
        $buttons = [[]];
        foreach (self::CALL_PLATFORMS as $key => $label) $buttons[0][] = ['text' => ($key === $p ? '✅ ' : '') . $label, 'callback_data' => "/callPlatform $key"];
        $buttons[] = [['text' => $this->t('Загрузить cookies', 'Upload cookies'), 'callback_data' => '/callCookies'],
            ['text' => $this->t('Удалить cookies', 'Delete cookies'), 'callback_data' => '/callCookiesDelete']];
        if (count($conf['devices']) < self::CALL_DEVICES_MAX) $buttons[] = [['text' => '+ ' . $this->t('устройство', 'device'), 'callback_data' => '/callDevice']];
        foreach (array_chunk($conf['devices'], 3) as $chunk) {
            $buttons[] = array_map(fn($d) => ['text' => '❌ ' . $d['name'], 'callback_data' => "/callDeviceDelete {$d['id']}"], $chunk);
        }
        $buttons[] = [['text' => '🔄 ' . $this->t('Обновить', 'Refresh'), 'callback_data' => '/call']];
        $buttons[] = [['text' => $this->i18n('back'), 'callback_data' => '/protocolModules']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $buttons);
    }

    public function callSetPlatform(string $platform): void
    {
        if (!$this->admin || !isset(self::CALL_PLATFORMS[$platform])) return;
        $conf = $this->callConfig();
        if ($conf['platform'] !== $platform) {
            // Ссылки прежней платформы для новой не годятся: звонки создаются заново.
            foreach ($conf['devices'] as $i => $d) $conf['devices'][$i]['id'] = bin2hex(random_bytes(4));
            $conf['platform'] = $platform;
            $this->callSave($conf);
        }
        $this->callMenu();
    }

    public function callDevicePrompt(): void
    {
        if (!$this->admin) return;
        $r = $this->send($this->input['chat'], $this->t('Имя устройства (до 32 символов: буквы, цифры, пробел, . _ -)', 'Device name (up to 32 characters: letters, digits, space, . _ -)'),
            $this->input['message_id'], reply: $this->t('имя устройства', 'device name'));
        $this->stashReply($r, ['start_message' => $this->input['message_id'], 'callback' => 'callDeviceAdd', 'args' => []]);
    }

    public function callDeviceAdd($name): void
    {
        if (!$this->admin) return;
        $name = trim((string) $name);
        $conf = $this->callConfig();
        if (!self::callNameValid($name) || count($conf['devices']) >= self::CALL_DEVICES_MAX) {
            $this->send($this->input['chat'], '⚠️ ' . $this->t('Устройство не добавлено: неверное имя или уже 16 устройств.', 'The device was not added: invalid name or already 16 devices.'));
            $this->callMenu();
            return;
        }
        $conf['devices'][] = ['id' => bin2hex(random_bytes(4)), 'name' => $name];
        $this->callSave($conf);
        $this->callMenu();
    }

    public function callDeviceDelete(string $id): void
    {
        if (!$this->admin) return;
        $conf = $this->callConfig();
        $conf['devices'] = array_values(array_filter($conf['devices'], static fn($d) => $d['id'] !== $id));
        $this->callSave($conf);
        $this->callMenu();
    }

    public function callCookiesPrompt(): void
    {
        if (!$this->admin) return;
        $p = $this->callConfig()['platform'];
        $file = ['vk' => 'cookies-vk.json', 'telemost' => 'cookies-yandex.json', 'wbstream' => 'cookies-wbstream.json'][$p];
        $r = $this->send($this->input['chat'], $this->t("Отправьте файл $file из архива cookies.zip десктопного Creator (до 256 КиБ). Содержимое не показывается, сообщение с файлом бот удалит из чата.",
            "Send the file $file from the cookies.zip archive of the desktop Creator (up to 256 KiB). The content is not shown; the bot deletes the message with the file from the chat."),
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
        if (!$this->admin || !isset(self::CALL_PLATFORMS[$platform])) return;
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
            $this->send($this->input['chat'], '✅ ' . $this->t('Cookies сохранены, сообщение с файлом удалено из чата.', 'Cookies saved; the message with the file was deleted from the chat.'));
        }
        $this->callMenu();
    }

    public function callCookiesDelete(): void
    {
        if (!$this->admin) return;
        foreach (array_keys(self::CALL_PLATFORMS) as $p) @unlink($this->callDir() . "/cookies-$p.json");
        $this->callMenu();
    }
}
