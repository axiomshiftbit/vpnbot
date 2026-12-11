<?php
require_once __DIR__ . '/DeviceProfileCrypto.php';

trait BotDeviceSubscriptions
{
    private const DEVICE_INVITE_TTL = 900;
    /** Administrator-owned places serve people without Telegram: the link travels by other means. */
    private const DEVICE_ADMIN_INVITE_TTL = 86400;
    /** Set when an HTTP request registers a device; the owner is notified after the reply. */
    private ?array $devicePendingNotice = null;

    /** Telegram clients may send "/cmd@bot", line breaks or repeated spaces. Only device commands are rewritten. */
    private static function deviceCommandText(string $message): string
    {
        if (!preg_match('~^/(?:devices?|deviceAdmin|devicegrant|deviceage|deviceprizrak|devicehwid|agekey)(?=[@\s]|$)~D', $message)) return $message;
        $message = preg_replace('~^(/[A-Za-z]+)@[A-Za-z0-9_]{3,64}(?=\s|$)~D', '$1', $message);
        return trim(preg_replace('~\s+~u', ' ', $message));
    }

    private function publicAgeKeyHint(): string
    {
        return $this->t('В личном чате с ботом замените ПУБЛИЧНЫЙ_КЛЮЧ в команде на весь публичный ключ с устройства, включая начало age1pq1 или age1. Секретный ключ оставьте в приложении.', 'In your private chat with the bot, replace PUBLIC_KEY in the command with the complete public key from your device, including its age1pq1 or age1 prefix. Keep the secret key in the app.');
    }

    private function publicAgeKeyCommand(string $command, string $id): string
    {
        return '<code>/' . $command . ' ' . $id . ' ' . $this->t('ПУБЛИЧНЫЙ_КЛЮЧ', 'PUBLIC_KEY') . '</code>';
    }

    /** Resolves the relay name case-insensitively and explains a rejected grant. */
    private function deviceGrantProblem(string $name, string &$relay): string
    {
        if (!preg_match('~^[\p{L}\p{N} _.-]{1,48}$~uD', $name) || trim($name) === '') {
            return $this->t('Название устройства: до 48 букв, цифр, пробелов и символов _ . -', 'Device name: up to 48 letters, digits, spaces and _ . - characters.');
        }
        if ($relay === '') return '';
        $routes = $this->getPacConf()['relays'] ?? [];
        if (!isset($routes[$relay])) {
            $same = array_values(array_filter(array_keys($routes), static fn($key) => mb_strtolower((string) $key) === mb_strtolower($relay)));
            if (count($same) === 1) $relay = (string) $same[0];
        }
        $names = implode(', ', array_map(static fn($key) => '<code>' . self::esc((string) $key) . '</code>', array_keys($routes)));
        if (!isset($routes[$relay])) {
            return $this->t('Релей «', 'Relay “') . self::esc($relay) . $this->t('» не найден. ', '” was not found. ')
                . ($names === '' ? $this->t('Релеи не настроены: уберите часть после |.', 'No relays are configured: remove the part after |.')
                    : $this->t('Настроенные релеи: ', 'Configured relays: ') . $names);
        }
        if (!$this->deviceRelayReady($relay, $routes)) {
            return $this->t('У релея «', 'Relay “') . self::esc($relay) . $this->t('» нет TCP-адреса для VLESS. Задайте адрес релея или выберите другой.', '” has no TCP address for VLESS. Set its address or choose another relay.');
        }
        return '';
    }

    /** Descriptive headers of the registering app. They help the owner recognise the device. */
    private static function deviceRequestInfo(): array
    {
        $info = [];
        foreach (['model' => 'HTTP_X_DEVICE_MODEL', 'os' => 'HTTP_X_DEVICE_OS', 'osver' => 'HTTP_X_VER_OS', 'ua' => 'HTTP_USER_AGENT'] as $key => $header) {
            $value = mb_substr(self::subscriptionDeviceText((string) ($_SERVER[$header] ?? '')), 0, 64);
            if ($value !== '') $info[$key] = $value;
        }
        return $info;
    }

    private static function deviceInfoText(array $d): string
    {
        $info = is_array($d['device'] ?? null) ? $d['device'] : [];
        $system = trim(($info['os'] ?? '') . ' ' . ($info['osver'] ?? ''));
        $parts = array_filter([$info['model'] ?? '', $system, $info['ua'] ?? ''], static fn($v) => is_string($v) && $v !== '');
        return self::esc(implode(' · ', $parts));
    }

    private function deviceTtlText(): string
    {
        return $this->admin ? $this->t('24 часов', '24 hours') : $this->t('15 минут', '15 minutes');
    }

    /** The QR code repeats the import link for a phone camera or another screen. Text remains the fallback. */
    private function deviceSendQr(string $chat, string $link, string $name): void
    {
        if (strlen($link) > self::QR_MAX_BYTES) return;
        $file = __DIR__ . '/qr/device_' . bin2hex(random_bytes(8)) . '.png';
        try {
            exec('qrencode -t png -o ' . escapeshellarg($file) . ' ' . escapeshellarg($link) . ' 2>/dev/null', $out, $rc);
            if ($rc === 0 && is_file($file) && filesize($file) > 0) {
                $this->sendPhoto($chat, curl_file_create($file), $this->t('QR-код ссылки импорта · ', 'Import link QR code · ') . self::esc($name)
                    . "\n" . $this->t('Отсканируйте его сканером QR в приложении. Не пересылайте посторонним.', 'Scan it with the app’s QR scanner. Do not share it.'));
            }
        } catch (Throwable $error) {
            error_log('device QR unavailable');
        } finally {
            @unlink($file);
        }
    }

    private function devicePendingText(array $d): string
    {
        $fingerprint = $d['kind'] === 'age' ? substr(hash('sha256', $d['binding']), 0, 12) : (string) ($d['fingerprint'] ?? '');
        $app = match ($d['kind']) { 'age' => 'MiHomo', 'happ' => 'Happ', 'happconfig' => 'Happ · Xray JSON', 'prizrak' => 'Prizrak-Box', default => 'HWID' };
        $line = $app . ' · ' . $this->t('отпечаток', 'fingerprint') . ' <code>' . $fingerprint . '</code>';
        $info = self::deviceInfoText($d);
        return $line . ($info === '' ? '' : "\n" . $this->t('Устройство: ', 'Device: ') . $info);
    }

    private function notifyDevicePending(): void
    {
        $notice = $this->devicePendingNotice;
        $this->devicePendingNotice = null;
        if ($notice === null) return;
        [$slot, $d] = $notice;
        try {
            $this->send($d['owner'], $this->t('<b>Новый запрос устройства</b> · ', '<b>New device request</b> · ') . self::esc($d['name']) . "\n"
                . $this->devicePendingText($d) . "\n"
                . $this->t('Подтвердите, только если это ваше устройство и вы только что импортировали ссылку. Затем обновите подписку в приложении.', 'Approve only if this is your device and you have just imported the link. Then refresh the subscription in the app.'),
                button: [[['text' => $this->t('Подтвердить', 'Approve') . ' · ' . $d['name'], 'callback_data' => "dev:a:$slot:" . $d['request']],
                    ['text' => $this->t('Отклонить', 'Reject'), 'callback_data' => "dev:d:$slot:" . $d['request']]]]);
        } catch (Throwable $error) {
            error_log('device notice unavailable');
        }
    }

    /** Admin view of every allocated place. Unused places can be removed. */
    private function deviceAdminMenu(string $chat): void
    {
        $lines = [$this->t('<b>Устройства с подтверждением</b>', '<b>Owner-approved devices</b>'),
            $this->t("Выделите отдельное место для каждого устройства. Укажите числовой ID владельца и название. Для постоянного релея добавьте его точное имя после |.\n<code>/devicegrant 123456789 Телефон|Имя релея</code>\nБез суффикса профиль ведёт на основной сервер. Для второго устройства выделите место с другим названием.",
                "Allocate a separate place for each device. Enter its owner’s numeric Telegram ID and a name. Append | and the exact relay name to use a fixed relay.\n<code>/devicegrant 123456789 Phone|Relay name</code>\nOmit the suffix for the main server. Use another name for a second place.")];
        $buttons = [];
        $states = ['idle' => $this->t('ждёт выбора приложения', 'awaiting app choice'), 'invited' => $this->t('ссылка выдана', 'link issued'),
            'pending' => $this->t('ждёт подтверждения владельца', 'awaiting owner approval'), 'applying' => $this->t('применяется', 'applying'),
            'active' => $this->t('подтверждено', 'approved'), 'revoking' => $this->t('отзывается', 'revoking')];
        foreach ($this->deviceState()['vpnbot_devices'] ?? [] as $slot => $d) {
            if (count($lines) >= 40) { $lines[] = '…'; break; }
            $route = $d['relay'] === '' ? $this->t('основной сервер', 'main server') : self::esc($d['relay']);
            $who = '<code>' . self::esc($d['owner']) . '</code>' . (($label = $this->deviceOwnerLabel($d)) !== $d['owner'] ? ' ' . self::esc($label) : '');
            $lines[] = '• ' . $who . ' · ' . self::esc($d['name']) . ' · ' . $route . ' · ' . ($states[$d['state']] ?? self::esc($d['state']));
            if (!in_array($d['state'], ['active', 'applying', 'revoking'], true) && count($buttons) < 20) {
                $buttons[] = [['text' => $this->t('Удалить место · ', 'Remove place · ') . $d['name'] . ' · ' . $this->deviceOwnerLabel($d), 'callback_data' => "dev:x:$slot"]];
            }
        }
        if (count($lines) === 2) $lines[] = $this->t('Мест пока нет.', 'No places yet.');
        else $lines[] = $this->t('Подтверждённое устройство отзывает владелец в /devices или отключает администратор в меню пользователей Xray.', 'An approved device is revoked by its owner in /devices or disabled by the administrator in the Xray users menu.');
        $lines[] = "\n" . $this->t('Для человека без Telegram нажмите «Устройство без Telegram»: место будет вашим, ссылку и QR-код вы передадите сами, подтверждать будете в своём /devices.', 'For a person without Telegram press “Device without Telegram”: the place is yours, you hand over the link and QR code yourself and approve in your own /devices.');
        array_unshift($buttons, [['text' => $this->t('➕ Устройство без Telegram', '➕ Device without Telegram'), 'callback_data' => 'dev:self']]);
        // The shortcut to the own devices is for the main administrator only.
        if ($this->isOwner()) array_splice($buttons, 1, 0, [$this->deviceMenuButton()]);
        $buttons[] = $this->menuHelpButton('devices');
        $this->send($chat, implode("\n", $lines), button: $buttons);
    }

    private function deviceClientIndex(array $xr, string $slot): ?int
    {
        foreach ($xr['inbounds'][0]['settings']['clients'] ?? [] as $index => $client) {
            if (($client['device_slot'] ?? null) === $slot) return $index;
        }
        return null;
    }

    private function deviceState(): array
    {
        $x = $this->getXray();
        if (!is_array($x['inbounds'][0]['settings']['clients'] ?? null)
            || !is_array($x['vpnbot_devices'] ?? [])) throw new RuntimeException('Device state unavailable');
        return $x;
    }

    private function deviceLock(callable $operation)
    {
        $entered = false;
        $result = $this->withLock('xray', function () use ($operation, &$entered) {
            return $this->withXrayApplyLock(function () use ($operation, &$entered) {
                $entered = true;
                return $operation();
            });
        }, 5);
        if (!$entered) throw new RuntimeException('Device state busy');
        return $result;
    }

    private function deviceOwner(): string
    {
        $from = (string) ($this->input['from'] ?? '');
        if ($this->transport || !preg_match('~^[1-9][0-9]{0,15}$~D', $from)
            || (string) ($this->input['chat'] ?? '') !== $from) return '';
        $chat = $this->input_raw['callback_query']['message']['chat'] ?? $this->input_raw['message']['chat'] ?? [];
        return ($chat['type'] ?? '') === 'private' ? $from : '';
    }

    private function deviceMenuButton(): array
    {
        return [['text' => $this->t('📱 Мои устройства', '📱 My devices'), 'callback_data' => '/devices']];
    }

    /** Menu label of an Xray account: a device place shows its name and owner instead of device-<slot>. */
    public function xrayClientLabel(array $client, ?array $devices = null): string
    {
        $email = (string) ($client['email'] ?? '—');
        $slot = $client['device_slot'] ?? null;
        if (!is_string($slot)) return $email;
        $devices ??= (array) ($this->getXray()['vpnbot_devices'] ?? []);
        $d = $devices[$slot] ?? null;
        if (!is_array($d) || !is_string($d['name'] ?? null) || $d['name'] === '') return $email;
        return '📱 ' . $d['name'] . ' · ' . $this->deviceOwnerLabel($d);
    }

    private function deviceOwnerLabel(array $d): string
    {
        if (is_string($d['owner_tag'] ?? null) && preg_match('~^[A-Za-z0-9_]{4,32}$~D', $d['owner_tag'])) return '@' . $d['owner_tag'];
        if (!empty($d['self'])) return $this->t('без Telegram', 'no Telegram');
        return (string) ($d['owner'] ?? '');
    }

    /** Remember the owner's public @username for the administrator's lists. Written only when it changes. */
    private function deviceRememberOwner(string $owner): void
    {
        $tag = (string) ($this->input['username'] ?? '');
        if (!preg_match('~^[A-Za-z0-9_]{4,32}$~D', $tag)) $tag = '';
        $stale = static function (array $x) use ($owner, $tag): bool {
            foreach ((array) ($x['vpnbot_devices'] ?? []) as $d) {
                if (is_array($d) && ($d['owner'] ?? '') === $owner && empty($d['self']) && (string) ($d['owner_tag'] ?? '') !== $tag) return true;
            }
            return false;
        };
        try {
            if (!$stale($this->getXray())) return;
            $this->deviceLock(function () use ($owner, $tag, $stale) {
                $x = $this->deviceState();
                if (!$stale($x)) return;
                foreach ($x['vpnbot_devices'] as $slot => $d) {
                    if (!is_array($d) || ($d['owner'] ?? '') !== $owner || !empty($d['self'])) continue;
                    if ($tag === '') unset($x['vpnbot_devices'][$slot]['owner_tag']);
                    else $x['vpnbot_devices'][$slot]['owner_tag'] = $tag;
                }
                $this->saveXray($x);
            });
        } catch (Throwable $e) {
            error_log('device owner label unavailable');
        }
    }

    protected function deviceBaseUrl(string $slot, string $token): string
    {
        if (!$this->nginxGetTypeCert()) throw new RuntimeException($this->t('Для регистрации устройств нужен HTTPS.', 'Device registration requires HTTPS.'));
        $pac = $this->getPacConf();
        $domain = $this->subDomain($pac);
        if (!$this->isHostname($domain) && !filter_var($domain, FILTER_VALIDATE_IP)) throw new RuntimeException('Invalid subscription host');
        if (filter_var($domain, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $domain = '[' . $domain . ']';
        return 'https://' . $domain . '/pac' . $this->getHashBot() . '/device/' . $slot . '/' . $token;
    }

    /** Admin grants one independently revocable place. No VPN credential exists yet. */
    public function allocateDevice(string $owner, string $name, string $relay = '', bool $self = false): string
    {
        if (!$this->admin || $this->deviceOwner() === '' || !preg_match('~^[1-9][0-9]{0,15}$~D', $owner)
            || !preg_match('~^[\p{L}\p{N} _.-]{1,48}$~uD', $name) || trim($name) === '') throw new InvalidArgumentException('Invalid device allocation');
        $available = $this->getPacConf()['relays'] ?? [];
        if (!$this->deviceRelayReady($relay, $available)) throw new InvalidArgumentException('VLESS relay unavailable');
        return $this->deviceLock(function () use ($owner, $name, $relay, $self) {
            $x = $this->deviceState();
            foreach ($x['vpnbot_devices'] ?? [] as $slot => $record) {
                if ($record['owner'] === $owner && $record['name'] === $name && $record['relay'] === $relay && !empty($record['self']) === $self) return $slot;
            }
            $slot = bin2hex(random_bytes(8));
            $x['vpnbot_devices'][$slot] = ['owner' => $owner, 'name' => $name, 'relay' => $relay, 'state' => 'idle'] + ($self ? ['self' => true] : []);
            $this->saveXray($x);
            return $slot;
        });
    }

    private function ownedDevice(array $x, string $slot): array
    {
        $d = $x['vpnbot_devices'][$slot] ?? [];
        if ($this->deviceOwner() === '' || ($d['owner'] ?? '') !== $this->deviceOwner()) throw new RuntimeException('Device unavailable');
        return $d;
    }

    private static function deviceIdle(array $record): array
    {
        return array_intersect_key($record, array_flip(['owner', 'name', 'relay', 'owner_tag', 'self', 'operator_expires', 'operator_quota'])) + ['state' => 'idle'];
    }

    private function deviceRelayReady(string $relay, array $routes): bool
    {
        if ($relay === '') return true;
        $address = $routes[$relay]['address'] ?? null;
        $port = $routes[$relay]['portmap'][443] ?? 443;
        return is_string($address) && $this->isHostOrIp($address)
            && filter_var($port, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]) !== false;
    }

    private static function invalidateDeviceLink(array &$record): void
    {
        if (in_array($record['state'], ['invited', 'pending'], true)) $record = self::deviceIdle($record);
        else unset($record['token_hash']);
    }

    private static function prizrakImportUrl(string $url): string
    {
        return 'prizrak-box://install-config?url=' . rawurlencode($url);
    }

    // Одно подключение: первый outbound и только то, через что он соединяется
    // (dialerProxy — например, freedom с fragment из «Маскировки DPI»). Иначе
    // профиль с клиентской маскировкой Freedom отвечал 503 (аудит 07.12.2026, D02).
    private static function singleConnectionOutbounds(array $outbounds): bool
    {
        if (!array_is_list($outbounds) || !$outbounds || !is_array($outbounds[0])) return false;
        $tags = [];
        foreach (array_slice($outbounds, 1) as $o) {
            $tag = is_array($o) ? ($o['tag'] ?? null) : null;
            if (!is_string($tag) || $tag === '' || isset($tags[$tag])) return false;
            $tags[$tag] = $o;
        }
        $reached = [];
        for ($o = $outbounds[0]; is_string($next = $o['streamSettings']['sockopt']['dialerProxy'] ?? null); $o = $tags[$next]) {
            if (!isset($tags[$next]) || isset($reached[$next])) return false;
            $reached[$next] = true;
        }
        return count($reached) === count($tags);
    }

    private function happJsonDocument(array $profile, string $name, ?string &$routing): string
    {
        if (empty($profile['outbounds'])) throw new RuntimeException('Missing Xray outbound');
        $routing = $this->happGeoRouting($profile);
        $profile['remarks'] = $name;
        return json_encode([$profile], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /** The Happ routing header describes the same GeoIP and GeoSite tags as Xray. */
    private function happGeoRouting(array &$profile): ?string
    {
        $pac = $this->getPacConf();
        $enabled = array_map('strtolower', $this->datEnabledNames($pac));
        $protocols = array_column($profile['outbounds'], 'protocol', 'tag');
        $files = $sets = [];
        foreach ($profile['routing']['rules'] ?? [] as $i => $rule) {
            $action = match ($protocols[$rule['outboundTag'] ?? ''] ?? '') {
                'blackhole' => 'Block', 'freedom' => 'Direct', default => 'Proxy',
            };
            foreach (['domain' => 'geosite', 'ip' => 'geoip'] as $field => $kind) {
                foreach ((array) ($rule[$field] ?? []) as $j => $value) {
                    if (!is_string($value)) continue;
                    if (str_starts_with($value, $kind . ':')) {
                        $file = $kind . '.dat';
                        $tag = substr($value, strlen($kind) + 1);
                    } elseif (preg_match('~^ext(?:-ip|ip)?:([a-z0-9][a-z0-9._-]*\.dat):(.+)$~iD', $value, $m)) {
                        $file = strtolower($m[1]);
                        $tag = $m[2];
                        if (!in_array($file, $enabled, true)) throw new RuntimeException('Happ geodata source is disabled');
                    } else continue;
                    if (isset($files[$kind]) && $files[$kind] !== $file) throw new RuntimeException('Happ supports one file per geodata type');
                    $files[$kind] = $file;
                    $entry = $kind . ':' . $tag;
                    if (is_string($rule[$field])) $profile['routing']['rules'][$i][$field] = [$entry];
                    else $profile['routing']['rules'][$i][$field][$j] = $entry;
                    $sets[$action . ($field === 'ip' ? 'Ip' : 'Sites')][$entry] = true;
                }
            }
        }
        $routing = ['Name' => 'VPNBot Geo', 'GlobalProxy' => 'true'];
        $updated = 0;
        foreach (self::CORE_DAT as $kind => $standard) {
            $file = $files[$kind] ?? $standard;
            if (!isset($files[$kind]) && !in_array($file, $enabled, true)) continue;
            $disk = $this->datPath($file);
            if (!is_file($disk) || is_link($disk) || !filesize($disk) || empty($this->key)) throw new RuntimeException('Happ geodata unavailable');
            $stamp = (int) filemtime($disk);
            $updated = max($updated, $stamp);
            $host = $this->subDomain($pac);
            if (!$this->isHostOrIp($host)) throw new RuntimeException('Invalid subscription host');
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $host = '[' . $host . ']';
            $route = '/pac' . $this->getHashBot() . '/happ-geo/' . $file . '/' . $this->happGeoToken($file);
            $routing[$kind === 'geoip' ? 'Geoipurl' : 'Geositeurl'] = 'https://' . $host . $route . '?v=' . $stamp;
        }
        if (!$updated) return null;
        foreach ($sets as $group => $entries) $routing[$group] = array_keys($entries);
        $routing['LastUpdated'] = (string) $updated;
        $link = 'happ://routing/onadd/' . base64_encode(json_encode($routing, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        if (strlen($link) > 3072) throw new RuntimeException('Happ routing header too large');
        return $link;
    }

    private function happGeoToken(string $file): string
    {
        return hash_hmac('sha256', 'vpnbot:happ-geodata:v1:' . $file, (string) $this->key);
    }

    public function happGeoHttp(string $path): void
    {
        $this->subSecurityHeaders();
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if (!in_array($method, ['GET', 'HEAD'], true)) { http_response_code(405); header('Allow: GET, HEAD'); return; }
        if (empty($this->key) || !preg_match('~^([a-z0-9][a-z0-9._-]{0,120}\.dat)/([0-9a-f]{64})$~D', $path, $m)
            || !hash_equals($this->happGeoToken($m[1]), $m[2])) { http_response_code(404); return; }
        $file = $m[1];
        if (!in_array($file, self::CORE_DAT, true)
            && !in_array($file, array_map('strtolower', $this->datEnabledNames($this->getPacConf())), true)) { http_response_code(404); return; }
        $disk = $this->datPath($file);
        $stream = is_file($disk) && !is_link($disk) ? @fopen($disk, 'rb') : false;
        if (!$stream) { http_response_code(404); return; }
        try {
            $size = fstat($stream)['size'];
            if (!$size) { http_response_code(503); return; }
            header('Content-Type: application/octet-stream');
            header('Content-Length: ' . $size);
            if ($method === 'GET') fpassthru($stream);
        } finally { fclose($stream); }
    }

    private function deviceImportText(string $link): string
    {
        $text = '<code>' . self::esc($link) . '</code>';
        $prefix = 'prizrak-box://install-config?url=';
        if (str_starts_with($link, $prefix)) {
            $text .= "\n" . $this->t('Для ручного импорта по HTTPS', 'For manual HTTPS import') . "\n<code>" . self::esc(rawurldecode(substr($link, strlen($prefix)))) . '</code>';
        }
        return $text;
    }

    private static function deviceUsesHwid(string $kind): bool
    {
        return in_array($kind, ['happ', 'happconfig', 'prizrak', 'hwid'], true);
    }

    private function deviceKindAllowed(string $kind, ?array $pac = null): bool
    {
        return in_array($kind, ['happ', 'happconfig', 'prizrak'], true) || empty(($pac ?? $this->getPacConf())['hwid_limit_enabled']);
    }

    private function issueDeviceLink(array &$record, string $slot): string
    {
        $token = bin2hex(random_bytes(32));
        $url = $this->deviceBaseUrl($slot, $token);
        $link = match ($record['kind']) {
            'happ', 'happconfig' => DeviceProfileCrypto::happLocal($url),
            'prizrak' => self::prizrakImportUrl($url),
            default => $url,
        };
        $record['token_hash'] = hash('sha256', $token);
        return $link;
    }

    public function refreshDeviceLink(string $slot, string $request): string
    {
        return $this->deviceLock(function () use ($slot, $request) {
            $x = $this->deviceState(); $d = $this->ownedDevice($x, $slot);
            if ($d['state'] !== 'active' || !hash_equals($d['request'], $request)) throw new RuntimeException('Device unavailable');
            if (!$this->deviceKindAllowed($d['kind'])) throw new RuntimeException('Encrypted HWID profile required');
            $link = $this->issueDeviceLink($d, $slot);
            $d['request'] = bin2hex(random_bytes(8));
            $x['vpnbot_devices'][$slot] = $d;
            $this->saveXray($x);
            return $link;
        });
    }

    private function checkDeviceInvite(array $d, string $kind): void
    {
        if (!$this->deviceKindAllowed($kind)) throw new RuntimeException('Encrypted HWID profile required');
        if (in_array($d['state'], ['active','applying','revoking'], true)) throw new RuntimeException('Revoke the previous device first');
        if (in_array($d['state'], ['invited','pending'], true) && $d['expires'] > time()) throw new RuntimeException('Invitation already pending');
    }

    public function deviceInvite(string $slot, string $kind, string $recipient = ''): string
    {
        if ($kind !== 'age' && !self::deviceUsesHwid($kind)) throw new InvalidArgumentException('Invalid device type');
        return $this->deviceLock(function () use ($slot, $kind, $recipient) {
            $x = $this->deviceState(); $d = $this->ownedDevice($x, $slot);
            $this->checkDeviceInvite($d, $kind);
            if (in_array($kind, ['age', 'prizrak'], true)) DeviceProfileCrypto::encrypt('', $recipient);
            $d = self::deviceIdle($d);
            $d['state'] = $kind === 'age' ? 'pending' : 'invited';
            $d['kind'] = $kind;
            if ($kind === 'prizrak') $d['age_recipient'] = $recipient;
            $import = $this->issueDeviceLink($d, $slot);
            $d['expires'] = time() + ($this->admin ? self::DEVICE_ADMIN_INVITE_TTL : self::DEVICE_INVITE_TTL);
            if ($kind === 'age') {
                $d['binding'] = $recipient;
                $d['request'] = bin2hex(random_bytes(8));
            } else {
                $d['binding_salt'] = bin2hex(random_bytes(16));
            }
            $x['vpnbot_devices'][$slot] = $d;
            $this->saveXray($x);
            return $import;
        });
    }

    /** Retry an interrupted apply with a fresh credential, keeping HTTP closed until Xray confirms. */
    public function deviceDecision(string $slot, string $request, string $decision): bool
    {
        return $this->deviceLock(function () use ($slot, $request, $decision) {
            $x = $this->deviceState(); $d = $this->ownedDevice($x, $slot);
            if (!is_string($d['request'] ?? null) || !hash_equals($d['request'], $request)) return false;
            if ($decision === 'deny' && $d['state'] === 'pending') {
                $x['vpnbot_devices'][$slot] = self::deviceIdle($d);
                $this->saveXray($x);
                return true;
            }
            $approve = $decision === 'approve';
            if ($approve && isset($d['operator_expires']) && (int) $d['operator_expires'] <= time()) return false;
            if ($approve && (!in_array($d['state'], ['pending','applying'], true)
                || ($d['state'] === 'pending' && $d['expires'] <= time()))) return false;
            if (!$approve && ($decision !== 'revoke' || !in_array($d['state'], ['active','applying','revoking'], true))) return false;
            if ($approve && !$this->deviceKindAllowed($d['kind'])) throw new RuntimeException('Encrypted HWID profile required');
            $index = $this->deviceClientIndex($x, $slot);
            if ($approve && $index !== null && !$this->deviceClientUsable($x['inbounds'][0]['settings']['clients'][$index], $index)) return false;
            if ($approve && !$this->deviceRelayReady($d['relay'], $this->getPacConf()['relays'] ?? [])) return false;
            $d['state'] = $approve ? 'applying' : 'revoking';
            $x['vpnbot_devices'][$slot] = $d;
            $this->saveXray($x);
            $clients = &$x['inbounds'][0]['settings']['clients'];
            if ($index === null && $approve) {
                $email = 'device-' . $slot;
                if (in_array($email, array_map(static fn($c) => strtolower((string) ($c['email'] ?? '')), $clients), true)) throw new RuntimeException('Device account collision');
                $clients[] = ['device_slot' => $slot, 'email' => $email, 'protocol_source' => bin2hex(random_bytes(16))];
                $index = array_key_last($clients);
                if (isset($d['operator_expires'], $d['operator_quota'])) {
                    $clients[$index]['time'] = (int) $d['operator_expires'];
                    $clients[$index]['traffic'] = (int) $d['operator_quota'];
                    $clients[$index]['operator_route'] = $d['relay'];
                }
                $pac = $this->getPacConf();
                if (($pac['transport'] ?? '') === 'Reality') $clients[$index]['flow'] = 'xtls-rprx-vision';
                if ($nodes = $this->exitAutoNodes($pac)) $clients[$index]['exit'] = $nodes;
            }
            if ($index !== null) {
                $c = &$clients[$index];
                $c['id'] = self::xrayUuid();
                $c['subtoken'] = bin2hex(random_bytes(16));
                if (isset($c['password']) || ($this->getPacConf()['transport'] ?? '') === 'trojan-grpc') $c['password'] = bin2hex(random_bytes(32));
                if (!empty($c['off'])) $c['off'] = self::xrayUuid();
                if (!empty($c['off_pwd'])) $c['off_pwd'] = bin2hex(random_bytes(32));
                unset($c);
                if ($this->restartXray($x) !== true) throw new RuntimeException('Device change unconfirmed');
            }
            $x = $this->deviceState();
            if ($approve) {
                // Applying Xray normalizes sparse legacy client indices.
                $index = $this->deviceClientIndex($x, $slot);
                if ($index === null || !$this->deviceClientUsable($x['inbounds'][0]['settings']['clients'][$index], $index)) throw new RuntimeException('Device account unavailable');
            }
            $d['state'] = 'active';
            unset($d['expires'], $d['fingerprint']);
            $x['vpnbot_devices'][$slot] = $approve ? $d : self::deviceIdle($d);
            $this->saveXray($x);
            return true;
        });
    }

    private function checkDevicePrebind(array $d): void
    {
        if (!self::deviceUsesHwid((string) ($d['kind'] ?? '')) || !in_array($d['state'], ['invited', 'pending'], true)
            || ($d['expires'] ?? 0) <= time() || !preg_match('~^[a-f0-9]{32}$~D', (string) ($d['binding_salt'] ?? ''))) throw new RuntimeException('Choose the app first');
        if (!$this->deviceKindAllowed($d['kind'])) throw new RuntimeException('Encrypted HWID profile required');
    }

    /**
     * Pre-binding: the owner enters the HWID the app shows. Only that device can then load the profile,
     * and it is approved at once instead of waiting for the first request and a second confirmation.
     */
    public function deviceBindHwid(string $slot, string $hwid): void
    {
        if (!self::validSubscriptionHwid($hwid)) throw new InvalidArgumentException('Invalid HWID');
        $request = $this->deviceLock(function () use ($slot, $hwid) {
            $x = $this->deviceState(); $d = $this->ownedDevice($x, $slot);
            $this->checkDevicePrebind($d);
            // The owner's statement replaces a request from an unknown device.
            $d['binding'] = hash_hmac('sha256', $hwid, $d['binding_salt']);
            $d['fingerprint'] = substr(hash('sha256', $hwid), 0, 12);
            $d['request'] = bin2hex(random_bytes(8));
            $d['state'] = 'pending';
            unset($d['device']);
            $x['vpnbot_devices'][$slot] = $d;
            $this->saveXray($x);
            return $d['request'];
        });
        if (!$this->deviceDecision($slot, $request, 'approve')) throw new RuntimeException('Device change unconfirmed');
    }

    /** Relays a device profile can use: those with a TCP address for VLESS. */
    private function deviceReadyRelays(): array
    {
        $routes = $this->getPacConf()['relays'] ?? [];
        return array_values(array_filter(array_map('strval', array_keys($routes)), fn($name) => $name !== '' && $this->deviceRelayReady($name, $routes)));
    }

    /** Ask for the name of a device without Telegram; the route was chosen with a button. */
    private function deviceSelfPrompt(string $owner, string $relay): void
    {
        $route = $relay === '' ? $this->t('основной сервер', 'the main server') : $this->t('релей ', 'relay ') . '<b>' . self::esc($relay) . '</b>';
        $r = $this->send($owner, $this->t('Профиль пойдёт через ', 'The profile will use ') . $route . ".\n"
            . $this->t('Введите название устройства, например <code>Мама телефон</code>.', 'Enter the device name, e.g. <code>Mom phone</code>.'),
            reply: $this->t('Название устройства', 'Device name'));
        $this->stashReply($r, ['start_message' => $this->input['message_id'] ?? 0, 'callback' => 'deviceSelfReply', 'args' => [$relay]]);
    }

    /** Reply to the "Device without Telegram" prompt: the name, or "Name|Relay" to override the chosen route. The place belongs to the administrator. */
    private function deviceSelfReply(string $text, string $relay = ''): void
    {
        $owner = $this->deviceOwner();
        if (!$this->admin || $owner === '') return;
        $parts = explode('|', trim(preg_replace('~\s+~u', ' ', $text)), 2);
        $name = trim($parts[0]);
        if (isset($parts[1])) $relay = trim($parts[1]);
        if (($problem = $this->deviceGrantProblem($name, $relay)) !== '') {
            $this->send($owner, $problem . "\n" . $this->t('Нажмите «Устройство без Telegram» ещё раз.', 'Press “Device without Telegram” again.'));
            return;
        }
        try {
            $this->allocateDevice($owner, $name, $relay, true);
        } catch (Throwable $error) {
            $this->send($owner, $this->t('Место не создано. Повторите через минуту.', 'The place was not created. Try again in a minute.'));
            return;
        }
        $this->send($owner, $this->t('Место «', 'Place “') . self::esc($name) . $this->t('» создано на вас. Выберите приложение ниже, передайте ссылку или QR-код человеку, а после импорта подтвердите устройство. Если знаете HWID устройства, привяжите его заранее — тогда подтверждать не придётся.', '” is yours. Choose the app below, hand over the link or QR code and approve the device after import. If you know the device’s HWID, pre-bind it so no approval is needed.'));
        $this->deviceOwnerMenu();
    }

    private function deviceClientUsable(array $client, int $index): bool
    {
        return empty($client['off']) && (empty($client['time']) || (int) $client['time'] > time())
            && !$this->xrayQuotaUnavailableOrExhausted($client, $index);
    }

    /** The endpoint has no query-controlled template, relay, client ID or public recipient. */
    public function deviceDocument(string $path, string $method, string $hwid, ?array &$hwidStatus = null, ?string &$routing = null): array
    {
        $hwidStatus = $routing = null;
        if (!in_array($method, ['GET','HEAD'], true)) return [405, '', ''];
        if (!preg_match('~^([a-f0-9]{16})/([a-f0-9]{64})$~D', $path, $parts)) return [404, '', ''];
        [, $slot, $token] = $parts;
        $tokenHash = hash('sha256', $token);
        $d = $this->deviceState()['vpnbot_devices'][$slot] ?? [];
        if (!hash_equals((string) ($d['token_hash'] ?? ''), $tokenHash)) return [404, '', ''];
        $this->subRateLimit($tokenHash);
        return $this->deviceLock(function () use ($slot, $tokenHash, $method, $hwid, &$hwidStatus, &$routing) {
            $x = $this->deviceState(); $d = $x['vpnbot_devices'][$slot] ?? [];
            if (!hash_equals((string) ($d['token_hash'] ?? ''), $tokenHash)) return [404, '', ''];
            if ($d['state'] !== 'active' && ($d['expires'] ?? 0) <= time()) return [404, '', ''];
            if (!$this->deviceKindAllowed($d['kind'])) return [403, '', ''];
            if ($d['kind'] === 'prizrak' && !DeviceProfileCrypto::recipient((string) ($d['age_recipient'] ?? ''))) return [403, '', ''];
            if (self::deviceUsesHwid($d['kind'])) {
                $hwidStatus = ['missing' => !self::validSubscriptionHwid($hwid), 'full' => false];
                if (!preg_match('~^[a-f0-9]{32}$~D', (string) ($d['binding_salt'] ?? ''))
                    || $hwidStatus['missing']) return [403, '', ''];
                $binding = hash_hmac('sha256', $hwid, $d['binding_salt']);
                if ($d['state'] === 'invited' && $method === 'GET') {
                    $d['binding'] = $binding;
                    $d['fingerprint'] = substr(hash('sha256', $hwid), 0, 12);
                    $d['request'] = bin2hex(random_bytes(8));
                    $d['state'] = 'pending';
                    if ($info = self::deviceRequestInfo()) $d['device'] = $info;
                    $x['vpnbot_devices'][$slot] = $d;
                    $this->saveXray($x);
                    $this->devicePendingNotice = [$slot, $d];
                }
                if (!hash_equals((string) ($d['binding'] ?? ''), $binding)) {
                    $hwidStatus['full'] = isset($d['binding']);
                    return [403, '', ''];
                }
            }
            if ($d['state'] !== 'active') {
                if ($hwidStatus !== null) $hwidStatus['pending'] = true;
                return [403, '', ''];
            }
            $i = $this->deviceClientIndex($x, $slot);
            if ($i === null || !$this->deviceClientUsable($x['inbounds'][0]['settings']['clients'][$i], $i)) return [404, '', ''];
            $relay = $d['relay'];
            $routes = $this->getPacConf()['relays'] ?? [];
            if (!$this->deviceRelayReady($relay, $routes)) return [404, '', ''];
            $client = $x['inbounds'][0]['settings']['clients'][$i];
            if ($d['kind'] === 'happconfig') {
                $get = $_GET; $previousToken = $this->subToken;
                try {
                    $_GET = ['t' => 's']; if ($relay !== '') $_GET['relay'] = $relay;
                    $this->subToken = [];
                    $profile = json_decode($this->subscription(['approved_device' => $slot]), true, flags: JSON_THROW_ON_ERROR);
                } finally { $_GET = $get; $this->subToken = $previousToken; }
                if (!self::singleConnectionOutbounds($profile['outbounds'] ?? [])) return [503, '', ''];
                $profile['outbounds'][0]['tag'] = 'VPNBot';
                $profile['routing'] = ['domainStrategy' => 'AsIs', 'rules' => [['type' => 'field', 'network' => 'tcp,udp', 'outboundTag' => 'VPNBot']]];
                if (self::exitFullId($client) !== '-' && self::fullDnsRoute($pac = $this->getPacConf()) !== 'off'
                    && !$this->applyFullDns($profile, 'v2ray', $pac, $client['id'], $this->getHashBot(), 0, self::fullDnsTunnel($pac, $relay !== '') && self::fullDnsServerActive($x))) return [503, '', ''];
                $body = $this->happJsonDocument($profile, $d['name'], $routing);
                return [200, 'application/json', $method === 'HEAD' ? '' : $body];
            }
            if (self::deviceUsesHwid($d['kind']) && $d['kind'] !== 'prizrak') {
                $link = $this->linkXray($i);
                if ($link === '') return [503, '', ''];
                if ($relay !== '') $link = $this->relaySwapLink($link, $routes[$relay], $d['name'], $relay);
                return [200, 'text/plain; charset=utf-8', $method === 'HEAD' ? '' : base64_encode($link . "\n")];
            }
            $recipient = $d['kind'] === 'prizrak' ? $d['age_recipient'] : ($d['binding'] ?? '');
            if (!in_array($d['kind'], ['age', 'prizrak'], true) || !DeviceProfileCrypto::recipient((string) $recipient)) return [503, '', ''];
            $get = $_GET; $previousToken = $this->subToken;
            try {
                $_GET = ['t' => 'cl']; if ($relay !== '') $_GET['relay'] = $relay;
                $this->subToken = [];
                $profile = json_decode($this->subscription(['approved_device' => $slot]), true, 32, JSON_THROW_ON_ERROR);
            } finally { $_GET = $get; $this->subToken = $previousToken; }
            if (count($profile['proxies'] ?? []) !== 1) return [503, '', ''];
            $profile['proxies'][0]['name'] = 'VPNBot';
            $profile += ['mixed-port' => 7890, 'allow-lan' => false, 'mode' => 'rule', 'rules' => ['MATCH,VPNBot']];
            if (self::exitFullId($client) !== '-' && self::fullDnsRoute($pac = $this->getPacConf()) !== 'off'
                && !$this->applyFullDns($profile, 'clash', $pac, $client['id'], $this->getHashBot(), 0, self::fullDnsTunnel($pac, $relay !== '') && self::fullDnsServerActive($x))) return [503, '', ''];
            return [200, 'application/octet-stream', $method === 'HEAD' ? '' : DeviceProfileCrypto::encrypt(yaml_emit($profile), $recipient)];
        });
    }

    public function deviceHttp(string $path): void
    {
        $this->subSecurityHeaders();
        try {
            [$status, $type, $body] = $this->deviceDocument($path, $_SERVER['REQUEST_METHOD'] ?? 'GET', $this->requestHwid(), $hwidStatus, $routing);
            if ($status === 200 && $routing !== null) header('routing: ' . $routing);
            if ($hwidStatus !== null && in_array($status, [200, 403], true)) {
                self::subscriptionHwidHeaders(true, $hwidStatus['missing'], $hwidStatus['full']);
                // Apps such as Happ show this text instead of a bare 403.
                $notice = $status === 200 ? '' : ($hwidStatus['missing'] ? $this->t('Включите отправку HWID в настройках приложения', 'Enable sending HWID in the app settings')
                    : ($hwidStatus['full'] ? $this->t('Ссылка привязана к другому устройству', 'This link is bound to another device')
                        : (!empty($hwidStatus['pending']) ? $this->t('Подтвердите устройство в боте (/devices) и обновите подписку', 'Approve this device in the bot (/devices), then refresh') : '')));
                if ($notice !== '') header('announce: base64:' . base64_encode($notice));
                if ($status === 200) {
                    header('Profile-Title: base64:' . base64_encode('VPNBot'));
                    header('Profile-Update-Interval: 12');
                }
            }
            if ($status === 404) $this->subRateLimit('', 'miss');
            http_response_code($status);
            if ($status === 405) header('Allow: GET, HEAD');
            if ($type !== '') header('Content-Type: ' . $type);
            if ($type === 'application/octet-stream') header('Content-Disposition: attachment; filename="mihomo.yaml.age"');
            if ($status === 200) echo $body;
        } catch (Throwable $error) { http_response_code(503); header('Retry-After: 30'); }
        $this->notifyDevicePending();
    }

    private function deviceOwnerMenu(): void
    {
        $x = $this->deviceState(); $owner = $this->deviceOwner();
        $pac = $this->getPacConf();
        $lines = [$this->t('<b>Мои устройства</b>', '<b>My devices</b>')];
        $buttons = [];
        foreach ($x['vpnbot_devices'] ?? [] as $slot => $d) {
            if ($d['owner'] !== $owner) continue;
            $name = self::esc($d['name']);
            $route = $d['relay'] === '' ? $this->t('основной сервер', 'main server') : self::esc($d['relay']);
            $lines[] = "\n<b>$name</b> · $route";
            $expired = in_array($d['state'], ['invited','pending'], true) && $d['expires'] <= time();
            $paused = !$expired && isset($d['kind']) && !$this->deviceKindAllowed($d['kind'], $pac);
            if ($paused) $lines[] = $this->t('Выдача приостановлена. При обязательном HWID доступны Happ и Prizrak-Box.', 'Downloads are paused. Mandatory HWID supports Happ and Prizrak-Box.');
            if ($d['state'] === 'idle' || $expired) {
                $lines[] = $this->t('Выберите приложение. Доступ появится после вашего подтверждения.', 'Choose the app. Access starts after your approval.');
                $buttons[] = [['text' => 'Prizrak-Box · HWID + age', 'callback_data' => 'dev:p:' . $slot]];
                $buttons[] = [['text' => 'Happ · crypt4', 'callback_data' => 'dev:h:' . $slot],
                    ['text' => 'Happ · Xray JSON', 'callback_data' => 'dev:j:' . $slot]];
                // Mandatory HWID offers only encrypted profiles. A "continue" here skipped the size split below.
                if (empty($pac['hwid_limit_enabled'])) $buttons[] = [['text' => 'MiHomo · age', 'callback_data' => 'dev:m:' . $slot],
                    ['text' => $this->t('Другой клиент с HWID', 'Other HWID client'), 'callback_data' => 'dev:g:' . $slot]];
            } elseif ($d['state'] === 'invited') {
                if (!$paused) {
                    $lines[] = $this->t('Включите отправку HWID и импортируйте подписку. Затем откройте /devices.', 'Enable HWID in the app and import the subscription. Then open /devices.');
                    if (self::deviceUsesHwid($d['kind'])) $buttons[] = [['text' => $this->t('Привязать HWID заранее', 'Pre-bind HWID'), 'callback_data' => 'dev:w:' . $slot]];
                }
                $buttons[] = [['text' => $this->t('Отменить приглашение', 'Cancel invitation'), 'callback_data' => "dev:c:$slot:" . substr($d['token_hash'], 0, 16)]];
            } elseif ($d['state'] === 'pending' || $d['state'] === 'applying') {
                $actions = [];
                if (!$paused) {
                    $lines[] = $this->devicePendingText($d);
                    $lines[] = $this->t('Сверьте модель устройства и время импорта. Отпечаток — первые 12 символов SHA-256 публичного ключа или HWID (без перевода строки).', 'Check the device model and the import time. The fingerprint is the first 12 hexadecimal characters of the SHA-256 of the public key or HWID, without a newline.');
                    $actions[] = ['text' => $this->t('Подтвердить', 'Approve') . ' · ' . $d['name'], 'callback_data' => "dev:a:$slot:" . $d['request']];
                }
                $actions[] = ['text' => $this->t('Отклонить', 'Reject'), 'callback_data' => 'dev:' . ($d['state'] === 'pending' ? 'd' : 'r') . ':' . $slot . ':' . $d['request']];
                $buttons[] = $actions;
            } else {
                if (!$paused || $d['state'] === 'revoking') $lines[] = $d['state'] === 'active' ? $this->t('Подтверждено', 'Approved') : $this->t('Отзыв ожидает применения в Xray', 'Revocation awaits Xray');
                $buttons[] = [['text' => $this->t('Отозвать', 'Revoke') . ' · ' . $d['name'], 'callback_data' => "dev:r:$slot:" . $d['request']]];
                if (!$paused && $d['state'] === 'active') $buttons[] = [['text' => $this->t('Сменить ссылку', 'Replace link'), 'callback_data' => "dev:l:$slot:" . $d['request']]];
            }
            // Keep each Telegram message and keyboard under their size limits.
            if (count($lines) >= 18) {
                $this->send($owner, implode("\n", $lines), button: $buttons);
                $lines = []; $buttons = [];
            }
        }
        if (count($lines) === 1 && !$buttons) $lines[] = $this->t('Мест пока нет. Перешлите администратору ваш числовой ID: ', 'No places yet. Send the administrator your numeric ID: ') . '<code>' . self::esc($owner) . '</code>';
        $buttons[] = [['text' => $this->t('Обновить', 'Refresh'), 'callback_data' => 'dev:list'], ['text' => $this->t('Как подключить', 'How to connect'), 'callback_data' => 'dev:help']];
        $this->send($owner, implode("\n", $lines) ?: $this->t('Мои устройства', 'My devices'), button: $buttons);
    }

    private function deviceOwnerHelp(): string
    {
        return $this->t("<b>Как подключить устройство</b>\n\n"
            . "1. Администратор выделяет вам место по числовому ID — он показан здесь, пока мест нет.\n"
            . "2. В /devices у места выберите приложение: <b>Happ · crypt4</b>, <b>Happ · Xray JSON</b> или <b>Prizrak-Box</b>. Для Prizrak-Box сначала отправьте боту публичный ключ age по подсказке. Бот пришлёт ссылку и QR-код.\n"
            . "3. В приложении включите отправку HWID и откройте ссылку или отсканируйте QR-код.\n"
            . "4. Придёт «Новый запрос устройства» с моделью и ОС. Если это ваше устройство, нажмите «Подтвердить».\n"
            . "5. Обновите подписку в приложении.\n\n"
            . "Ссылка действует 15 минут (для мест администратора — 24 часа). Знаете HWID заранее — нажмите «Привязать HWID заранее» и отправьте <code>/devicehwid номер_места [HWID]</code>: устройство подтвердится сразу.\n\n"
            . "Prizrak-Box: отправьте <code>/deviceprizrak НОМЕР_МЕСТА ПУБЛИЧНЫЙ_КЛЮЧ</code> в этот чат. Номер подставит бот, а ПУБЛИЧНЫЙ_КЛЮЧ замените своим публичным ключом целиком, вместе с началом age1. Полученную HTTPS-ссылку вставьте в программу Prizrak-Box.\n\n"
            . "«Отозвать» закрывает доступ устройства, место остаётся. «Сменить ссылку» выдаёт новую ссылку, прежняя перестаёт работать.\n\n"
            . "Если Happ пишет «Ссылка привязана к другому устройству», её открыло другое устройство: отзовите место и выберите приложение заново.",
            "<b>How to connect a device</b>\n\n"
            . "1. The administrator allocates a place to your numeric ID, shown here while you have no places.\n"
            . "2. In /devices choose the app for the place: <b>Happ · crypt4</b>, <b>Happ · Xray JSON</b> or <b>Prizrak-Box</b>. For Prizrak-Box, follow the prompt to send the bot your public age key first. The bot sends a link and a QR code.\n"
            . "3. Enable sending HWID in the app and open the link or scan the QR code.\n"
            . "4. A “New device request” with the model and OS arrives. If it is your device, press “Approve”.\n"
            . "5. Refresh the subscription in the app.\n\n"
            . "The link is valid for 15 minutes (24 hours for administrator places). If you know the HWID, press “Pre-bind HWID” and send <code>/devicehwid place_number [HWID]</code>: the device is approved at once.\n\n"
            . "Prizrak-Box: send <code>/deviceprizrak PLACE_NUMBER PUBLIC_KEY</code> in this chat. The bot fills in the place number. Replace PUBLIC_KEY with your entire public key, including the age1 prefix. Paste the HTTPS link you receive into Prizrak-Box.\n\n"
            . "“Revoke” closes the device’s access; the place stays. “Replace link” issues a new link and the old one stops working.\n\n"
            . "If Happ says “This link is bound to another device”, another device opened it: revoke the place and choose the app again.");
    }

    private function deviceTelegramUpdate(): bool
    {
        $cb = (string) ($this->input['callback'] ?? '');
        $message = (string) ($this->input['message'] ?? '');
        $cmd = $cb !== '' ? $cb : self::deviceCommandText($message);
        if ($cmd === '/device') $cmd = '/devices';
        if (!preg_match('~^(?:/devices$|/deviceAdmin$|/devicegrant(?: |$)|/device(?:age|prizrak|hwid)(?: |$)|/agekey(?: |$)|dev:)~D', $cmd)) return false;
        $owner = $this->deviceOwner();
        if ($owner === '') return true;
        $this->deviceRememberOwner($owner);
        try {
            if (str_starts_with($cmd, '/agekey') || str_starts_with($cmd, 'dev:key:')) {
                if (!$this->admin) return true;
                if (preg_match('~^dev:key:([a-f0-9]{32})$~D', $cmd, $m)) {
                    $this->send($owner, $this->t('Сохраните закрытый ключ на устройстве. Для удаления ключа введите off вместо публичного ключа. При включённой проверке HWID для этого клиента доступна только зашифрованная подписка. При выключенной работают и обычные подписки.', 'Keep the private identity on the device. To remove a saved key, enter off in place of the public key. With HWID enforcement on for this client, only the encrypted subscription is available. With enforcement off, ordinary subscriptions also work.')
                        . "\n" . $this->publicAgeKeyHint() . "\n" . $this->publicAgeKeyCommand('agekey', $m[1]));
                } elseif (preg_match('~^/agekey ([a-f0-9]{32}) (off|' . DeviceProfileCrypto::RECIPIENT . ')$~D', $cmd, $m)) {
                    $index = $this->deviceLock(function () use ($m) {
                        $x = $this->deviceState();
                        foreach ($x['inbounds'][0]['settings']['clients'] as $i => $c) {
                            if (isset($c['device_slot']) || !hash_equals(ManagedProtocol::xraySource($c), $m[1])) continue;
                            if ($m[2] === 'off') unset($x['inbounds'][0]['settings']['clients'][$i]['age_recipient']);
                            else {
                                DeviceProfileCrypto::encrypt('', $m[2]);
                                $x['inbounds'][0]['settings']['clients'][$i]['age_recipient'] = $m[2];
                            }
                            $this->saveXray($x);
                            return $i;
                        }
                        throw new RuntimeException('Unknown account');
                    });
                    $this->userXr($index);
                } else {
                    $this->send($owner, $this->publicAgeKeyHint() . ' ' . $this->t('Откройте «MiHomo · age» в карточке пользователя, чтобы получить команду.', 'Open “MiHomo · age” in the user card to get the command.'));
                }
                return true;
            }
            if ($cmd === '/deviceAdmin' || str_starts_with($cmd, '/devicegrant') || preg_match('~^dev:(?:x:[a-f0-9]{16}|self|s:(?:main|[a-f0-9]{8}))$~D', $cmd)) {
                if (!$this->admin) return true;
                if ($cmd === 'dev:self') {
                    $relays = $this->deviceReadyRelays();
                    if (!$relays) {
                        $this->deviceSelfPrompt($owner, '');
                        return true;
                    }
                    // A relay name may exceed Telegram's 64-byte callback data: the button carries a short hash of it.
                    $buttons = [[['text' => $this->t('Основной сервер', 'Main server'), 'callback_data' => 'dev:s:main']]];
                    foreach ($relays as $relay) $buttons[] = [['text' => '🔀 ' . $relay, 'callback_data' => 'dev:s:' . substr(hash('sha256', $relay), 0, 8)]];
                    $this->send($owner, $this->t('Через какой сервер пойдёт профиль устройства?', 'Which server will the device profile use?'), button: $buttons);
                } elseif (preg_match('~^dev:s:(main|[a-f0-9]{8})$~D', $cmd, $m)) {
                    $relay = '';
                    if ($m[1] !== 'main') {
                        $found = array_values(array_filter($this->deviceReadyRelays(), static fn($name) => substr(hash('sha256', $name), 0, 8) === $m[1]));
                        if (count($found) !== 1) {
                            $this->send($owner, $this->t('Релей больше недоступен. Нажмите «Устройство без Telegram» ещё раз.', 'The relay is no longer available. Press “Device without Telegram” again.'));
                            return true;
                        }
                        $relay = $found[0];
                    }
                    $this->deviceSelfPrompt($owner, $relay);
                } elseif (preg_match('~^/devicegrant ([1-9][0-9]{0,15}) ([^|\r\n]{1,96})(?:\|([^|\r\n]{1,128}))?$~uD', $cmd, $m)) {
                    $name = trim($m[2]);
                    $relay = trim($m[3] ?? '');
                    if (($problem = $this->deviceGrantProblem($name, $relay)) !== '') {
                        $this->send($owner, $problem);
                        return true;
                    }
                    $this->allocateDevice($m[1], $name, $relay);
                    $route = $relay === '' ? $this->t('основной сервер', 'main server') : self::esc($relay);
                    $this->send($owner, $this->t('Место выделено: ', 'Place allocated: ') . self::esc($name) . ' · ' . $route . ' · ID <code>' . $m[1] . '</code>. '
                        . $this->t('Владелец открывает /devices в личном чате с ботом.', 'The owner opens /devices in a private chat with the bot.'));
                    if ($m[1] !== $owner) {
                        // Telegram delivers this only after the owner has started the bot.
                        $this->send($m[1], $this->t('Администратор выделил место для устройства «', 'The administrator allocated a device place “') . self::esc($name)
                            . $this->t('». Откройте /devices, чтобы подключить его.', '”. Open /devices to connect it.'));
                    }
                } elseif (preg_match('~^dev:x:([a-f0-9]{16})$~D', $cmd, $m)) {
                    $this->deviceLock(function () use ($m) {
                        $x = $this->deviceState();
                        $d = $x['vpnbot_devices'][$m[1]] ?? null;
                        if (is_array($d) && !in_array($d['state'], ['active', 'applying', 'revoking'], true) && $this->deviceClientIndex($x, $m[1]) === null) {
                            unset($x['vpnbot_devices'][$m[1]]);
                            $this->saveXray($x);
                        }
                        return true;
                    });
                    $this->deviceAdminMenu($owner);
                } else {
                    $this->deviceAdminMenu($owner);
                }
                return true;
            }
            if ($cmd === 'dev:help') {
                $this->send($owner, $this->deviceOwnerHelp());
                return true;
            }
            if (preg_match('~^dev:w:([a-f0-9]{16})$~D', $cmd, $m)
                || preg_match('~^/devicehwid ([a-f0-9]{16}) (?:HWID|\[HWID\])$~D', $cmd, $m)) {
                $this->checkDevicePrebind($this->ownedDevice($this->deviceState(), $m[1]));
                $this->send($owner, $this->t('Замените [HWID] целиком на идентификатор из приложения на устройстве и отправьте команду.', 'Replace [HWID], including the brackets, with the identifier from the app and send the command.')
                    . "\n<code>/devicehwid {$m[1]} [HWID]</code>\n"
                    . $this->t('Устройство будет подтверждено сразу. Профиль получит только приложение с этим HWID; остальные получат отказ.', 'The device is approved at once. Only the app with this HWID receives the profile; others are refused.'));
                return true;
            }
            if (preg_match('~^/devicehwid ([a-f0-9]{16}) (\S{1,128})$~D', $cmd, $m)) {
                $this->deviceBindHwid($m[1], $m[2]);
                $this->send($owner, $this->t('HWID привязан, устройство подтверждено. Импортируйте ссылку или обновите подписку в приложении.', 'HWID bound and the device approved. Import the link or refresh the subscription in the app.'));
                $this->deviceOwnerMenu();
                return true;
            }
            if (preg_match('~^dev:([hmpgj]):([a-f0-9]{16})$~D', $cmd, $m)) {
                $d = $this->ownedDevice($this->deviceState(), $m[2]);
                if ($m[1] === 'p' || $m[1] === 'm') $this->checkDeviceInvite($d, $m[1] === 'p' ? 'prizrak' : 'age');
                if ($m[1] === 'p') {
                    $this->send($owner, $this->t(
                        "Создайте пару ключей age на устройстве. В Prizrak-Box 2.0 для Windows откройте «Настройки → О программе» и нажмите 10 раз на строку «Версия». В «Настройки → Отладка → Генератор age» нажмите «Открыть». Пара уже показана. Сохраните её секретный ключ на устройстве.",
                        "Generate an age key pair on your device. In Prizrak-Box 2.0 for Windows open Settings → About and click the Version row 10 times. Go to Settings → Debug → Age generator, select Open. The pair is displayed. Keep its secret key on the device.")
                        . "\n\n" . $this->publicAgeKeyHint() . "\n" . $this->publicAgeKeyCommand('deviceprizrak', $m[2]) . "\n\n"
                        . $this->t('Бот пришлёт ссылку. Включите отправку HWID. В Windows откройте «Главная → Добавить профиль → Добавить». Вставьте адрес «Для ручного импорта по HTTPS» в поле URL, а секретный ключ — в поле со значком ключа слева внизу.', 'The bot will send a link. Enable sending HWID. On Windows, open Home → Add profile → Add. Paste the manual HTTPS import address into the URL field and enter the secret key using the key icon at the bottom left.'));
                } elseif ($m[1] === 'm') {
                    $this->send($owner, $this->t('Создайте ключ на устройстве командой <code>age-keygen -o mihomo.agekey</code>. Команда <code>age-keygen -y mihomo.agekey</code> покажет публичный ключ.', 'Create an identity on your device with <code>age-keygen -o mihomo.agekey</code>. Run <code>age-keygen -y mihomo.agekey</code> to display its public key.')
                        . "\n" . $this->publicAgeKeyHint() . "\n" . $this->publicAgeKeyCommand('deviceage', $m[2]));
                } else {
                    $kind = match ($m[1]) { 'h' => 'happ', 'j' => 'happconfig', default => 'hwid' };
                    $link = $this->deviceInvite($m[2], $kind);
                    $hint = in_array($kind, ['happ', 'happconfig'], true) ? $this->t('Happ получает персональную ссылку crypt4 локальной генерации. Профиль загружается напрямую с бота по HTTPS.', 'Happ uses a locally generated crypt4 link. The profile downloads directly from the bot over HTTPS.') . "\n" : '';
                    $this->send($owner, $hint . $this->t('Включите отправку HWID и откройте ссылку на устройстве. В течение ', 'Enable HWID and open this link on the device. Within ') . $this->deviceTtlText()
                        . $this->t(' подтвердите устройство: придёт сообщение «Новый запрос устройства», либо откройте /devices. Затем обновите подписку. Знаете HWID — нажмите в /devices «Привязать HWID заранее».', ' approve the device from the “New device request” message or in /devices. Then refresh the subscription. If you know the HWID, use “Pre-bind HWID” in /devices.')
                        . "\n" . $this->deviceImportText($link));
                    $this->deviceSendQr($owner, $link, (string) ($this->deviceState()['vpnbot_devices'][$m[2]]['name'] ?? ''));
                }
                return true;
            }
            if (preg_match('~^/device(age|prizrak) ([a-f0-9]{16}) (' . DeviceProfileCrypto::RECIPIENT . ')$~D', $cmd, $m)) {
                $link = $this->deviceInvite($m[2], $m[1], $m[3]);
                $hint = $m[1] === 'prizrak'
                    ? $this->t('В Prizrak-Box включите HWID. При добавлении профиля вставьте адрес «Для ручного импорта по HTTPS» в поле URL, а секретный ключ с устройства — в поле со значком ключа. После первого запроса подтвердите устройство в /devices в течение ', 'Enable HWID in Prizrak-Box. When adding the profile, paste the manual HTTPS import address into the URL field and enter the secret key from this device using the key icon. After the first request, approve the device in /devices within ')
                    : $this->t('Подтвердите запрос на этот публичный ключ в /devices в течение ', 'Approve the request for this public key in /devices within ');
                $hint .= $this->deviceTtlText() . ($m[1] === 'prizrak'
                    ? $this->t('. Обновите подписку. Если профиль не сохранился, добавьте его ещё раз по той же ссылке.', '. Refresh the subscription. If the profile was not saved, add it again with the same URL.')
                    : $this->t('. В настройках HTTP-провайдера Mihomo укажите эту ссылку в поле <code>url</code>, а свой секретный ключ — в <code>age-secret-key</code>.', '. In your Mihomo HTTP provider settings, put this URL in <code>url</code> and your secret key in <code>age-secret-key</code>.'));
                $this->send($owner, $hint . "\n" . $this->deviceImportText($link));
                $this->deviceSendQr($owner, $link, (string) ($this->deviceState()['vpnbot_devices'][$m[2]]['name'] ?? ''));
            } elseif (preg_match('~^/(deviceage|deviceprizrak)(?: |$)~D', $cmd, $m)) {
                $args = explode(' ', $cmd, 3);
                $slot = preg_match('~^[a-f0-9]{16}$~D', $args[1] ?? '') ? $args[1] : $this->t('НОМЕР_МЕСТА', 'PLACE_NUMBER');
                $this->send($owner, $this->publicAgeKeyHint() . "\n" . $this->publicAgeKeyCommand($m[1], $slot));
                return true;
            } elseif (preg_match('~^dev:l:([a-f0-9]{16}):([a-f0-9]{16})$~D', $cmd, $m)) {
                $link = $this->refreshDeviceLink($m[1], $m[2]);
                $this->send($owner, $this->t('Новая ссылка для подтверждённого устройства. Прежняя больше не работает.', 'New link for the approved device. The previous one no longer works.') . "\n" . $this->deviceImportText($link));
                $this->deviceSendQr($owner, $link, (string) ($this->deviceState()['vpnbot_devices'][$m[1]]['name'] ?? ''));
            } elseif (preg_match('~^dev:([adrc]):([a-f0-9]{16}):([a-f0-9]{16})$~D', $cmd, $m)) {
                if ($m[1] === 'c') {
                    $this->deviceLock(function () use ($m) {
                        $x = $this->deviceState(); $d = $this->ownedDevice($x, $m[2]);
                        if ($d['state'] === 'invited' && hash_equals(substr($d['token_hash'], 0, 16), $m[3])) {
                            $x['vpnbot_devices'][$m[2]] = self::deviceIdle($d);
                            $this->saveXray($x);
                        }
                        return true;
                    });
                } elseif ($this->deviceDecision($m[2], $m[3], ['a' => 'approve','d' => 'deny','r' => 'revoke'][$m[1]]) && $m[1] === 'a') {
                    $this->send($owner, $this->t('Устройство подтверждено. Обновите подписку в приложении. Если её нет в списке, повторно импортируйте ту же ссылку.', 'Device approved. Refresh the subscription in the app. If it is not listed, import the same link again.'));
                }
            }
            $this->deviceOwnerMenu();
        } catch (Throwable $error) {
            $ageError = $this->t('Не удалось подготовить профиль age. Скопируйте с устройства публичный ключ целиком и повторите команду. Секретный ключ оставьте на устройстве. Если ошибка повторится, попросите администратора проверить age на сервере.',
                'The age profile could not be prepared. Copy the entire public key from your device and retry the command. Keep your secret key on your device. If this happens again, ask the administrator to check age on the server.');
            $known = [
                'age encryption failed' => $ageError,
                'age unavailable' => $ageError,
                'Invalid age recipient' => $ageError,
                'Cannot allocate age output' => $ageError,
                'Invitation already pending' => $this->t('Ссылка уже выдана и ещё действует. Откройте её на устройстве или отмените приглашение в /devices.', 'A link is already issued and still valid. Open it on the device or cancel the invitation in /devices.'),
                'Invalid HWID' => $this->t('HWID: от 1 до 128 латинских букв, цифр и символов _ . : - =', 'HWID: 1 to 128 Latin letters, digits and _ . : - = characters.'),
                'Choose the app first' => $this->t('Сначала выберите приложение для этого места в /devices: HWID привязывается к выданной ссылке.', 'Choose the app for this place in /devices first: the HWID binds to the issued link.'),
                'Device change unconfirmed' => $this->t('Xray не подтвердил изменение. Откройте /devices и повторите подтверждение.', 'Xray did not confirm the change. Open /devices and approve again.'),
                'Revoke the previous device first' => $this->t('Сначала отзовите прежнее устройство этого места в /devices.', 'Revoke the previous device of this place in /devices first.'),
                'Device state busy' => $this->t('Бот применяет настройки Xray. Повторите через минуту.', 'The bot is applying Xray settings. Try again in a minute.'),
                'Encrypted HWID profile required' => $this->t('Включён обязательный HWID: выберите Happ или Prizrak-Box.', 'Mandatory HWID is enabled: choose Happ or Prizrak-Box.'),
                $this->t('Для регистрации устройств нужен HTTPS.', 'Device registration requires HTTPS.') => $this->t('Для регистрации устройств нужен HTTPS-сертификат бота.', 'Device registration requires the bot’s HTTPS certificate.'),
            ];
            $this->send($owner, $known[$error->getMessage()] ?? $this->t('Действие не подтверждено. Проверьте HTTPS, публичный ключ, имя релея и текущее состояние в /devices.', 'Action unconfirmed. Check HTTPS, public recipient, relay name and current state in /devices.'));
        }
        return true;
    }
}
