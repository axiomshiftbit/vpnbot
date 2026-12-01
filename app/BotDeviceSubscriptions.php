<?php
require_once __DIR__ . '/DeviceProfileCrypto.php';

trait BotDeviceSubscriptions
{
    private const DEVICE_INVITE_TTL = 900;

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
    public function allocateDevice(string $owner, string $name, string $relay = ''): string
    {
        if (!$this->admin || $this->deviceOwner() === '' || !preg_match('~^[1-9][0-9]{0,15}$~D', $owner)
            || !preg_match('~^[\p{L}\p{N} _.-]{1,48}$~uD', $name) || trim($name) === '') throw new InvalidArgumentException('Invalid device allocation');
        $available = $this->getPacConf()['relays'] ?? [];
        if (!$this->deviceRelayReady($relay, $available)) throw new InvalidArgumentException('VLESS relay unavailable');
        return $this->deviceLock(function () use ($owner, $name, $relay) {
            $x = $this->deviceState();
            foreach ($x['vpnbot_devices'] ?? [] as $slot => $record) {
                if ($record['owner'] === $owner && $record['name'] === $name && $record['relay'] === $relay) return $slot;
            }
            $slot = bin2hex(random_bytes(8));
            $x['vpnbot_devices'][$slot] = ['owner' => $owner, 'name' => $name, 'relay' => $relay, 'state' => 'idle'];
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
        return array_intersect_key($record, array_flip(['owner', 'name', 'relay'])) + ['state' => 'idle'];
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
            $link = $this->issueDeviceLink($d, $slot);
            $d['request'] = bin2hex(random_bytes(8));
            $x['vpnbot_devices'][$slot] = $d;
            $this->saveXray($x);
            return $link;
        });
    }

    public function deviceInvite(string $slot, string $kind, string $recipient = ''): string
    {
        if ($kind !== 'age' && !self::deviceUsesHwid($kind)) throw new InvalidArgumentException('Invalid device type');
        return $this->deviceLock(function () use ($slot, $kind, $recipient) {
            $x = $this->deviceState(); $d = $this->ownedDevice($x, $slot);
            if (in_array($d['state'], ['active','applying','revoking'], true)) throw new RuntimeException('Revoke the previous device first');
            if (in_array($d['state'], ['invited','pending'], true) && $d['expires'] > time()) throw new RuntimeException('Invitation already pending');
            if (in_array($kind, ['age', 'prizrak'], true)) DeviceProfileCrypto::encrypt('', $recipient);
            if (!empty($this->getPacConf()['hwid_limit_enabled']) && !in_array($kind, ['happ', 'happconfig', 'prizrak'], true)) throw new RuntimeException('Encrypted HWID profile required');
            $d = self::deviceIdle($d);
            $d['state'] = $kind === 'age' ? 'pending' : 'invited';
            $d['kind'] = $kind;
            if ($kind === 'prizrak') $d['age_recipient'] = $recipient;
            $import = $this->issueDeviceLink($d, $slot);
            $d['expires'] = time() + self::DEVICE_INVITE_TTL;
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
            if ($approve && (!in_array($d['state'], ['pending','applying'], true)
                || ($d['state'] === 'pending' && $d['expires'] <= time()))) return false;
            if (!$approve && ($decision !== 'revoke' || !in_array($d['state'], ['active','applying','revoking'], true))) return false;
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
            if (!in_array($d['kind'], ['happ', 'happconfig', 'prizrak'], true) && !empty($this->getPacConf()['hwid_limit_enabled'])) return [403, '', ''];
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
                    $x['vpnbot_devices'][$slot] = $d;
                    $this->saveXray($x);
                }
                if (!hash_equals((string) ($d['binding'] ?? ''), $binding)) {
                    $hwidStatus['full'] = isset($d['binding']);
                    return [403, '', ''];
                }
            }
            if ($d['state'] !== 'active') return [403, '', ''];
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
                if (count($profile['outbounds'] ?? []) !== 1) return [503, '', ''];
                $profile['outbounds'][0]['tag'] = 'VPNBot';
                $profile['routing'] = ['domainStrategy' => 'AsIs', 'rules' => [['type' => 'field', 'network' => 'tcp,udp', 'outboundTag' => 'VPNBot']]];
                if (self::exitFullId($client) !== '-' && !$this->applyFullDns($profile, 'v2ray', $this->getPacConf(), $client['id'], $this->getHashBot())) return [503, '', ''];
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
            if (self::exitFullId($client) !== '-' && !$this->applyFullDns($profile, 'clash', $this->getPacConf(), $client['id'], $this->getHashBot())) return [503, '', ''];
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
    }

    private function deviceOwnerMenu(): void
    {
        $x = $this->deviceState(); $owner = $this->deviceOwner();
        $lines = [$this->t('<b>Мои устройства</b>', '<b>My devices</b>')];
        $buttons = [];
        foreach ($x['vpnbot_devices'] ?? [] as $slot => $d) {
            if ($d['owner'] !== $owner) continue;
            $name = self::esc($d['name']);
            $route = $d['relay'] === '' ? $this->t('основной сервер', 'main server') : self::esc($d['relay']);
            $lines[] = "\n<b>$name</b> · $route";
            $expired = in_array($d['state'], ['invited','pending'], true) && $d['expires'] <= time();
            if ($d['state'] === 'idle' || $expired) {
                $lines[] = $this->t('Выберите приложение. Доступ появится после вашего подтверждения.', 'Choose the app. Access starts after your approval.');
                $buttons[] = [['text' => 'Prizrak-Box · HWID + age', 'callback_data' => 'dev:p:' . $slot]];
                $buttons[] = [['text' => 'Happ · crypt4', 'callback_data' => 'dev:h:' . $slot],
                    ['text' => 'Happ · Xray JSON', 'callback_data' => 'dev:j:' . $slot]];
                if (!empty($this->getPacConf()['hwid_limit_enabled'])) continue;
                $buttons[] = [['text' => 'MiHomo · age', 'callback_data' => 'dev:m:' . $slot],
                    ['text' => $this->t('Другой клиент с HWID', 'Other HWID client'), 'callback_data' => 'dev:g:' . $slot]];
            } elseif ($d['state'] === 'invited') {
                $lines[] = $this->t('Включите отправку HWID и импортируйте подписку. Затем откройте /devices.', 'Enable HWID in the app and import the subscription. Then open /devices.');
                $buttons[] = [['text' => $this->t('Отменить приглашение', 'Cancel invitation'), 'callback_data' => "dev:c:$slot:" . substr($d['token_hash'], 0, 16)]];
            } elseif ($d['state'] === 'pending' || $d['state'] === 'applying') {
                $fingerprint = $d['kind'] === 'age' ? substr(hash('sha256', $d['binding']), 0, 12) : $d['fingerprint'];
                $lines[] = match ($d['kind']) { 'age' => 'MiHomo', 'happ' => 'Happ', 'happconfig' => 'Happ · Xray JSON', 'prizrak' => 'Prizrak-Box', default => 'HWID' } . ' · ' . $this->t('отпечаток', 'fingerprint') . ' <code>' . $fingerprint . '</code>';
                $lines[] = $this->t('Сверьте первые 12 символов SHA-256 публичного ключа или HWID устройства (без перевода строки).', 'Compare the first 12 hexadecimal characters of the SHA-256 of your public key or device HWID, without a newline.');
                $buttons[] = [['text' => $this->t('Подтвердить', 'Approve') . ' · ' . $d['name'], 'callback_data' => "dev:a:$slot:" . $d['request']],
                    ['text' => $this->t('Отклонить', 'Reject'), 'callback_data' => 'dev:' . ($d['state'] === 'pending' ? 'd' : 'r') . ':' . $slot . ':' . $d['request']]];
            } else {
                $lines[] = $d['state'] === 'active' ? $this->t('Подтверждено', 'Approved') : $this->t('Отзыв ожидает применения в Xray', 'Revocation awaits Xray');
                $buttons[] = [['text' => $this->t('Отозвать', 'Revoke') . ' · ' . $d['name'], 'callback_data' => "dev:r:$slot:" . $d['request']]];
                if ($d['state'] === 'active') $buttons[] = [['text' => $this->t('Сменить ссылку', 'Replace link'), 'callback_data' => "dev:l:$slot:" . $d['request']]];
            }
            // Keep each Telegram message and keyboard under their size limits.
            if (count($lines) >= 18) {
                $this->send($owner, implode("\n", $lines), button: $buttons);
                $lines = []; $buttons = [];
            }
        }
        if (count($lines) === 1 && !$buttons) $lines[] = $this->t('Администратор может выделить место по вашему числовому ID Telegram.', 'Ask the administrator to allocate a place to your numeric Telegram ID.');
        $buttons[] = [['text' => $this->t('Обновить', 'Refresh'), 'callback_data' => 'dev:list']];
        $this->send($owner, implode("\n", $lines) ?: $this->t('Мои устройства', 'My devices'), button: $buttons);
    }

    private function deviceTelegramUpdate(): bool
    {
        $cb = (string) ($this->input['callback'] ?? '');
        $message = (string) ($this->input['message'] ?? '');
        $cmd = $cb !== '' ? $cb : $message;
        if (!preg_match('~^(?:/devices$|/deviceAdmin$|/devicegrant(?: |$)|/device(?:age|prizrak)(?: |$)|/agekey(?: |$)|dev:)~D', $cmd)) return false;
        $owner = $this->deviceOwner();
        if ($owner === '') return true;
        try {
            if (str_starts_with($cmd, '/agekey') || str_starts_with($cmd, 'dev:key:')) {
                if (!$this->admin) return true;
                if (preg_match('~^dev:key:([a-f0-9]{32})$~D', $cmd, $m)) {
                    $this->send($owner, $this->t('Сохраните закрытый ключ на устройстве. Введите публичный адрес age1… или off для удаления. Этот дополнительный зашифрованный экспорт сохраняет обычные подписки пользователя.', 'Keep the private identity on the device. Supply its age1… public recipient or off to remove it. This additional encrypted export preserves the user’s ordinary subscriptions.')
                        . "\n<code>/agekey " . $m[1] . " age1…</code>");
                } elseif (preg_match('~^/agekey ([a-f0-9]{32}) (off|age1[0-9a-z]{58})$~D', $cmd, $m)) {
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
                }
                return true;
            }
            if ($cmd === '/deviceAdmin' || str_starts_with($cmd, '/devicegrant')) {
                if (!$this->admin) return true;
                if (preg_match('~^/devicegrant ([1-9][0-9]{0,15}) ([^|\r\n]{1,96})(?:\|([^|\r\n]{1,128}))?$~uD', $cmd, $m)) {
                    $this->allocateDevice($m[1], trim($m[2]), trim($m[3] ?? ''));
                    $this->send($owner, $this->t('Место выделено. Владелец открывает /devices в личном чате с ботом.', 'Place allocated. The owner opens /devices in a private chat with the bot.'));
                } else {
                    $this->send($owner, $this->t("Выделите отдельное место для каждого устройства. Укажите числовой ID владельца и название. Для постоянного релея добавьте его точное имя после |.\n<code>/devicegrant 123456789 Телефон|Имя релея</code>\nБез суффикса профиль ведёт на основной сервер. Для второго устройства выделите место с другим названием.",
                        "Allocate a separate place for each device. Enter its owner’s numeric Telegram ID and a name. Append | and the exact relay name to use a fixed relay.\n<code>/devicegrant 123456789 Phone|Relay name</code>\nOmit the suffix for the main server. Use another name for a second place."));
                }
                return true;
            }
            if (preg_match('~^dev:([hmpgj]):([a-f0-9]{16})$~D', $cmd, $m)) {
                $this->ownedDevice($this->deviceState(), $m[2]);
                if ($m[1] === 'p') {
                    $this->send($owner, $this->t('Создайте на устройстве пару ключей age X25519. Отправьте боту только публичный ключ. Закрытый ключ укажите в настройках профиля Prizrak-Box. Включите отправку HWID.', 'Generate an age X25519 key pair on the device. Send only its public recipient to the bot. Enter the private identity in the Prizrak-Box profile and enable HWID.')
                        . " <code>/deviceprizrak {$m[2]} age1…</code>");
                } elseif ($m[1] === 'm') {
                    $this->send($owner, $this->t('Создайте ключ на устройстве командой <code>age-keygen -o mihomo.agekey</code>. Получите публичный адрес через <code>age-keygen -y mihomo.agekey</code> и отправьте его командой', 'Create an identity on your device with <code>age-keygen -o mihomo.agekey</code>. Get its public recipient with <code>age-keygen -y mihomo.agekey</code> and submit it with')
                        . " <code>/deviceage {$m[2]} age1…</code>. " . $this->t('Закрытый файл храните на устройстве.', 'Keep the private file on the device.'));
                } else {
                    $kind = match ($m[1]) { 'h' => 'happ', 'j' => 'happconfig', default => 'hwid' };
                    $link = $this->deviceInvite($m[2], $kind);
                    $hint = in_array($kind, ['happ', 'happconfig'], true) ? $this->t('Happ получает персональную ссылку crypt4 локальной генерации. Профиль загружается напрямую с бота по HTTPS.', 'Happ uses a locally generated crypt4 link. The profile downloads directly from the bot over HTTPS.') . "\n" : '';
                    $this->send($owner, $hint . $this->t('Включите отправку HWID и откройте ссылку на своём устройстве. В течение 15 минут откройте /devices, сверьте отпечаток и подтвердите устройство. После этого повторите импорт или обновите подписку.', 'Enable HWID and open this link on your device. Within 15 minutes open /devices, compare the fingerprint and approve your device. Then retry the import or refresh the subscription.') . "\n" . $this->deviceImportText($link));
                }
                return true;
            }
            if (preg_match('~^/device(age|prizrak) ([a-f0-9]{16}) (age1[0-9a-z]{58})$~D', $cmd, $m)) {
                $link = $this->deviceInvite($m[2], $m[1], $m[3]);
                $this->send($owner, $this->t('Сохраните ссылку. Для Prizrak-Box сначала импортируйте её с включённым HWID. Подтвердите отпечаток в /devices в течение 15 минут, затем обновите профиль.', 'Save the encrypted profile URL. For Prizrak-Box, import with HWID enabled first. Confirm the fingerprint in /devices within 15 minutes, then refresh.') . "\n" . $this->deviceImportText($link));
            } elseif (preg_match('~^dev:l:([a-f0-9]{16}):([a-f0-9]{16})$~D', $cmd, $m)) {
                $link = $this->refreshDeviceLink($m[1], $m[2]);
                $this->send($owner, $this->t('Новая ссылка для подтверждённого устройства', 'New link for the approved device') . "\n" . $this->deviceImportText($link));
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
                } else {
                    $this->deviceDecision($m[2], $m[3], ['a' => 'approve','d' => 'deny','r' => 'revoke'][$m[1]]);
                }
            }
            $this->deviceOwnerMenu();
        } catch (Throwable $error) {
            $this->send($owner, $this->t('Действие не подтверждено. Проверьте HTTPS, публичный ключ, имя релея и текущее состояние в /devices.', 'Action unconfirmed. Check HTTPS, public recipient, relay name and current state in /devices.'));
        }
        return true;
    }
}
