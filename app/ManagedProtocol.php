<?php

require_once __DIR__ . '/Lang.php';
require_once __DIR__ . '/ProtocolOptions.php';
require_once __DIR__ . '/AccessPolicy.php';
require_once __DIR__ . '/MasqueProfile.php';

/** Protocol-specific credentials, linked to Xray users or retained for legacy access. */
final class ManagedProtocol
{
    public const NAMES = ['anytls' => 'AnyTLS', 'mieru' => 'Mieru', 'tuic' => 'TUIC v5', 'shadowtls' => 'ShadowTLS v3 + SS', 'masque' => 'MASQUE'];

    public function formats(?array $state = null): array
    {
        if ($this->protocol === 'masque') return ['native' => 'Xray 26.9.30+ · MASQUE JSON'];
        if ($this->archived) return [];
        $formats = $this->protocol === 'mieru'
            ? ['native' => 'mieru JSON', 'native-uri' => 'mieru:// TXT', 'uri' => 'mierus:// TXT', 'mihomo' => Lang::t('Полный профиль Mihomo · YAML', 'Full Mihomo profile · YAML')]
            : ['singbox' => Lang::t('sing-box JSON · прокси', 'sing-box JSON · proxy'), 'mihomo' => Lang::t('Полный профиль Mihomo · YAML', 'Full Mihomo profile · YAML')]
                + ($this->protocol === 'anytls' ? ['uri' => Lang::t('Ссылка TXT', 'TXT link')] : []);
        $options = ($state ?? $this->read())['settings']['options'] ?? [];
        if ($this->protocol === 'anytls' && (!empty($options['client']) || !empty($options['singbox']) || !empty($options['mihomo']))) unset($formats['uri']);
        if ($this->protocol === 'mieru' && array_diff_key($options['native'] ?? [], ['mtu' => true])) unset($formats['uri']);
        return $formats;
    }

    // The removed service has no public store. Its old ledger still counts
    // towards VLESS quotas and must survive backup/restore and explicit resets.
    public function __construct(public readonly string $protocol, public readonly string $root = '/config/protocols',
                                public readonly bool $archived = false)
    {
        if ($archived ? $protocol !== 'snolc' : !isset(self::NAMES[$protocol])) throw new InvalidArgumentException(Lang::t('Неизвестный протокол', 'Unknown protocol'));
    }

    public function directory(): string { return $this->root . '/' . $this->protocol; }

    // Separate from desired.json: even corrupt/unwritable desired state must
    // stop its old generation. The supervisor only tests marker presence.
    public function quarantineXraySync(): void
    {
        self::writeJson($this->directory() . '/xray-sync.quarantine.json', ['reason' => 'xray_sync_unavailable']);
    }

    public function clearXraySyncQuarantine(): void
    {
        $path = $this->directory() . '/xray-sync.quarantine.json';
        if (!file_exists($path) && !is_link($path)) return;
        if (!@unlink($path)) throw new RuntimeException('Protocol quarantine cleanup is unconfirmed');
        $dir = @fopen(dirname($path), 'r');
        if ($dir === false) throw new RuntimeException('Protocol quarantine cleanup is unconfirmed');
        try { if (!fsync($dir)) throw new RuntimeException('Protocol quarantine cleanup is unconfirmed'); }
        finally { fclose($dir); }
    }

    public function defaults(): array
    {
        $state = ['schema' => 1, 'protocol' => $this->protocol, 'revision' => 0, 'enabled' => false,
            'settings' => ['host' => '', 'sni' => '', 'port' => 443, 'listen_port' => 8443,
                'dns' => '1.1.1.1', 'egress' => 'direct', 'blocked_ips' => [], 'options' => [],
                'certificate' => '/certs/cert_public', 'private_key' => '/certs/cert_private'],
            'users' => []];
        if (in_array($this->protocol, ['anytls', 'shadowtls'], true)) $state['settings']['self_hosted'] = false;
        if ($this->protocol === 'anytls') $state['settings']['cover_host'] = '';
        if ($this->protocol === 'mieru') {
            $state['settings']['port'] = $state['settings']['listen_port'] = 24445;
            $state['settings']['transport'] = 'TCP';
        }
        if ($this->protocol === 'masque') $state['settings']['port'] = $state['settings']['listen_port'] = 24449;
        if ($this->protocol === 'tuic') {
            $state['settings']['port'] = $state['settings']['listen_port'] = 9443;
            $state['settings']['udp_mode'] = 'native';
            $state['settings']['congestion'] = 'cubic';
        }
        if ($this->protocol === 'shadowtls') {
            $state['settings']['port'] = $state['settings']['listen_port'] = 24447;
            $state['settings']['handshake_port'] = 443;
            $state['settings']['ss_server_key'] = '';
            $state['settings']['udp_over_tcp'] = false;
        }
        if ($this->protocol === 'snolc') {
            $state['settings']['port'] = $state['settings']['listen_port'] = 24448;
            $state['settings']['server_seed'] = '';
        }
        return $state;
    }

    public static function readJson(string $path): array
    {
        $raw = @file_get_contents($path);
        if ($raw === false) throw new RuntimeException(Lang::t('Не удалось прочитать состояние протокола', 'Could not read the protocol state'));
        try { $value = json_decode($raw, true, 512, JSON_THROW_ON_ERROR); }
        catch (JsonException $e) { throw new RuntimeException(Lang::t('Повреждён JSON состояния протокола', 'The protocol state JSON is damaged')); }
        if (!is_array($value)) throw new RuntimeException(Lang::t('Неверный формат состояния протокола', 'Invalid protocol state format'));
        return $value;
    }

    public function read(): array
    {
        $path = $this->directory() . '/desired.json';
        if (!file_exists($path)) return $this->defaults();
        $state = self::readJson($path);
        $this->validate($state);
        if ($this->archived) $state['enabled'] = false;
        // Old saved states remain manual until the administrator selects auto setup.
        foreach (['self_hosted', 'cover_host', 'options'] as $key) {
            if (array_key_exists($key, $this->defaults()['settings']) && !array_key_exists($key, $state['settings'])) {
                $state['settings'][$key] = $this->defaults()['settings'][$key];
            }
        }
        return $state;
    }

    public static function writeJson(string $path, array $value): void
    {
        if (isset($value['protocol'], $value['users'])) {
            $value['users'] = (object) $value['users'];
            // PHP decodes an empty JSON object as []; edits must preserve the
            // pending restore's counter map until the supervisor consumes it.
            if (isset($value['restore_usage']['users'])) $value['restore_usage']['users'] = (object) $value['restore_usage']['users'];
        }
        $json = json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
        $tmp = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
        $old = umask(0077);
        $file = @fopen($tmp, 'x');
        umask($old);
        if (!$file) throw new RuntimeException(Lang::t('Не удалось создать файл состояния', 'Could not create the state file'));
        try {
            if (fwrite($file, $json) !== strlen($json) || !fflush($file) || !fsync($file)) {
                throw new RuntimeException(Lang::t('Не удалось записать состояние', 'Could not write the state'));
            }
            if (!@rename($tmp, $path)) throw new RuntimeException(Lang::t('Не удалось заменить состояние', 'Could not replace the state'));
            $directory = @fopen(dirname($path), 'r');
            if (!$directory) throw new RuntimeException(Lang::t('Не удалось открыть каталог состояния', 'Could not open the state directory'));
            try { if (!fsync($directory)) throw new RuntimeException(Lang::t('Не удалось синхронизировать каталог состояния', 'Could not sync the state directory')); }
            finally { fclose($directory); }
        } finally {
            fclose($file);
            if (is_file($tmp)) unlink($tmp);
        }
    }

    /** The stable lock covers the entire read/modify/rename, never an SSH call. */
    public function change(callable $edit): array
    {
        $dir = $this->directory();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException(Lang::t('Не удалось создать каталог протокола', 'Could not create the protocol directory'));
        }
        if (!is_dir($dir . '/runtime') && !@mkdir($dir . '/runtime', 0700) && !is_dir($dir . '/runtime')) {
            throw new RuntimeException(Lang::t('Не удалось создать каталог статистики', 'Could not create the statistics directory'));
        }
        $old = umask(0077);
        $lock = @fopen($dir . '/state.lock', 'c');
        umask($old);
        if (!$lock) throw new RuntimeException(Lang::t('Не удалось открыть блокировку', 'Could not open the lock'));
        try {
            if (!flock($lock, LOCK_EX)) throw new RuntimeException(Lang::t('Не удалось заблокировать состояние', 'Could not lock the state'));
            $state = $this->read();
            $emptyBefore = !$state['users'];
            if ($this->protocol === 'shadowtls' && $state['settings']['ss_server_key'] === '') {
                $state['settings']['ss_server_key'] = base64_encode(random_bytes(16));
            }
            if ($edit($state) === false) return $state;
            if ($this->archived) $state['enabled'] = false;
            if ($state['enabled']) {
                foreach ($state['users'] as $id => $_) unset($state['users'][$id]['offline_reset_from']);
            }
            $state['revision']++;
            $this->validate($state);
            $state['config'] = $this->serverConfig($state);
            // Инициализация до первых пользователей отличает чистую установку
            // от потери счётчиков уже существующего доступа.
            if ($this->protocol !== 'snolc' && $emptyBefore && !file_exists($dir . '/runtime/usage.json')) {
                self::writeJson($dir . '/runtime/usage.json', ['users' => (object) []]);
            }
            self::writeJson($dir . '/desired.json', $state);
            return $state;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public static function hostname($host): bool
    {
        return is_string($host) && strlen($host) <= 253
            && (bool) preg_match('/\A(?=.{1,253}\z)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\z/D', $host)
            && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false;
    }

    public function validate(array $s): void
    {
        if (($s['schema'] ?? null) !== 1 || ($s['protocol'] ?? '') !== $this->protocol
            || !is_int($s['revision'] ?? null) || $s['revision'] < 0 || !is_bool($s['enabled'] ?? null)
            || !is_array($s['users'] ?? null) || !is_array($s['settings'] ?? null)) {
            throw new InvalidArgumentException(Lang::t('Неверная структура состояния', 'Invalid state structure'));
        }
        $c = $s['settings'];
        if (array_key_exists('options', $c) && !is_array($c['options'])) throw new InvalidArgumentException(Lang::t('Неверные дополнительные настройки', 'Invalid advanced settings'));
        ProtocolOptions::validate($this->protocol, $c['options'] ?? [], $c);
        if (array_key_exists('self_hosted', $c) && !is_bool($c['self_hosted'])) throw new InvalidArgumentException(Lang::t('Неверный режим собственного сайта', 'Invalid own-site mode'));
        if (array_key_exists('cover_host', $c) && !is_string($c['cover_host'])) throw new InvalidArgumentException(Lang::t('Неверный адрес сайта прикрытия', 'Invalid cover site address'));
        if ($this->protocol === 'anytls' && ($c['cover_host'] ?? '') !== '') {
            if (!self::hostname($c['cover_host']) || filter_var($c['cover_host'], FILTER_VALIDATE_IP)
                || strcasecmp($c['cover_host'], $c['sni'] ?? '') === 0) {
                throw new InvalidArgumentException(Lang::t('Сайт прикрытия AnyTLS должен иметь отдельное доменное имя', 'The AnyTLS cover site must have a separate domain name'));
            }
        }
        foreach (['port', 'listen_port'] as $key) {
            if (!is_int($c[$key] ?? null) || $c[$key] < 1 || $c[$key] > 65535) throw new InvalidArgumentException(Lang::t('Порт: 1–65535', 'Port: 1–65535'));
        }
        foreach (['host', 'sni'] as $key) {
            if (!is_string($c[$key] ?? null) || ($c[$key] !== '' && !self::hostname($c[$key])
                && !filter_var($c[$key], FILTER_VALIDATE_IP))) throw new InvalidArgumentException(Lang::t('Неверное имя сервера', 'Invalid server name'));
            if ($s['enabled'] && $c[$key] === '' && ($key === 'host' || !in_array($this->protocol, ['mieru', 'snolc'], true))) throw new InvalidArgumentException(Lang::t('Сначала задайте адрес сервера и, для TLS, SNI', 'Set the server address first and, for TLS, the SNI'));
        }
        if (!filter_var($c['dns'] ?? '', FILTER_VALIDATE_IP) || !in_array($c['egress'] ?? '', ['direct', 'warp'], true)) {
            throw new InvalidArgumentException(Lang::t('Неверный DNS или маршрут', 'Invalid DNS or route'));
        }
        if (!is_array($c['blocked_ips'] ?? null)) throw new InvalidArgumentException(Lang::t('Неверный список служебных адресов', 'Invalid list of service addresses'));
        foreach ($c['blocked_ips'] as $ip) if (!filter_var($ip, FILTER_VALIDATE_IP)) throw new InvalidArgumentException(Lang::t('Неверный служебный адрес', 'Invalid service address'));
        foreach (['certificate', 'private_key'] as $key) {
            if (!is_string($c[$key] ?? null) || !preg_match('~\A/certs/[a-zA-Z0-9_./-]+\z~D', $c[$key])
                || str_contains($c[$key], '..')) throw new InvalidArgumentException(Lang::t('Сертификат должен находиться в /certs', 'The certificate must be in /certs'));
        }
        if ($this->protocol === 'anytls' && ($c['port'] !== 443 || $c['listen_port'] !== 8443
            || ($c['sni'] !== '' && !self::hostname($c['sni'])) || filter_var($c['sni'], FILTER_VALIDATE_IP))) {
            throw new InvalidArgumentException(Lang::t('AnyTLS: общий TCP-порт 443, внутренний 8443 и отдельное доменное имя SNI', 'AnyTLS: shared TCP port 443, internal 8443 and a separate SNI domain name'));
        }
        if ($this->protocol === 'mieru' && (!in_array($c['transport'] ?? '', ['TCP', 'UDP'], true)
            || $c['port'] < 1024 || $c['listen_port'] !== 24445)) throw new InvalidArgumentException(Lang::t('Mieru: внешний порт 1024–65535, внутренний 24445, транспорт TCP или UDP', 'Mieru: external port 1024–65535, internal 24445, TCP or UDP transport'));
        if ($this->protocol === 'snolc' && ($c['port'] < 1024 || $c['listen_port'] !== 24448 || $c['egress'] !== 'direct'
            || $c['sni'] !== '' || (($s['enabled'] || ($c['server_seed'] ?? '') !== '')
                && !preg_match('/\A[a-f0-9]{64}\z/D', $c['server_seed'] ?? '')))) {
            throw new InvalidArgumentException(Lang::t('snolc: внешний TCP-порт 1024–65535, внутренний 24448; SSH + Noise без SNI, выход direct', 'snolc: external TCP port 1024–65535, internal 24448; SSH + Noise without SNI, direct egress'));
        }
        if ($this->protocol === 'masque' && ($c['port'] < 1024 || $c['listen_port'] !== 24449)) {
            throw new InvalidArgumentException(Lang::t('MASQUE: внешний порт 1024–65535, внутренний 24449 TCP/UDP', 'MASQUE: external port 1024–65535, internal 24449 TCP/UDP'));
        }
        if ($this->protocol === 'tuic' && ($c['port'] < 1024 || $c['listen_port'] !== 9443
            || !in_array($c['udp_mode'] ?? '', ['native', 'quic'], true)
            || !in_array($c['congestion'] ?? '', ['cubic', 'new_reno', 'bbr'], true))) throw new InvalidArgumentException(Lang::t('Неверный порт или режим TUIC', 'Invalid TUIC port or mode'));
        if ($this->protocol === 'shadowtls' && ($c['port'] < 1024 || $c['listen_port'] !== 24447
            || !is_bool($c['udp_over_tcp'] ?? null) || !is_int($c['handshake_port'] ?? null)
            || $c['handshake_port'] < 1 || $c['handshake_port'] > 65535
            || ($c['sni'] !== '' && (!self::hostname($c['sni']) || filter_var($c['sni'], FILTER_VALIDATE_IP)))
            || (($s['enabled'] || ($c['ss_server_key'] ?? '') !== '') && !self::ssKey($c['ss_server_key'] ?? null)))) {
            throw new InvalidArgumentException(Lang::t('Неверные параметры ShadowTLS: отдельный порт, домен TLS 1.3 и ключ SS2022', 'Invalid ShadowTLS parameters: a separate port, a TLS 1.3 domain and an SS2022 key'));
        }
        foreach ($s['users'] as $id => $u) {
            if (!preg_match('/\A[a-f0-9]{16}\z/D', (string) $id) || !is_array($u)
                || !is_string($u['name'] ?? null) || trim($u['name']) === '' || mb_strlen($u['name']) > 100
                || preg_match('/[\x00-\x1f\x7f]/', $u['name']) || !is_bool($u['enabled'] ?? null)
                || !preg_match('/\A[a-f0-9]{64}\z/D', $u['token'] ?? '')
                || !preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $u['password'] ?? '')
                || !preg_match('/\A[a-f0-9]{16}\z/D', $u['reset'] ?? '')) throw new InvalidArgumentException(Lang::t('Неверные данные доступа', 'Invalid access data'));
            if (isset($u['xray_source']) && (!is_string($u['xray_source']) || !preg_match('/\A[a-f0-9]{32}\z/D', $u['xray_source'])
                || !is_string($u['xray_credential'] ?? null) || !preg_match('/\A[a-f0-9]{64}\z/D', $u['xray_credential']))) {
                throw new InvalidArgumentException(Lang::t('Неверная связь с пользователем VLESS', 'Invalid link to the VLESS user'));
            }
            AccessPolicy::validate($u);
            foreach (['expires', 'quota'] as $key) {
                if (!array_key_exists($key, $u) || ($u[$key] !== null && (!is_int($u[$key]) || $u[$key] <= 0))) {
                    throw new InvalidArgumentException(Lang::t('Срок и лимит должны быть положительными или отсутствовать', 'Expiry and limit must be positive or absent'));
                }
            }
            if (isset($u['rolling_quota'])) {
                if ($this->protocol !== 'mieru' || !is_array($u['rolling_quota'])) throw new InvalidArgumentException(Lang::t('Неверная периодическая квота', 'Invalid periodic quota'));
                foreach (['days' => 365, 'megabytes' => 2147483647] as $key => $max) {
                    if (!is_int($u['rolling_quota'][$key] ?? null) || $u['rolling_quota'][$key] < 1 || $u['rolling_quota'][$key] > $max) throw new InvalidArgumentException(Lang::t('Неверная периодическая квота', 'Invalid periodic quota'));
                }
            }
            if ($this->protocol === 'tuic' && !preg_match('/\A[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\z/D', $u['uuid'] ?? '')) throw new InvalidArgumentException(Lang::t('Неверный UUID TUIC', 'Invalid TUIC UUID'));
            if ($this->protocol === 'shadowtls' && !self::ssKey($u['ss_key'] ?? null)) throw new InvalidArgumentException(Lang::t('Неверный личный ключ SS2022', 'Invalid personal SS2022 key'));
        }
    }

    public function configure(array $settings, ?bool $enabled = null): array
    {
        return $this->change(function (&$s) use ($settings, $enabled) {
            if (array_diff_key($settings, $s['settings'])) throw new InvalidArgumentException(Lang::t('Неизвестная настройка', 'Unknown setting'));
            $s['settings'] = array_replace($s['settings'], $settings);
            if ($enabled !== null) $s['enabled'] = $enabled;
        });
    }

    public function configureOptions(string $group, array $options): array
    {
        if (!isset(ProtocolOptions::groups($this->protocol)[$group])) throw new InvalidArgumentException(Lang::t('Неизвестная группа настроек', 'Unknown settings group'));
        return $this->change(static function (&$state) use ($group, $options) {
            if ($options === []) unset($state['settings']['options'][$group]);
            else $state['settings']['options'][$group] = $options;
        });
    }

    public function configureOption(string $path, mixed $value): array
    {
        ProtocolOptions::definition($this->protocol, $path);
        return $this->change(static function (&$state) use ($path, $value) {
            if ($path === '') {
                if ($value !== null) throw new InvalidArgumentException(Lang::t('Выберите параметр', 'Choose a parameter'));
                $state['settings']['options'] = [];
                return;
            }
            $parts = explode('.', $path); $key = array_pop($parts);
            $target = &$state['settings']['options'];
            foreach ($parts as $part) { $target[$part] ??= []; $target = &$target[$part]; }
            if ($value === null) unset($target[$key]); else $target[$key] = $value;
            unset($target);
            // Remove only empty ancestors of the deleted field, never deliberate empty lists.
            if ($value === null) for ($n = count($parts); $n > 0; $n--) {
                $parent = &$state['settings']['options'];
                foreach (array_slice($parts, 0, $n - 1) as $part) $parent = &$parent[$part];
                $key = $parts[$n - 1];
                if (($parent[$key] ?? null) === []) unset($parent[$key]);
                unset($parent);
            }
        });
    }

    public static function xraySource(array $client): string
    {
        if (is_string($client['protocol_source'] ?? null) && preg_match('/\A[a-f0-9]{32}\z/D', $client['protocol_source'])) return $client['protocol_source'];
        return substr(hash('sha256', 'xray:' . (!empty($client['subtoken']) ? $client['subtoken'] : (!empty($client['off']) ? $client['off'] : ($client['id'] ?? '')))), 0, 32);
    }

    public static function xrayCredential(array $client): string
    {
        // Пароль Trojan, созданный ботом при смене транспорта (password_auto),
        // доступ человека не меняет: иначе первое включение Trojan-gRPC выпускало
        // бы новые пароли AnyTLS, ShadowTLS, TUIC, Mieru и MASQUE, и выданные
        // профили переставали бы работать.
        return hash('sha256', (!empty($client['off']) ? $client['off'] : $client['id']) . ':'
            . (!empty($client['password_auto']) ? '' : (!empty($client['off_pwd']) ? $client['off_pwd'] : ($client['password'] ?? ''))));
    }

    /** One independent credential per protocol, linked by a stable subscription identity. */
    public function syncXrayUsers(array $clients): void
    {
        $this->change(function (&$state) use ($clients) {
            $before = $state['users']; $found = [];
            foreach ($state['users'] as $id => $user) {
                if (!isset($user['xray_source'])) continue;
                $source = $user['xray_source'];
                if (!isset($clients[$source]) || isset($found[$source])) unset($state['users'][$id]);
                else $found[$source] = $id;
            }
            foreach ($clients as $source => $fields) {
                $id = $found[$source] ?? null;
                if ($id === null) {
                    do { $id = 'a' . bin2hex(random_bytes(8)); $id = substr($id, 0, 16); } while (isset($state['users'][$id]));
                    $state['users'][$id] = ['token' => bin2hex(random_bytes(32)), 'reset' => bin2hex(random_bytes(8)), 'reset_at' => time(), 'xray_source' => $source];
                }
                if (($state['users'][$id]['xray_credential'] ?? '') !== $fields['xray_credential']) {
                    $state['users'][$id]['password'] = self::secret();
                    $state['users'][$id]['token'] = bin2hex(random_bytes(32));
                    if ($this->protocol === 'tuic') $state['users'][$id]['uuid'] = self::uuid();
                    if ($this->protocol === 'shadowtls') $state['users'][$id]['ss_key'] = base64_encode(random_bytes(16));
                }
                $state['users'][$id] = array_replace($state['users'][$id], $fields);
            }
            return $before !== $state['users'];
        });
    }

    public static function secret(): string { return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='); }

    private static function ssKey($key): bool
    {
        return is_string($key) && preg_match('~\A[A-Za-z0-9+/]{22}==\z~D', $key)
            && strlen(base64_decode($key, true)) === 16 && base64_encode(base64_decode($key, true)) === $key;
    }

    private static function uuid(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 15) | 64); $bytes[8] = chr((ord($bytes[8]) & 63) | 128);
        $hex = bin2hex($bytes);
        return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
    }

    public function user(string $id, array $fields = [], string $action = ''): array
    {
        return $this->change(function (&$s) use ($id, $fields, $action) {
            if (!isset($s['users'][$id])) throw new InvalidArgumentException(Lang::t('Доступ не найден', 'Access not found'));
            if (array_diff_key($fields, array_flip(['name', 'enabled', 'expires', 'quota', 'rolling_quota']))) throw new InvalidArgumentException(Lang::t('Неизвестное поле', 'Unknown field'));
            $s['users'][$id] = array_replace($s['users'][$id], $fields);
            if ($action === 'delete') unset($s['users'][$id]);
            elseif (in_array($action, ['rotate', 'rotate-outer', 'rotate-inner'], true)) {
                if ($action !== 'rotate' && $this->protocol !== 'shadowtls') throw new InvalidArgumentException(Lang::t('Действие только для ShadowTLS', 'Action only for ShadowTLS'));
                if ($action !== 'rotate-inner') $s['users'][$id]['password'] = self::secret();
                $s['users'][$id]['token'] = bin2hex(random_bytes(32));
                if ($this->protocol === 'tuic') $s['users'][$id]['uuid'] = self::uuid();
                if ($this->protocol === 'shadowtls' && $action !== 'rotate-outer') $s['users'][$id]['ss_key'] = base64_encode(random_bytes(16));
            } elseif ($action === 'reset') $s['users'][$id]['reset'] = bin2hex(random_bytes(8));
            elseif ($action !== '') throw new InvalidArgumentException(Lang::t('Неизвестное действие', 'Unknown action'));
        });
    }

    private static function lostUsage(): string
    {
        return Lang::t('Счётчики расхода утрачены, служба без них не запускается. Восстановите резервную копию или начните учёт заново: VLESS → «сбросить статистику» обнулит расход всех пользователей.',
            'The usage counters are lost and the service does not start without them. Restore a backup or start the accounting again: VLESS → “reset stats” clears the usage of all users.');
    }

    /**
     * Общий сброс расхода — явное решение начать учёт с нуля. Служба без файла
     * счётчиков не запускается, поэтому нули передаются ей как восстановленные.
     */
    public function restartLostUsage(): void
    {
        try { $this->usage(); return; }
        catch (RuntimeException $error) {}
        $this->change(static function (&$state) {
            $state['restore_usage'] = ['id' => bin2hex(random_bytes(16)), 'users' => (object) array_map(
                static fn($user) => ['reset' => $user['reset'], 'upload' => 0, 'download' => 0], $state['users'])];
        });
        @unlink($this->directory() . '/runtime/usage.json');
    }

    public static function checkPendingRestore(string $root, array $pending): void
    {
        $path = $root . '/restore-applied.json';
        if (!file_exists($path) && !is_link($path)) return;
        $id = is_file($path) && !is_link($path) ? (self::readJson($path)['id'] ?? null) : null;
        if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/D', $id) || $id === $pending['id']) {
            throw new RuntimeException(self::lostUsage());
        }
    }

    private function hostConfirmsStop(bool $retiredOnly = false): bool
    {
        $status = dirname($this->root) . '/protocol-services.status.json';
        $host = is_file($status) ? self::readJson($status) : [];
        if (isset($host['errors'][$this->protocol]) || abs(time() - (int) ($host['checked_at'] ?? 0)) > 90) return false;
        if (!$retiredOnly && ($host['settings'][$this->protocol] ?? null) === false) return true;
        return $this->archived && ($host['ok'] ?? null) === true && is_array($host['settings'] ?? null)
            && !array_key_exists($this->protocol, $host['settings'])
            && !array_diff_key(ProtocolModules::DEFAULTS, $host['settings']);
    }

    /**
     * Показания связанного с VLESS пользователя; null — расход неизвестен.
     * Новый счётчик (создание, сброс расхода) служба подтверждает через несколько
     * секунд, и расход по нему ещё не начат: это ноль, а не потеря учёта. Без
     * подтверждения за минуту расход считается неизвестным. У снятой с выпуска
     * службы подтвердить новый счётчик некому.
     */
    public function usageRow(array $rows, string|int $id, array $user): ?array
    {
        $row = $rows[$id] ?? [];
        if (($row['reset'] ?? '') === $user['reset']) return $row;
        return !$this->archived && abs(time() - (int) ($user['reset_at'] ?? 0)) < 60 ? ['upload' => 0, 'download' => 0] : null;
    }

    public function usage(): array
    {
        $file = $this->directory() . '/runtime/usage.json';
        $state = $this->read();
        $usage = is_file($file) ? self::readJson($file) : null;
        // A rollback can run the service again and add traffic after the restore.
        // Use that ledger once applied. Never replay its snapshot if the ledger is lost.
        if ($this->archived && isset($state['restore_usage'])) {
            $pending = $state['restore_usage'];
            $id = $pending['id'] ?? null;
            if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/D', $id) || !is_array($pending['users'] ?? null)) {
                throw new RuntimeException(Lang::t('Неверные счётчики копии', 'Invalid backup counters'));
            }
            if (($usage['restored'] ?? null) !== $id) {
                $runtime = dirname($file);
                self::checkPendingRestore($runtime, $pending);
                if (file_exists("$runtime/policy-$id.redb") || is_link("$runtime/policy-$id.redb")
                    || (($pending['archive'] ?? false) !== true && ($usage !== null || file_exists("$runtime/admin.json")))) {
                    throw new RuntimeException(Lang::t('Проверьте счётчики архивного сервиса', 'Check archived service counters'));
                }
                $usage = ['users' => $pending['users']];
            }
        } elseif (!$this->archived && isset($state['restore_usage']) && ($usage['restored'] ?? null) !== $state['restore_usage']['id']) {
            // Служба ещё не приняла счётчики копии: действуют они, а не прежние.
            self::checkPendingRestore(dirname($file), $state['restore_usage']);
            return ['users' => $state['restore_usage']['users']];
        }
        if ($usage !== null) {
            // Only a confirmed stop can turn a matching reset into a current zero.
            if (!$state['enabled'] && array_column($state['users'], 'offline_reset_from') && $this->hostConfirmsStop()) {
                foreach ($state['users'] as $id => $user) {
                    $row = $usage['users'][$id] ?? null;
                    if (!isset($user['xray_source'], $user['offline_reset_from']) || (!$this->archived && !empty($user['enabled']))
                        || ($row['reset'] ?? null) !== $user['offline_reset_from']
                        || !is_int($row['upload'] ?? null) || $row['upload'] < 0
                        || !is_int($row['download'] ?? null) || $row['download'] < 0) continue;
                    $usage['users'][$id] = ['reset' => $user['reset'], 'upload' => 0, 'download' => 0];
                }
            }
            return $usage;
        }
        if (!empty($state['restore_usage'])) self::checkPendingRestore(dirname($file), $state['restore_usage']);
        if ($this->protocol !== 'snolc' && $state['users'] && empty($state['restore_usage'])) {
            throw new RuntimeException(self::lostUsage());
        }
        return [];
    }

    public function snapshot(): array
    {
        $state = $this->read();
        $original = $state;
        $usage = $this->usage();
        if (!$this->archived && isset($state['restore_usage']) && ($usage['restored'] ?? '') !== $state['restore_usage']['id']) {
            // Выключенный supervisor ещё не перенёс восстановленные счётчики
            // в runtime. Повторный бэкап обязан сохранить именно их.
            self::checkPendingRestore($this->directory() . '/runtime', $state['restore_usage']);
            $usage = $state['restore_usage'];
            unset($usage['id']);
        }
        unset($state['config'], $state['restore_usage']);
        unset($usage['restored']);
        foreach (array_keys($usage['users'] ?? []) as $id) unset($usage['users'][$id]['last']);
        // A reset after restoring an older zero can refer to a third period.
        // Drop the unrelated request only in the local copy. validateSnapshot
        // still requires a disabled, uncapped link and three explicit zeros.
        // Keep both periods and leave validation of incoming backups unchanged.
        if ($this->archived && array_column($state['users'], 'offline_reset_from') && $this->hostConfirmsStop(retiredOnly: true)) {
            foreach ($state['users'] as $id => $user) {
                $from = $user['offline_reset_from'] ?? null;
                $period = $usage['users'][$id]['reset'] ?? null;
                if (isset($user['xray_source'], $period) && is_string($from) && preg_match('/\A[a-f0-9]{16}\z/D', $from)
                    && $from !== $user['reset'] && $from !== $period && $period !== $user['reset']) {
                    unset($state['users'][$id]['offline_reset_from']);
                }
            }
        }
        $snapshot = ['state' => $state, 'usage' => $usage];
        $this->validateSnapshot($snapshot);
        foreach ($state['users'] as $id => $_) unset($snapshot['state']['users'][$id]['offline_reset_from']);
        if ($this->read() !== $original) throw new RuntimeException(Lang::t('Настройки протокола изменились во время резервного копирования', 'The protocol settings changed during the backup'));
        return $snapshot;
    }

    public function validateSnapshot(array $snapshot): void
    {
        if (!is_array($snapshot['state'] ?? null) || !is_array($snapshot['usage'] ?? null)) throw new InvalidArgumentException(Lang::t('Неверная резервная копия протокола', 'Invalid protocol backup'));
        $this->validate($snapshot['state']);
        if (isset($snapshot['usage']['users']) && !is_array($snapshot['usage']['users'])) throw new InvalidArgumentException(Lang::t('Неверные счётчики пользователей', 'Invalid user counters'));
        if (isset($snapshot['usage']['native_metrics']) && ($this->protocol !== 'mieru'
            || !is_string($snapshot['usage']['native_metrics']) || strlen($snapshot['usage']['native_metrics']) > 32 * 1024 * 1024
            || base64_decode($snapshot['usage']['native_metrics'], true) === false)) throw new InvalidArgumentException(Lang::t('Неверная история квоты Mieru', 'Invalid Mieru quota history'));
        // Периодическая квота считается по корзинам времени ядра, а не по сумме:
        // без истории периода восстановление начало бы период заново.
        if ($this->protocol === 'mieru' && ($snapshot['usage']['native_metrics'] ?? '') === '') {
            foreach ($snapshot['state']['users'] as $user) if (!empty($user['rolling_quota'])) {
                throw new InvalidArgumentException(Lang::t('Копия Mieru не содержит историю периодической квоты: дождитесь учёта трафика', 'The Mieru backup lacks the rolling quota history: wait for the traffic accounting'));
            }
        }
        foreach ($snapshot['usage']['users'] ?? [] as $id => $record) {
            if (!preg_match('/\A[a-f0-9]{16}\z/D', (string) $id) || !is_array($record)) throw new InvalidArgumentException(Lang::t('Неверные счётчики', 'Invalid counters'));
            foreach (['upload', 'download'] as $key) if (!is_int($record[$key] ?? null) || $record[$key] < 0) throw new InvalidArgumentException(Lang::t('Неверные счётчики', 'Invalid counters'));
            if (isset($record['charged']) && ($this->protocol !== 'snolc' || !is_int($record['charged']) || $record['charged'] < 0)) throw new InvalidArgumentException(Lang::t('Неверный учёт квоты snolc', 'Invalid snolc quota accounting'));
            if (!preg_match('/\A[a-f0-9]{16}\z/D', $record['reset'] ?? '')) throw new InvalidArgumentException(Lang::t('Неверный счётчик сброса', 'Invalid reset counter'));
        }
        foreach ($snapshot['state']['users'] as $id => $user) {
            // No supervisor can reconcile an archived VLESS meter after restore.
            // Unused legacy accounts may have no reading and no pending reset.
            $record = $snapshot['usage']['users'][$id] ?? null;
            $archivedMeter = $this->archived && isset($user['xray_source'])
                && (isset($user['offline_reset_from']) || $record !== null);
            if ((!empty($user['quota']) || !empty($user['rolling_quota']) || $archivedMeter)
                && ($record['reset'] ?? null) !== $user['reset']) {
                // Older backups can retain a previous zero on a disabled link.
                // Keep both reset IDs so shared quota checks still see unknown usage.
                if ($archivedMeter && !$snapshot['state']['enabled'] && !$user['enabled']
                    && $user['quota'] === null && !isset($user['rolling_quota']) && !array_key_exists('offline_reset_from', $user)
                    && ($record['charged'] ?? null) === 0 && $record['upload'] === 0 && $record['download'] === 0) continue;
                throw new InvalidArgumentException(Lang::t('Снимок не содержит расход текущего периода пользователя', 'The snapshot lacks the user\'s usage for the current period'));
            }
        }
    }

    public function restore(array $snapshot): void
    {
        $this->validateSnapshot($snapshot);
        $this->change(function (&$state) use ($snapshot) {
            $revision = $state['revision'];
            $state = $snapshot['state'];
            foreach ($state['users'] as $id => $_) unset($state['users'][$id]['offline_reset_from']);
            unset($state['config'], $state['restore_usage']);
            $state['revision'] = $revision;
            // Only the supervisor writes usage; restore closes active sessions first.
            $state['restore_usage'] = ['id' => bin2hex(random_bytes(16)), 'users' => (object) ($snapshot['usage']['users'] ?? [])];
            if ($this->archived) $state['restore_usage']['archive'] = true;
            if ($this->protocol === 'mieru') $state['restore_usage']['native_metrics'] = $snapshot['usage']['native_metrics'] ?? '';
        });
    }

    public function status(): array
    {
        $file = $this->directory() . '/runtime/status.json';
        $s = is_file($file) ? self::readJson($file) : [];
        $s['stale'] = !is_int($s['time'] ?? null) || abs(time() - $s['time']) > 15;
        return $s;
    }

    public function allowed(array $u, string $id, ?array $usage = null): bool
    {
        if ($this->archived) return false;
        $usage ??= $this->usage();
        $bytes = $usage['users'][$id] ?? [];
        if (($bytes['reset'] ?? '') !== $u['reset']) $bytes = [];
        return $u['enabled'] && ($u['expires'] === null || $u['expires'] > time())
            && ($u['quota'] === null || ($bytes['upload'] ?? 0) + ($bytes['download'] ?? 0) < $u['quota']);
    }

    public function serverConfig(array $s): array
    {
        $c = $s['settings'];
        if ($this->protocol === 'masque') return MasqueProfile::server($s);
        if ($this->archived) return [];
        if ($this->protocol === 'mieru') {
            $users = [];
            foreach ($s['users'] as $id => $u) if ($u['enabled']) {
                $users[] = ['name' => $id, 'password' => $u['password'], 'allowPrivateIP' => false, 'allowLoopbackIP' => false,
                    'quotas' => isset($u['rolling_quota']) ? [$u['rolling_quota']] : []];
            }
            $rules = [];
            if ($c['blocked_ips']) $rules[] = ['ipRanges' => array_map(fn($ip) => $ip . (str_contains($ip, ':') ? '/128' : '/32'), $c['blocked_ips']), 'action' => 'REJECT'];
            if ($c['egress'] === 'warp') $rules[] = ['ipRanges' => ['*'], 'domainNames' => ['*'], 'action' => 'PROXY', 'proxyNames' => ['warp']];
            return ProtocolOptions::server($this->protocol, ['listenIPAddress' => '0.0.0.0', 'portBindings' => [['port' => $c['listen_port'], 'protocol' => $c['transport']]],
                'users' => $users, 'loggingLevel' => 'WARN', 'advancedSettings' => ['metricsLoggingInterval' => '5s'],
                'dns' => ['dualStack' => 'PREFER_IPv4'], 'egress' => ['rules' => $rules,
                    'proxies' => [['name' => 'warp', 'protocol' => 'SOCKS5_PROXY_PROTOCOL', 'host' => '10.10.0.13', 'port' => 1080]]]], $c);
        }
        $users = [];
        foreach ($s['users'] as $id => $u) if ($u['enabled']) $users[] = ['name' => $id, 'password' => $u['password']]
            + ($this->protocol === 'tuic' ? ['uuid' => $u['uuid']] : []);
        $rules = [['action' => 'resolve', 'server' => 'dns'], ['ip_is_private' => true, 'action' => 'reject'],
            ['ip_cidr' => ['0.0.0.0/8', '100.64.0.0/10', '198.18.0.0/15', '240.0.0.0/4',
                '64:ff9b::/96', '64:ff9b:1::/48', '2002::/16', '2001::/32'], 'action' => 'reject']];
        if ($c['blocked_ips']) $rules[] = ['ip_cidr' => array_map(fn($ip) => $ip . (str_contains($ip, ':') ? '/128' : '/32'), $c['blocked_ips']), 'action' => 'reject'];
        $config = ['log' => ['level' => 'warn', 'timestamp' => true],
            'dns' => ['servers' => [['type' => 'udp', 'tag' => 'dns', 'server' => $c['dns']]]],
            'inbounds' => [['type' => $this->protocol, 'tag' => $this->protocol, 'listen' => '0.0.0.0',
                'listen_port' => $c['listen_port'], 'users' => $users,
                'tls' => ['enabled' => true, 'certificate_path' => $c['certificate'], 'key_path' => $c['private_key']]]],
            'outbounds' => [['type' => 'direct', 'tag' => 'direct'],
                ['type' => 'socks', 'tag' => 'warp', 'server' => '10.10.0.13', 'server_port' => 1080]],
            'route' => ['rules' => $rules, 'final' => $c['egress'], 'default_domain_resolver' => 'dns'],
            'experimental' => ['v2ray_api' => ['listen' => '127.0.0.1:10085',
                'stats' => ['enabled' => true, 'users' => array_keys($s['users'])]]]];
        if ($this->protocol === 'anytls' && ($c['cover_host'] ?? '') !== '') {
            $config['inbounds'][0]['fallback_server_name'] = $c['cover_host'];
            if (!empty($c['self_hosted'])) $config['inbounds'][0]['fallback_address'] = '10.10.0.2:10443';
            $config['inbounds'][0]['tls']['alpn'] = ['http/1.1'];
        }
        if ($this->protocol === 'anytls' && ($c['options']['client']['udp'] ?? true) === false) {
            // A shared selector must not reject UDP for other protocols. Enforce
            // the AnyTLS restriction here, including previously downloaded profiles.
            array_unshift($config['route']['rules'], ['network' => 'udp', 'action' => 'reject']);
        }
        if ($this->protocol === 'tuic') {
            $config['inbounds'][0] += ['congestion_control' => $c['congestion'], 'zero_rtt_handshake' => false, 'auth_timeout' => '3s', 'heartbeat' => '10s'];
            $config['inbounds'][0]['tls'] += ['alpn' => ['h3'], 'min_version' => '1.3'];
        }
        if ($this->protocol === 'shadowtls') {
            $config['inbounds'] = [
                ['type' => 'shadowtls', 'tag' => 'shadowtls', 'listen' => '0.0.0.0', 'listen_port' => 24447,
                    'version' => 3, 'strict_mode' => true, 'wildcard_sni' => 'off', 'users' => $users,
                    'handshake' => ['server' => !empty($c['self_hosted']) ? '10.10.0.2' : $c['sni'],
                        'server_port' => !empty($c['self_hosted']) ? 10443 : $c['handshake_port'], 'domain_resolver' => 'dns'], 'detour' => 'inner-ss'],
                ['type' => 'shadowsocks', 'tag' => 'inner-ss', 'listen' => '127.0.0.1', 'listen_port' => 10086, 'network' => 'tcp',
                    'method' => '2022-blake3-aes-128-gcm', 'password' => $c['ss_server_key'],
                    'users' => array_map(fn($u) => ['name' => $u['name'], 'password' => $s['users'][$u['name']]['ss_key']], $users)]];
            if (!$c['udp_over_tcp']) array_unshift($config['route']['rules'], ['network' => 'udp', 'action' => 'reject']);
        }
        return ProtocolOptions::server($this->protocol, $config, $c);
    }

    public function profileDocument(string $id, string $format, ?array $state = null, ?array $endpoint = null): array
    {
        $profile = $this->profile($id, $format, $state, $endpoint);
        if ($format === 'mihomo') {
            $body = yaml_emit($profile, YAML_UTF8_ENCODING);
            if ($body === false) throw new RuntimeException(Lang::t('Не удалось сформировать YAML', 'Could not build the YAML'));
            return ['body' => $body, 'extension' => 'yaml', 'mime' => 'application/yaml'];
        }
        return [
            'body' => is_array($profile) ? json_encode($profile, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) : $profile,
            'extension' => is_array($profile) ? 'json' : 'txt',
            'mime' => is_array($profile) ? 'application/json' : 'text/plain',
        ];
    }

    public function profile(string $id, string $format, ?array $state = null, ?array $endpoint = null): array|string
    {
        $state ??= $this->read();
        if (!isset($this->formats($state)[$format])) throw new InvalidArgumentException(Lang::t('Используйте полный профиль: этот формат не переносит выбранные настройки', 'Use the full profile: this format does not carry the selected settings'));
        $profile = $this->baseProfile($id, $format, $state, $endpoint);
        return is_array($profile) && $this->protocol !== 'masque' ? ProtocolOptions::profile($this->protocol, $format, $profile, $state['settings']) : $profile;
    }

    // Share URIs carry the protocol's basic connection fields. Client-specific
    // tuning is exported separately as JSON/YAML, without inventing URI fields.
    public function connectionUri(string $id, ?array $state = null): string
    {
        if ($this->protocol === 'masque') throw new InvalidArgumentException(Lang::t('Для MASQUE скачайте JSON Xray 26.9.30 или новее.', 'For MASQUE download the JSON for Xray 26.9.30 or newer.'));
        if ($this->protocol === 'shadowtls') throw new InvalidArgumentException(Lang::t('Для связки ShadowTLS + Shadowsocks используйте JSON/YAML: совместимая ссылка импорта не поддерживается.', 'For ShadowTLS + Shadowsocks use JSON/YAML: a compatible import link is not supported.'));
        return $this->baseProfile($id, 'uri', $state);
    }

    private function baseProfile(string $id, string $format, ?array $state = null, ?array $endpoint = null): array|string
    {
        $s = $state ?? $this->read();
        if (!isset($s['users'][$id]) || !$s['enabled'] || !$this->allowed($s['users'][$id], $id)) {
            throw new RuntimeException(Lang::t('Доступ отключён, истёк или исчерпан', 'Access is disabled, expired or used up'));
        }
        $u = $s['users'][$id]; $c = $s['settings'];
        if ($endpoint !== null) {
            self::validateClientEndpoint($endpoint);
            // Relay changes the connection endpoint only. TLS identity, secrets,
            // transport and the persisted origin configuration remain intact.
            $c['host'] = $endpoint['host']; $c['port'] = $endpoint['port'];
        }
        if ($this->protocol === 'masque') return MasqueProfile::client($id, $u, $c);
        if ($this->protocol === 'mieru') return $this->mieruProfile($id, $u, $c, $format);
        if ($this->protocol === 'tuic') return $this->tuicProfile($u, $c, $format);
        if ($this->protocol === 'shadowtls') return $this->shadowtlsProfile($u, $c, $format);
        if ($format === 'uri') {
            $host = str_contains($c['host'], ':') ? '[' . $c['host'] . ']' : $c['host'];
            return 'anytls://' . rawurlencode($u['password']) . '@' . $host . ':' . $c['port']
                . '/?sni=' . rawurlencode($c['sni']) . '&insecure=0#' . rawurlencode($u['name']);
        }
        if ($format === 'singbox') return [
            'log' => ['level' => 'warn'],
            'dns' => ['servers' => [['type' => 'local', 'tag' => 'bootstrap']]],
            'inbounds' => [['type' => 'mixed', 'tag' => 'local', 'listen' => '127.0.0.1', 'listen_port' => 1080]],
            'outbounds' => [['type' => 'anytls', 'tag' => 'VPN', 'server' => $c['host'], 'server_port' => $c['port'],
                'password' => $u['password'], 'tls' => ['enabled' => true, 'server_name' => $c['sni']],
                'domain_resolver' => 'bootstrap']], 'route' => ['final' => 'VPN']];
        if ($format === 'mihomo') return ['mixed-port' => 1080, 'allow-lan' => false, 'log-level' => 'warning',
            'mode' => 'rule', 'proxies' => [['name' => 'VPN', 'type' => 'anytls', 'server' => $c['host'],
                'port' => $c['port'], 'password' => $u['password'], 'sni' => $c['sni'],
                'udp' => true, 'skip-cert-verify' => false]], 'rules' => ['MATCH,VPN', 'MATCH,REJECT']];
        throw new InvalidArgumentException(Lang::t('Клиент не поддерживается для этого протокола', 'The client is not supported for this protocol'));
    }

    public static function validateClientEndpoint(array $endpoint): void
    {
        if (array_diff_key($endpoint, ['host' => true, 'port' => true])
            || !is_string($endpoint['host'] ?? null)
            || (!self::hostname($endpoint['host']) && !filter_var($endpoint['host'], FILTER_VALIDATE_IP))
            || !is_int($endpoint['port'] ?? null) || $endpoint['port'] < 1 || $endpoint['port'] > 65535) {
            throw new InvalidArgumentException(Lang::t('Нужны адрес relay (домен или IP) и порт 1–65535', 'A relay address (domain or IP) and port 1–65535 are needed'));
        }
    }

    private function shadowtlsProfile(array $u, array $c, string $format): array
    {
        $password = $c['ss_server_key'] . ':' . $u['ss_key'];
        if ($format === 'singbox') return ['log' => ['level' => 'warn'],
            'dns' => ['servers' => [['type' => 'local', 'tag' => 'bootstrap']]],
            'inbounds' => [['type' => 'mixed', 'tag' => 'local', 'listen' => '127.0.0.1', 'listen_port' => 1080]],
            'outbounds' => [
                ['type' => 'shadowsocks', 'tag' => 'VPN', 'server' => $c['host'], 'server_port' => $c['port'],
                    'method' => '2022-blake3-aes-128-gcm', 'password' => $password, 'detour' => 'shadowtls',
                    'udp_over_tcp' => ['enabled' => $c['udp_over_tcp'], 'version' => 2]],
                ['type' => 'shadowtls', 'tag' => 'shadowtls', 'server' => $c['host'], 'server_port' => $c['port'],
                    'version' => 3, 'password' => $u['password'], 'tls' => ['enabled' => true, 'server_name' => $c['sni'],
                        'min_version' => '1.3'], 'domain_resolver' => 'bootstrap']],
            'route' => ['final' => 'VPN', 'rules' => $c['udp_over_tcp'] ? [] : [['network' => 'udp', 'action' => 'reject']]]];
        if ($format === 'mihomo') return ['mixed-port' => 1080, 'allow-lan' => false, 'log-level' => 'warning', 'mode' => 'rule',
            'proxies' => [['name' => 'VPN', 'type' => 'ss', 'server' => $c['host'], 'port' => $c['port'],
                'cipher' => '2022-blake3-aes-128-gcm', 'password' => $password, 'udp' => $c['udp_over_tcp'],
                'udp-over-tcp' => $c['udp_over_tcp'], 'udp-over-tcp-version' => 2,
                'plugin' => 'shadow-tls', 'plugin-opts' => ['host' => $c['sni'], 'password' => $u['password'],
                    'version' => 3, 'skip-cert-verify' => false]]], 'rules' => ['MATCH,VPN', 'MATCH,REJECT']];
        throw new InvalidArgumentException(Lang::t('Для связки ShadowTLS + SS используйте полный профиль', 'For ShadowTLS + SS use the full profile'));
    }

    private function tuicProfile(array $u, array $c, string $format): array|string
    {
        // Older saved settings may specify only the server ALPN.
        $alpn = $c['options']['client']['alpn'] ?? $c['options']['server']['tls']['alpn'] ?? ['h3'];
        if ($format === 'uri') {
            $host = str_contains($c['host'], ':') ? '[' . $c['host'] . ']' : $c['host'];
            return 'tuic://' . rawurlencode($u['uuid']) . ':' . rawurlencode($u['password']) . '@' . $host . ':' . $c['port'] . '?' . http_build_query([
                'sni' => $c['sni'], 'alpn' => implode(',', $alpn),
                'congestion_control' => $c['congestion'], 'udp_relay_mode' => $c['udp_mode'], 'allow_insecure' => 0,
            ], '', '&', PHP_QUERY_RFC3986) . '#' . rawurlencode($u['name']);
        }
        if ($format === 'singbox') return ['log' => ['level' => 'warn'],
            'dns' => ['servers' => [['type' => 'local', 'tag' => 'bootstrap']]],
            'inbounds' => [['type' => 'mixed', 'tag' => 'local', 'listen' => '127.0.0.1', 'listen_port' => 1080]],
            'outbounds' => [['type' => 'tuic', 'tag' => 'VPN', 'server' => $c['host'], 'server_port' => $c['port'],
                'uuid' => $u['uuid'], 'password' => $u['password'], 'congestion_control' => $c['congestion'],
                'udp_relay_mode' => $c['udp_mode'], 'zero_rtt_handshake' => false, 'heartbeat' => '10s',
                'tls' => ['enabled' => true, 'server_name' => $c['sni'], 'alpn' => $alpn], 'domain_resolver' => 'bootstrap']],
            'route' => ['final' => 'VPN']];
        if ($format === 'mihomo') return ['mixed-port' => 1080, 'allow-lan' => false, 'log-level' => 'warning', 'mode' => 'rule',
            'proxies' => [['name' => 'VPN', 'type' => 'tuic', 'server' => $c['host'], 'port' => $c['port'],
                'uuid' => $u['uuid'], 'password' => $u['password'], 'congestion-controller' => $c['congestion'], 'udp-relay-mode' => $c['udp_mode'],
                'sni' => $c['sni'], 'alpn' => $alpn, 'skip-cert-verify' => false, 'disable-sni' => false,
                'reduce-rtt' => false, 'heartbeat-interval' => 10000, 'udp' => true]], 'rules' => ['MATCH,VPN', 'MATCH,REJECT']];
        throw new InvalidArgumentException(Lang::t('Для TUIC используйте полный профиль sing-box или mihomo', 'For TUIC use the full sing-box or mihomo profile'));
    }

    private function mieruProfile(string $id, array $u, array $c, string $format): array|string
    {
        $client = $c['options']['client'] ?? []; $native = $c['options']['native'] ?? [];
        $mtu = $native['mtu'] ?? 1400; $multiplexing = $client['multiplexing'] ?? 'MULTIPLEXING_LOW';
        $handshake = $client['handshakeMode'] ?? 'HANDSHAKE_STANDARD';
        $endpoint = [(filter_var($c['host'], FILTER_VALIDATE_IP) ? 'ipAddress' : 'domainName') => $c['host'],
            'portBindings' => [['port' => $c['port'], 'protocol' => $c['transport']]]];
        $profile = ['profileName' => $u['name'], 'user' => ['name' => $id, 'password' => $u['password']],
            'servers' => [$endpoint], 'mtu' => $mtu, 'multiplexing' => ['level' => $multiplexing], 'handshakeMode' => $handshake];
        $pattern = $client['trafficPattern'] ?? [];
        if ($pattern) $profile['trafficPattern'] = $pattern;
        if ($format === 'native') {
            $config = ['profiles' => [$profile], 'activeProfile' => $u['name'], 'socks5Port' => $native['socks5Port'] ?? 1080,
                'rpcPort' => $native['rpcPort'] ?? 1081, 'loggingLevel' => $native['loggingLevel'] ?? 'WARN',
                'socks5ListenLAN' => false, 'advancedSettings' => ['noCheckUpdate' => true]];
            if (isset($native['metricsLoggingInterval'])) $config['advancedSettings']['metricsLoggingInterval'] = $native['metricsLoggingInterval'];
            if (isset($native['httpProxyPort'])) { $config['httpProxyPort'] = $native['httpProxyPort']; $config['httpProxyListenLAN'] = false; }
            return $config;
        }
        if ($format === 'uri') {
            $host = str_contains($c['host'], ':') ? '[' . $c['host'] . ']' : $c['host'];
            return 'mierus://' . rawurlencode($id) . ':' . rawurlencode($u['password']) . '@' . $host . '?' . http_build_query([
                'profile' => $u['name'], 'port' => $c['port'], 'protocol' => $c['transport'], 'mtu' => $mtu,
                'multiplexing' => $multiplexing, 'handshake-mode' => $handshake]
                + ($pattern ? ['traffic-pattern' => base64_encode(ProtocolOptions::trafficPatternBytes($pattern))] : []), '', '&', PHP_QUERY_RFC3986);
        }
        if ($format === 'native-uri') {
            // Pinned Mieru v3 clientcfg.proto/base.proto; round-trip tested with its official decoder.
            $binding = self::protoField(1, $c['port']) . self::protoField(2, $c['transport'] === 'TCP' ? 2 : 1);
            $server = self::protoField(isset($endpoint['ipAddress']) ? 1 : 2, $c['host']) . self::protoField(3, $binding);
            $user = self::protoField(1, $id) . self::protoField(2, $u['password']);
            $p = self::protoField(1, $u['name']) . self::protoField(2, $user) . self::protoField(3, $server)
                . self::protoField(4, $mtu) . self::protoField(5, self::protoField(1, array_search($multiplexing, ProtocolOptions::MULTIPLEXING, true) + 1))
                . self::protoField(6, array_search($handshake, ProtocolOptions::HANDSHAKES, true) + 1)
                . ($pattern ? self::protoField(7, ProtocolOptions::trafficPatternBytes($pattern)) : '');
            $advanced = self::protoField(1, 1)
                . (isset($native['metricsLoggingInterval']) ? self::protoField(2, $native['metricsLoggingInterval']) : '');
            return 'mieru://' . base64_encode(self::protoField(1, $p) . self::protoField(2, $u['name'])
                . self::protoField(3, $native['rpcPort'] ?? 1081) . self::protoField(4, $native['socks5Port'] ?? 1080) . self::protoField(5, $advanced)
                . self::protoField(6, array_search($native['loggingLevel'] ?? 'WARN', ['FATAL', 'ERROR', 'WARN', 'INFO', 'DEBUG', 'TRACE'], true) + 1)
                . (isset($native['httpProxyPort']) ? self::protoField(8, $native['httpProxyPort']) : ''));
        }
        if ($format === 'mihomo') return ['mixed-port' => 1080, 'allow-lan' => false, 'log-level' => 'warning', 'mode' => 'rule',
            'proxies' => [['name' => 'VPN', 'type' => 'mieru', 'server' => $c['host'], 'port' => $c['port'],
                'transport' => $c['transport'], 'udp' => true, 'username' => $id, 'password' => $u['password'], 'multiplexing' => 'MULTIPLEXING_LOW',
                'handshake-mode' => 'HANDSHAKE_STANDARD']], 'rules' => ['MATCH,VPN', 'MATCH,REJECT']];
        throw new InvalidArgumentException(Lang::t('Клиент не поддерживается для Mieru', 'The client is not supported for Mieru'));
    }

    private static function protoField(int $number, string|int $value): string
    {
        $varint = static function (int $value): string {
            $out = '';
            do { $byte = $value & 127; $value >>= 7; $out .= chr($byte | ($value ? 128 : 0)); } while ($value);
            return $out;
        };
        return $varint(($number << 3) | (is_string($value) ? 2 : 0))
            . (is_string($value) ? $varint(strlen($value)) . $value : $varint($value));
    }
}
