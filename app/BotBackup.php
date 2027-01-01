<?php

trait BotBackup
{
    private bool $backupLocked = false;
    private array $backupModuleFailures = [];
    public const BACKUP_MAX_BYTES = 20 * 1024 * 1024;
    protected const BACKUP_APPLY_TIMEOUT = 60;
    // Код исключения: снимок лёг частично, прежние файлы вернуть не удалось.
    public const BACKUP_PARTIAL = 2;
    // Код исключения: копию создать нельзя, текст показывается администратору.
    public const BACKUP_REFUSED = 3;
    private string $backupRefusal = '';
    // Разделы, по которым файл узнаётся как резервная копия бота.
    public const BACKUP_SECTIONS = ['pac', 'wg', 'wg1', 'ad', 'hwid', 'ssl', 'dnstt', 'xray', 'hy', 'hy_users',
        'oc', 'ocu', 'tt', 'ss', 'sl', 'cloak', 'ckusers', 'ovpn', 'ipsec', 'xraystats', 'managed_protocols', 'extra_files'];

    // Без счётчиков расхода копия неполна. Причину и выход показывают сообщения
    // о копии и об обновлении: обновление без копии не начинается.
    private function backupCounters(string $name, callable $snapshot): array
    {
        try { return $snapshot(); }
        catch (RuntimeException | InvalidArgumentException $error) {
            throw new ($error::class)($name . ': ' . $error->getMessage(), self::BACKUP_REFUSED, $error);
        }
    }

    // php и service видят один каталог конфигурации. Две операции restore
    // либо export/restore не должны перемешивать разделы разных снимков.
    // $wait — сколько секунд ждать чужую операцию (установка сертификата
    // службой acme-window ждёт восстановление, а не отказывает сразу).
    private function withBackupLock(callable $action, int $wait = 0)
    {
        if ($this->backupLocked) return $action();
        $mask = umask(0077);
        $lock = @fopen(dirname($this->pac) . '/.backup.lock', 'c');
        umask($mask);
        if (!$lock) throw new RuntimeException($this->t('Не удалось открыть блокировку бэкапа', 'Could not open the backup lock'), self::BACKUP_REFUSED);
        try {
            $deadline = microtime(true) + $wait;
            while (!flock($lock, LOCK_EX | LOCK_NB)) {
                if (microtime(true) >= $deadline) throw new RuntimeException($this->t('Другая операция бэкапа ещё выполняется', 'Another backup operation is still running'), self::BACKUP_REFUSED);
                usleep(500000);
            }
            $this->backupLocked = true;
            return $action();
        } finally {
            $this->backupLocked = false;
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    // app/restore.php: файл с диска сервера (make restore FILE=…). Тот же
    // путь, что у копии из Telegram: проверки, блокировка, откат.
    public function importCliFile(string $path): bool
    {
        try { return $this->withBackupLock(fn() => $this->restoreBackup($path)); }
        catch (Throwable $error) { return $this->backupImportError('apply', true, $error); }
        finally { unset($this->wg); }
    }

    private function preflightBackupWireguard(array $json): void
    {
        foreach (['wg' => 'amnezia', 'wg1' => 'wg1_amnezia'] as $service => $modeKey) {
            $checked = $this->withWireguardLock(function () use ($json, $service, $modeKey) {
                if ($this->hasWireguardPending()) throw new RuntimeException($this->t('WireGuard ожидает подтверждения; восстановление не начато', 'WireGuard confirmation is pending; restore has not started'), self::BACKUP_REFUSED);
                if (isset($json['pac']) && empty($json[$service]['server'])
                    && !empty($json['pac'][$modeKey]) !== !empty($this->getPacConf()[$modeKey])) {
                    throw new RuntimeException($this->t('Смена режима WireGuard требует его конфигурации в бэкапе', 'Changing WireGuard mode requires its configuration in the backup'));
                }
                return true;
            }, $service, 120, false);
            if (!$checked) throw new RuntimeException('WireGuard restore lock unavailable');
        }
    }

    // Полная копия до переключателей модулей (без managed_protocols) снята с
    // сервера, где работал набор по умолчанию. Новая установка запускает только
    // TeleMT — восстановление такой копии возвращает прежние протоколы.
    // Частичная копия (без pac) переключатели не трогает.
    public function restoreLegacyModules(array $json): void
    {
        if (array_key_exists('managed_protocols', $json) || !array_key_exists('pac', $json)) return;
        $modules = new ProtocolModules($this->protocolModulesFile);
        if ($modules->read() !== ProtocolModules::DEFAULTS) $modules->setMany(ProtocolModules::DEFAULTS);
    }

    public function protocolModulesSnapshot(): ?array
    {
        try { return (new ProtocolModules($this->protocolModulesFile))->read(); }
        catch (Throwable $e) { return null; }
    }

    // Переключатели модулей применяет обработчик хоста (update/update.sh).
    // Если копия включила модули, сервисы восстанавливаются только после того,
    // как он запустит их контейнеры: иначе перезапуск Shadowsocks, Hysteria и
    // др. уходил в ещё не созданный контейнер и восстановление на новой
    // установке (только TeleMT) заканчивалось отказом. Без файла состояния
    // обработчик не работал — ждать нечего.
    public function waitProtocolModulesApplied(?array $before, int $timeout = 150, array $requested = []): bool
    {
        $this->backupModuleFailures = [];
        $after = $this->protocolModulesSnapshot();
        if ($before === null || $after === null) {
            $this->backupModuleFailures = ['Protocol modules'];
            return false;
        }
        // Повтор после ошибки Docker уже видит записанные переключатели.
        // Проверяем подтверждение хоста и при совпадении желаемых настроек.
        $requested = array_keys(array_intersect_key($requested, ProtocolModules::DEFAULTS));
        if ($after === $before && !$requested) return true;
        $changed = array_keys(array_filter($after, static fn($key) => ($before[$key] ?? null) !== $after[$key], ARRAY_FILTER_USE_KEY));
        $status = dirname($this->protocolModulesFile) . '/protocol-services.status.json';
        if (!is_file($status)) { $this->backupModuleFailures = $changed ?: $requested; return false; }
        $deadline = hrtime(true) + $timeout * 1_000_000_000;
        do {
            $applied = json_decode((string) @file_get_contents($status), true);
            $settled = is_array($applied) && is_array($applied['settings'] ?? null);
            $pending = [];
            foreach ($settled ? $after : [] as $key => $value) {
                $error = $applied['errors'][$key] ?? '';
                if ($error !== '' && $error !== 'operation_pending') {
                    $this->backupModuleFailures[] = $key;
                }
                if (($applied['settings'][$key] ?? null) !== $value || $error !== '') $pending[] = $key;
            }
            if ($this->backupModuleFailures) return false;
            if ($settled && !$pending && ($applied['ok'] ?? false) === true) {
                foreach (['oc', 'ovpn', 'tt', 'hy', 'ss', 'dnstt', 'ipsec', 'telemt'] as $service) {
                    // Смена IKEv2/L2TP меняет окружение общего контейнера. Compose создаёт
                    // его заново даже при неизменном флаге IPsec, если остался активный протокол.
                    $recreate = $service === 'ipsec' && (in_array('ikev2', $changed, true) || in_array('l2tp', $changed, true));
                    if (!empty($before[$service]) && !$recreate) continue;
                    if (($applied['settings'][$service] ?? false) !== true || !$this->protocolModuleEnabled($service)) continue;
                    $seconds = (int) ceil(($deadline - hrtime(true)) / 1_000_000_000);
                    if (!$this->waitForSshService($service, max(1, min(30, $seconds)))) {
                        $this->backupModuleFailures[] = $service;
                        return false;
                    }
                }
                return true;
            }
            $remaining = $deadline - hrtime(true);
            if ($remaining <= 0) break;
            usleep((int) min(1_000_000, ceil($remaining / 1_000)));
        } while (true);
        $this->backupModuleFailures = $pending ?: ($changed ?: $requested);
        error_log('importFile: protocol modules were not applied in time');
        return false;
    }

    private function backupReadFile(string $path): string
    {
        if (!is_file($path) || is_link($path)) throw new RuntimeException($this->t('Файл бэкапа недоступен', 'The backup file is unavailable'));
        $body = @file_get_contents($path, false, null, 0, self::BACKUP_MAX_BYTES + 1);
        if (!is_string($body) || strlen($body) > self::BACKUP_MAX_BYTES) throw new RuntimeException($this->t('Не удалось прочитать файл бэкапа', 'Could not read the backup file'));
        return $body;
    }

    private function backupTreePath(string $root, string $relative): string
    {
        // «..» внутри имени — не выход из каталога: с пользователем OpenVPN или
        // IKEv2 вида «ivan..phone» отвергалась вся копия, вместе с остальными разделами.
        if (!preg_match('~\A[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*\z~D', $relative)
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $relative)
            || str_starts_with($relative, '.restore-')) {
            throw new InvalidArgumentException($this->t('Недопустимое имя файла в снимке', 'Invalid file name in the snapshot'));
        }
        $path = rtrim($root, '/') . '/' . $relative;
        // Проверяем и сам файл, и все существующие родительские каталоги.
        // realpath только конечного файла не замечает ещё не созданный файл
        // внутри каталога-ссылки.
        for ($p = $path; $p !== dirname($p); $p = dirname($p)) {
            if (is_link($p)) throw new InvalidArgumentException($this->t('Симлинк в пути восстановления', 'A symlink in the restore path'));
        }
        if (file_exists($path) && !is_file($path)) throw new InvalidArgumentException($this->t('Путь восстановления занят каталогом', 'The restore path is taken by a directory'));
        return $path;
    }

    public function decodeBackupTree(array $files, string $root, array $required = []): array
    {
        if (count($files) > 8192) throw new InvalidArgumentException($this->t('Слишком много файлов в снимке', 'Too many files in the snapshot'));
        $decoded = []; $total = 0;
        foreach ($files as $relative => $encoded) {
            if (!is_string($relative) || !is_string($encoded)) throw new InvalidArgumentException($this->t('Неверный файл снимка', 'Invalid snapshot file'));
            $this->backupTreePath($root, $relative);
            if (strlen($encoded) > self::BACKUP_MAX_BYTES || ($body = base64_decode($encoded, true)) === false) {
                throw new InvalidArgumentException($this->t('Повреждён base64 в снимке', 'Damaged base64 in the snapshot'));
            }
            $total += strlen($body);
            if ($total > self::BACKUP_MAX_BYTES) throw new InvalidArgumentException($this->t('Снимок слишком большой', 'The snapshot is too large'));
            $decoded[$relative] = $body;
        }
        $missing = array_diff($required, array_keys($decoded));
        if ($missing) throw new InvalidArgumentException($this->t('В снимке нет обязательных файлов: ', 'Required files are missing from the snapshot: ') . implode(', ', $missing));
        foreach (array_keys($decoded) as $relative) {
            for ($p = dirname($relative); $p !== '.'; $p = dirname($p)) {
                if (array_key_exists($p, $decoded)) throw new InvalidArgumentException($this->t('Файл и каталог имеют одинаковый путь', 'A file and a directory have the same path'));
            }
        }
        return $decoded;
    }

    protected function backupRename(string $from, string $to): bool
    {
        return @rename($from, $to);
    }

    public function validateBackupPki(array $files, string $protocol): void
    {
        $ca = $files['pki/ca.crt'] ?? null;
        $server = $protocol === 'ovpn' ? 'pki/issued/server.crt' : 'pki/server.crt';
        $key = $protocol === 'ovpn' ? 'pki/private/server.key' : 'pki/server.key';
        if (!is_string($ca) || !@openssl_x509_read($ca)
            || !@openssl_x509_check_private_key($files[$server] ?? '', $files[$key] ?? '')) {
            throw new InvalidArgumentException($this->t('Повреждена пара сертификата и ключа PKI', 'Damaged PKI certificate and key pair'));
        }
        $authority = openssl_pkey_get_public($ca);
        if (!$authority || @openssl_x509_verify($files[$server], $authority) !== 1) throw new InvalidArgumentException($this->t('Сертификат сервера не подписан CA из бэкапа', 'The server certificate is not signed by the CA from the backup'));
        $caKey = $protocol === 'ovpn' ? 'pki/private/ca.key' : 'pki/ca.key';
        if (isset($files[$caKey]) && !@openssl_x509_check_private_key($ca, $files[$caKey])) throw new InvalidArgumentException($this->t('CA не соответствует приватному ключу', 'The CA does not match the private key'));
        if ($protocol === 'ovpn') foreach ($files as $name => $body) {
            if (!preg_match('~\Apki/issued/([^/]+)\.crt\z~D', $name, $m)) continue;
            if (@openssl_x509_verify($body, $authority) !== 1) throw new InvalidArgumentException($this->t('Повреждён сертификат пользователя OpenVPN', 'Damaged OpenVPN user certificate'));
            $private = 'pki/private/' . $m[1] . '.key';
            if (isset($files[$private]) && !@openssl_x509_check_private_key($body, $files[$private])) throw new InvalidArgumentException($this->t('Сертификат пользователя не соответствует ключу', 'The user certificate does not match the key'));
        }
    }

    // Два этапа: сначала все новые файлы записаны и синхронизированы, затем
    // заменяем рабочие. Ошибка переноса/удаления откатывает весь набор.
    public function restoreBackupTree(array $decoded, string $root, array $modes = [], array $remove = []): void
    {
        $before = [];
        foreach (array_unique(array_merge(array_keys($decoded), $remove)) as $relative) {
            $path = $this->backupTreePath($root, $relative);
            $before[$relative] = is_file($path) ? [$this->backupReadFile($path), fileperms($path) & 0777] : null;
        }
        if (!is_dir($root) && !@mkdir($root, 0700, true)) throw new RuntimeException($this->t('Не удалось создать каталог восстановления', 'Could not create the restore directory'));
        $stage = "$root/.restore-" . bin2hex(random_bytes(8));
        if (!mkdir($stage, 0700)) throw new RuntimeException($this->t('Не удалось создать каталог подготовки', 'Could not create the staging directory'));
        $written = [];
        try {
            foreach ($decoded as $relative => $body) {
                $path = "$stage/$relative";
                if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0700, true)) throw new RuntimeException($this->t('Не удалось подготовить каталог', 'Could not prepare the directory'));
                if (!$this->writePrivateKey($path, $body) || !chmod($path, $modes[$relative] ?? 0600)) throw new RuntimeException($this->t('Не удалось подготовить файл', 'Could not prepare the file'));
            }
            foreach ($decoded as $relative => $_) {
                $path = $this->backupTreePath($root, $relative);
                if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0755, true)) throw new RuntimeException($this->t('Не удалось создать каталог назначения', 'Could not create the target directory'));
                $written[] = $relative;
                if (!$this->backupRename("$stage/$relative", $path)) throw new RuntimeException($this->t('Не удалось перенести подготовленный файл', 'Could not move the prepared file'));
            }
            foreach ($remove as $relative) {
                $path = $this->backupTreePath($root, $relative);
                $written[] = $relative;
                if (file_exists($path) && !unlink($path)) throw new RuntimeException($this->t('Не удалось удалить прежний файл', 'Could not delete the previous file'));
            }
            foreach (array_unique(array_map(fn($relative) => dirname("$root/$relative"), $written)) as $dir) {
                $handle = @fopen($dir, 'r');
                if (!$handle) throw new RuntimeException($this->t('Не удалось открыть каталог', 'Could not open the directory'));
                try { if (!fsync($handle)) throw new RuntimeException($this->t('Не удалось синхронизировать каталог', 'Could not sync the directory')); }
                finally { fclose($handle); }
            }
        } catch (Throwable $error) {
            $rollback = true;
            foreach (array_reverse($written) as $relative) {
                $path = "$root/$relative"; $old = $before[$relative];
                $ok = $old === null ? (!file_exists($path) || @unlink($path))
                    : ($this->writePrivateKey($path, $old[0]) && chmod($path, $old[1]));
                $rollback = $ok && $rollback;
            }
            if (!$rollback) throw new RuntimeException($this->t('Восстановлено ЧАСТИЧНО: откат файлов не завершён', 'Restored PARTIALLY: the file rollback did not finish'), self::BACKUP_PARTIAL, $error);
            throw $error;
        } finally { $this->rmrf($stage); }
    }

    // Отдельно примонтированные файлы WG/SS/Xray нельзя заменять rename:
    // контейнер останется на старом inode. Не обрезаем файл до успешной записи.
    protected function backupWriteInPlace(string $path, string $body): bool
    {
        if (is_link($path)) return false;
        $mask = umask(0077); $handle = @fopen($path, 'c+b'); umask($mask);
        if (!$handle) return false;
        try {
            if (!flock($handle, LOCK_EX) || !chmod($path, 0600)) return false;
            $old = stream_get_contents($handle);
            if (!is_string($old) || !rewind($handle)) return false;
            if (@fwrite($handle, $body) === strlen($body) && ftruncate($handle, strlen($body)) && fflush($handle) && fsync($handle)) return true;
            rewind($handle);
            if (@fwrite($handle, $old) !== strlen($old) || !ftruncate($handle, strlen($old)) || !fflush($handle) || !fsync($handle)) {
                error_log('importFile: in-place rollback failed');
            }
            return false;
        } finally { flock($handle, LOCK_UN); fclose($handle); }
    }

    private function restoreBackupShadowsocks(array $sections): bool
    {
        return (bool) $this->withShadowsocksLock(function () use ($sections) {
            if (isset($sections['ss']) && empty($sections['ss']['acl'])) $sections['ss']['acl'] = '/config/ss.acl';
            return $this->applyShadowsocksConfigsLocked($sections, true);
        });
    }

    private function restoreBackupSimpleTls(string $body): bool
    {
        $config = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($config)) throw new RuntimeException('Invalid simple-tls backup');
        return (bool) $this->withShadowsocksLock(function () use ($body, $config) {
            $path = $this->backupExtraPath('stlsserver.json');
            if (file_exists($path) && !is_file($path)) return false;
            $before = is_file($path) ? file_get_contents($path) : null;
            if ($before === false) return false;
            $mode = $before === null ? null : fileperms($path) & 0777;
            $enabled = $this->protocolModuleEnabled('ss');
            if ($enabled && !$this->controlContainerService('ss', 'simple-tls', 'stop')) return false;
            $starting = false;
            try {
                if (!$this->writePrivateKey($path, $body)) throw new RuntimeException('Could not save simple-tls');
                if (!$enabled || empty($config['Enabled'])) return true;
                $starting = true;
                if ($this->controlContainerService('ss', 'simple-tls', 'start')) return true;
            } catch (Throwable $error) {
                // A failed write may already have published the new file.
            }
            // A failed start may still have spawned a process: confirm stop
            // before restoring the old generation. No PAC/node locks on SSH.
            if ($starting && !$this->controlContainerService('ss', 'simple-tls', 'stop')) {
                throw new RuntimeException('Could not stop simple-tls during rollback', self::BACKUP_PARTIAL);
            }
            $restored = $before === null ? (!file_exists($path) || @unlink($path))
                : ($this->writePrivateKey($path, $before) && @chmod($path, $mode));
            if ($restored && $enabled && !empty(json_decode($before ?? '{}', true)['Enabled'])) {
                $restored = $this->controlContainerService('ss', 'simple-tls', 'start');
            }
            if (!$restored) throw new RuntimeException('Could not roll back simple-tls', self::BACKUP_PARTIAL);
            return false;
        });
    }

    // Подтверждаем процессы и применение нужной ревизии supervisor, а не
    // только доставку команды SSH. Выключенные модули сохраняют данные без
    // требования запуска контейнера.
    public function verifyBackupServices(array $json): array
    {
        $failed = []; $checks = []; $pac = $this->getPacConf();
        $supervised = [];
        foreach (['ss'=>['ss','ssserver'], 'sl'=>['proxy','sslocal'], 'ad'=>['ad','adguard']] as $section => [$service, $daemon]) {
            if (!empty($json[$section])) $supervised[$section === 'ad' ? 'AdGuard' : $section] = [$service, $daemon, true];
        }
        if (!empty($json['ovpn'])) $checks['ovpn'] = ['ovpn', 'pgrep -x openvpn >/dev/null'];
        if (isset($json['pac']) || !empty($json['dnstt'])) {
            $supervised['DNSTT'] = ['dnstt', 'dnstt', !empty($pac['dnsttDomain']) && !empty($pac['dnsttPassword'])];
        }
        if (!empty($json['ipsec'])) $checks['IPsec'] = ['ipsec', 'pgrep -x charon >/dev/null'
            . ($this->protocolModuleEnabled('l2tp') ? ' && pgrep -x xl2tpd >/dev/null' : '')];
        if (isset($json['tt'])) $supervised['TrustTunnel'] = ['tt', 'trusttunnel', (bool) $this->getClientsTt()];
        if (!empty($json['cloak'])) $supervised['Cloak'] = ['ss', 'ck-server', !empty($json['cloak']['Enabled'])];
        if (isset($json['extra_files']['stlsserver.json'])) $supervised['simple-tls'] = ['ss', 'simple-tls', !empty($this->getStlsConfig()['Enabled'])];
        if (isset($json['pac'])) $supervised['NaiveProxy'] = ['np', 'naive', self::naiveReady($pac)];
        foreach ($supervised as $name => [$service, $daemon, $running]) {
            $check = '/bin/sh /service_supervisor.sh status ' . $daemon;
            if (!$running) $check = '{ ' . $check . '; [ "$?" -eq 3 ]; }';
            $checks[$name] = [$service, $check];
        }
        if (isset($json['pac']) && $this->backupHasTelemt($json['pac'])) {
            [$expectedPac] = $this->normalizeTelemtUsers($json['pac']);
            $expected = $expectedPac['telemt_users'] ?? [];
            foreach (['telemt_users', 'telemt_user_gen', 'telemt_user_enabled', 'telemt_user_limits'] as $key) {
                if (($pac[$key] ?? []) !== ($expectedPac[$key] ?? [])) { $failed[] = 'TeleMT'; break; }
            }
            $checks['TeleMT'] = ['telemt', $expected ? 'pgrep -x telemt >/dev/null'
                : '{ pgrep -x telemt >/dev/null; [ "$?" -eq 1 ]; }'];
            foreach (['telemt_web','telemt_web_negotiation'] as $key) {
                if (isset($json['pac'][$key]) && ($pac[$key] ?? null) != $json['pac'][$key]) $failed[] = 'TeleMT WEB';
            }
        }
        if (!empty($json['oc']) && (!empty($pac['ocserv']) || !empty($pac[self::OC_USERS]))) $checks['OpenConnect'] = ['oc', 'pgrep -x ocserv >/dev/null'];
        foreach ($checks as $name => [$service, $check]) {
            if (!$this->protocolModuleEnabled($service)) continue;
            $cmd = 'for n in 1 2 3 4 5 6 7 8 9 10; do if ' . $check
                . '; then sleep 0.2; ' . $check . ' && printf VPNBOT_SERVICE_READY; exit; fi; sleep 0.2; done; exit 1';
            $output = $this->ssh($cmd, $service);
            if ($this->sshFailed || trim($output) !== 'VPNBOT_SERVICE_READY') $failed[] = $name;
        }
        $pending = [];
        foreach ($json['managed_protocols']['protocols'] ?? [] as $name => $_) {
            // Копия другой версии может содержать протокол, которого здесь нет.
            if (!isset(ManagedProtocol::NAMES[$name])) continue;
            if (!$this->protocolModuleEnabled($name)) continue;
            $store = $this->protocolStore($name); $state = $store->read();
            $pending[$name] = [$store->directory() . '/runtime', $state['revision'], $state['restore_usage']['id'] ?? null, $state['enabled'] ? $state['users'] : []];
        }
        if ((isset($json['hy_users']) || !empty($json['hy'])) && $this->protocolModuleEnabled('hy')) {
            $state = $this->hysteriaUsersStore()->read();
            if (is_file($this->hysteriaUsersRoot . '/users.json')) {
                // Без пользователей и общего пароля Hysteria обслуживать некого:
                // ядро не настроено и законно не запускается — это не отказ копии.
                if ($state['users'] || !empty($pac['hysteria_pass'])) {
                    $pending['Hysteria'] = [$this->hysteriaUsersRoot . '/runtime', $state['revision'], $state['restore_usage']['id'] ?? null, null];
                }
            } elseif (!empty($pac['hysteria_pass'])) {
                $output = $this->ssh('pgrep -x hysteria >/dev/null && printf VPNBOT_SERVICE_READY', 'hy');
                if ($this->sshFailed || trim($output) !== 'VPNBOT_SERVICE_READY') $failed[] = 'Hysteria';
            }
        }
        // Host-worker создаёт контейнеры последовательно. При восстановлении
        // на чистой установке последние ядра ещё могут ожидать своей очереди.
        $deadline = microtime(true) + static::BACKUP_APPLY_TIMEOUT;
        while ($pending) {
            foreach ($pending as $name => [$root, $revision, $restoreId, $users]) {
                $status = json_decode((string) @file_get_contents("$root/status.json"), true);
                $usage = json_decode((string) @file_get_contents("$root/usage.json"), true);
                // Фаза ожидания допустима, только если нет допущенных клиентов.
                $idle = $users !== null && ($status['running'] ?? null) === false
                    && in_array($status['phase'] ?? '', ['idle', 'disabled'], true);
                if ($idle && $users) {
                    $store = $this->protocolStore($name);
                    foreach ($users as $id => $user) {
                        if (!is_array($usage) || $store->allowed($user, (string) $id, $usage)) { $idle = false; break; }
                    }
                }
                if (is_array($status) && is_int($status['time'] ?? null) && abs(time() - $status['time']) <= 15 && empty($status['error'])
                    && is_int($status['revision'] ?? null) && $status['revision'] >= $revision
                    && ($restoreId === null || ($usage['restored'] ?? null) === $restoreId)
                    && ((($status['running'] ?? null) === true && in_array($status['phase'] ?? 'running', ['running', 'cover_only'], true))
                        || $idle)) {
                    // Older supervisors did not persist a separate receipt.
                    if ($restoreId !== null && !file_exists("$root/restore-applied.json")) {
                        ManagedProtocol::writeJson("$root/restore-applied.json", ['id' => $restoreId]);
                    }
                    unset($pending[$name]);
                }
            }
            if (!$pending || microtime(true) >= $deadline) break;
            usleep(200000);
        }
        return array_values(array_unique(array_merge($failed, array_keys($pending))));
    }

    // Структурная проверка ВСЕХ разделов до первой записи/перезапуска.
    // Проверка конфигов самими ядрами остаётся обязательной при применении.
    // Открытый ключ X25519 (Noise DNSTT) выводится из закрытого через OpenSSL:
    // расширения sodium в образе php нет.
    public static function x25519PairValid(string $private, string $public): bool
    {
        if (!preg_match('/\A([0-9a-fA-F]{64})\s*\z/D', $private, $p) || !preg_match('/\A([0-9a-fA-F]{64})\s*\z/D', $public, $q)) return false;
        $der = hex2bin('302e020100300506032b656e04220420') . hex2bin($p[1]);
        $key = @openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
        // Открытый ключ — из PEM SubjectPublicKeyInfo: поле x25519 в деталях
        // есть только с PHP 8.4, PEM отдают все версии.
        $pem = $key === false ? null : (openssl_pkey_get_details($key)['key'] ?? null);
        $spki = is_string($pem) ? base64_decode((string) preg_replace('~-----[^-]+-----|\s~', '', $pem), true) : false;
        return is_string($spki) && strlen($spki) === 44 && str_starts_with($spki, hex2bin('302a300506032b656e032100'))
            && hash_equals(substr($spki, 12), hex2bin($q[1]));
    }

    // Незашифрованный закрытый ключ OpenSSH хранит свой открытый ключ открыто:
    // он должен совпасть с ssh_host_ed25519_key.pub.
    public static function ed25519SshPairValid(string $private, string $public): bool
    {
        if (!preg_match('~\A-----BEGIN OPENSSH PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+?)\s*-----END OPENSSH PRIVATE KEY-----\s*\z~D', $private, $m)
            || !preg_match('~\Assh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?\s*\z~D', $public, $n)) return false;
        $blob = base64_decode(preg_replace('~\s+~', '', $m[1]), true);
        $pub = base64_decode($n[1], true);
        if (!is_string($blob) || !is_string($pub) || !str_starts_with($blob, "openssh-key-v1\0")) return false;
        $at = 15;
        $string = static function () use ($blob, &$at): ?string {
            if (strlen($blob) < $at + 4) return null;
            $len = unpack('N', substr($blob, $at, 4))[1];
            if ($len > strlen($blob) - $at - 4) return null;
            $value = substr($blob, $at + 4, $len); $at += 4 + $len;
            return $value;
        };
        $cipher = $string(); $kdf = $string(); $string();
        if ($cipher !== 'none' || $kdf !== 'none' || strlen($blob) < $at + 4 || unpack('N', substr($blob, $at, 4))[1] !== 1) return false;
        $at += 4;
        $embedded = $string();
        return $embedded !== null && hash_equals($embedded, $pub) && str_starts_with($pub, "\0\0\0\x0bssh-ed25519\0\0\0\x20") && strlen($pub) === 51;
    }

    public function validateBackup(array $json): void
    {
        // Export and every import use the same limit, including base64 and JSON
        // formatting overhead. A structurally valid but unrestorable copy fails
        // before it can replace the last backup or mutate live settings.
        $encoded = json_encode($json, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (strlen($encoded) > self::BACKUP_MAX_BYTES) {
            throw new InvalidArgumentException($this->t('Размер бэкапа превышает предел восстановления (20 МиБ)', 'Backup exceeds the restore limit (20 MiB)'));
        }
        unset($encoded);
        foreach (['pac', 'wg', 'wg1', 'ad', 'hwid', 'xray', 'hy', 'hy_users', 'ss', 'sl',
            'xraystats', 'managed_protocols', 'extra_files', 'telemt_quota'] as $key) {
            if (array_key_exists($key, $json) && !is_array($json[$key])) throw new InvalidArgumentException($this->t('Неверный раздел: ', 'Invalid section: ') . $key);
        }
        if (array_key_exists('shadowrocket_online',$json)) {
            if (!isset($json['shadowrocket'])) throw new InvalidArgumentException('Shadowrocket');
            try { ShadowrocketStore::validateOnlineBackup($json['shadowrocket_online']); }
            catch (DomainException $e) { throw new InvalidArgumentException('Shadowrocket', 0, $e); }
        }
        if (array_key_exists('shadowrocket', $json)) {
            if (!is_array($json['shadowrocket'])) throw new InvalidArgumentException('Shadowrocket');
            try { ShadowrocketProfile::validate($json['shadowrocket']); }
            catch (DomainException $e) { throw new InvalidArgumentException('Shadowrocket', 0, $e); }
        }
        if (array_key_exists('shadowrocket_draft', $json)) {
            if (!isset($json['shadowrocket']) || !is_array($json['shadowrocket_draft'])) throw new InvalidArgumentException('Shadowrocket');
            try { ShadowrocketStore::decodeDraft($json['shadowrocket'],$json['shadowrocket_draft']); }
            catch (DomainException $e) { throw new InvalidArgumentException('Shadowrocket', 0, $e); }
        }
        if (array_key_exists('shadowrocket_links',$json)) $this->shadowReadLinks($json);
        if (isset($json['hwid'])) self::normalizeHwidStorage($json['hwid']);
        if (array_key_exists('access_groups', $json['pac'] ?? [])) self::validateAccessGroups($json['pac']['access_groups']);
        if (array_key_exists('xraystats', $json)) self::normalizeXrayStats($json['xraystats']);
        foreach (['ssl', 'dnstt', 'cloak', 'ckusers', 'ovpn', 'ipsec'] as $key) {
            if (isset($json[$key]) && $json[$key] !== false && !is_array($json[$key])) throw new InvalidArgumentException($this->t('Неверный раздел: ', 'Invalid section: ') . $key);
        }
        foreach (['oc', 'ocu', 'tt'] as $key) {
            if (array_key_exists($key, $json) && !is_string($json[$key])) throw new InvalidArgumentException($this->t('Неверный раздел: ', 'Invalid section: ') . $key);
        }
        $pac = $json['pac'] ?? [];
        // Эти данные применяются только вместе с родительской конфигурацией.
        // Старые копии без необязательных разделов и отключённый Cloak (null) допустимы.
        if ((array_key_exists('ocu', $json) && trim($json['oc'] ?? '') === '')
            || (!empty($json['ckusers']) && empty($json['cloak']))
            || (array_key_exists('ssl', $json) && $json['ssl'] === null)) {
            throw new InvalidArgumentException($this->t('Неполная конфигурация в резервной копии', 'Incomplete backup configuration'));
        }
        foreach (['domain', 'language', 'transport', 'dnsttDomain', 'dnsttPassword', 'hysteria_pass'] as $key) {
            if (isset($pac[$key]) && !is_string($pac[$key])) throw new InvalidArgumentException($this->t('Неверные настройки бота', 'Invalid bot settings'));
        }
        if (!empty($pac['domain']) && !ManagedProtocol::hostname($pac['domain'])) throw new InvalidArgumentException($this->t('Неверный домен', 'Invalid domain'));
        foreach (['domain_aliases', 'naive', 'reality', 'datlist', 'telemt_users', 'ocserv_users'] as $key) {
            if (isset($pac[$key]) && !is_array($pac[$key])) throw new InvalidArgumentException($this->t('Неверные настройки бота', 'Invalid bot settings'));
        }
        if (array_key_exists('xdrive', $pac)) {
            $drive = $pac['xdrive'];
            if (!is_array($drive)
                || (array_key_exists('service', $drive) && (!is_string($drive['service']) || !isset(self::XDRIVE_SERVICES[$drive['service']])))
                || (array_key_exists('secrets', $drive) && (!is_array($drive['secrets']) || !array_is_list($drive['secrets'])
                    || array_filter($drive['secrets'], static fn($v) => !is_string($v))))) {
                throw new InvalidArgumentException($this->t('Неверные настройки XDRIVE', 'Invalid XDRIVE settings'));
            }
        }
        foreach ($pac['domain_aliases'] ?? [] as $domain) if (!ManagedProtocol::hostname($domain)) throw new InvalidArgumentException($this->t('Неверный домен', 'Invalid domain'));
        // Списки routes: прежние версии могли хранить пустой список как false или null —
        // это допустимое пустое значение; иное значение не списком отвергается до записи.
        foreach (['includelist', 'blocklist', 'warplist', 'packagelist', 'processlist', 'subnetlist', 'rulessetlist', 'tunpackage', 'tunpackageru', 'tunprocess'] as $key) {
            if (isset($pac[$key]) && $pac[$key] !== false && $pac[$key] !== '' && !is_array($pac[$key])) throw new InvalidArgumentException($this->t('Неверные настройки бота', 'Invalid bot settings'));
        }
        foreach (['wg', 'wg1'] as $key) if (isset($json[$key])) {
            $wg = $json[$key];
            if (!is_array($wg['server'] ?? null) || !is_array($wg['clients'] ?? null)) throw new InvalidArgumentException($this->t('Неполный снимок WireGuard', 'Incomplete WireGuard snapshot'));
            foreach (array_merge([$wg['server']], array_values($wg['clients'])) as $config) {
                if (!is_array($config) || (isset($config['interface']) && !is_array($config['interface']))
                    || (isset($config['peers']) && !is_array($config['peers']))) throw new InvalidArgumentException($this->t('Неверный снимок WireGuard', 'Invalid WireGuard snapshot'));
                foreach (array_merge([$config['interface'] ?? []], $config['peers'] ?? []) as $section) {
                    if (!is_array($section)) throw new InvalidArgumentException($this->t('Неверная секция WireGuard', 'Invalid WireGuard section'));
                    foreach ($section as $value) if (!is_scalar($value)) throw new InvalidArgumentException($this->t('Неверное поле WireGuard', 'Invalid WireGuard field'));
                }
            }
            if ($wg['clients'] && empty($wg['server']['interface'])) throw new InvalidArgumentException($this->t('Нет сервера WireGuard', 'No WireGuard server'));
        }
        if (!empty($json['ssl']) && (!is_string($json['ssl']['private'] ?? null) || !is_string($json['ssl']['public'] ?? null)
            || !self::certificatePairValid($json['ssl']['public'], $json['ssl']['private']))) throw new InvalidArgumentException($this->t('Неверная TLS-пара', 'Invalid TLS pair'));
        if (!empty($json['dnstt'])) {
            foreach (['private', 'public'] as $key) if (!is_string($json['dnstt'][$key] ?? null)
                || !preg_match('/\A[0-9a-fA-F]{64}\s*\z/D', $json['dnstt'][$key])) throw new InvalidArgumentException($this->t('Неверная пара DNSTT', 'Invalid DNSTT pair'));
            foreach (['ssh_private', 'ssh_public'] as $key) if (isset($json['dnstt'][$key]) && !is_string($json['dnstt'][$key])) throw new InvalidArgumentException($this->t('Неверный ключ SSH DNSTT', 'Invalid DNSTT SSH key'));
            if (empty($json['dnstt']['ssh_private']) !== empty($json['dnstt']['ssh_public'])) throw new InvalidArgumentException($this->t('Неполная пара SSH DNSTT', 'Incomplete DNSTT SSH pair'));
            // Демон читает server.key, клиенты получают server.pub: пара обязана совпадать.
            if (!self::x25519PairValid($json['dnstt']['private'], $json['dnstt']['public'])) throw new InvalidArgumentException($this->t('Неверная пара DNSTT', 'Invalid DNSTT pair'));
            if (!empty($json['dnstt']['ssh_private']) && !self::ed25519SshPairValid($json['dnstt']['ssh_private'], $json['dnstt']['ssh_public'])) throw new InvalidArgumentException($this->t('Неверный ключ SSH DNSTT', 'Invalid DNSTT SSH key'));
        }
        if (array_key_exists('ovpn_limits', $json)) self::validateOvpnLimits($json['ovpn_limits']);
        if (array_key_exists('ovpn_usage', $json)) self::validateOvpnUsage($json['ovpn_usage']);
        if (!empty($json['ovpn'])) $this->validateBackupPki($this->decodeBackupTree($json['ovpn'], dirname($this->ovpnPaths()['pki']), self::OVPN_SNAPSHOT_CORE), 'ovpn');
        if (!empty($json['ipsec'])) {
            $pki = $this->decodeBackupTree($json['ipsec'], $this->ipsecPaths()['conf']);
            if (array_filter(array_keys($pki), static fn($name) => str_starts_with($name, 'pki/'))) $this->validateBackupPki($pki, 'ipsec');
        }
        if (isset($json['managed_protocols'])) {
            $material = $this->validateManagedBackup($json['managed_protocols']);
            foreach (['private','public'] as $part) {
                if (!empty($json['ssl']) && isset($material['/certs/cert_' . $part])
                    && $json['ssl'][$part] !== $material['/certs/cert_' . $part]) throw new InvalidArgumentException($this->t('Разделы бэкапа содержат разные TLS-пары', 'Backup sections contain different TLS pairs'));
            }
        }
        if (isset($json['hy_users'])) HysteriaUsers::validateSnapshot($json['hy_users']);
        $extra = $this->validateBackupExtraFiles($json['extra_files'] ?? []);
        if (isset($pac['managed_nodes']) && !is_array($pac['managed_nodes'])) {
            throw new InvalidArgumentException($this->t('Неверный список нод', 'Invalid node list'));
        }
        foreach ($pac['managed_nodes'] ?? [] as $id => $node) {
            if (!preg_match('~\A[a-f0-9]{8}\z~D', (string) $id) || !is_array($node)) {
                throw new InvalidArgumentException($this->t('Неверная нода в бэкапе', 'Invalid node in backup'));
            }
            $required = !empty($node['connected']) ? ['key', 'key.pub', 'endpoint.json', 'snapshot.json'] : ['key', 'key.pub'];
            foreach ($required as $name) {
                if (!isset($extra["nodes/$id/$name"]) || $extra["nodes/$id/$name"] === '') {
                    throw new InvalidArgumentException($this->t('Неполная копия ноды: отсутствуют обязательные файлы управления', 'Incomplete node backup: required management files are missing'));
                }
            }
            // Older archives carry no binding. Check every recorded binding before applying any files.
            if (!empty($node['connected']) && isset($node['confirmed_snapshot'])
                && !self::managedNodeSnapshotMatches($node, hash('sha256', $extra["nodes/$id/snapshot.json"]))) {
                throw new InvalidArgumentException($this->t('Снимок ноды в бэкапе не совпадает с записью его поколения.', 'Node snapshot does not match its recorded generation.'));
            }
        }
        if (array_key_exists('ports', $json)) $this->validateBackupPorts($json['ports']);
        $limits = $this->telemtLimitsOf($pac);
        if (isset($json['telemt_quota'])) $this->telemtValidateQuotaState($json['telemt_quota'], $pac);
        elseif (array_filter($limits, static fn($row) => !empty($row['quota']))) throw new InvalidArgumentException($this->t('Нет расхода TeleMT', 'No TeleMT usage'));
    }

    /** Published ports the administrator sets in the port menu: compose override and .env, outside config/. */
    private const BACKUP_PORT_SERVICES = ['hy', 'wg', 'wg1', 'ss', 'ad', 'dnstt', 'telemt', 'tt', 'ovpn', 'turn', 'ipsec'];
    private const BACKUP_PORT_ENV = ['TTPORT', 'OVPNPORT', 'CKPORT', 'STLSPORT', 'IPSECIKEPORT', 'IPSECNATTPORT'];
    /** Порты, появившиеся в копии позже: пишутся, только если отличаются от значения
     *  по умолчанию (null — только заданные), чтобы копию принимали и прежние версии. */
    private const BACKUP_PORT_ENV_DEFAULT = ['CKPORT' => 7443, 'STLSPORT' => 3443, 'IPSECIKEPORT' => null, 'IPSECNATTPORT' => null];
    private const BACKUP_PORT_ENV_SERVICE = ['TTPORT' => 'tt', 'OVPNPORT' => 'ovpn', 'CKPORT' => 'ss', 'STLSPORT' => 'ss', 'IPSECIKEPORT' => 'ipsec', 'IPSECNATTPORT' => 'ipsec'];
    public string $backupComposeFile = '/docker/compose';
    /** Сервисы, чьи привязки экспорт не смог перенести (о них сообщает владельцу). */
    public array $backupPortsSkipped = [];
    public string $backupEnvFile = '/mirror/.env';

    /** A new server starts with default ports; without this section client profiles with custom ports stop connecting. */
    public function backupPorts(): array
    {
        // Неразборчивый файл — ошибка экспорта, а не копия без портов.
        [$compose, $overrides] = $this->composeOverrideRead($this->backupComposeFile);
        $result = ['services' => [], 'override' => [], 'env' => []];
        $this->backupPortsSkipped = [];
        foreach (self::BACKUP_PORT_SERVICES as $service) {
            $entries = $compose['services'][$service]['ports'] ?? null;
            // TURN и IPsec — только заданная публикация: копию без них принимают и прежние версии.
            if (in_array($service, ['turn', 'ipsec'], true) && $entries === null) continue;
            if (is_array($entries)) $entries = array_values($entries);
            // A binding this format cannot carry (edited by hand) is left out: restore keeps the target's own.
            try { $this->validateBackupPorts(['services' => [$service => $entries]]); }
            catch (InvalidArgumentException $error) { $this->backupPortsSkipped[] = $service; continue; }
            $result['services'][$service] = $entries;
            if (is_array($entries) && !empty($overrides[$service])) $result['override'][] = $service;
        }
        $env = is_file($this->backupEnvFile) ? (string) file_get_contents($this->backupEnvFile) : '';
        foreach (self::BACKUP_PORT_ENV as $key) {
            if (!preg_match('~^' . $key . '=([0-9]{1,5})\s*$~m', $env, $m) || (int) $m[1] < 1 || (int) $m[1] > 65535) continue;
            if (array_key_exists($key, self::BACKUP_PORT_ENV_DEFAULT) && (int) $m[1] === self::BACKUP_PORT_ENV_DEFAULT[$key]) continue;
            $result['env'][$key] = (int) $m[1];
        }
        $this->validateBackupPorts($result);
        return $result;
    }

    private function validateBackupPorts(mixed $ports): void
    {
        $invalid = fn() => new InvalidArgumentException($this->t('Неверный раздел: ports', 'Invalid section: ports'));
        if (!is_array($ports) || array_diff(array_keys($ports), ['services', 'override', 'env'])
            || !is_array($ports['services'] ?? null) || array_diff(array_keys($ports['services']), self::BACKUP_PORT_SERVICES)) throw $invalid();
        // Номер или диапазон «a-b»: 1–65535, a ≤ b; число портов в диапазоне — для сверки сторон.
        $range = static function ($v): ?int {
            if ((!is_int($v) && !is_string($v)) || !preg_match('~\A([0-9]{1,5})(?:-([0-9]{1,5}))?\z~D', (string) $v, $m)) return null;
            $a = (int) $m[1]; $b = (int) ($m[2] ?? $m[1]);
            return $a >= 1 && $b <= 65535 && $a <= $b ? $b - $a + 1 : null;
        };
        $port = static fn($v) => $range($v) !== null;
        // Опубликованный диапазон — той же длины, что целевой (или один целевой порт).
        $pair = static fn(?int $published, ?int $target) => $target !== null && ($published === null || $published === $target || $target === 1 && $published >= 1);
        foreach ($ports['services'] as $entries) {
            if ($entries === null) continue;
            if (!is_array($entries) || !array_is_list($entries) || count($entries) > 8) throw $invalid();
            foreach ($entries as $entry) {
                if (is_string($entry)) {
                    // [HOST:][PUBLISHED:]TARGET[/PROTO], HOST — IPv4 или [IPv6] (короткая запись Compose).
                    if (!preg_match('~\A(?:(\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):)?(?:([0-9-]+):)?([0-9-]+)(?:/(?:tcp|udp))?\z~D', $entry, $m)) throw $invalid();
                    $host = $m[1] ?? '';
                    if ($host !== '' && (($m[2] ?? '') === '' || !filter_var(trim($host, '[]'), FILTER_VALIDATE_IP, $host[0] === '[' ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4))) throw $invalid();
                    $published = ($m[2] ?? '') !== '' ? $range($m[2]) : null;
                    if ((($m[2] ?? '') !== '' && $published === null) || !$pair($published, $range($m[3]))) throw $invalid();
                } elseif (!is_array($entry) || !isset($entry['target']) || in_array(null, $entry, true) || array_diff(array_keys($entry), ['target', 'published', 'protocol', 'host_ip', 'mode'])
                    || $range($entry['target']) !== 1 || str_contains((string) $entry['target'], '-') || (isset($entry['published']) && !$pair($range($entry['published']), $range($entry['target'])))
                    || (isset($entry['published']) && !$port($entry['published']))
                    || (isset($entry['protocol']) && !in_array($entry['protocol'], ['tcp', 'udp'], true))
                    || (isset($entry['host_ip']) && (!is_string($entry['host_ip']) || !filter_var($entry['host_ip'], FILTER_VALIDATE_IP)))
                    || (isset($entry['mode']) && !in_array($entry['mode'], ['host', 'ingress'], true))) throw $invalid();
            }
        }
        if (!is_array($ports['override'] ?? []) || array_diff($ports['override'] ?? [], array_keys(array_filter($ports['services'], 'is_array')))) throw $invalid();
        if (!is_array($ports['env'] ?? []) || array_diff(array_keys($ports['env'] ?? []), self::BACKUP_PORT_ENV)) throw $invalid();
        foreach ($ports['env'] ?? [] as $value) if (!is_int($value) || $value < 1 || $value > 65535) throw $invalid();
        // charon не слушает одинаковые port и port_nat_t (как в setIpsecPort).
        if (isset($ports['env']['IPSECIKEPORT'], $ports['env']['IPSECNATTPORT']) && $ports['env']['IPSECIKEPORT'] === $ports['env']['IPSECNATTPORT']) throw $invalid();
    }

    /** Раздел ports для восстановления. Порт включённого Cloak — из BindAddr его
     *  восстановленного ckserver.json (при включении и смене порта бот пишет туда
     *  CKPORT): публикация берётся из CKPORT в .env, а копии до него в разделе ports
     *  его не несут. У выключенного BindAddr устаревший — его перепишут при включении. */
    public function backupPortsToRestore(array $json): mixed
    {
        $ports = array_key_exists('ports', $json) ? $json['ports'] : null;
        $bind = !empty($json['cloak']['Enabled']) ? ($json['cloak']['BindAddr'][0] ?? null) : null;
        if (is_string($bind) && preg_match('~:([0-9]{1,5})\z~', $bind, $m) && (int) $m[1] >= 1 && (int) $m[1] <= 65535
            && ($ports === null || is_array($ports)) && !isset($ports['env']['CKPORT'])) {
            $ports = is_array($ports) ? $ports : ['services' => []];
            $ports['env']['CKPORT'] = (int) $m[1];
        }
        return $ports;
    }

    /** Keep the mounted files in place. Roll back earlier variable writes if any step fails. */
    private function withPortEnvironment(array $values, callable $apply, ?string $expected = null): ?string
    {
        if (!$values) { $apply(); return null; }
        $h = @fopen($this->backupEnvFile, 'r+');
        if (!$h) throw new RuntimeException('Port file unavailable');
        try {
            if (!flock($h, LOCK_EX) || ($before = stream_get_contents($h)) === false
                || ($expected !== null && $expected !== $before)) throw new RuntimeException('Port file changed');
            try {
                foreach ($values as $key => $value) {
                    if ($this->setEnvVar($key, (string) $value) !== true) throw new RuntimeException('Port not written');
                }
                if (!rewind($h) || ($saved = stream_get_contents($h)) === false) throw new RuntimeException('Port file unreadable');
                $apply();
                return $saved;
            } catch (Throwable $error) {
                if ((!rewind($h) || stream_get_contents($h) !== $before) && !self::replaceLockedFile($h, $before)) {
                    throw new RuntimeException('Port rollback failed', self::BACKUP_PARTIAL);
                }
                throw $error;
            }
        } finally { fclose($h); }
    }

    /** После неудачи Compose уже содержит новые значения, но контейнер ещё на прежнем порту. */
    private function backupPendingPorts(array $ports): array
    {
        $services = array_keys($ports['services'] ?? []);
        foreach ($ports['env'] ?? [] as $key => $_) $services[] = self::BACKUP_PORT_ENV_SERVICE[$key];
        $services = array_values(array_unique($services));
        if (!empty($this->getPacConf()['restart'])) return $services;
        $previous = $this->portApplyRead('request');
        $status = $this->portApplyRead('status');
        $pending = [];
        foreach (array_intersect($services, (array) ($previous['services'] ?? [])) as $service) {
            if (!isset($previous['id']) || ($status['request'] ?? null) !== $previous['id']
                || !$this->backupPortReady($status, $service)) $pending[] = $service;
        }
        return $pending;
    }

    private function backupPortReady(array $status, string $service): bool
    {
        return in_array($status['results'][$service]['state'] ?? null, ['applied', 'inactive', 'unchanged'], true);
    }

    /** Требуется ответ именно на запрос этого восстановления, включая каждую затронутую службу. */
    private function backupPortsConfirmed(): bool
    {
        $request = $this->lastPortRequest;
        if (!$request || !$this->awaitPortApply(count($request['services']))) return false;
        $status = $this->portApplyRead('status');
        if (($status['request'] ?? null) !== $request['id']) return false;
        foreach ($request['services'] as $service) {
            if (!$this->backupPortReady($status, $service)) return false;
        }
        return true;
    }

    /** Validate and persist the port section before changing any other backup section.
     *  The host must only see the apply request after the other services are ready. */
    private function stageBackupPorts(array $ports, ?callable &$undo): callable
    {
        $this->validateBackupPorts($ports);
        // Неразборчивый файл — исключение до любой записи.
        [$now, $nowOverrides] = $this->composeOverrideRead($this->backupComposeFile);
        $compose = $now;
        $overrides = $nowOverrides;
        foreach ($ports['services'] as $service => $entries) {
            unset($overrides[$service]);
            if ($entries === null) {
                unset($compose['services'][$service]['ports']);
                if (empty($compose['services'][$service])) unset($compose['services'][$service]);
                continue;
            }
            $compose['services'][$service]['ports'] = $entries;
            if (in_array($service, $ports['override'] ?? [], true)) $overrides[$service] = true;
        }
        $env = is_file($this->backupEnvFile) ? (string) file_get_contents($this->backupEnvFile) : '';
        // Пара IPsec — после слияния: недостающее значение берётся с этого
        // сервера (или по умолчанию). charon не слушает одинаковые порты.
        $current = static fn(string $key, int $default) => preg_match('~^' . $key . '=([0-9]{1,5})\s*$~m', $env, $m) ? (int) $m[1] : $default;
        if (isset($ports['env']['IPSECIKEPORT']) || isset($ports['env']['IPSECNATTPORT'])) {
            $ike = (int) ($ports['env']['IPSECIKEPORT'] ?? $current('IPSECIKEPORT', 500));
            $natt = (int) ($ports['env']['IPSECNATTPORT'] ?? $current('IPSECNATTPORT', 4500));
            if ($ike === $natt) throw new InvalidArgumentException($this->t('Неверный раздел: ports', 'Invalid section: ports'));
        }
        $services = [];
        foreach (self::BACKUP_PORT_SERVICES as $service) {
            // Изменился список портов или только тег !override — сервис пересоздаётся.
            if (($compose['services'][$service]['ports'] ?? null) != ($now['services'][$service]['ports'] ?? null)
                || isset($overrides[$service]) !== isset($nowOverrides[$service])) $services[] = $service;
        }
        $values = [];
        foreach ($ports['env'] ?? [] as $key => $value) {
            if (preg_match('~^' . $key . '=' . $value . '\s*$~m', $env)) continue;
            $values[$key] = $value;
            $services[] = self::BACKUP_PORT_ENV_SERVICE[$key];
        }
        $write = $compose !== $now || $overrides != $nowOverrides;
        if (!$write && !$values) return static fn() => 'unchanged';
        $file = $this->backupComposeFile;
        $saved = $this->withPortEnvironment($values, function () use ($write, $file, $compose, $overrides, $now, $nowOverrides) {
            if ($write) $this->composeOverrideWrite($file, $compose, $overrides, [$now, $nowOverrides]);
        }, $env);
        $undo = function () use ($write, $file, $compose, $overrides, $now, $nowOverrides, $saved, $env) {
            if ($write) $this->composeOverrideWrite($file, $now, $nowOverrides, [$compose, $overrides]);
            if ($saved === null) return;
            $h = @fopen($this->backupEnvFile, 'r+');
            try {
                if (!$h || !flock($h, LOCK_EX) || stream_get_contents($h) !== $saved || !self::replaceLockedFile($h, $env)) {
                    throw new RuntimeException('Port rollback failed', self::BACKUP_PARTIAL);
                }
            } finally { if ($h) fclose($h); }
        };
        return function () use ($values, $services) {
            foreach ($values as $key => $value) {
                putenv("$key=$value");
                if ($key === 'TTPORT') $this->setUpstreamPortTt($value);
                elseif ($key === 'OVPNPORT') $this->setUpstreamPortOvpn($value);
            }
            return $this->queuePortApply(array_values(array_unique($services ?: self::BACKUP_PORT_SERVICES))) ? 'queued' : 'manual';
        };
    }

    private function restoreBackupPorts(array $ports): string
    {
        return $this->stageBackupPorts($ports, $undo)();
    }
}
