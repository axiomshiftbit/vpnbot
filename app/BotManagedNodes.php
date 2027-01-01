<?php

require_once __DIR__ . '/ManagedNodeProfile.php';
require_once __DIR__ . '/ManagedNodeFields.php';
require_once __DIR__ . '/BotManagedNodePeers.php';
require_once __DIR__ . '/BotNodePolicy.php';
require_once __DIR__ . '/BotNodeRoutes.php';
require_once __DIR__ . '/BotManagedNodeWarp.php';
require_once __DIR__ . '/BotManagedNodeSubscriptions.php';
require_once __DIR__ . '/BotManagedNodeNavigation.php';
require_once __DIR__ . '/BotManagedNodeMenus.php';
require_once __DIR__ . '/BotManagedNodeTools.php';
require_once __DIR__ . '/BotManagedNodePresets.php';

/** Host management is separate from the existing exit routing and user menus. */
trait BotManagedNodes
{
    use BotManagedNodePeers;
    use BotNodePolicy;
    use BotNodeRoutes;
    use BotManagedNodeWarp;
    use BotManagedNodeSubscriptions;
    use BotManagedNodeNavigation;
    use BotManagedNodeMenus;
    use BotManagedNodeTools;
    use BotManagedNodePresets;
    public string $managedNodeRoot = '/ssh/nodes';
    private array $applyingNodeRoutes = [];
    private int $managedNodeCronAt = 0;

    private function managedNodeLocked(string $id, callable $callback): void
    {
        if (!preg_match('~^[a-f0-9]{8}$~D', $id)) throw new RuntimeException('Invalid node');
        $done = $this->withLock('managed-node-' . $id, static function () use ($callback) {
            $callback();
            return true;
        }, 1, false);
        // Текст видит администратор: бот в это время сам передаёт ноде списки или настройки.
        if (!$done) throw new RuntimeException($this->t('бот сейчас обновляет списки или настройки этой ноды. Повторите через несколько секунд.',
            'the bot is updating the lists or settings of this node. Try again in a few seconds.'));
    }

    // Те же стабильные inode, что у node_ssh.py: каталог ноды может
    // атомарно обмениваться при возврате архивной пары. RPC здесь запрещены.
    private function withManagedNodeBackupLocks(array $ids, int $operation, callable $action)
    {
        $ids = array_values(array_unique($ids));
        sort($ids, SORT_STRING);
        foreach ($ids as $id) {
            if (!preg_match('~^[a-f0-9]{8}$~D', (string) $id)) throw new RuntimeException('Invalid node');
        }
        for ($path = $this->managedNodeRoot; $path !== dirname($path); $path = dirname($path)) {
            if (is_link($path)) throw new RuntimeException('Unsafe node lock directory');
        }
        if (!is_dir($this->managedNodeRoot) && !@mkdir($this->managedNodeRoot, 0700, true)) throw new RuntimeException('Node lock directory unavailable');
        $paths = array_map(fn($id) => $this->managedNodeRoot . '/.lock-' . $id, $ids);
        $paths[] = $this->managedNodeRoot . '/.retired.lock';
        $held = [];
        $deadline = microtime(true) + 30;
        try {
            foreach ($paths as $path) {
                if (is_link($path)) throw new RuntimeException('Unsafe node lock');
                $mask = umask(0077);
                try { $lock = @fopen($path, 'c'); }
                finally { umask($mask); }
                if ($lock === false) throw new RuntimeException('Node lock unavailable');
                $held[] = $lock;
                $opened = fstat($lock);
                clearstatcache(true, $path);
                $entry = lstat($path);
                if (!$opened || !$entry || ($entry['mode'] & 0170000) !== 0100000
                    || $entry['dev'] !== $opened['dev'] || $entry['ino'] !== $opened['ino']) throw new RuntimeException('Unsafe node lock');
                while (!flock($lock, $operation | LOCK_NB)) {
                    if (microtime(true) >= $deadline) throw new RuntimeException('Node files busy');
                    usleep(50000);
                }
            }
            return $action();
        } finally {
            foreach (array_reverse($held) as $lock) { flock($lock, LOCK_UN); fclose($lock); }
        }
    }

    public function managedNodeBackupPaths(bool $includeRetired = true, ?array $nodes = null): array
    {
        $paths = [];
        foreach ($nodes ?? $this->managedNodes() as $id => $_) {
            foreach (['key', 'key.pub', 'endpoint.json', 'snapshot.json'] as $name) {
                $paths["nodes/$id/$name"] = $this->managedNodeRoot . "/$id/$name";
            }
        }
        if (!$includeRetired) return $paths;
        $root = $this->managedNodeRoot . '/retired';
        for ($parent = $root; $parent !== dirname($parent); $parent = dirname($parent)) {
            if (is_link($parent)) throw new RuntimeException('Unsafe retired node directory');
        }
        if (is_dir($root)) {
            $retired = [];
            foreach (new DirectoryIterator($root) as $entry) {
                if ($entry->isDot()) continue;
                $id = $entry->getFilename();
                if ($id === '.staging' && !$entry->isLink() && $entry->isDir()) continue;
                if (!preg_match('~^[a-f0-9]{32}$~D', $id) || $entry->isLink() || !$entry->isDir()) {
                    throw new RuntimeException('Invalid retired node archive');
                }
                $retired[$id] = $entry->getMTime();
            }
            // An older release or an interrupted eviction may have left more
            // pairs on disk. Restore uses this newest-first order; Python eviction
            // compares the same whole seconds and uses the ID to break ties.
            krsort($retired, SORT_STRING);
            arsort($retired, SORT_NUMERIC);
            foreach (array_slice($retired, 0, 256, true) as $id => $_) {
                foreach (['key', 'key.pub'] as $name) {
                    $path = "$root/$id/$name";
                    if (is_link($path) || !is_file($path) || filesize($path) === 0 || filesize($path) > 16384) {
                        throw new RuntimeException('Incomplete retired node archive');
                    }
                    $paths["nodes/retired/$id/$name"] = $path;
                }
            }
        }
        return $paths;
    }

    public function managedNodeBackupRefresh(): void
    {
        foreach ($this->managedNodes() as $id => $node) {
            try {
                $this->managedNodeLocked((string) $id, function () use ($id) {
                    $node = $this->managedNodes()[$id] ?? null;
                    if (empty($node['connected']) || !empty($node['job']) || !empty($node['recovery_required'])) return;
                    $snapshot = $this->managedNodeRefreshSnapshot((string) $id, $node);
                    $this->managedNodeWrite((string) $id, static function (&$node) use ($snapshot) { self::managedNodeRecordSnapshot($node, $snapshot); });
                });
            } catch (Throwable $error) { /* Preserve the last confirmed snapshot while the node is offline. */ }
        }
    }

    /** What ties a node's PAC record, its exit profile and its saved snapshot to one generation. */
    public function managedNodeBackupMark(): string
    {
        $mark = [];
        foreach ($this->managedNodes() as $id => $_) {
            $this->managedNodeLocked((string) $id, function () use ($id, &$mark) {
                $pac = $this->getPacConf();
                $node = $this->managedNodes($pac)[$id] ?? null;
                if (!$node) return;
                $refuse = fn(string $reason) => throw new RuntimeException($this->t('Нода', 'Node') . ' «' . $node['name'] . '»: ' . $reason, self::BACKUP_REFUSED);
                if (!empty($node['job']) || !empty($node['backup_stale'])) $refuse($this->t(
                    'операция или сохранение её копии ещё не завершены. Повторите резервное копирование позже.',
                    'an operation or its snapshot is still pending. Retry the backup later.'));
                if (!empty($node['connected']) && empty($node['recovery_required']) && !isset($node['confirmed_snapshot'])) $refuse($this->t(
                    'для первого общего бэкапа после обновления нужна связь с ней. Восстановите SSH и повторите создание копии.',
                    'the first full backup after this upgrade needs it online. Restore SSH connectivity and retry.'));
                $files = [];
                if (!empty($node['connected'])) {
                    $files = $this->withManagedNodeBackupLocks([(string) $id], LOCK_SH, function () use ($id) {
                        $hashes = [];
                        foreach (['snapshot.json' => 4 * 1024 * 1024, 'endpoint.json' => 65536] as $name => $limit) {
                            $path = $this->managedNodeRoot . "/$id/$name";
                            if (is_link(dirname($path)) || is_link($path) || !is_file($path) || filesize($path) > $limit || ($hashes[$name] = @hash_file('sha256', $path)) === false) {
                                throw new RuntimeException('Node backup file unavailable');
                            }
                        }
                        return $hashes;
                    });
                    if (isset($node['confirmed_snapshot']) && !self::managedNodeSnapshotMatches($node, $files['snapshot.json'])) $refuse($this->t(
                        'сохранённая копия не соответствует её состоянию. Нажмите «🔄 Обновить состояние» в карточке ноды и повторите.',
                        'the saved copy does not match its state. Press 🔄 Refresh on the node card and retry.'));
                }
                $mark[$id] = [!empty($node['connected']), $node['status']['generation'] ?? null, !empty($node['recovery_required']), $files,
                    array_intersect_key($pac['exits'][$id] ?? [], array_flip(['link', 'managed_profile', 'policy']))];
            });
        }
        return hash('sha256', json_encode($mark, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
    }

    public function managedNodeBackupCheck(?array $nodes = null): void
    {
        foreach ($nodes ?? $this->managedNodes() as $id => $node) {
            $required = !empty($node['connected']) ? ['key', 'key.pub', 'endpoint.json', 'snapshot.json'] : ['key', 'key.pub'];
            foreach ($required as $name) {
                $path = $this->managedNodeRoot . "/$id/$name";
                if (!is_file($path) || is_link($path) || filesize($path) === 0) {
                    throw new RuntimeException($this->t('Бэкап ноды неполон: отсутствует обязательный файл. Переподключите ноду и повторите резервное копирование.',
                        'Node backup is incomplete: a required file is missing. Reconnect the node and retry the backup.'), self::BACKUP_REFUSED);
                }
            }
        }
    }

    public function managedNodes(?array $pac = null): array
    {
        $result = [];
        foreach (($pac ?? $this->getPacConf())['managed_nodes'] ?? [] as $id => $node) {
            if (!preg_match('~^[a-f0-9]{8}$~D', (string) $id) || !is_array($node) || count($result) >= self::EXIT_MAX) continue;
            $result[(string) $id] = $node + ['name' => (string) $id, 'connected' => false, 'status' => [], 'checked' => 0, 'job' => null];
        }
        return $result;
    }

    protected function managedNodeTransport(string $id, string $action, $value = null): array
    {
        if (!preg_match('~^[a-f0-9]{8}$~D', $id)) throw new RuntimeException('Invalid node');
        $body = json_encode(['id' => $id, 'action' => $action, 'value' => $value], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $large = strlen($body) > 65536 && (
            ($action === 'import' && isset($value['snapshot']->options->policy))
            || ($action === 'rpc' && ($value['action'] ?? '') === 'submit' && (isset($value['request']['value']['policy']) || isset($value['request']['value']['options']['policy'])))
        );
        $limit = in_array($action,['rpc','saved','restore-source','saved-routes','rebind','reconnect'],true) ? 4 * 1024 * 1024 + 4096 : 65536;
        if ($large) $body = '#' . $body;
        if (strlen($body) > ($large ? 4 * 1024 * 1024 + 4096 : 65536)) throw new RuntimeException('Node request too large');
        $process = proc_open(['python3', '-I', __DIR__ . '/node_ssh.py'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Node transport unavailable');
        try {
            for ($offset = 0; $offset < strlen($body); $offset += $written) {
                $written = fwrite($pipes[0], substr($body, $offset));
                if ($written === false || $written === 0) throw new RuntimeException('Node transport write failed');
            }
            fclose($pipes[0]);
            stream_set_timeout($pipes[1], 25);
            $response = stream_get_contents($pipes[1], $limit + 1);
            if (stream_get_meta_data($pipes[1])['timed_out'] || !is_string($response) || strlen($response) > $limit) {
                throw new RuntimeException('Node transport timeout');
            }
            $reply = json_decode($response, true, 64, JSON_THROW_ON_ERROR);
            if (is_array($reply) && ($reply['ok'] ?? null) === false && ($reply['error'] ?? '') === 'lists_missing') throw new NodeListsDigestException('lists_missing');
            if (is_array($reply) && in_array($reply['error'] ?? '', ['host_key_changed', 'key_rejected', 'unreachable', 'node_busy'], true)) throw new NodeUnreachableException($reply['error']);
            if (!is_array($reply) || ($reply['ok'] ?? false) !== true || !is_array($reply['result'] ?? null)) throw new RuntimeException('Node request failed');
            return $reply['result'];
        } finally {
            foreach ($pipes as $pipe) if (is_resource($pipe)) fclose($pipe);
            $status = proc_get_status($process);
            if ($status['running']) proc_terminate($process);
            proc_close($process);
        }
    }

    protected function managedNodeRpc(string $id, array $request): array
    {
        // Associative json_decode loses the distinction between {} and [].
        // Restore only the schema's empty maps; lists and invalid values keep
        // their types so the node's strict validator can reject them.
        if (($request['action'] ?? '') === 'submit') {
            $operation = $request['request']['operation'] ?? '';
            if ($operation === 'configure' || $operation === 'restore') {
                if ($operation === 'configure') $options = &$request['request']['value'];
                else $options = &$request['request']['value']['options'];
                if (($options['amnezia']['parameters'] ?? null) === []) $options['amnezia']['parameters'] = (object) [];
                foreach (['lists', 'bindings', 'routes'] as $map) {
                    if (($options['policy'][$map] ?? null) === []) $options['policy'][$map] = (object) [];
                }
                unset($options);
                if ($operation === 'restore' && ($request['request']['value']['tls'] ?? null) === []) $request['request']['value']['tls'] = (object) [];
            }
        }
        if (!$this->administrativeUpdate) return $this->managedNodeTransport($id, 'rpc', $request);
        $actor = $this->input['from'] ?? null;
        return AdminAccess::authorised(__DIR__.'/config.php', $actor, $this->adminVersion, function ($config) use ($id, $actor, $request) {
            if (!$this->administrativeDialog() || !AdminAccess::nodePermitted($config, $actor, $this->adminVersion, $id, $request)) throw new DomainException('Node action not permitted');
            return $this->managedNodeTransport($id, 'rpc', $request);
        });
    }

    /**
     * Only adding a node creates a record. A stale button, a status check or cron racing with a
     * deletion edits a missing node: nothing is written, so a deleted card never comes back.
     */
    protected function managedNodeWrite(string $id, callable $edit, bool $create = false): void
    {
        $saved = $this->withLock('pac', function () use ($id, $edit, $create) {
            $pac = $this->getPacConf();
            if (!is_array($pac)) throw new RuntimeException('Node settings unavailable');
            $nodes = $this->managedNodes($pac);
            $node = $nodes[$id] ?? null;
            if ($create) {
                // The limit and a unique ID are checked in the same locked snapshot that adds the node.
                if ($node !== null || isset($pac['managed_nodes'][$id]) || isset($pac['exits'][$id]) || count($nodes) >= self::EXIT_MAX) return false;
            } elseif ($node === null) return true;
            if ($edit($node) === false) return true;
            // Состояние, полученное после неудачной проверки (операция, смена SSH-адреса), отменяет её отметку.
            if ($node !== null && ($node['checked'] ?? 0) > ($node['status_attempt'] ?? 0)) unset($node['status_error']);
            if ($node === null) unset($pac['managed_nodes'][$id]);
            else $pac['managed_nodes'][$id] = $node;
            return $this->setPacConf($pac) !== false;
        }, 20, false);
        if (!$saved) throw new RuntimeException('Node state not saved');
    }

    public function managedNodeUseProfile(string $id, array $profile, ?array $options = null): string
    {
        if ($options !== null && ((($options['warp_mode'] ?? 'off') !== 'off') !== isset($profile['warp_uuid']))) return 'exit stale';
        $pac = $this->getPacConf();
        $parsed = ManagedNodeProfile::parse($profile, (string) ($pac['xray_core'] ?? 'origin'));
        if (XrayNoise::configUsesExpressions(['outbounds'=>[$parsed['managed_outbound']]])
            && !$this->xrayCoreSupportsNoiseExp($this->xrayCoreSelection($pac))) return 'exit stale';
        if (!empty($parsed['managed_outbound']['smux']['brutal-opts']['enabled'])
            && $this->managedNodeBrutalBlocked($this->managedNodes()[$id] ?? [], true)) return 'exit stale';
        if (isset($profile['probe_uuid'])) {
            $probe = ManagedNodeProfile::warpOutbound($parsed['managed_outbound'], $profile['probe_uuid']);
            foreach (['warp_uuid', 'warp_probe_uuid'] as $field) {
                if (isset($profile[$field])) ManagedNodeProfile::warpOutbound($probe, $profile[$field]);
            }
        }
        if (array_key_exists('warp_uuid', $profile)) {
            $warp = ManagedNodeProfile::warpOutbound($parsed['managed_outbound'], $profile['warp_uuid']);
            if (isset($profile['warp_probe_uuid'])) {
                ManagedNodeProfile::warpOutbound($parsed['managed_outbound'], $profile['warp_probe_uuid']);
                ManagedNodeProfile::warpOutbound($warp, $profile['warp_probe_uuid']);
            }
        }
        if ($this->exitAddressProblem($parsed['address']) !== '') throw new RuntimeException('Node endpoint is not allowed');
        // Status reports only the lists' digest. The direct fallback needs the blocks the node runs
        // now; the saved copy is refreshed only after confirmation, so ask the node for them.
        $digest = $options['policy']['routes_digest'] ?? null;
        if (is_string($digest) && !isset($options['policy']['routes']) && $digest !== self::nodeRoutesDigest([])) {
            try {
                $routes = $this->managedNodeRpc($id, ['action' => 'routes'])['routes'] ?? null;
                if (is_array($routes) && self::nodeRoutesDigest($routes) === $digest) $options['policy']['routes'] = $routes;
            } catch (Throwable $error) { /* Without the lists the direct fallback stays closed. */ }
        }
        $edit = function (array &$p) use ($id, $profile, $options) {
            if (!isset($this->managedNodes($p)[$id])) return 'exit not found';
            if (!isset($p['exits'][$id]) && count($this->exitNodes($p)) >= self::EXIT_MAX) return 'exit too many';
            $node = $p['exits'][$id] ?? ['name' => $p['managed_nodes'][$id]['name'], 'fallback' => 'block', 'created' => time()] + self::exitNodeDefaults();
            $node['link'] = $profile['link'];
            $node['managed_profile'] = $profile;
            if ($options !== null) {
                if (isset($options['policy'])) $node['policy'] = $options['policy'];
                else unset($node['policy']);
            }
            if (($profile['channel'] ?? '') === 'amnezia') $node['managed_session'] = bin2hex(random_bytes(8));
            $node['kind'] = 'remote';
            $node['sub'] = '';
            $p['exits'][$id] = $node;
            return '';
        };
        // restartXray rereads the compact PAC before the new snapshot can be confirmed.
        if (isset($options['policy']['routes'])) $this->applyingNodeRoutes[$id] = $options['policy']['routes'];
        try {
            return $this->applyExitNodes($edit, ($profile['channel'] ?? '') === 'wireguard');
        } finally {
            unset($this->applyingNodeRoutes[$id]);
        }
    }

    private function managedNodeRestoreClient(string $id, ?array $before): void
    {
        $error = $this->applyExitNodes(function (array &$pac) use ($id, $before) {
            if ($before === null) { unset($pac['exits'][$id]); return ''; }
            if (!isset($pac['exits'][$id])) return 'exit not found';
            $pac['exits'][$id]['link'] = $before['link'];
            if (isset($before['policy'])) $pac['exits'][$id]['policy'] = $before['policy'];
            else unset($pac['exits'][$id]['policy']);
            if (isset($before['managed_profile'])) $pac['exits'][$id]['managed_profile'] = $before['managed_profile'];
            else unset($pac['exits'][$id]['managed_profile']);
            if (($before['managed_profile']['channel'] ?? '') === 'amnezia') $pac['exits'][$id]['managed_session'] = bin2hex(random_bytes(8));
            return '';
        }, ($before['managed_profile']['channel'] ?? '') === 'wireguard');
        if ($error !== '') throw new RuntimeException('Node client rollback failed');
    }

    private function managedNodeTrafficReady(string $id): bool
    {
        // Restarting the remote core invalidates VLESS Encryption's in-memory
        // 0-RTT ticket. The first request can require a fresh handshake. Allow
        // one real retry; a persistent failure still prevents confirmation.
        if (empty($this->exitProbe($id, false, false)['ok']) && empty($this->exitProbe($id, false, false)['ok'])) return false;
        return !($this->managedNodeWarpFailed = isset($this->exitNodes()[$id]['managed_profile']['warp_uuid']) && !$this->exitWarpProbe($id));
    }

    // Последняя проверка: основной канал прошёл, WARP ноды не ответил.
    private bool $managedNodeWarpFailed = false;

    public function managedNodeSubmit(string $id, string $operation, $value, ?string $expectedGeneration = null): void
    {
        $this->managedNodeLocked($id, fn() => $this->managedNodeSubmitLocked($id, $operation, $value, $expectedGeneration));
    }

    /** Apply the settings draft as it is under the node lock, never a copy read before waiting for it. */
    public function managedNodeSubmitDraft(string $id): void
    {
        $this->managedNodeLocked($id, function () use ($id) {
            $node = $this->managedNodes()[$id] ?? null;
            if (!$node || !isset($node['draft'])) throw new RuntimeException('No settings draft');
            $this->managedNodeSubmitLocked($id, 'configure', $node['draft']);
        });
    }

    /**
     * $replaceLists: the admin applies the card's lists explicitly, also over lists the node runs
     * without this card's source. $autoLists: digest of an automatic resend of refreshed sources.
     */
    private function managedNodeSubmitLocked(string $id, string $operation, $value, ?string $expectedGeneration = null, bool $applyLists = true,
        bool $replaceLists = false, ?string $autoLists = null): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected'] || $node['job']) throw new RuntimeException('Node is not ready');
        if (empty($this->exitNodes()[$id]['enabled'])) throw new NodeRoutesException('disabled');
        if ($operation === 'configure' && !empty($value['xray']['block_torrent']) && !self::managedNodePayloadSniffing($value)) {
            throw new DomainException('torrent_sniffing');
        }
        if ($operation === 'configure') {
            foreach (['dpi','finalmask'] as $side) {
                $noise = $value['xray'][$side]['noise'] ?? [];
                if (empty($noise['enabled']) || !in_array('exp', array_column($noise['list'] ?? [], 'type'), true)) continue;
                if ($side === 'dpi' && !empty($value['wireguard']['active'])) continue;
                $supported = $side === 'dpi' ? $this->xrayCoreSupportsNoiseExp($this->xrayCoreSelection())
                    : self::managedNodeCoreSupports($node, $value, '26.9.30');
                if (!$supported) throw new DomainException($side . '_exp');
            }
        }
        if ($operation === 'configure' && !empty($value['xray']['smux']['enabled'])
            && !empty($value['xray']['smux']['brutal']['enabled']) && $this->managedNodeBrutalBlocked($node, true)) {
            throw new DomainException('brutal_unavailable');
        }
        // Мультиплексор есть только у форка. Без него на основном боте профиль ноды не принимается,
        // а нода вернула бы прежние настройки лишь через две минуты без связи.
        $wanted = $operation === 'restore' ? ($value['options'] ?? []) : ($operation === 'configure' ? $value : []);
        if (($mux = self::managedNodeMux($wanted)) !== ''
            && (($wanted['core'] ?? '') !== 'fork' || $this->xrayCoreSelection() !== 'fork')) throw new DomainException($mux . '_fork');
        // Lists of unknown origin are kept by every other change: an absent local list is not an empty one.
        if ($operation === 'configure' && $applyLists && !$replaceLists && $this->nodeRoutesForeign($node)) $applyLists = false;
        // A node that reports digests keeps its running lists when a request names them by digest.
        $byDigest = $operation === 'configure' && !empty($node['status']['policy_summary']);
        try {
            $this->managedNodeSubmitRequest($id, $node, $operation, $value, $expectedGeneration, $applyLists, $byDigest, $autoLists);
        } catch (NodeListsDigestException $error) {
            // The node rejected a digest of lists it no longer runs: send them in full once.
            $this->managedNodeSubmitRequest($id, $node, $operation, $value, $expectedGeneration, $applyLists, false, $autoLists);
        }
    }

    private function managedNodeSubmitRequest(string $id, array $node, string $operation, $value, ?string $expectedGeneration, bool $applyLists, bool $byDigest, ?string $autoLists = null): void
    {
        // Only a request that carries the draft itself consumes it; any other change leaves a newer draft in place.
        $usesDraft = $operation === 'configure' && isset($node['draft']) && $value === $node['draft'];
        $listsSent = null;
        $running = is_array($node['status']['options']['policy'] ?? null) ? $node['status']['options']['policy'] : [];
        if ($operation === 'configure' && $applyLists) {
            $value['policy'] = $this->nodeRoutesPolicy($node, is_array($value['policy'] ?? null) ? $value['policy'] : null);
            $listsSent = self::nodeRoutesDigest($this->nodeRoutesSource($node));
        }
        $options = $operation === 'restore' ? ($value['options'] ?? []) : ($operation === 'configure' ? $value : []);
        $warp = ($options['warp_mode'] ?? 'off') !== 'off';
        if ($warp) {
            $policy = $options['policy'] ?? [];
            // Configures use the current controller blocks below. The snapshot's own list applies only on restore.
            if ($operation === 'configure') unset($policy['controller_ips']);
            $this->nodeRoutesCheckWarp($id, $policy);
        }
        if ($operation === 'configure' && is_array($value['policy']['routes'] ?? null) && $byDigest
            && self::nodeRoutesDigest($value['policy']['routes']) === ($running['routes_digest'] ?? null)) {
            $value['policy']['routes_digest'] = $running['routes_digest'];
            unset($value['policy']['routes']);
        } elseif ($operation === 'configure' && !$byDigest && isset($value['policy']['routes_digest'])) {
            // Resending the running options (controller IP refresh): take the node's own lists
            // from its snapshot, never the unapplied local edits.
            $saved = $this->managedNodeRpc($id, ['action' => 'backup'])['options']['policy'] ?? [];
            $saved = self::nodeRoutesDigest($saved['routes'] ?? []) === $value['policy']['routes_digest'] ? $saved['routes'] ?? [] : null;
            if ($saved === null) throw new RuntimeException('Node lists changed');
            $value['policy']['routes'] = $saved;
            unset($value['policy']['routes_digest']);
        }
        if ($operation === 'configure' && is_array($value['policy'] ?? null)) unset($value['policy']['counts']);
        if ($operation === 'configure' && !empty($node['status']['controller_ip_guard'])) {
            $config = $this->getXray();
            if (!is_array($config) || !isset($config['routing']['rules'])) throw new RuntimeException('Controller rules unavailable');
            $ips = $this->controllerBlockedIps($config);
            if ($warp && $this->nodeRoutesBlocksProbe([], $ips, true)) throw new NodeRoutesException('warp_probe');
            $value = $this->withControllerIps($value, $ips, $byDigest ? self::policyIpsDigest($running) : null);
        } elseif ($operation === 'configure' && isset($value['policy']['controller_ips_digest'])) {
            // The digest is local bookkeeping; a node without the guard never received the list.
            $value = $this->withControllerIps($value, []);
        }
        if ($operation === 'configure' && isset($value['policy']) && !self::nodePolicyActive($value['policy'])) unset($value['policy']);
        if ($operation === 'configure' && $this->managedNodeNetworkProblem($value, $node) !== '') throw new RuntimeException('Node connection family is not prepared');
        if (isset($node['draft']) && $operation !== 'configure') throw new RuntimeException('Apply or discard the settings draft first');
        if (!empty($node['recovery_required']) && $operation !== 'restore') throw new RuntimeException('Restore the saved node first');
        $exit = $this->exitNodes()[$id] ?? null;
        if (!$exit) throw new RuntimeException('Node route is missing');
        $generation = $expectedGeneration ?? ($usesDraft ? ($node['draft_generation'] ?? $node['status']['generation'] ?? '') : ($node['status']['generation'] ?? ''));
        if (!preg_match('~^[a-f0-9]{32}$~D', $generation)) throw new RuntimeException('Refresh the node before changing it');
        $request = ['action' => 'submit', 'request' => ['operation' => $operation, 'value' => $value, 'generation' => $generation]];
        if ($operation === 'configure' && isset($value['policy'])) {
            // Match the bounded JSON sent by the SSH helper, including escaped Unicode.
            if (count($value['policy']['controller_ips'] ?? []) > 200000
                || strlen(json_encode($request, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)) > 4 * 1024 * 1024) throw new NodeRoutesException('frame');
        }
        // Only the node's explicit lists_missing (NodeListsDigestException) triggers a full resend;
        // a timeout or a busy node may have queued the first request.
        $authority = $this->administrativeUpdate
            ? ['actor' => (string) $this->input['from'], 'version' => $this->adminVersion, 'channel' => $this->operatorChannel()]
            : ['actor' => 'system', 'channel' => 'service'];
        $authority += ['node' => $id, 'operation' => $operation];
        if ($this->scheduledNodeWork && $operation !== 'configure') throw new DomainException('Unscheduled node operation');
        $job = $this->managedNodeRpc($id, $request);
        if (!preg_match('~^[a-f0-9]{32}$~D', (string) ($job['job'] ?? ''))) throw new RuntimeException('Invalid node job');
        $before = array_intersect_key($exit, array_flip(['link', 'managed_profile', 'policy']));
        $draft = $usesDraft ? array_intersect_key($node, array_flip(['draft', 'draft_generation'])) : [];
        $origin = array_intersect_key($this->input ?? [], array_flip(['chat','message_id']));
        $subject = $operation === 'rotate' && is_string($value) ? (str_contains($value, '-') ? 'peer' : $value) : '';
        $this->managedNodeWrite($id, static function (&$node) use ($job, $before, $operation, $origin, $subject, $draft, $listsSent, $autoLists, $authority) {
            $node['job'] = ['id' => $job['job'], 'operation' => $operation, 'authority' => $authority, 'before' => $before, 'phase' => 'waiting', 'started' => time(), 'origin' => $origin, 'subject' => $subject, 'draft' => $draft];
            if ($listsSent !== null) $node['job']['lists_sent'] = $listsSent;
            if ($autoLists !== null) $node['job']['lists_auto'] = $autoLists;
            if ($draft && ($node['draft'] ?? null) === $draft['draft']) unset($node['draft'], $node['draft_generation']);
            unset($node['error'], $node['error_reason']);
        });
    }

    private function managedNodeVerifyProfile(string $id, array $status, bool $settled): void
    {
        $profile = $this->managedNodeRpc($id, ['action' => 'profile', 'peer' => null]);
        $exit = $this->exitNodes()[$id] ?? [];
        $current = $settled && ($exit['managed_profile'] ?? null) === $profile
            && ($exit['policy'] ?? null) === ($status['options']['policy'] ?? null);
        if (!$current && $this->managedNodeUseProfile($id, $profile, $status['options'] ?? []) !== '') throw new RuntimeException('Client configuration rejected');
        if (!$this->managedNodeTrafficReady($id)) throw new RuntimeException('Node traffic probe failed');
    }

    /** Confirm only after real traffic passes through the main bot's Xray. */
    public function managedNodePoll(string $id): void
    {
        $this->managedNodeLocked($id, fn() => $this->managedNodePollLocked($id));
    }

    private function managedNodePollLocked(string $id): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['job']) return;
        $saved = $node['job'];
        if (!empty($node['recovery_required']) && ($saved['operation'] ?? '') !== 'restore') return;
        $job = $this->managedNodeRpc($id, ['action' => 'job', 'id' => $saved['id']]);
        if (in_array($job['state'] ?? '', ['queued', 'running'], true)) return;
        $status = $this->managedNodeRpc($id, ['action' => 'status']);
        if (($job['state'] ?? '') === 'missing') {
            // After restoring an older main-bot backup, adopt only the current
            // confirmed generation; never confirm somebody else's transaction.
            if (!empty($status['pending'])) return;
            if (!empty($node['recovery_required'])) {
                $this->managedNodeWrite($id, static function (&$node) use ($status) {
                    $node['job'] = null; $node['status'] = $status; $node['checked'] = time(); $node['error'] = 'restore_required'; unset($node['error_reason']);
                });
                return;
            }
            try { $this->managedNodeVerifyProfile($id, $status, true); }
            catch (Throwable $error) {
                if (time() - (int) ($saved['started'] ?? 0) >= 120) {
                    $this->managedNodeFinishUnverified($id, $saved, $status, 'confirmed_traffic_unavailable');
                }
                return;
            }
            $snapshot = $this->managedNodeTakeSnapshot($id, $status['generation'] ?? '');
            $this->managedNodeWrite($id, static function (&$node) use ($status, $snapshot) {
                if (self::nodeRunningRoutesDigest($node['status']) !== self::nodeRunningRoutesDigest($status)) unset($node['lists_sent']);
                $node['job'] = null; $node['status'] = $status; $node['checked'] = time(); unset($node['error']);
                self::managedNodeRecordSnapshot($node, $snapshot);
            });
            return;
        }
        $pending = $job['result']['pending'] ?? null;
        if ($pending && !empty($status['pending']) && (($pending['nonce'] ?? null) !== ($status['pending']['nonce'] ?? '')
            || ($pending['after'] ?? null) !== ($status['generation'] ?? ''))) return;
        $settled = $pending && empty($status['pending']);
        $reverted = $settled && ($status['generation'] ?? '') === ($pending['before'] ?? null);
        if (($job['state'] ?? '') !== 'done' || $reverted) {
            $this->managedNodeRestoreClient($id, $saved['before']);
            // Последняя проба относилась к отвергнутым настройкам: без новой карточка
            // до плановой проверки показывала бы отказ на работающем канале.
            if ($reverted) try { $this->exitCardProbes($id); } catch (Throwable $error) { error_log('managed node ' . $id . ': rollback probe failed (' . get_class($error) . ')'); }
            // The code phase of a full update stopped before any image change.
            $stage = ($job['error'] ?? '') === 'code_upgrade_failed' ? (preg_match('~^[a-z_]{1,24}$~D', (string) ($job['stage'] ?? '')) ? $job['stage'] : 'unexpected') : '';
            $this->managedNodeFinish($id, $saved, static function (&$node) use ($status, $saved, $stage, $job, $reverted) {
                foreach (($saved['draft'] ?? []) as $key=>$value) $node[$key] = $value;
                $node['job'] = null; $node['status'] = $status; $node['checked'] = time(); $node['error'] = $stage === '' ? 'rolled_back' : 'code_upgrade_failed';
                // The traffic check failed and the node has now rolled back: keep that reason.
                if ($stage === '' && ($saved['phase'] ?? '') === 'wait_rollback') $node['error'] = 'probe_failed';
                if ($stage === '') unset($node['error_stage']); else $node['error_stage'] = $stage;
                // The stage the node failed in (no error text): the card tells what to check.
                if (preg_match('~^[a-z_]{1,24}$~D', (string) ($job['reason'] ?? ''))) $node['error_reason'] = $job['reason'];
                elseif (!empty($saved['warp_failed'])) $node['error_reason'] = 'warp_probe';
                // Нода вернулась сама, не дождавшись подтверждения: откат завершён, проверять нечего.
                elseif ($reverted && $node['error'] === 'rolled_back') $node['error_reason'] = 'unconfirmed';
                else unset($node['error_reason']);
                // A refused automatic resend of refreshed sources is retried daily, not hourly.
                if (isset($saved['lists_auto'])) $node['lists_auto'] = ['digest' => $saved['lists_auto'], 'time' => time()];
            });
            return;
        }
        if ($pending) {
            if ($saved['phase'] === 'wait_rollback' && !empty($status['pending'])) return;
            $confirmed = ($status['generation'] ?? '') === $pending['after']
                || ($job['result']['confirmed_generation'] ?? '') === $pending['after'];
            $this->managedNodeWarpFailed = false;
            try {
                $this->managedNodeVerifyProfile($id, $status, $settled);
                if (isset($job['result']['certificate_result']) && $this->managedNodeCertificateResult($job, $status) === 'unverified') throw new RuntimeException('Installed certificate not verified');
            } catch (Throwable $error) {
                // No pending transaction means no future automatic rollback.
                // Never reinstall the old credentials after a lost confirm reply.
                if ($settled) {
                    if (time() - (int) ($saved['started'] ?? 0) < 120) return;
                    $this->managedNodeFinishUnverified($id, $saved, $status, 'confirmed_traffic_unavailable');
                    return;
                }
                $this->managedNodeRestoreClient($id, $saved['before']);
                $warp = $this->managedNodeWarpFailed;
                $this->managedNodeWrite($id, static function (&$node) use ($warp) {
                    $node['job']['phase'] = 'wait_rollback'; $node['error'] = 'probe_failed'; unset($node['error_reason']);
                    if ($warp) $node['job']['warp_failed'] = true;
                });
                // Отказ уже виден: нода возвращает прежние настройки сразу, а не через две минуты без связи.
                // Прежний код ноды такой команды не знает и дождётся своего срока.
                try { $this->managedNodeRpc($id, ['action' => 'reject', 'nonce' => $pending['nonce']]); }
                catch (Throwable $error) { error_log('managed node ' . $id . ': early rollback not accepted (' . get_class($error) . ')'); }
                return;
            }
            if ($settled && !$confirmed) {
                // Older nodes have no receipt. We verified the current profile,
                // but cannot attribute the generation change to this operation.
                $this->managedNodeFinishUnverified($id, $saved, $status, 'generation_changed');
                return;
            }
            // A lost confirmation reply is ambiguous. Keep the job: the next
            // poll distinguishes confirmed generation from an automatic rollback.
            if (!empty($status['pending'])) $this->managedNodeRpc($id, ['action' => 'confirm', 'nonce' => $pending['nonce']]);
        }
        if (!$pending) {
            // A remote restart discards WireGuard's ephemeral session even
            // when its long-term keys and exported profile stay unchanged.
            try {
                if (in_array($this->exitNodes()[$id]['managed_profile']['channel'] ?? '', ['wireguard', 'amnezia'], true)) {
                    $profile = $this->managedNodeRpc($id, ['action' => 'profile', 'peer' => null]);
                    if ($this->managedNodeUseProfile($id, $profile, $status['options'] ?? []) !== '') throw new RuntimeException('Client configuration rejected');
                }
                if (!$this->managedNodeTrafficReady($id)) throw new RuntimeException('Restarted node traffic probe failed');
            } catch (Throwable $error) {
                $restart = ($saved['operation'] ?? '') === 'restart' && ($job['result']['restarted'] ?? false) === true;
                $unchanged = in_array($saved['operation'] ?? '', ['renew','renew_force'], true)
                    && ($job['result']['certificate_result'] ?? '') === 'unchanged';
                if ((!$restart && !$unchanged) || !empty($status['pending'])) throw $error;
                // Both jobs have no generation to confirm. Allow time for the data path to reconnect.
                if (time() - (int) ($saved['started'] ?? 0) < 120) return;
                $this->managedNodeFinish($id, $saved, static function (&$node) use ($status, $unchanged) {
                    $node['job'] = null;
                    $node['status'] = $status;
                    $node['checked'] = time();
                    $node['error'] = $unchanged ? 'unchanged_traffic_unavailable' : 'restart_traffic_unavailable';
                    unset($node['error_stage'], $node['error_reason']);
                });
                return;
            }
        }
        $verified = $status['generation'] ?? null;
        $status = $this->managedNodeRpc($id, ['action' => 'status']);
        // A concurrent renewal or another operation needs its own verification.
        if (!empty($status['pending']) || ($status['generation'] ?? null) !== $verified) return;
        // The change is confirmed: report it now. A failed copy keeps the previous one and
        // the scheduled backup refresh retries; it must not hold the result screen back.
        try { $snapshot = $this->managedNodeTakeSnapshot($id, $status['generation'] ?? ''); }
        catch (Throwable $error) { $snapshot = null; error_log('managed node ' . $id . ': snapshot not saved (' . get_class($error) . ')'); }
        $certificateResult = isset($job['result']['certificate_result']) || in_array($saved['operation'] ?? '', ['renew','renew_force','certificate_delete'], true) ? $this->managedNodeCertificateResult($job, $status) : '';
        // Full update: whether the node's Git clone advanced or kept local edits.
        $checkout = ($saved['operation'] ?? '') === 'upgrade' && in_array($job['checkout'] ?? '', ['updated', 'current', 'kept'], true) ? $job['checkout'] : '';
        $this->managedNodeFinish($id, $saved, static function (&$node) use ($status, $saved, $certificateResult, $checkout, $snapshot) {
            $node['job'] = null; $node['status'] = $status; $node['checked'] = time(); unset($node['error'], $node['error_stage'], $node['error_reason']);
            if ($snapshot !== null) self::managedNodeRecordSnapshot($node, $snapshot);
            else $node['backup_stale'] = true;
            $node['last_operation'] = ['operation'=>$saved['operation'] ?? '', 'subject'=>$saved['subject'] ?? '', 'time'=>time(), 'ok'=>true, 'certificate_result'=>$certificateResult];
            // Only a confirmed generation proves that the node runs these lists.
            if (isset($saved['lists_sent'])) $node['lists_sent'] = $saved['lists_sent'];
            if (($saved['operation'] ?? '') === 'configure') unset($node['lists_auto']);
            if ($checkout !== '') $node['last_operation']['checkout'] = $checkout;
            // A restored snapshot brings its own lists: the controller copy is not on the node until applied again.
            if (($saved['operation'] ?? '') === 'restore') unset($node['recovery_required']);
            if (in_array($saved['operation'] ?? '', ['restore', 'rollback'], true)) unset($node['lists_sent']);
        });
    }

    private function managedNodeFinishUnverified(string $id, array $saved, array $status, string $error): void
    {
        $this->managedNodeFinish($id, $saved, static function (&$node) use ($status, $error) {
            $node['job'] = null;
            $node['status'] = $status;
            $node['checked'] = time();
            $node['error'] = $error;
            if (empty($node['recovery_required'])) $node['backup_stale'] = true;
            unset($node['error_stage'], $node['error_reason'], $node['lists_sent']);
        });
    }

    /** A confirmed change whose copy failed: retry each minute until the saved copy matches the node. */
    private function managedNodeBackupRetry(string $id): void
    {
        $this->managedNodeLocked($id, function () use ($id) {
            $node = $this->managedNodes()[$id] ?? [];
            if (empty($node['backup_stale']) || !empty($node['job']) || empty($node['connected']) || !empty($node['recovery_required'])
                || !empty($node['status']['pending'])) return;
            try { $snapshot = $this->managedNodeRefreshSnapshot($id, $node); }
            catch (Throwable $error) { return; }
            $this->managedNodeWrite($id, static function (&$saved) use ($snapshot) { self::managedNodeRecordSnapshot($saved, $snapshot); });
        });
    }

    private static function managedNodeTime(int $time, bool $seconds = false): string
    {
        return $time > 0 ? date($seconds ? 'd.m.Y H:i:s T' : 'd.m.Y H:i', $time) : '—';
    }

    /** What the node or the traffic check refused, and what to do about it. */
    private function managedNodeFailureText(array $node): string
    {
        if (($node['error'] ?? '') === 'generation_changed') {
            return $this->t('Нода перешла на другую конфигурацию. Трафик проверен, результат последней операции неизвестен. Проверьте состояние ноды.',
                'The node changed configuration. Traffic passed but the last operation is unverified. Check the node state.');
        }
        if (($node['error'] ?? '') === 'adopt_failed') {
            return $this->t('⚠️ Настройки ноды новее, чем в основном боте (восстановлен более старый бэкап), и он не смог их принять: трафик через ноду не проходит. Если на ноде включён SMUX или Mux.Cool, выберите на основном боте ядро fork. Или верните настройки ноды на дату копии: «Обслуживание» → «Восстановить сохранённую копию ноды».',
                '⚠️ The node settings are newer than the main bot has (an older backup was restored) and it could not accept them: traffic through the node does not pass. If the node uses SMUX or Mux.Cool, select the fork core on the main bot. Or return the node to the saved copy: Maintenance → Restore saved node snapshot.');
        }
        if (($node['error'] ?? '') === 'confirmed_traffic_unavailable') {
            return $this->t('Ожидающего изменения на ноде нет. Не удалось проверить текущий профиль и трафик. Проверьте связь и последнюю конфигурацию.',
                'No change is pending on the node. The current profile and traffic could not be verified. Check connectivity and current settings.');
        }
        if (($node['error'] ?? '') === 'unchanged_traffic_unavailable') {
            return $this->t('Сертификат не изменился. Проверка трафика через ноду не прошла. Проверьте соединение.',
                'The certificate is unchanged. Traffic verification failed. Check connectivity.');
        }
        if (($node['error'] ?? '') === 'restart_traffic_unavailable') {
            return $this->t('Нода перезапущена, но трафик через неё недоступен. Проверьте соединение или восстановите настройки из копии.',
                'The node restarted, but traffic through it is unavailable. Check connectivity or restore the saved settings.');
        }
        $what = match ((string) ($node['error_reason'] ?? (($node['error'] ?? '') === 'probe_failed' ? 'probe_failed' : ''))) {
            'probe_failed' => $this->t('с новыми настройками проверка трафика через ноду не прошла',
                'the traffic check through the node failed with the new settings'),
            'warp_probe' => $this->t('основной канал работал, но WARP ноды не ответил. Выберите другой порт или MASQUE по HTTP/2 в «🌐 WARP»',
                'the main channel worked, but the node WARP did not answer. Choose another port or MASQUE over HTTP/2 in 🌐 WARP'),
            'profile_too_long' => $this->t('ссылка профиля превышает 6000 байт. Уменьшите пакеты UDP noise в разделе «DPI клиента»',
                'the profile link exceeds 6000 bytes. Reduce the UDP noise packets in Client DPI'),
            'config_too_large' => $this->t('конфигурация ядра получилась больше лимита ноды. Уменьшите списки «Блокировка» и WARP',
                'the core configuration exceeds the node limit. Make the Block and WARP lists smaller'),
            'warp' => $this->t('нода не получила профиль WARP: Cloudflare не ответил или временно ограничил регистрации с её адреса. Повторите через несколько минут',
                'the node could not get its WARP profile: Cloudflare did not answer or temporarily limited registrations from its address. Try again in a few minutes'),
            'warp_register' => $this->t('регистрация WARP не удалась: Cloudflare не ответил, временно ограничил регистрации с адреса ноды или не принял ключ WARP+. Прежний аккаунт оставлен, повторите через несколько минут',
                'WARP registration failed: Cloudflare did not answer, temporarily limited registrations from the node address, or rejected the WARP+ key. The previous account stays; try again in a few minutes'),
            'compile' => $this->t('нода не собрала конфигурацию из этих настроек', 'the node could not build a configuration from these settings'),
            'brutal' => $this->t('нода не поддерживает TCP Brutal. Отключите Brutal в SMUX', 'TCP Brutal is unavailable on the node. Disable Brutal in SMUX'),
            'mldsa_cover' => $this->t('подпись ML-DSA не помещается в сертификат заглушки: его цепочка короче 3539 байт. Выключите ML-DSA, добавьте дополнительные имена домена или выберите внешний сайт',
                'the ML-DSA signature does not fit the cover certificate: its chain is shorter than 3539 bytes. Turn off ML-DSA, add domain aliases or choose an external site'),
            'mask_address' => $this->t('нода не нашла в DNS адрес сайта REALITY для своего выхода в интернет: у сайта нет IPv6 (или IPv4) либо имя с ошибкой. Выберите другой сайт или другой выход в разделе «IPv4 / IPv6»',
                'the node found no DNS address of the REALITY site for its Internet egress: the site has no IPv6 (or IPv4), or the name is misspelled. Choose another site or another egress in IPv4 / IPv6'),
            'core_test' => $this->t('ядро Xray отклонило новую конфигурацию', 'the Xray core rejected the new configuration'),
            'firewall' => $this->t('правила nftables ноды не прошли проверку', 'the node nftables rules failed the check'),
            'start' => $this->t('ядро не запустилось с новой конфигурацией', 'the core did not start with the new configuration'),
            'certificate' => $this->t('сертификат не выпущен: домен должен указывать на ноду, а TCP/80 — быть доступен снаружи. Если это так, центр сертификации мог не ответить: повторите позже',
                'no certificate: the domain must point to the node and TCP/80 must be reachable from outside. If both hold, the certificate authority may not have answered: try again later'),
            'unexpected' => $this->t('нода не выполнила операцию', 'the node did not carry out the operation'),
            'unconfirmed' => $this->t('основной бот не подтвердил его за две минуты — не было связи с нодой или она перезагрузилась',
                'the main bot did not confirm it within two minutes: the node was unreachable or restarted'),
            default => null,
        };
        if ($what === null) return $this->t('Последнее изменение не подтверждено; проверьте связь и состояние отката.', 'The last change was not confirmed; check connectivity and rollback status.');
        return '↩️ ' . $this->t('Изменение не применено: ', 'Change not applied: ') . $what . '.'
            . $this->t(' Нода работает на прежних настройках.', ' The node runs its previous settings.');
    }

    private function managedNodeTakeSnapshot(string $id, string $generation): array
    {
        $reply = $this->managedNodeTransport($id, 'snapshot', $generation);
        if (($reply['saved'] ?? false) !== true || !preg_match('~^[a-f0-9]{64}$~D', $reply['sha256'] ?? '')) throw new RuntimeException('Snapshot not saved');
        return ['generation' => $generation, 'sha256' => $reply['sha256']];
    }

    private function managedNodeRefreshSnapshot(string $id, array $node): array
    {
        $generation = $node['status']['generation'] ?? '';
        if (empty($node['confirmed_snapshot']['sha256']) || ($node['confirmed_snapshot']['generation'] ?? null) !== $generation) {
            // Verify the installed client before binding a legacy snapshot or an externally changed generation.
            $profile = $this->managedNodeRpc($id, ['action' => 'profile', 'peer' => null]);
            if (!$this->managedNodeClientCurrent($id, $node, $profile)) throw new RuntimeException('Snapshot client configuration changed');
        }
        return $this->managedNodeTakeSnapshot($id, $generation);
    }

    /** The client installed on the main bot is the one the node expects now. */
    private function managedNodeClientCurrent(string $id, array $node, array $profile): bool
    {
        $exit = $this->exitNodes()[$id] ?? [];
        return $profile == ($exit['managed_profile'] ?? null) && ($profile['link'] ?? null) === ($exit['link'] ?? null)
            && self::compactNodePolicy($node['status']['options']['policy'] ?? []) == self::compactNodePolicy($exit['policy'] ?? []);
    }

    /**
     * Восстановлен более старый бэкап основного бота, а нода с тех пор изменилась: бот подключался бы к ней
     * с прежними ключами. Её подтверждённая конфигурация новее — берём её профиль. Сохранённая копия ноды
     * остаётся на дату бэкапа, к ней можно вернуться.
     */
    private function managedNodeAdopt(string $id): void
    {
        $this->managedNodeLocked($id, function () use ($id) {
            $node = $this->managedNodes()[$id] ?? [];
            $generation = $node['status']['generation'] ?? null;
            $saved = $node['confirmed_snapshot']['generation'] ?? null;
            if (empty($node['connected']) || !empty($node['job']) || !empty($node['recovery_required']) || !empty($node['status']['pending'])
                || $saved === null || in_array($generation, [$saved, $node['client_generation'] ?? null], true)) return;
            $profile = $this->managedNodeRpc($id, ['action' => 'profile', 'peer' => null]);
            $changed = !$this->managedNodeClientCurrent($id, $node, $profile);
            $failed = false;
            if ($changed) {
                try { $failed = $this->managedNodeUseProfile($id, $profile, $node['status']['options'] ?? []) !== ''; }
                catch (Throwable $error) { $failed = true; }
            }
            $this->managedNodeWrite($id, static function (&$node) use ($generation, $changed, $failed) {
                // Причина может исчезнуть (например, на основном боте выбрали fork): повторяем каждую минуту.
                if ($failed) { $node['error'] = 'adopt_failed'; unset($node['error_reason']); return; }
                $node['client_generation'] = $generation;
                if ($changed) $node['adopted'] = true;
                if (($node['error'] ?? '') === 'adopt_failed') unset($node['error']);
            });
            if ($changed && !$failed) try { $this->exitCardProbes($id); }
            catch (Throwable $error) { error_log('managed node ' . $id . ': adopted profile probe failed (' . get_class($error) . ')'); }
        });
    }

    private static function managedNodeRecordSnapshot(array &$node, array $snapshot): void
    {
        $node['confirmed_snapshot'] = $snapshot;
        $node['backup_time'] = time();
        unset($node['backup_stale'], $node['client_generation'], $node['adopted']);
    }

    private static function managedNodeSnapshotMatches(array $node, string $digest): bool
    {
        $record = $node['confirmed_snapshot'];
        $generation = $record['generation'] ?? null;
        return is_string($generation) && preg_match('~^[a-f0-9]{32}$~D', $generation)
            && ($record['sha256'] ?? null) === $digest
            // Непринятая конфигурация ноды: клиент и копия в основном боте по-прежнему от одного поколения.
            && (!empty($node['recovery_required']) || ($node['error'] ?? '') === 'adopt_failed' || $generation === ($node['status']['generation'] ?? null));
    }

    private function managedNodeFinish(string $id, array $saved, callable $edit): void
    {
        // The node has taken or refused the restored copy: an uploaded candidate is not offered again.
        if (($saved['operation'] ?? '') === 'restore') {
            try { $this->managedNodeTransport($id, 'import-clear'); }
            catch (Throwable $error) { error_log('managed node ' . $id . ': uploaded snapshot not cleared (' . get_class($error) . ')'); }
        }
        // SSH and traffic probes have finished. Serialize only the final state
        // write and Telegram redraw with navigation of this origin message.
        $this->managedNodeScreenLocked($saved['origin'] ?? [], function () use ($id, $saved, $edit) {
            $this->managedNodeWrite($id, static function (&$node) use (&$saved, $edit) {
                $saved['origin'] = $node['job']['origin'] ?? $saved['origin'] ?? [];
                $edit($node);
            });
            $this->managedNodeOperationScreen($id, $saved);
        });
    }

    private int $managedNodeJobsAt = 0;
    private bool $scheduledNodeWork = false;

    /**
     * Poll only nodes with a running job, at most every 5 seconds and not before the node
     * can have applied anything. Cheap when idle: one read of the PAC.
     */
    public function managedNodeJobsTick(): void
    {
        if (time() - $this->managedNodeJobsAt < 5) return;
        $this->managedNodeJobsAt = time();
        foreach ($this->managedNodes() as $id => $node) {
            if (empty($node['job']) || time() - (int) ($node['job']['started'] ?? 0) < 15) continue;
            try { $this->managedNodePoll((string) $id); }
            catch (Throwable $error) { error_log('managed node ' . $id . ': job poll failed (' . get_class($error) . ')'); }
        }
    }

    public function checkManagedNodes(): void
    {
        $this->scheduledNodeWork = true;
        try { $this->maintainManagedNodes(); }
        finally { $this->scheduledNodeWork = false; }
    }

    private function maintainManagedNodes(): void
    {
        if ($this->managedNodeCronAt && time() - $this->managedNodeCronAt < 15) return;
        $this->managedNodeCronAt = time();
        foreach ($this->managedNodes() as $id => $node) {
            try {
                if ($node['job']) $this->managedNodePoll((string) $id);
                else {
                    $this->managedNodeAutoAmnezia((string) $id);
                    $current=$this->managedNodes()[$id];
                    if ($current['connected'] && !$current['job'] && time()-(int)($current['status_attempt'] ?? 0)>=60) {
                        $this->managedNodeCheckStatus((string)$id);
                        $this->managedNodeAdopt((string)$id);
                        $this->managedNodeBackupRetry((string)$id);
                        $this->syncControllerIps((string)$id);
                        $this->syncNodeRoutes((string)$id);
                    }
                }
            }
            // Retry without logging private requests or responses: the class is enough to tell failures apart.
            catch (Throwable $error) { error_log('managed node ' . $id . ': check failed (' . get_class($error) . ')'); }
        }
    }

    public function managedNodesMenu(string $notice = ''): void
    {
        $text = [$this->t('Menu → Ноды', 'Menu → Nodes'), $this->t('Управление отдельными серверами по SSH. Маршруты, наборы и пользователей настраивает основной бот.',
            'Manage separate servers over SSH. The main bot controls routes, rule sets and users.')];
        $data = [];
        foreach ($this->managedNodes() as $id => $node) $data[] = [['text' => ($node['job'] ? '⏳ ' : ($node['connected'] ? '🖥 ' : '➕ ')) . $node['name'], 'callback_data' => "/node $id"]];
        foreach ($this->managedNodes() as $node) {
            if (!empty($node['peer_resets'])) $text[] = self::esc($node['name']) . $this->t(' · ожидают сброса: ', ' · pending resets: ') . count($node['peer_resets']);
        }
        if (count($data) < self::EXIT_MAX) $data[] = [['text' => $this->t('➕ Добавить ноду', '➕ Add node'), 'callback_data' => '/nodeAdd']];
        $data[] = [['text' => $this->t('🌍 Узлы выхода и локальный IPv6', '🌍 Exit nodes and local IPv6'), 'callback_data' => '/exits']];
        $data[] = $this->menuHelpButton('managednodes');
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => '/menu']];
        if ($notice !== '') $text[] = self::esc($notice);
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $data);
    }

    public function managedNodeAddPrompt(): void
    {
        $this->exitPrompt($this->t('введите название новой ноды.', 'enter the name of the new node.'), 'saveManagedNodeAdd', []);
    }

    public function saveManagedNodeAdd($name): void
    {
        $name = trim((string) $name);
        if ($name === '' || mb_strlen($name) > 40 || preg_match('~[\x00-\x1f\x7f]~', $name) || count($this->managedNodes()) >= self::EXIT_MAX) {
            $this->managedNodesMenu($this->t('Введите название длиной 1–40 символов; допускается не более 8 нод.', 'Use a name of 1–40 characters; at most 8 nodes are supported.')); return;
        }
        $id = self::exitNewId();
        try {
            // Reserve the slot first: two parallel additions cannot both pass the limit.
            try { $this->managedNodeWrite($id, static function (&$node) use ($name) { $node = ['name' => $name, 'connected' => false]; }, true); }
            catch (RuntimeException $error) {
                $this->managedNodesMenu($this->t('Введите название длиной 1–40 символов; допускается не более 8 нод.', 'Use a name of 1–40 characters; at most 8 nodes are supported.')); return;
            }
            try { $this->managedNodeTransport($id, 'public'); }
            catch (Throwable $error) {
                // Release the reserved slot of this attempt only.
                $this->managedNodeWrite($id, static function (&$node) { if ($node && empty($node['connected'])) $node = null; });
                throw $error;
            }
            $this->managedNodeMenu($id);
        } catch (Throwable $error) { $this->managedNodesMenu($this->t('Не удалось подготовить ключ ноды.', 'Could not prepare the node key.')); }
    }

    public function managedNodeMenu(string $id, string $notice = ''): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node) { $this->managedNodesMenu(); return; }
        $text = [$this->t('Menu → Ноды → ', 'Menu → Nodes → ') . self::esc($node['name'])];
        $data = [];
        if (!$node['connected']) {
            try { $key = $this->managedNodeTransport($id, 'public')['public_key']; }
            catch (Throwable $error) { $key = ''; }
            $text[] = $this->t('Установите на отдельном сервере режим ноды: <code>bash init.sh --mode node</code>. Введите этот публичный ключ и публичные адреса основного бота:',
                'Install node mode on a separate server: <code>bash init.sh --mode node</code>. Supply this public key and the main bot’s public addresses:');
            $text[] = '<code>' . self::esc($key) . '</code>';
            $text[] = $this->t('Приватный ключ остаётся в основном боте. После установки скопируйте публичный ключ сервера ноды из вывода установщика.',
                'The private key stays on the main bot. After installation copy the node server’s public key from the installer output.');
            $data[] = [['text' => $this->t('🔗 Подключить по SSH', '🔗 Connect over SSH'), 'callback_data' => "/nodeConnect $id"]];
        } else {
            $status = $node['status'];
            $options = $status['options'] ?? [];
            $fresh = !empty($node['checked']) && time()-(int)$node['checked']<=180;
            $failed = !empty($node['status_error']) || ($fresh && empty($status['running']));
            // Read top-down: state, what needs attention, then details grouped by subject.
            $text[] = $this->t('Состояние: ', 'State: ') . ($failed ? $this->t('🔴 не отвечает или остановлена', '🔴 unavailable or stopped')
                : ($fresh ? $this->t('🟢 работает', '🟢 running') : $this->t('⚪ проверка устарела', '⚪ stale check')))
                . "\n" . $this->t('Данные на ', 'Data as of ') . self::managedNodeTime((int) ($node['checked'] ?? 0), true)
                . $this->t(' · раз в минуту', ' · every minute');
            if (!empty($node['status_error'])) {
                $reason = $this->managedNodeUnreachableText($node['status_error']);
                $text[] = $this->t('⚠️ Не удалось обновить состояние ', '⚠️ Status check failed ')
                    . self::managedNodeTime((int) ($node['status_attempt'] ?? 0), true) . ($reason === '' ? '' : ': ' . $reason);
            }
            $alerts = [];
            if (empty($this->exitNodes()[$id]['enabled'])) $alerts[] = $this->managedNodeDisabledNotice();
            if ($node['job']) $alerts[] = $this->managedNodeOperationLabel($node['job']) . ': ' . $this->t('⏳ выполняется изменение. Подтверждение — после проверки трафика; при отказе нода откатится автоматически.',
                '⏳ a change is in progress. It is confirmed after a traffic test; the node rolls back automatically on failure.');
            if (($node['error'] ?? '') === 'code_upgrade_failed') $alerts[] = $this->managedNodeUpgradeFailure((string) ($node['error_stage'] ?? ''));
            elseif (!empty($node['error']) && !$node['job']) $alerts[] = $this->managedNodeFailureText($node);
            if (!empty($node['recovery_required'])) {
                $alerts[] = $this->t('Запрошено восстановление после переустановки. Проверьте SSH и восстановите сохранённую копию ноды: до этого её автоматическое обновление и остальные изменения заблокированы.',
                    'Recovery after reinstall was requested. Verify SSH and restore the saved node snapshot: automatic snapshot refresh and other changes are blocked until then.');
                $data[] = [['text' => $this->t('Восстановить копию ноды', 'Restore node snapshot'), 'callback_data' => "/nodeRestore $id"]];
            }
            if (isset($node['draft'])) $alerts[] = $this->t('📝 Есть черновик настроек. Перед обслуживанием или изменением внешних подключений примените либо отмените его в «Xray и подключение».', '📝 A settings draft is pending. Apply or discard it in Xray and connection before maintenance or external peer changes.');
            if (!empty($node['adopted'])) $alerts[] = $this->t('ℹ️ Восстановлен бэкап основного бота, который старше настроек ноды. Бот принял её текущие настройки и ключи. Вернуть настройки на дату копии можно до следующего общего бэкапа: «Обслуживание» → «Восстановить сохранённую копию ноды».',
                'ℹ️ The restored main-bot backup is older than the node settings. The bot accepted the current node settings and keys. Until the next full backup you can return to the saved copy: Maintenance → Restore saved node snapshot.');
            if (!empty($node['last_operation']['certificate_result']) && empty($node['error']) && !$node['job']) $alerts[] = $this->managedNodeCertificateNotice($node['last_operation']['certificate_result']);
            if (($node['last_operation']['operation'] ?? '') === 'rotate' && empty($node['error']) && !$node['job']) $alerts[] = $this->t('Основной бот получил обновлённый профиль автоматически. После смены общих ключей REALITY, Encryption или ML-DSA обновите профили во внешних панелях. Секретные ключи в карточке не публикуются.',
                'The main bot received the updated profile automatically. After rotating shared REALITY, Encryption or ML-DSA keys, update profiles in external panels. Secret keys are not published in this card.');
            if (($node['last_operation']['checkout'] ?? '') === 'kept' && empty($node['error']) && !$node['job']) $alerts[] = $this->t('Код ноды обновлён. Каталог /root/vpnbot на ноде оставлен без изменений: в нём локальные правки, другая ветка или более новый коммит.',
                'Node code was updated. The /root/vpnbot directory on the node was left unchanged: it has local edits, another branch or a newer commit.');
            $sections = $this->managedNodeCardSections($id, $node);
            if ($sections['guard'] !== '') $alerts[] = $sections['guard'];
            array_push($text, ...$alerts);
            $link = [self::esc(strtoupper((string) ($options['transport'] ?? '')) . ' · ' . $this->managedNodeValueLabel($id, 'core', $options['core'] ?? 'origin')
                . ' · VPN IPv' . ($options['connect_family'] ?? '?') . ' → IPv' . ($options['family'] ?? '?'))];
            if (!empty($options['wireguard']['enabled'])) $link[] = !empty($options['wireguard']['active'])
                ? $this->t('Связь с основным ботом: WireGuard UDP/51820.', 'Main bot link: WireGuard UDP/51820.')
                : str_replace('VLESS', self::managedNodeDirectLabel($options), $this->t('Резерв WireGuard разрешён; основной бот использует VLESS.', 'WireGuard backup enabled; the main bot uses VLESS.'));
            if (!empty($options['amnezia']['enabled'])) $link[] = !empty($options['amnezia']['active'])
                ? str_replace('VLESS', self::managedNodeDirectLabel($options), $this->t('Связь с основным ботом: VLESS через AmneziaWG UDP/51821.', 'Main bot link: VLESS over AmneziaWG UDP/51821.'))
                : $this->t('Резерв AmneziaWG разрешён.', 'AmneziaWG backup enabled.');
            if (($options['warp_mode'] ?? 'off') !== 'off') $link[] = 'WARP: ' . self::esc($this->managedNodeWarpModeName((string) $options['warp_mode'], (string) ($options['warp_http'] ?? 'h3')))
                . (isset($options['warp_port']) ? $this->t(' · порт ', ' · port ') . (int) $options['warp_port'] : '');
            array_push($link, ...$this->managedNodeDomainSummary($node));
            $service = [$sections['version']];
            $service[] = $this->t('Копия состояния ноды: ', 'Node state snapshot: ') . (!empty($node['backup_time'])
                ? self::managedNodeTime((int) $node['backup_time']) : $this->t('ещё не создана', 'not created yet'))
                . (!empty($node['backup_stale']) ? $this->t(' · последнее изменение ещё не сохранено, повтор каждую минуту', ' · the last change is not saved yet, retried every minute') : '');
            if (!empty($node['last_operation']) && empty($node['error']) && !$node['job'] && empty($node['last_operation']['certificate_result'])) {
                $service[] = $this->t('✅ Последнее подтверждённое изменение: ', '✅ Last confirmed change: ') . self::esc($this->managedNodeOperationLabel($node['last_operation']))
                    . ' · ' . self::managedNodeTime((int) ($node['last_operation']['time'] ?? 0));
            }
            foreach ([[$this->t('Подключение', 'Connection'), $link], [$this->t('Диагностика', 'Diagnostics'), $sections['check']],
                    [$this->t('Общий трафик ноды', 'Total node traffic'), $sections['total']],
                    [$this->t('Трафик этого бота', 'This bot’s traffic'), $sections['traffic']],
                    [$this->t('Пользователи', 'Users'), $sections['users']],
                    [$this->t('Ресурсы сервера', 'Server resources'), $sections['server']],
                    [$this->t('Подключённые серверы', 'Connected servers'), $sections['servers']],
                    [$this->t('Система', 'System'), $service]] as [$title, $lines]) {
                $lines = array_values(array_filter($lines, static fn($line) => $line !== ''));
                if ($lines) $text[] = '<b>' . $title . '</b>' . "\n" . implode("\n", $lines);
            }
            if (!empty($node['status']['shared_routes']) || !empty($node['status']['named_policy'])) {
                $lists = $this->nodeRoutesSource($node);
                $count = static fn(array $list) => count(array_filter($list['routes'])) + count(array_filter($list['rulesets'], static fn($set) => !empty($set['on'])));
                $data[] = [['text' => $this->t('⛔ Блокировка', '⛔ Block') . ' · ' . $count($lists['block']), 'callback_data' => "/nlist $id block 0"],
                    ['text' => 'WARP · ' . $count($lists['warp']), 'callback_data' => "/nlist $id warp 0"]];
            }
            $data[] = !empty($node['status']['warp_egress'])
                ? [['text' => $this->t('⚙️ Xray и подключение', '⚙️ Xray and connection'), 'callback_data' => "/nodeSettings $id"], ['text' => '🌐 WARP', 'callback_data' => "/nodeWarp $id"]]
                : [['text' => $this->t('⚙️ Xray и подключение', '⚙️ Xray and connection'), 'callback_data' => "/nodeSettings $id"]];
            $data[] = [['text' => $this->t('🧭 Маршруты и наборы', '🧭 Routes and rule sets'), 'callback_data' => "/nr $id"],
                ['text' => $this->t('👥 Пользователи', '👥 Users'), 'callback_data' => "/nuUsers $id 0"]];
            $data[] = [['text' => $this->t('📊 Диагностика', '📊 Diagnostics'), 'callback_data' => "/ndDiag $id"],
                ['text' => $this->t('🔄 Обновить состояние', '🔄 Refresh status'), 'callback_data' => "/nodeRefresh $id"]];
            $data[] = [['text' => $this->t('🔧 Обслуживание', '🔧 Maintenance'), 'callback_data' => "/nodeMaintenance $id"]];
            $data[] = [['text' => $this->t('🔐 SSH-адрес и порт', '🔐 SSH address and port'), 'callback_data' => "/nodeSsh $id"]];
            $data[] = [['text' => $this->t('🛡 Серверы для VPN (без SSH)', '🛡 VPN servers (no SSH)'), 'callback_data' => "/nodeVpn $id"]];
            $data[] = [['text' => $this->t('🔗 Внешние панели и подключения', '🔗 External panels and connections'), 'callback_data' => "/nodePeers $id"]];
        }
        $data[] = [['text' => $this->t('🗑 Удалить из основного бота', '🗑 Remove from main bot'), 'callback_data' => "/ndDel $id"]];
        $data[] = $this->menuHelpButton('managednodes', $id);
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => '/nodes']];
        if ($notice !== '') $text[] = self::esc($notice);
        $message = implode("\n\n", $text);
        // Count supplementary characters as two units. Keep the headings
        // and the refresh result even when many long IPv6 sources are listed.
        $size = static fn($part) => intdiv(strlen(mb_convert_encoding($part, 'UTF-16LE', 'UTF-8')), 2);
        if ($size($message) > 4020) {
            $plain = array_map(static fn($part) => html_entity_decode(strip_tags($part), ENT_QUOTES | ENT_HTML5, 'UTF-8'), $text);
            while ($size(implode("\n\n", $plain)) > 4020) {
                $lengths = array_map($size, $plain);
                $key = array_search(max($lengths), $lengths, true);
                $part = $plain[$key];
                $cut = max(1, mb_strlen($part) - 100);
                $line = mb_strrpos(mb_substr($part, 0, $cut), "\n");
                $plain[$key] = mb_substr($part, 0, $line && $line > $cut / 2 ? $line : $cut) . '…';
            }
            $message = self::esc(implode("\n\n", $plain));
        }
        $this->update($this->input['chat'], $this->input['message_id'], $message, $data);
    }

    public function managedNodeConnectPrompt(string $id): void
    {
        if (!isset($this->managedNodes()[$id])) return;
        $this->exitPrompt($this->t('введите через пробел: публичный IPv4 или IPv6 ноды, порт SSH, публичный ключ сервера <code>ssh-ed25519 …</code>. Ключ берётся из установщика или доверенной консоли сервера.',
            'enter, separated by spaces: the node’s public IPv4 or IPv6, SSH port, and server public key <code>ssh-ed25519 …</code>. Obtain the key from the installer or a trusted server console.'), 'saveManagedNodeEndpoint', [$id]);
    }

    public function managedNodeSshPrompt(string $id): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected'] || $node['job']) { $this->managedNodeMenu($id); return; }
        $this->exitPrompt($this->t('введите публичный IPv4 или IPv6 этой же ноды и порт SSH через пробел. Сохранённый ключ сервера будет проверен; при отказе останется прежний адрес. Это меняет только SSH-управление. Семейство VPN задаётся отдельно в настройках Xray.',
            'enter this same node’s public IPv4 or IPv6 and SSH port, separated by a space. The saved server key will be checked; failure keeps the old address. This changes SSH management only. Select the VPN address family separately in Xray settings.'), 'saveManagedNodeSsh', [$id]);
    }

    public function saveManagedNodeSsh($text, $id): void
    {
        try {
            $this->managedNodeLocked($id, function () use ($text, $id) {
                $node = $this->managedNodes()[$id] ?? null;
                if (!$node || !$node['connected'] || $node['job']) throw new RuntimeException('Node busy');
                $parts = preg_split('~\s+~', trim((string) $text));
                if (count($parts) !== 2 || !preg_match('~^[0-9]{1,5}$~D', $parts[1]) || $this->exitAddressProblem($parts[0]) !== '') throw new RuntimeException('Invalid endpoint');
                if (str_contains($parts[0], ':') && !$this->exitIpv6Network()) throw new RuntimeException('IPv6 is not prepared');
                $reply = $this->managedNodeTransport($id, 'reconnect', ['address' => $parts[0], 'port' => (int) $parts[1]]);
                $this->managedNodeWrite($id, static function (&$node) use ($reply) { $node['status'] = $reply['status']; $node['checked'] = time(); });
            });
            $this->managedNodeMenu($id, $this->t('SSH-соединение проверено, адрес сохранён.', 'SSH connection verified, address saved.'));
        } catch (Throwable $error) {
            $reason = $error instanceof NodeUnreachableException ? $this->managedNodeUnreachableText($error->getMessage()) : '';
            $this->managedNodeMenu($id, $reason !== '' ? $this->t('Не удалось изменить SSH-подключение: ', 'The SSH connection was not changed: ') . $reason
                : $this->t('Не удалось изменить SSH-подключение. Проверьте доступность адреса, порт, ключ сервера и IPv6 основного бота; дождитесь окончания изменений на ноде.',
                'Could not change the SSH connection. Check address, port, server key and the main bot’s IPv6; wait for any node changes to finish.'));
        }
    }

    public function saveManagedNodeEndpoint($text, $id): void
    {
        try {
            $this->managedNodeLocked($id, function () use ($text, $id) {
                $node = $this->managedNodes()[$id] ?? null;
                if (!$node || $node['connected'] || $node['job']) throw new RuntimeException('Node is not awaiting enrollment');
                $parts = preg_split('~\s+~', trim((string) $text));
                if (count($parts) !== 4 || !preg_match('~^[0-9]{1,5}$~D', $parts[1]) || $this->exitAddressProblem($parts[0]) !== '') throw new RuntimeException('Invalid endpoint');
                if (str_contains($parts[0], ':') && !$this->exitIpv6Network()) throw new RuntimeException('IPv6 is not prepared');
                $this->managedNodeTransport($id, 'connect', ['address' => $parts[0], 'port' => (int) $parts[1], 'host_key' => $parts[2] . ' ' . $parts[3]]);
                $status = $this->managedNodeRpc($id, ['action' => 'status']);
                if (!empty($status['pending'])) throw new RuntimeException('Node change awaits confirmation');
                $profile = $this->managedNodeRpc($id, ['action' => 'profile', 'peer' => null]);
                $snapshot = $this->managedNodeTakeSnapshot($id, $status['generation'] ?? '');
                $before = $this->exitNodes()[$id] ?? null;
                if ($this->managedNodeUseProfile($id, $profile, $status['options'] ?? []) !== '') throw new RuntimeException('Client rejected');
                try {
                    if (!$this->managedNodeTrafficReady($id)) throw new RuntimeException('Node traffic probe failed');
                    $this->managedNodeWrite($id, static function (&$node) use ($status, $snapshot) {
                        $node['connected'] = true; $node['status'] = $status; $node['checked'] = time();
                        self::managedNodeRecordSnapshot($node, $snapshot);
                    });
                } catch (Throwable $error) {
                    $this->managedNodeRestoreClient($id, $before);
                    throw $error;
                }
            });
            $this->managedNodeMenu($id, $this->t('Нода подключена. Выберите маршруты и пользователей.', 'Node connected. Select routes and users.'));
        } catch (Throwable $error) {
            $reason = $error instanceof NodeUnreachableException ? $this->managedNodeUnreachableText($error->getMessage()) : '';
            $this->managedNodeMenu($id, $reason !== '' ? $this->t('Подключение не завершено: ', 'Connection did not complete: ') . $reason
                : $this->t('Подключение не завершено. Проверьте адрес, ключ сервера и разрешённые источники SSH. Для IPv6 сначала настройте IPv6 основного бота; для SMUX нужно fork-ядро с обеих сторон.',
                'Connection did not complete. Check address, server key and permitted SSH sources. Prepare the main bot’s IPv6 first; SMUX needs the fork on both sides.'));
        }
    }

    public function managedNodeRebindPrompt(string $id): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected']) return;
        try { $key = $this->managedNodeTransport($id, 'public')['public_key']; }
        catch (Throwable $error) { $this->managedNodeMenu($id, $this->t('Ключ управления недоступен.', 'Controller key unavailable.')); return; }
        $this->exitPrompt($this->t('после переустановки ноды передайте её установщику этот публичный ключ управления:',
            'after reinstalling the node, supply its installer with this public controller key:') . "\n<code>" . self::esc($key) . "</code>\n\n"
            . $this->t('Сверьте новый публичный ключ SSH сервера через доверенную консоль. Введите через пробел: публичный IP ноды, порт SSH, <code>ssh-ed25519 …</code>. После привязки потребуется восстановить сохранённую копию ноды; старые настройки и ключи клиентов сохранятся в ней.',
                'Verify the new SSH server public key using a trusted console. Enter separated by spaces: public node IP, SSH port, <code>ssh-ed25519 …</code>. Then restore the saved node snapshot; its original settings and client identities will be preserved.'),
            'saveManagedNodeRebind', [$id]);
    }

    public function saveManagedNodeRebind($text, $id): void
    {
        try {
            $this->managedNodeLocked($id, function () use ($text, $id) {
                $before = $this->managedNodes()[$id] ?? null;
                if (!$before || !$before['connected']) throw new RuntimeException('Node not enrolled');
                $parts = preg_split('~\s+~', trim((string) $text));
                if (count($parts) !== 4 || !filter_var($parts[0], FILTER_VALIDATE_IP)
                    || !preg_match('~^[0-9]{1,5}$~D', $parts[1]) || (int) $parts[1] < 1 || (int) $parts[1] > 65535
                    || $this->exitAddressProblem($parts[0]) !== '') throw new RuntimeException('Invalid endpoint');
                if (str_contains($parts[0], ':') && !$this->exitIpv6Network()) throw new RuntimeException('IPv6 is not prepared');
                $target = ['address' => $parts[0], 'port' => (int) $parts[1], 'host_key' => $parts[2] . ' ' . $parts[3]];
                // The local helper checks the candidate against the very same endpoint/host-key
                // parser as rebind, before the durable recovery flag or any connection attempt.
                $this->managedNodeTransport($id, 'restore-source', $target);
                // Persist protection before changing the endpoint. A crash must
                // never let cron overwrite the recovery source with defaults.
                $this->managedNodeWrite($id, static function (&$node) { $node['recovery_required'] = true; });
                // A lost helper reply is ambiguous: the endpoint may already
                // have changed. Keep recovery protection even on failure.
                $reply = $this->managedNodeTransport($id, 'rebind', $target);
                $this->managedNodeWrite($id, static function (&$node) use ($reply) {
                    $node['status'] = $reply['status']; $node['checked'] = time(); $node['job'] = null;
                    unset($node['draft'], $node['draft_generation'], $node['error']);
                });
            });
            $this->managedNodeMenu($id, $this->t('SSH проверен. Теперь восстановите сохранённую копию ноды.', 'SSH verified. Now restore the saved node snapshot.'));
        } catch (Throwable $error) {
            $reason = $error instanceof NodeUnreachableException ? $this->managedNodeUnreachableText($error->getMessage()) : '';
            $this->managedNodeMenu($id, $reason !== '' ? $this->t('Привязка не завершена: ', 'Rebinding did not complete: ') . $reason
                : $this->t('Привязка не завершена. Проверьте публичный ключ SSH, адрес, разрешённые источники и наличие сохранённой копии; дождитесь завершения операций на ноде.',
                'Rebinding did not complete. Check the SSH public key, address, permitted sources and saved snapshot; wait for node operations to finish.'));
        }
    }

    /** Почему запрос не дошёл до ноды или не принят; пустая строка — причина не определена. */
    private function managedNodeUnreachableText($reason): string
    {
        return match ($reason) {
            'host_key_changed' => $this->t('сервер отвечает другим ключом SSH, чем указан для этой ноды. Возьмите ключ в выводе установщика или в консоли сервера. Если ОС ноды переустановлена: «Обслуживание» → «Привязать SSH после переустановки».',
                'the server answers with an SSH key other than the one recorded for this node. Take the key from the installer output or the server console. After an OS reinstall: Maintenance → Rebind SSH after reinstall.'),
            'key_rejected' => $this->t('сервер не принял ключ управления этой карточки: в установщик введён ключ другой карточки или ключ на ноде заменён. Сохраните ключ этой карточки в файл на ноде и выполните <code>python3 -I /root/vpnbot/scripts/node_setup.py --controller-key ФАЙЛ</code>.',
                'the server rejected this card’s controller key: the installer was given another card’s key, or the key on the node was replaced. Save this card’s key to a file on the node and run <code>python3 -I /root/vpnbot/scripts/node_setup.py --controller-key FILE</code>.'),
            'unreachable' => $this->t('SSH-порт ноды не отвечает: сервер выключен, другой адрес или порт SSH, либо IP этого бота не разрешён на ноде. Разрешённые адреса меняет команда на ноде: <code>python3 -I /root/vpnbot/scripts/node_setup.py --access</code>.',
                'the node’s SSH port does not answer: the server is down, the address or SSH port differs, or this bot’s IP is not allowed on the node. The allowed addresses are changed on the node: <code>python3 -I /root/vpnbot/scripts/node_setup.py --access</code>.'),
            'node_busy' => $this->t('нода занята плановой проверкой или другой операцией. Повторите через минуту.', 'the node is busy with a scheduled check or another operation. Retry in a minute.'),
            default => '',
        };
    }

    private function managedNodeCheckStatus(string $id): void
    {
        $this->managedNodeLocked($id, function () use ($id) {
            if (!empty($this->managedNodes()[$id]['connected'])) $this->managedNodeCheckStatusLocked($id);
        });
    }

    private function managedNodeCheckStatusLocked(string $id): void
    {
        $this->managedNodeWrite($id, static function (&$node) { $node['status_attempt']=time(); });
        try {
            $status=$this->managedNodeRpc($id, ['action'=>'status']);
            // The node renews 30 days ahead on its own; 14 days left means its
            // daily attempts have failed for about two weeks.
            $expires = $status['certificate']['expires'] ?? null;
            $usesCertificate = self::managedNodeUsesCertificate($status['options'] ?? []);
            $expiring = $usesCertificate && is_int($expires) && $expires > 0 && $expires - time() < 14*86400;
            $alert = $failed = null;
            $this->managedNodeWrite($id, static function (&$node) use ($status, $usesCertificate, $expiring, &$alert, &$failed) {
                if (!$usesCertificate || ($status['renewal_failed'] ?? false) !== true) unset($node['renewal_alert']);
                elseif (!$expiring && time() - (int) ($node['renewal_alert'] ?? 0) >= 86400) {
                    $node['renewal_alert'] = time();
                    $failed = (string) $node['name'];
                }
                $node['status']=$status; $node['checked']=time(); unset($node['status_error']);
                if (!$expiring) unset($node['cert_alert']);
                elseif (time() - (int) ($node['cert_alert'] ?? 0) >= 86400) { $node['cert_alert'] = time(); $alert = (string) $node['name']; }
            });
            if ($alert !== null) $this->notifyAdmins($this->managedNodeCertificateAlert($alert, $expires));
            if ($failed !== null) $this->notifyAdmins('⚠️ '.self::esc($failed).' · '.$this->t(
                'Автопродление не подтверждено. Проверьте домены, сертификат и совместимость REALITY с ML-DSA.',
                'Automatic renewal is unconfirmed. Check the domains, certificate and REALITY compatibility with ML-DSA.')
                . (is_int($expires) ? ' · '.date('Y-m-d H:i', $expires) : ''));
            if (!empty($this->managedNodes()[$id]['peer_resets'])) $this->deliverPeerResets($id);
        } catch (Throwable $error) {
            $this->managedNodeWrite($id, static function (&$node) use ($error) {
                $reason = $error instanceof NodeUnreachableException ? $error->getMessage() : true;
                // Занятая нода отвечает: прежние данные в силе, пока не устареют.
                if ($reason === 'node_busy') unset($node['status_error']);
                else $node['status_error'] = $reason;
            });
            throw $error;
        }
    }

    /** Same rule as needs_certificate() on the node. */
    private static function managedNodeUsesCertificate(array $options): bool
    {
        return ($options['transport'] ?? '') !== 'reality' || !empty($options['cover']);
    }

    private function managedNodeCertificateAlert(string $name, int $expires): string
    {
        $date = date('Y-m-d H:i', $expires);
        if ($expires <= time()) return '❌ ' . self::esc($name) . $this->t(
            ": сертификат ноды истёк $date. Клиенты с проверкой TLS не подключатся. Проверьте, что домен указывает на ноду и TCP/80 доступен снаружи, затем Ноды → нода → Сертификат → Обновить сертификат.",
            ": the node certificate expired on $date. Clients that verify TLS cannot connect. Check that the domain points to the node and TCP/80 is reachable, then Nodes → node → Certificate → Renew certificate.");
        $days = max(0, (int) floor(($expires - time()) / 86400));
        return '⚠️ ' . self::esc($name) . $this->t(
            ": сертификат ноды истекает через $days дн. ($date), автоматическое продление на ноде не удалось. Проверьте, что домен указывает на ноду и TCP/80 доступен снаружи, затем Ноды → нода → Сертификат → Обновить сертификат.",
            ": the node certificate expires in $days days ($date); the node could not renew it automatically. Check that the domain points to the node and TCP/80 is reachable, then Nodes → node → Certificate → Renew certificate.");
    }

    public function managedNodeRefresh(string $id): void
    {
        if (empty($this->managedNodes()[$id]['connected'])) { $this->managedNodeMenu($id); return; }
        $notice = $this->withLock('node-refresh-' . $id, function () use ($id) {
            $issues = [];
            try {
                $this->managedNodePoll($id);
                $this->managedNodeCheckStatus($id);
                $this->managedNodeAdopt($id);
            } catch (Throwable $error) {
                $issues[] = $this->t('состояние ноды', 'node status') . ($error->getMessage() === 'node_busy' ? ' (' . $this->t('нода занята, повторите через минуту', 'the node is busy, retry in a minute') . ')' : '');
            }
            $node = $this->managedNodes()[$id] ?? [];
            if (!empty($node['job']) || !empty($node['status']['pending'])) {
                return $this->t('Изменение ещё не подтверждено. Пробы отложены.', 'Change not confirmed yet. Probes deferred.');
            }
            if (!$issues && empty($node['status']['node_traffic'])) $issues[] = $this->t('общий трафик ноды', 'total node traffic');
            if (!empty($this->exitNodes()[$id]['enabled'])) {
                try { $ok = $this->exitCardProbes($id); }
                catch (Throwable $error) { $ok = false; }
                if (!$ok) $issues[] = $this->t('проверка соединения', 'connection check');
                if (!$this->refreshXrayCounters(1)) $issues[] = $this->t('счётчики бота', 'bot counters');
            }
            $at = self::managedNodeTime(time(), true);
            return $issues ? '⚠️ ' . $at . $this->t(' · сбой проверки — ', ' · check failed — ') . implode(', ', $issues)
                : $this->t('✅ Обновлено ', '✅ Refreshed ') . $at;
        }, 1, $this->t('Обновление уже выполняется.', 'Refresh in progress.'));
        $this->managedNodeMenu($id, $notice);
    }

    private function managedNodeOperationLabel(array $operation): string
    {
        $name = ($operation['operation'] ?? '') === 'rotate' ? 'rotate_' . ($operation['subject'] ?? '') : ($operation['operation'] ?? '');
        $labels = ['restart'=>['ru'=>'перезапуск','en'=>'restart'], 'configure'=>['ru'=>'настройки','en'=>'settings'], 'peers'=>['ru'=>'внешние подключения','en'=>'external connections'],
            'update'=>['ru'=>'обновление комплекта','en'=>'bundle update'], 'upgrade'=>['ru'=>'обновление кода и образов','en'=>'code and image update'], 'renew'=>['ru'=>'сертификат','en'=>'certificate'], 'rollback'=>['ru'=>'откат','en'=>'rollback'], 'restore'=>['ru'=>'восстановление','en'=>'restore'],
            'renew_force'=>['ru'=>'принудительный выпуск сертификата','en'=>'forced certificate issuance'], 'certificate_delete'=>['ru'=>'удаление сертификата','en'=>'certificate deletion'],
            'rotate_peer'=>['ru'=>'ключ внешнего подключения','en'=>'external peer identity'],
            'rotate_controller'=>['ru'=>'ключ клиента основного бота','en'=>'main bot client identity'], 'rotate_reality'=>['ru'=>'ключи REALITY','en'=>'REALITY keys'],
            'rotate_encryption'=>['ru'=>'ключи VLESS Encryption','en'=>'VLESS Encryption keys'], 'rotate_mldsa'=>['ru'=>'ключи ML-DSA','en'=>'ML-DSA keys'],
            'rotate_wireguard'=>['ru'=>'ключи WireGuard','en'=>'WireGuard keys'], 'rotate_amnezia'=>['ru'=>'ключи AmneziaWG','en'=>'AmneziaWG keys'],
            'warp_account'=>['ru'=>'аккаунт WARP','en'=>'WARP account']];
        return $this->t(...($labels[$name] ?? ['ru'=>'изменение ноды','en'=>'node change']));
    }

    private function managedNodeOperationScreen(string $id, array $job): void
    {
        if (empty($job['origin']['chat']) || empty($job['origin']['message_id'])) return;
        $authority = $job['authority'] ?? null;
        if ($authority !== null && ($authority['actor'] ?? 'system') === 'system') return;
        try {
            $config = $this->administrativeConfig();
            // Pre-migration jobs have no trusted actor or transport. Show the private owner a neutral notice.
            if (!$authority || !AdminAccess::nodePermitted($config, $authority['actor'], $authority['version'] ?? '', $id, ['action'=>'submit'])
                || (string) $job['origin']['chat'] !== $authority['actor'] || ($authority['channel'] ?? '') === 'panel' && $this->panelActor !== $authority['actor']) {
                if ($owner = AdminAccess::owner($config)) $this->operatorDirect($owner, $this->t('Задание ноды завершено. Проверьте состояние в личном кабинете.', 'Node job completed. Review its status in the private console.'));
                return;
            }
        } catch (Throwable $error) {
            error_log('managed node: completion notice unavailable');
            return;
        }
        $input = $this->input;
        try {
            $this->input = array_replace($input ?? [], array_intersect_key($job['origin'], array_flip(['chat', 'message_id'])));
            $node=$this->managedNodes()[$id];
            if (!empty($job['origin']['moved'])) {
                // The admin opened another screen in this message: report by a
                // notice instead of replacing the menu they are working in.
                $this->send($this->input['chat'], self::esc($node['name'])."\n".(empty($node['error'])
                    ? $this->t('✅ Завершено: ', '✅ Completed: ').self::esc($this->managedNodeOperationLabel($job))
                    : match ($node['error']) {
                        'code_upgrade_failed' => $this->managedNodeUpgradeFailure((string) ($node['error_stage'] ?? '')),
                        'restart_traffic_unavailable', 'unchanged_traffic_unavailable', 'confirmed_traffic_unavailable', 'generation_changed' => $this->managedNodeFailureText($node),
                        default => ($node['error_reason'] ?? '') !== '' || $node['error'] === 'probe_failed'
                            ? self::esc($this->managedNodeOperationLabel($job)) . ".\n" . $this->managedNodeFailureText($node)
                            : $this->t('↩️ Не применено, нода вернула прежнее состояние: ', '↩️ Not applied, the node restored its previous state: ').self::esc($this->managedNodeOperationLabel($job)),
                    }));
            } else {
                $this->managedNodeMenu($id);
            }
            if (($node['error'] ?? '') === 'unchanged_traffic_unavailable') return;
            if (!empty($node['error']) && in_array($job['operation'] ?? '', ['renew','renew_force','certificate_delete'],true)) {
                $this->send($this->input['chat'], self::esc($node['name'])."\n".$this->t('❌ Операция с сертификатом не подтверждена. Проверьте состояние ноды; сообщение об успешном обновлении не выдано.',
                    '❌ Certificate operation was not confirmed. Check node status; renewal success was not reported.'));
            } elseif (empty($node['error']) && !empty($node['last_operation']['certificate_result'])) {
                $this->send($this->input['chat'], self::esc($node['name'])."\n".$this->managedNodeCertificateNotice($node['last_operation']['certificate_result']));
            }
        } catch (Throwable $e) { /* Confirmed state is durable even if Telegram is unavailable. */ }
        finally { $this->input = $input; }
    }

    public function managedNodeMaintenance(string $id, string $notice = ''): void
    {
        if (!isset($this->managedNodes()[$id])) return;
        $data = [];
        foreach (['restart' => ['ru' => 'Перезапустить', 'en' => 'Restart'], 'update_latest' => ['ru' => 'Обновить с ветки master', 'en' => 'Update stable bundle'],
            'update_dev' => ['ru' => 'Обновить с ветки dev', 'en' => 'Update dev bundle'], 'rollback' => ['ru' => 'Откатить последнее изменение', 'en' => 'Roll back last change'],
            'rotate_controller' => ['ru' => 'Сменить ключ клиента основного бота', 'en' => 'Rotate the main bot client identity'],
            'rotate_reality' => ['ru' => 'Сменить ключи REALITY', 'en' => 'Rotate REALITY keys'], 'rotate_encryption' => ['ru' => 'Сменить ключи VLESS Encryption', 'en' => 'Rotate VLESS Encryption keys'],
            'rotate_mldsa' => ['ru' => 'Сменить ключи ML-DSA', 'en' => 'Rotate ML-DSA keys'],
            'rotate_wireguard' => ['ru' => 'Сменить ключи WireGuard', 'en' => 'Rotate WireGuard keys'],
            'rotate_amnezia' => ['ru' => 'Сменить ключи AmneziaWG', 'en' => 'Rotate AmneziaWG keys']] as $action => $label) {
            $data[] = [['text' => $this->t(...$label), 'callback_data' => "/nodeRun $id $action"]];
        }
        $data[] = [['text'=>$this->t('Сертификат: выпуск, обновление, удаление','Certificate: issue, renew, delete'), 'callback_data'=>"/nodeCert $id"]];
        $data[] = [['text'=>$this->t('Создать копию ноды','Create node snapshot'), 'callback_data'=>"/nodeBackup $id"]];
        $data[] = [['text' => $this->t('Восстановить сохранённую копию ноды', 'Restore saved node snapshot'), 'callback_data' => "/nodeRestore $id"]];
        $data[] = [['text' => $this->t('📥 Скачать копию ноды', '📥 Download node snapshot'), 'callback_data' => "/nodeExport $id"],
                   ['text' => $this->t('📤 Загрузить копию ноды', '📤 Upload node snapshot'), 'callback_data' => "/nodeImport $id"]];
        $data[] = [['text' => $this->t('Привязать SSH после переустановки', 'Rebind SSH after reinstall'), 'callback_data' => "/nodeRebind $id"]];
        $data[] = $this->menuHelpButton('nodemaint', $id);
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => "/node $id"]];
        $status = $this->managedNodes()[$id]['status'] ?? [];
        if ((($status['code'] ?? [])['upgrade'] ?? false) !== true) $line = $this->managedNodeManualCode();
        else $line = $this->managedNodeVersionLine(is_array($status) ? $status : []) . "\n" . $this->t('Кнопки обновления обновляют и код, и образы.', 'The update buttons update both code and images.');
        $this->update($this->input['chat'], $this->input['message_id'], $this->t('Ноды → Обслуживание', 'Nodes → Maintenance') . "\n\n" . $line . ($notice === '' ? '' : "\n\n" . self::esc($notice)), $data);
    }

    public function managedNodeRun(string $id, string $action, bool $confirmed = false): void
    {
        $operations = ['restart' => ['restart', null], 'rollback' => ['rollback', null], 'renew' => ['renew', null], 'renew_force'=>['renew_force', null], 'certificate_delete'=>['certificate_delete', null],
            'update_latest' => ['update', 'latest'], 'update_dev' => ['update', 'dev'],
            'rotate_controller' => ['rotate', 'controller'], 'rotate_reality' => ['rotate', 'reality'],
            'rotate_encryption' => ['rotate', 'encryption'], 'rotate_mldsa' => ['rotate', 'mldsa'], 'rotate_wireguard' => ['rotate', 'wireguard'],
            'rotate_amnezia' => ['rotate', 'amnezia']];
        if (!isset($operations[$action]) || !isset($this->managedNodes()[$id])) return;
        // A node with the upgrade unit updates its code and then its images.
        $upgrade = ($this->managedNodes()[$id]['status']['code']['upgrade'] ?? false) === true;
        if ($upgrade && $operations[$action][0] === 'update') $operations[$action][0] = 'upgrade';
        $options = $this->managedNodes()[$id]['status']['options'] ?? [];
        $active = match ($action) {
            'rotate_wireguard' => !empty($options['wireguard']['enabled']),
            'rotate_amnezia' => !empty($options['amnezia']['enabled']),
            'rotate_encryption' => ($options['xray']['encryption']['auth'] ?? 'off') !== 'off',
            'rotate_mldsa' => !empty($options['xray']['reality']['mldsa']),
            default => true,
        };
        if (!$active) { $this->managedNodeMaintenance($id, $this->t('Этот протокол или вид шифрования отключён. Сначала включите и примените его настройки. Ключи не менялись.',
            'This protocol or encryption feature is disabled. Enable and apply it first. No keys were changed.')); return; }
        // The node refuses these at once and leaves the connection alone: say why instead of a failed change.
        $certificate = self::managedNodeUsesCertificate($options);
        if (in_array($action, ['renew', 'renew_force'], true) && !$certificate) { $this->managedNodeCertificateMenu($id, $this->t(
            'Сертификат сейчас не нужен: REALITY работает с внешним сайтом. Он выпустится сам, когда вы включите заглушку на своём домене, WS, gRPC или XHTTP.',
            'No certificate is needed now: REALITY uses an external site. It is issued when you enable a cover on your own domain, WS, gRPC or XHTTP.')); return; }
        if ($action === 'certificate_delete' && $options && $certificate) { $this->managedNodeCertificateMenu($id, $this->t(
            'Сертификат используется, удалить его нельзя. Сначала примените REALITY с внешним сайтом и отключённой заглушкой.',
            'The certificate is in use and cannot be deleted. First apply REALITY with an external site and no cover.')); return; }
        if (!$confirmed) {
            $imagesOnly = !$upgrade && $operations[$action][0] === 'update';
            $help = $this->managedNodeActionHelp($imagesOnly ? 'images_' . $operations[$action][1] : $action);
            if ($imagesOnly) $help .= "\n\n" . $this->managedNodeManualCode();
            $this->update($this->input['chat'], $this->input['message_id'], $help . "\n\n" . $this->t('Выполнить?', 'Proceed?'),
                [[['text' => $this->t('Выполнить', 'Proceed'), 'callback_data' => "/nodeRun $id $action yes"]],
                 [['text' => $this->i18n('back'), 'callback_data' => "/nodeMaintenance $id"]]]);
            return;
        }
        try { $this->managedNodeSubmit($id, ...$operations[$action]); $this->managedNodeMenu($id); }
        catch (Throwable $error) { $this->managedNodeMenu($id, $error instanceof NodeRoutesException ? '' :
            $this->t('Операция не запущена: нода недоступна или занята.', 'Operation not started: node unavailable or busy.')); }
    }

    public function managedNodeRestore(string $id, string $hash = ''): void
    {
        try {
            $this->managedNodeLocked($id, function () use ($id, $hash) {
                $node = $this->managedNodes()[$id] ?? null;
                if (!$node || !$node['connected'] || $node['job']) throw new RuntimeException('Node not ready');
                if (isset($node['draft'])) {
                    $this->managedNodeMenu($id, $this->t('Перед восстановлением примените или отмените черновик настроек.',
                        'Apply or discard the settings draft before restoring.'));
                    return;
                }
                if (empty($this->exitNodes()[$id]['enabled'])) { $this->managedNodeMenu($id); return; }
                // Read the chosen backup before asking the remote for current
                // state. Refreshing a backup here would destroy the restore source.
                // An uploaded copy waits beside the confirmed one and is restored first.
                $saved = $this->managedNodeTransport($id, 'restore-source');
                if (!is_array($saved['snapshot'] ?? null) || !preg_match('~^[a-f0-9]{16}$~D', (string) ($saved['hash'] ?? ''))) {
                    throw new RuntimeException('Invalid saved snapshot');
                }
                if ($hash === '') {
                    $text = $this->t('Восстановить сохранённую копию ноды? Будут заменены настройки Xray, сертификат и ключи подключений, включая внешние панели. SSH и адреса сервера остаются прежними. Возможен краткий обрыв соединений. Основной бот проверит трафик до подтверждения.',
                        'Restore the saved node snapshot? This replaces Xray settings, certificate and connection identities, including external panels. SSH and server addresses stay as they are. Connections may briefly drop. The main bot tests traffic before confirming.');
                    $time = $node['backup_time'] ?? 0;
                    if (!empty($saved['imported'])) {
                        $upload = $node['imported_snapshot'] ?? [];
                        $time = ($upload['hash'] ?? null) === $saved['hash'] ? ($upload['time'] ?? 0) : 0;
                    }
                    if ($time) $text .= "\n\n" . date('Y-m-d H:i', (int) $time);
                    // The WARP registration lives on the node, outside the snapshot.
                    if (($saved['snapshot']['options']['warp_mode'] ?? 'off') !== 'off'
                        || isset($saved['snapshot']['identity']['warp_account']) || isset($saved['snapshot']['identity']['warp_uuid'])) {
                        $text .= "\n\n" . $this->t(
                            '⚠️ Регистрация WARP хранится на самой ноде и в копию не входит. На чистом сервере при включении WARP нода зарегистрирует новое бесплатное устройство. Для WARP+ введите ключ заново (🌐 WARP → 🔑 Ключ WARP+) и проверьте тип аккаунта.',
                            '⚠️ The WARP registration is kept on the node itself and is not in the snapshot. Enabling WARP on a clean server registers a new free device. For WARP+, enter the key again (🌐 WARP → 🔑 WARP+ key) and check the account type.');
                    }
                    $buttons = [[['text' => $this->t('Восстановить эту копию', 'Restore this snapshot'), 'callback_data' => "/nodeRestore $id {$saved['hash']}"]]];
                    if (!empty($saved['imported'])) {
                        $buttons[] = [['text' => $this->t('Отбросить загруженную копию', 'Discard uploaded snapshot'), 'callback_data' => "/nodeImportDiscard $id {$saved['hash']}"]];
                    }
                    $buttons[] = [['text' => $this->i18n('back'), 'callback_data' => "/nodeMaintenance $id"]];
                    $this->update($this->input['chat'], $this->input['message_id'], $text, $buttons);
                    return;
                }
                if (!hash_equals($saved['hash'], $hash)) throw new RuntimeException('Snapshot changed');
                $status = $this->managedNodeRpc($id, ['action' => 'status']);
                if (!empty($status['pending'])) throw new RuntimeException('Node awaits confirmation');
                try {
                    $this->managedNodeSubmitLocked($id, 'restore', $saved['snapshot'], (string) ($status['generation'] ?? ''));
                } catch (NodeRoutesException $error) {
                    $this->managedNodeMenu($id, $this->nodeRoutesError($error));
                    return;
                } catch (DomainException $error) {
                    $this->managedNodeMenu($id, $this->t('Восстановление не запущено: в этой копии включён SMUX или Mux.Cool, им нужно ядро fork и на основном боте. Выберите fork в Xray → Ядро / версия и повторите.',
                        'Restore not started: this snapshot uses SMUX or Mux.Cool, which needs the fork core on the main bot too. Select fork in Xray → Core / version and try again.'));
                    return;
                }
                $this->managedNodeMenu($id);
            });
        } catch (Throwable $error) {
            $this->managedNodeMenu($id, $this->t('Восстановление не запущено: копия изменилась или недоступна, либо нода занята. Заново откройте восстановление после проверки SSH.',
                'Restore not started: snapshot changed or unavailable, or node busy. Check SSH and open restore again.'));
        }
    }

    public function managedNodeDiscardImport(string $id, string $hash): void
    {
        try {
            $this->managedNodeLocked($id, function () use ($id, $hash) {
                $node = $this->managedNodes()[$id] ?? null;
                if (!$node || $node['job'] || empty($this->managedNodeTransport($id, 'import-clear', $hash)['cleared'])) {
                    throw new RuntimeException('Upload changed or node busy');
                }
                $this->managedNodeWrite($id, static function (&$node) { unset($node['imported_snapshot']); });
            });
            $notice = $this->t('Загруженная копия отброшена. Для восстановления можно выбрать последнюю подтверждённую копию, если она сохранена.',
                'Upload discarded. You can restore the last confirmed snapshot if one is saved.');
        } catch (Throwable $error) {
            $notice = $this->t('Не удалось отбросить копию. Откройте восстановление снова и проверьте выбранную копию.',
                'Could not discard the upload. Reopen restore and check which snapshot is selected.');
        }
        $this->managedNodeMaintenance($id, $notice);
    }
}
