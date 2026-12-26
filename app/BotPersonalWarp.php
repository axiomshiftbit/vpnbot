<?php

trait BotPersonalWarp
{
    public const WARP_CLIENT_RETRY = 300;

    // Legacy directories always end in "-<8 hex>". No name, including a
    // recycled one, can select an account in the new namespace.
    public function warpClientDir($source)
    {
        return $this->backupWarpRoot . '/clients/v2-' . substr(hash('sha256', $source), 0, 32);
    }

    private function withWarpClient(string $dir, callable $work)
    {
        return $this->withLock('warp-client-' . sha1(basename($dir)), function () use ($dir, $work) {
            clearstatcache();
            if (is_link(dirname(dirname($dir))) || is_link(dirname($dir)) || is_link($dir)) return false;
            return $work();
        }, 0, false);
    }

    private static function safeWarpFiles(string $dir): bool
    {
        if (is_link($dir) || (file_exists($dir) && !is_dir($dir))) return false;
        foreach (['wgcf-account.toml', 'wgcf-profile.conf'] as $file) {
            $path = "$dir/$file";
            if (is_link($path)) return false;
            if (!file_exists($path)) continue;
            $stat = @stat($path);
            if (!$stat || !is_file($path) || $stat['nlink'] !== 1 || $stat['size'] > 65536) return false;
        }
        return true;
    }

    private function readPersonalWarp(string $dir)
    {
        if (!self::safeWarpFiles($dir) || !is_file("$dir/wgcf-profile.conf")) return false;
        $p = $this->parseWarpProfile(@file_get_contents("$dir/wgcf-profile.conf"));
        if (!$p || !filter_var($p['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
            || (!filter_var($p['server'], FILTER_VALIDATE_IP) && !filter_var($p['server'], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME))
            || $p['mtu'] < 576 || $p['mtu'] > 65535) return false;
        foreach (['private-key','public-key'] as $field) {
            $bytes = base64_decode($p[$field], true);
            if ($bytes === false || strlen($bytes) !== 32 || base64_encode($bytes) !== $p[$field]) return false;
        }
        return $p;
    }

    private function currentWarpClient(array $client): bool
    {
        $users = $this->getXray()['inbounds'][0]['settings']['clients'] ?? [];
        $actual = $this->uniqueGroupXrayClients($users)[ManagedProtocol::xraySource($client)][1] ?? null;
        return $actual && !empty($actual['id']) && empty($actual['off']) && !isset($actual['device_slot'])
            && $actual['id'] === $client['id'] && ($actual['subtoken'] ?? '') === ($client['subtoken'] ?? '')
            && empty($actual['warp_disabled']) === empty($client['warp_disabled']);
    }

    // A registration may take seconds. Only the per-client lock is held here.
    public function warpClientProfile($client)
    {
        $source = is_array($client) ? ManagedProtocol::xraySource($client) : (string) $client;
        if ($source === '') return false;
        $dir = $this->warpClientDir($source);
        return $this->withWarpClient($dir, function () use ($client, $source, $dir) {
            if (is_array($client) && (!empty($client['warp_disabled']) || !$this->currentWarpClient($client))) return false;
            if (!$this->recoverWarpClient($dir)) return false;
            return $this->loadWarpClient($dir);
        });
    }

    private function loadWarpClient(string $dir)
    {
        if (!self::safeWarpFiles($dir) || is_link("$dir.retry")) return false;
        if ($profile = $this->readPersonalWarp($dir)) return $profile;
        if ((int) @file_get_contents("$dir.retry") > time()) return false;
        if (!is_dir(dirname($dir)) && !@mkdir(dirname($dir), 0700, true) && !is_dir(dirname($dir))) return false;
        if (!$this->writePrivateKey("$dir.retry", (string) (time() + self::WARP_CLIENT_RETRY))) return false;
        $d = escapeshellarg($dir);
        $key = (string) ($this->getPacConf()['warp'] ?? '');
        $lic = preg_match('~^[A-Za-z0-9-]+$~D', $key)
            ? "sed -i 's/^license_key.*/license_key = \"$key\"/' wgcf-account.toml && "
                . '{ wgcf update --config wgcf-account.toml >/dev/null 2>&1 || { printf VPNBOT_WARP_KEY; false; }; } && '
            : '';
        $name = escapeshellarg('vpnbot-' . substr(sha1(basename($dir)), 0, 12));
        $out = $this->ssh(
            "umask 077; mkdir -p $d && cd $d && chmod 700 . && "
                . "{ [ -s wgcf-account.toml ] || wgcf register --accept-tos --config wgcf-account.toml --name $name >/dev/null 2>&1; } && "
                . 'chmod 600 wgcf-account.toml && ' . $lic
                . 'rm -f wgcf-profile.conf && wgcf generate --config wgcf-account.toml --profile wgcf-profile.conf >/dev/null 2>&1 && '
                . "chmod 600 wgcf-profile.conf && WGCF_CONF=$d/wgcf-profile.conf sh /warp_fixup.sh",
            'wp'
        );
        clearstatcache();
        if ($this->sshFailed || !($profile = $this->readPersonalWarp($dir))) {
            // Preserve a partial registration for retry, never publish an unfinished profile.
            @unlink("$dir/wgcf-profile.conf");
            // Причина видна в карточке клиента до следующей попытки.
            if (trim((string) $out) === 'VPNBOT_WARP_KEY') $this->writePrivateKey("$dir.retry", (time() + self::WARP_CLIENT_RETRY) . ' key');
            return false;
        }
        @unlink("$dir.retry");
        return $profile;
    }

    private static function removeWarpFiles(string $dir): bool
    {
        if (!self::safeWarpFiles($dir)) return false;
        if (is_dir($dir)) {
            $entries = @scandir($dir);
            if (!$entries || array_diff($entries, ['.', '..', 'wgcf-account.toml', 'wgcf-profile.conf'])) return false;
            foreach (['wgcf-profile.conf', 'wgcf-account.toml'] as $file) {
                if (is_file("$dir/$file") && !@unlink("$dir/$file")) return false;
            }
            if (!@rmdir($dir)) return false;
        }
        return !is_link("$dir.retry") && (!file_exists("$dir.retry") || @unlink("$dir.retry"));
    }

    private function purgeWarpClient(string $dir): bool
    {
        // Write intent before unlink. A retry cannot remove a new profile:
        // registration and replacement must finish the same intent under lock.
        if (!is_dir(dirname($dir))) return !file_exists(dirname($dir));
        if (!$this->writePrivateKey("$dir.purge", '1')) return false;
        return self::removeWarpFiles($dir) && self::removeWarpFiles("$dir.new")
            && self::removeWarpFiles("$dir.old") && @unlink("$dir.purge");
    }

    public function deleteWarpClient($source)
    {
        if ((string) $source === '') return false;
        $dir = $this->warpClientDir($source);
        return $this->withWarpClient($dir, fn() => $this->purgeWarpClient($dir));
    }

    public function retryWarpCleanup(): void
    {
        foreach (glob($this->backupWarpRoot . '/clients/v2-*.purge') ?: [] as $pending) {
            if (!preg_match('~^v2-[a-f0-9]{32}\.purge$~D', basename($pending))) continue;
            $dir = substr($pending, 0, -6);
            $this->withWarpClient($dir, fn() => !is_file($pending) || $this->purgeWarpClient($dir));
        }
    }

    private function recoverWarpClient(string $dir): bool
    {
        if (is_link("$dir.purge") || is_link("$dir.old")) return false;
        if (file_exists("$dir.purge")) return $this->purgeWarpClient($dir);
        if (!is_dir("$dir.old")) return true;
        if (!file_exists($dir)) return @rename("$dir.old", $dir);
        return self::removeWarpFiles("$dir.old");
    }

    private function replaceWarpClient(string $dir): bool
    {
        if (!$this->loadWarpClient("$dir.new")) return false;
        if (!@rename($dir, "$dir.old")) return false;
        if (!@rename("$dir.new", $dir)) {
            @rename("$dir.old", $dir);
            return false;
        }
        return self::removeWarpFiles("$dir.old");
    }

    // Bind destructive operations to one screen, one revision and one actor.
    private function warpConsent(string $target, string $nonce): string|bool
    {
        return $this->sessionApply(function () use ($target, $nonce) {
            if ($nonce === '') {
                $id = bin2hex(random_bytes(8));
                $_SESSION['warp_confirm'] = [$target, $id, time()+300];
                return $id;
            }
            [$saved, $id, $until] = $_SESSION['warp_confirm'] ?? ['', '', 0];
            if ($saved !== $target || $until < time() || !hash_equals($id, $nonce)) return false;
            unset($_SESSION['warp_confirm']);
            return true;
        });
    }

    private static function warpRevision(string $dir): string
    {
        $parts = [$dir];
        foreach ([$dir,"$dir/wgcf-profile.conf","$dir/wgcf-account.toml"] as $path) {
            $stat = @lstat($path);
            $parts[] = $stat ? [$stat['ino'], $stat['ctime'], $stat['size']] : null;
        }
        return substr(hash('sha256', serialize($parts)), 0, 20);
    }

    private function warpOwnerScreen(string $text, array $rows, string $back): void
    {
        $rows[] = [['text'=>$this->i18n('back'), 'callback_data'=>$back]];
        if ($this->xrayActionSource !== null && preg_match('~^/(?:warpXr|userXr) ([0-9]+)$~D', $back, $m)) {
            // Bind every button, including Back, to the snapshot we rendered.
            $rows = $this->xrayIdentityButtons($rows, ['inbounds'=>[['settings'=>['clients'=>[
                (int) $m[1]=>['protocol_source'=>$this->xrayActionSource],
            ]]]]]);
        }
        $this->update($this->input['chat'], $this->input['message_id'], $text, $rows);
    }

    private function warpXr(int $i, string $action, string $nonce): void
    {
        $source = $this->xrayActionSource;
        if (!$source) { $this->staleXrayAction(); return; }
        $dir = $this->warpClientDir($source);
        $get = function () use ($i, $source) {
            $clients = $this->getXray()['inbounds'][0]['settings']['clients'] ?? [];
            [$index, $client] = $this->uniqueGroupXrayClients($clients)[$source] ?? [null, null];
            return $index === $i && !isset($client['device_slot']) && (!empty($client['id']) || !empty($client['off'])) ? $client : null;
        };
        if ($action === 'help') {
            if (!$get()) { $this->staleXrayAction(); return; }
            $this->warpOwnerScreen($this->t(
                "<b>Зачем нужен персональный WARP</b>\n\n"
                . "Клиент получает свой профиль Cloudflare WARP. В шаблоне <code>mihomo-warp.json</code> только сайты из правил WARP выходят в интернет через Cloudflare. Соединение с VPN идёт как обычно, напрямую или через выбранный Relay. Остальные маршруты сохраняются.\n\n"
                . "<b>Как включить</b>\n1. Загрузите <code>templates/mihomo-warp.json</code> из проекта в шаблоны Mihomo и назначьте его клиенту.\n"
                . "2. Нажмите «Создать и включить». В режиме «по запросу» бот сам создаст профиль при первом скачивании совместимой подписки.\n"
                . "3. Импортируйте подписку в Prizrak-Box или Mihomo. При защите HWID используйте Prizrak-Box с ключом age. После замены профиля обновите подписку на устройстве.\n\n"
                . "<code>mihomo_cust_warp</code> использует серверный <code>warpSOCKS5</code>. Для него персональный профиль не нужен.\n\n"
                . "Профиль общий для устройств этого клиента. Не передавайте подписку другим людям. После отключения бот удалит локальный профиль, а регистрация в Cloudflare останется. В <code>mihomo-warp.json</code> сайты из правил WARP будут заблокированы после обновления.",
                "<b>Why use personal WARP?</b>\n\n"
                . "This client gets a separate Cloudflare WARP profile. In <code>mihomo-warp.json</code> only sites selected by WARP rules exit through Cloudflare. The VPN connection still goes directly to the server or via the selected relay. Other routes stay unchanged.\n\n"
                . "<b>Setup</b>\n1. Upload <code>templates/mihomo-warp.json</code> from the project as a Mihomo template and assign it to this client.\n"
                . "2. Tap “Create and enable”. In on-demand mode the first compatible subscription download creates the profile automatically.\n"
                . "3. Import the subscription in Prizrak-Box or Mihomo. For HWID protection, use Prizrak-Box with an age key. Refresh the subscription after replacing the profile.\n\n"
                . "<code>mihomo_cust_warp</code> uses the server's <code>warpSOCKS5</code> and needs no personal profile.\n\n"
                . "The client's devices share one profile. Keep the subscription private. Disabling removes the local profile and leaves the Cloudflare registration in place. After a refresh, <code>mihomo-warp.json</code> blocks sites selected by WARP rules."
            ), [], "/warpXr $i");
            return;
        }
        $result = $this->withLock('xray', function () use ($get, $dir, $i, $action, $nonce) {
            if (!$get()) return 'stale';
            if ($action === '') return 'status';
            if ($action === 'create') return 'create';
            return $this->withWarpClient($dir, function () use ($dir, $i, $action, $nonce) {
                $consent = $this->warpConsent($action . self::warpRevision($dir), $nonce);
                if (!$consent) return 'stale';
                if ($nonce === '') return ['confirm'=>$consent];
                if ($action === 'replace') return 'replace:' . self::warpRevision($dir);
                $x = $this->getXray();
                $x['inbounds'][0]['settings']['clients'][$i]['warp_disabled'] = true;
                try { $this->saveXray($x); } catch (RuntimeException $e) { return false; }
                return $this->purgeWarpClient($dir);
            });
        });
        if (is_array($result)) {
            $text = $action === 'replace'
                ? $this->t('Заменить персональный профиль WARP? Обновите подписку после замены.', 'Replace the personal WARP profile? Refresh the subscription afterwards.')
                : $this->t('Отключить персональный WARP и удалить локальный профиль? Устройство в Cloudflare останется.', 'Disable personal WARP and remove the local profile? The Cloudflare device will remain.');
            $this->warpOwnerScreen($text, [[['text'=>$this->i18n('confirm yes'), 'callback_data'=>"/warpXr $i $action " . $result['confirm']]]], "/warpXr $i");
            return;
        }
        $refused = static fn(string $file): bool => str_ends_with((string) @file_get_contents($file), ' key');
        // Never hold the global Xray lock during registration.
        if ($result === 'create' || str_starts_with((string) $result, 'replace:')) {
            // Ключ отвергнут: администратор мог его заменить, и кнопка не ждёт паузу между попытками.
            foreach (["$dir.retry", "$dir.new.retry"] as $file) if (!is_link($file) && $refused($file)) @unlink($file);
            $revision = substr($result, 8);
            $result = $this->withWarpClient($dir, function () use ($dir, $action, $revision, $get) {
                if (!($client = $get())) return 'stale';
                if (!empty($client['off']) || !$this->recoverWarpClient($dir)) return false;
                if ($action === 'create') return (bool) $this->loadWarpClient($dir);
                if (!empty($client['warp_disabled']) || $revision !== self::warpRevision($dir) || !$this->readPersonalWarp($dir)) return 'stale';
                return $this->replaceWarpClient($dir);
            });
            if ($result === true && $action === 'create') {
                $result = $this->withLock('xray', function () use ($i, $get, $dir) {
                    if (!($client = $get())) return 'stale';
                    if (empty($client['warp_disabled'])) return true;
                    if (!$this->readPersonalWarp($dir)) return false;
                    $x = $this->getXray();
                    unset($x['inbounds'][0]['settings']['clients'][$i]['warp_disabled']);
                    try { $this->saveXray($x); } catch (RuntimeException $e) { return false; }
                    return true;
                });
            }
        }
        if ($result === 'stale' || !($client = $get())) { $this->staleXrayAction(); return; }
        $disabled = !empty($client['warp_disabled']);
        $ready = !$disabled && $this->withWarpClient($dir, fn() => !file_exists("$dir.purge") && $this->readPersonalWarp($dir));
        $status = $disabled ? $this->t('отключён', 'disabled') : ($ready ? $this->t('готов', 'ready') : $this->t('по запросу', 'on demand'));
        $text = self::esc($client['email']) . " · WARP · $status\n"
            . $this->t('Используется только в шаблонах с персональным WARP. Основной маршрут сохраняется.', 'Used only in personal WARP templates. The primary route is preserved.');
        if (!$ready) $text .= "\n" . $this->t('Без профиля в mihomo-warp.json блокируются только сайты из правил WARP.', 'Without a profile, mihomo-warp.json blocks only the sites selected by WARP rules.');
        if ((!$ready && $refused("$dir.retry")) || (!$result && $refused("$dir.new.retry"))) $text .= "\n"
            . $this->t('Cloudflare не принял ключ WARP+: он недействителен, занял все 5 устройств или сеть недоступна. Замените ключ или перейдите на бесплатный аккаунт в меню WARP.',
                'Cloudflare rejected the WARP+ key: it is invalid, already bound to 5 devices, or the network is down. Replace the key or switch to a free account in the WARP menu.');
        elseif (!$result) $text .= "\n" . $this->t('Операция не завершена. Проверьте хранилище и повторите позже.', 'Operation incomplete. Check storage and retry later.');
        $rows = [[['text'=>$ready ? $this->t('Заменить', 'Replace') : $this->t('Создать и включить', 'Create and enable'),
            'callback_data'=>"/warpXr $i " . ($ready ? 'replace' : 'create')]]];
        if (!$disabled || file_exists("$dir.purge")) $rows[] = [['text'=>$this->t('Отключить и удалить', 'Disable and delete'), 'callback_data'=>"/warpXr $i delete"]];
        $rows[] = [['text'=>$this->i18n('menu help'), 'callback_data'=>"/warpXr $i help"]];
        $this->warpOwnerScreen($text, $rows, "/userXr $i");
    }

    private function warpOld(int $page, string $id, string $nonce): void
    {
        $root = $this->backupWarpRoot . '/clients';
        $all = [];
        if (!is_link($this->backupWarpRoot) && !is_link($root)) {
            foreach (@scandir($root) ?: [] as $entry) {
                if (!preg_match('~^[a-zA-Z0-9_.-]{0,32}-[a-f0-9]{8}$~D', $entry)) continue;
                $dir = "$root/$entry";
                if (!is_link($dir) && is_dir($dir)) $all[self::warpRevision($dir)] = $dir;
            }
        }
        $text = $this->t('Изолированные профили WARP. Привязка к клиентам неизвестна. Эти данные не выдаются в подписках.',
            'Isolated WARP profiles. Client ownership is unknown. These files are excluded from subscriptions.');
        if ($id !== '') {
            if (!isset($all[$id])) $text .= "\n" . $this->i18n('confirm stale');
            elseif ($nonce === '') {
                $token = $this->warpConsent($id, '');
                $this->warpOwnerScreen($this->t('Удалить локальный профиль WARP ', 'Delete local WARP profile ') . substr($id,0,8) . '?',
                    [[['text'=>$this->i18n('confirm yes'), 'callback_data'=>"/warpOld $page $id $token"]]], "/warpOld $page");
                return;
            } else {
                $dir = $all[$id];
                $ok = $this->withWarpClient($dir, fn() => $id === self::warpRevision($dir)
                    && $this->warpConsent($id, $nonce) && self::removeWarpFiles($dir));
                if ($ok) unset($all[$id]);
                else $text .= "\n" . $this->t('Удаление не подтверждено.', 'Deletion unconfirmed.');
            }
        }
        $rows = [];
        $page = min($page, intdiv(max(count($all)-1,0),8));
        foreach (array_slice($all,$page*8,8,true) as $code=>$dir) {
            $rows[] = [['text'=>substr($code,0,8) . ' · ' . date('Y-m-d', filemtime($dir)), 'callback_data'=>"/warpOld $page $code"]];
        }
        if (($pages = (int) ceil(count($all) / 8)) > 1) {
            $nav = [['text'=>($page+1) . "/$pages", 'callback_data'=>"/warpOld $page"]];
            if ($page) array_unshift($nav, ['text'=>'←', 'callback_data'=>'/warpOld ' . ($page-1)]);
            if ($page+1 < $pages) $nav[] = ['text'=>'→', 'callback_data'=>'/warpOld ' . ($page+1)];
            $rows[] = $nav;
        }
        $this->warpOwnerScreen($text . "\n" . count($all), $rows, '/warp');
    }

    // The bundled Mihomo template has a secondary, chained proxy. Keep all
    // unrelated routes and block WARP-only rules when that proxy is disabled.
    private static function omitPersonalWarp(array &$config): bool
    {
        foreach ($config['proxies'] ?? [] as $index=>$proxy) {
            if (($proxy['type'] ?? '') !== 'wireguard' || ($proxy['name'] ?? '') !== 'WARP'
                || ($proxy['private-key'] ?? '') !== '~warp_private_key~') continue;
            unset($config['proxies'][$index]);
            $config['proxies'] = array_values($config['proxies']);
            foreach ($config['proxy-groups'] ?? [] as $i=>$group) {
                if (isset($group['proxies'])) $config['proxy-groups'][$i]['proxies'] = array_values(array_diff($group['proxies'], ['WARP']));
            }
            foreach ($config['rules'] ?? [] as $i=>$rule) {
                if (($rule['action'] ?? '') === 'WARP') $config['rules'][$i]['action'] = 'REJECT';
            }
            return !str_contains(json_encode($config), '~warp_private_key~');
        }
        return false;
    }
}
