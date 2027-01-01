<?php

/** Typed, hierarchical settings screens for remote nodes. */
trait BotManagedNodeMenus
{
    private function managedNodeDraftWrite(string $id, callable $edit): void
    {
        $this->managedNodeLocked($id, function () use ($id, $edit) {
            $this->managedNodeWrite($id, static function (&$node) use ($edit) {
                if (!$node || !empty($node['job'])) throw new RuntimeException('Node unavailable');
                $edit($node);
            });
        });
    }

    private function managedNodeMaskProblem(array $options): string
    {
        if (($options['transport'] ?? '') !== 'reality' || !empty($options['cover'])) return '';
        $mask = strtolower((string) ($options['mask'] ?? ''));
        $own = array_map('strtolower', [$options['domain'] ?? '', ...($options['domain_aliases'] ?? [])]);
        if ($mask !== '' && !in_array($mask, $own, true)) return '';
        return $this->t('Укажите внешний сайт в поле «Домен REALITY». Заглушка выключится при смене домена.',
            'Enter an external site in REALITY domain. This will turn off the cover.');
    }

    // С непригодным сайтом REALITY отвергнет основной бот, и нода вернёт прежние
    // настройки только через две минуты. Правила те же, что у маски основного бота.
    private function managedNodeMaskRefusal(array $node): string
    {
        $options = $node['draft'];
        if (($options['transport'] ?? '') !== 'reality' || !empty($options['cover'])) return '';
        $mask = (string) $options['mask'];
        $refusal = self::realityMaskRefusal($this->realityMaskProbe("$mask:443", $mask),
            self::managedNodeCoreSupports($node, $options, '26.10.17'), !empty($options['xray']['reality']['mldsa']));
        return $refusal === '' ? '' : sprintf($this->i18n($refusal), $mask);
    }

    private function managedNodeBrutalBlocked(array $node, bool $fresh = false): bool
    {
        if (($node['status']['brutal_available'] ?? null) === false) return true;
        $probe = $this->xrayCoreProbe($fresh);
        return !empty($probe['ok']) && ($probe['brutal'] ?? null) === false;
    }

    // Раздел настроек с включённым мультиплексором; на чистом WireGuard он не используется.
    private static function managedNodeMux(array $options): string
    {
        if (!empty($options['wireguard']['active'])) return '';
        if (!empty($options['xray']['smux']['enabled'])) return 'smux';
        return ($options['transport'] ?? '') === 'xhttp' && !empty($options['xray']['xhttp']['mux']) ? 'xhttp' : '';
    }

    private function managedNodeBrutalWarning(): string
    {
        return $this->t('Brutal недоступен. Нужна поддержка на основном сервере и ноде. Отключите Brutal в SMUX.',
            'Brutal requires support on both the main server and the node. Disable Brutal in SMUX.');
    }

    public function managedNodeSettingsMenu(string $id, string $group = 'root', string $notice = ''): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected']) { $this->managedNodesMenu(); return; }
        if ($group !== 'root' && !isset(ManagedNodeFields::GROUPS[$group])) { $this->managedNodeMenu($id); return; }
        // WARP exists only on node code that reports it.
        $supported = static fn(string $name) => match ($name) {
            'warp' => !empty($node['status']['warp_egress']), default => true,
        };
        if ($group !== 'root' && !$supported($group)) { $this->managedNodeMenu($id); return; }
        // WARP has its own screen with status, ports and the account.
        if ($group === 'warp') { $this->managedNodeWarp($id, $notice, "/nodeSettings $id"); return; }
        $options = $node['draft'] ?? $node['status']['options'] ?? [];
        if ($group !== 'root' && !ManagedNodeFields::groupActive($options, $group)) {
            $group = 'root';
            $notice = $this->t('Эти настройки не относятся к выбранному транспорту.', 'These settings do not apply to the selected transport.');
        }
        $title = $group === 'root' ? ['ru'=>'Настройки ноды', 'en'=>'Node settings'] : ManagedNodeFields::GROUPS[$group];
        $text = [$this->t('Ноды → ', 'Nodes → ') . self::esc($node['name']) . ' → ' . $this->t(...$title)];
        $buttons = [];
        foreach (ManagedNodeFields::all() as $path => $field) {
            if ($path === 'warp_mode' && empty($node['status']['warp_egress'])) continue;
            if ($field[0] !== $group || !ManagedNodeFields::fieldActive($options, $path)) continue;
            if ($group === 'network' && in_array($path, ['family', 'connect_family'], true)) continue;
            $value = ManagedNodeFields::get($options, $path);
            $display = $this->managedNodeValueLabel($id, $path, $value);
            $buttons[] = ['text' => $this->t($field[1], $field[2]) . ': ' . mb_substr($display, 0, 28), 'callback_data' => "/nodeField $id $path"];
        }
        $data = array_chunk($buttons, 2);
        $groups = [];
        if ($group === 'root') foreach (ManagedNodeFields::GROUPS as $name => $label) if (ManagedNodeFields::groupActive($options, $name) && $supported($name)) $groups[] = ['text' => $this->t(...$label), 'callback_data' => "/nodeSettings $id $name"];
        array_push($data, ...array_chunk($groups, 2));
        if ($group === 'warp') $text[] = $this->t(
            'WARP работает на самой ноде. Для него нужны выход IPv4 и связь через VLESS, Trojan или AmneziaWG. Для MASQUE нужно ядро Xray 26.10.10 или новее. После применения добавьте домены и адреса в список «WARP» в карточке ноды.',
            'WARP runs on the node. It requires IPv4 egress and a VLESS, Trojan or AmneziaWG uplink. MASQUE requires Xray 26.10.10 or later. After applying, add domains and addresses to the WARP list in the node card.');
        if ($group === 'network') {
            $text[] = $this->t('Первая часть — соединение основного бота с нодой. Вторая — выход ноды в интернет. Это не адреса телефона или телевизора. SSH настраивается отдельно в карточке ноды.',
                'The first family is the main bot’s connection to the node. The second is the node’s internet egress. These are not your phone or TV addresses. SSH has separate settings in the node card.');
            foreach (['44', '46', '64', '66'] as $pair) $data[] = [['text' =>
                (((int) ($options['connect_family'] ?? 4) === (int) $pair[0] && (int) ($options['family'] ?? 4) === (int) $pair[1]) ? '✓ ' : '')
                . "IPv{$pair[0]} → IPv{$pair[1]}", 'callback_data' => "/nodeNetwork $id $pair"]];
            foreach ([4,6] as $family) {
                $address=$node['status']['public'.$family] ?? '';
                $text[]='IPv'.$family.': <code>'.self::esc($address ?: $this->t('не настроен на ноде','not configured on the node')).'</code>';
            }
            $text[]=$this->t('Выход строгий: IPv6 не переключается на IPv4 при ошибке, и наоборот. Домену для выхода IPv6 нужна AAAA-запись; IPv4-адрес не преобразуется в IPv6. Семейство соединения с нодой не зависит от выбранного выхода.',
                'Egress is strict: failure never silently switches between IPv6 and IPv4. IPv6 destinations need AAAA records; IPv4 literals are not translated. The bot–node connection family is independent of egress.');
            $text[] = $this->t('Для IPv6 нужны настроенные адреса и разрешённый источник в firewall. При недоступности нового пути нода автоматически вернёт прежние настройки.',
                'IPv6 needs configured addresses and an allowed source in the firewall. If the new path fails, the node automatically restores the previous settings.');
        }
        if ($group === 'torrent') {
            $core = $options['core'] ?? 'origin';
            $version = self::managedNodeCoreVersion($node, $core);
            $text[] = $this->managedNodeValueLabel($id, 'core', $core);
            $text[] = $version === '' ? $this->t('Покрытие BitTorrent зависит от версии ядра ноды. Обновите состояние.',
                'BitTorrent detection depends on the node core version. Refresh the status.')
                : $this->i18n(self::torrentHintForCore($core, $version));
            $data[] = [['text'=>'Sniffing', 'callback_data'=>"/nodeSettings $id sniffing"]];
        }
        if (in_array($group, ['torrent','sniffing'], true) && !self::managedNodePayloadSniffing($options)) {
            $text[] = $this->managedNodeTorrentWarning();
        }
        if ($group === 'reserve') {
            $selected = !empty($options['amnezia']['active']) ? 'amnezia' : (!empty($options['wireguard']['active']) ? 'wireguard' : 'direct');
            foreach (['direct'=>self::managedNodeDirectLabel($options), 'wireguard'=>'WireGuard', 'amnezia'=>'AmneziaWG'] as $channel=>$label) {
                $data[] = [['text'=>($selected === $channel ? '✓ ' : '') . $label, 'callback_data'=>"/nodeChannel $id $channel"]];
            }
            $blocks = array_filter($this->getXray()['routing']['rules'] ?? [], static fn($rule) => ($rule['ruleTag'] ?? '') === 'vpnbot:routes:block:ip' && !empty($rule['ip']));
            if ($blocks && !empty($node['status']['controller_ip_guard'])) $text[] = $this->t('⚠️ На основном сервере действуют запреты IP. Канал WireGuard без VLESS при этом закрыт для трафика пользователей: он не передаёт логин, привязанный к версии списка. Выберите VLESS, Trojan или AmneziaWG.',
                '⚠️ Main-server IP blocks are active. The standalone WireGuard channel is then closed for user traffic: it cannot carry a login bound to the list revision. Choose VLESS, Trojan or AmneziaWG.');
            $data[] = [['text'=>$this->t('Настройки WireGuard', 'WireGuard settings'), 'callback_data'=>"/nodeSettings $id wireguard"],
                ['text'=>$this->t('Настройки AmneziaWG', 'AmneziaWG settings'), 'callback_data'=>"/nodeSettings $id amnezia"]];
        }
        if ($group === 'amnezia') {
            $data[] = [['text'=>$this->t('Шаблоны и генерация','Templates and generation'), 'callback_data'=>"/nodePreset $id amnezia"]];
            $row=[];
            for ($n=1;$n<=5;$n++) $row[]=['text'=>"I$n: " . $this->t('пресеты','presets'), 'callback_data'=>"/nodePreset $id cps$n"];
            array_push($data, ...array_chunk($row, 3));
            $text[] = $this->t('Шаблон: ', 'Template: ') . self::esc($options['amnezia']['template'] ?? 'standard_3');
            if (!empty($options['amnezia']['generated_at'])) $text[] = (!empty($options['amnezia']['rotation_days']) ? $this->t('Отсчёт автогенерации с: ', 'Generation interval counts from: ') : $this->t('Генерация: ', 'Generated: ')) . date('Y-m-d H:i', $options['amnezia']['generated_at']);
            if (($peers = $this->managedNodeChannelPeers($id, 'amnezia')) !== '') $text[] = $this->t('⚠️ Через AmneziaWG подключены внешние серверы: ', '⚠️ External servers use AmneziaWG: ') . self::esc($peers)
                . $this->t('. После смены параметров или ключей канала им нужен новый «📄 JSON для панели». Автогенерация, пока они включены, не работает.',
                    '. After the channel parameters or keys change they need a new 📄 Panel JSON. Scheduled generation is paused while they are enabled.');
        }
        if (in_array($group,['dpi','finalmask'],true)) $data[] = [
            ['text'=>$this->t('📋 Шаблоны Fragment','📋 Fragment templates'), 'callback_data'=>"/nodePreset $id {$group}_fragment"],
            ['text'=>$this->t('📋 Шаблоны UDP noise','📋 UDP noise templates'), 'callback_data'=>"/nodePreset $id {$group}_noise"]];
        if ($group === 'dpi') $text[]=$this->t('Те же шаблоны, что в VLESS → Маскировка DPI основного бота. Они изменяют исходящее соединение основного бота с нодой. Начните с умеренного шаблона и проверьте задержку и скорость; для прямого WireGuard эти параметры VLESS не применяются.', 'The same templates as the main bot’s VLESS → DPI masking. They affect the outbound bot–node connection. Start with a moderate template and test latency and speed; these VLESS settings do not affect direct WireGuard.');
        if ($group === 'dpi') $text[] = $this->t('UDP noise действует только на внешний UDP-транспорт. Передача UDP внутри TCP-туннеля шум не включает.',
            'UDP noise requires an outer UDP transport. Carrying UDP inside a TCP tunnel does not enable it.');
        if ($group === 'basic' && self::managedNodeFingerprintRejected($options, (string) ($options['xray']['fingerprint'] ?? 'chrome'))) {
            $text[] = $this->t('⚠ Клиент с этим отпечатком не подключится при выбранных транспорте и ядре, и нода не примет такие настройки. Варианты с ⚠ в списке отпечатков несовместимы.',
                '⚠ A client with this fingerprint cannot connect with the selected transport and core, so the node rejects these settings. Options marked ⚠ in the fingerprint list are incompatible.');
        }
        if ($group === 'domains') $data[] = [['text'=>$this->t('Управление сертификатом','Manage certificate'), 'callback_data'=>"/nodeCert $id"]];
        if (in_array($group,['reality','domains'],true)) $data[]=[['text'=>$this->t('Проверить TLS / ALPN h2','Check TLS / ALPN h2'),'callback_data'=>"/nodeTls $id $group"]];
        if ($group === 'finalmask' && ($options['transport'] ?? '') === 'reality' && ($options['core'] ?? '') !== 'fork'
            && !empty($options['xray']['finalmask']['fragment']['enabled'])) $text[]=$this->t('⚠️ Серверный Fragment сейчас не применяется: на REALITY он работает только на ядре-форке, а на ядрах XTLS рвёт подключения.', '⚠️ Server-side Fragment is not applied now: on REALITY it works only on the fork core, and on XTLS cores it breaks connections.');
        if ($group === 'finalmask') $text[]=$this->t('Шаблоны Fragment и UDP noise применяются на стороне ноды. Это отдельные настройки от DPI клиента: включайте их после проверки совместимости и скорости. UDP noise не маскирует TCP-соединения.', 'Fragment and UDP noise templates apply on the node side. These are separate from client DPI settings; test compatibility and speed. UDP noise does not mask TCP connections.');
        if (in_array($group,['wireguard','amnezia'],true)) {
            $text[]=$this->t('Это защищённый канал между основным ботом и нодой. Маршруты, DNS клиентов, лимиты пользователей и подписки настраиваются на основном боте. Доступ клиентов к локальным подсетям ноды и обмен между ними не разрешаются.',
                'This is the protected bot–node channel. Client routes, DNS, user limits and subscriptions belong to the main bot. Access to node private subnets and peer-to-peer forwarding is not permitted.');
            if (!empty($options[$group]['enabled']) && ($peers = $this->managedNodeChannelPeers($id, $group)) !== '') $text[] = $this->t('Если выключить этот канал, связь потеряют внешние подключения: ',
                'Turning this channel off disconnects the external connections: ') . self::esc($peers) . '.';
            $data[]=[['text'=>$this->t('Торренты и sniffing','Torrents and sniffing'), 'callback_data'=>"/nodeSettings $id torrent"],
                ['text'=>$this->t('Выбор канала','Select channel'), 'callback_data'=>"/nodeSettings $id reserve"]];
        }
        if ($group === 'domains') $text = array_merge($text, $this->managedNodeDomainSummary($node));
        if (isset($node['draft'])) {
            $text[] = $this->t('Есть неприменённые изменения. Нода проверит конфигурацию и сертификат, основной бот — прохождение трафика. Если проверка не пройдёт, сохранится предыдущая конфигурация.',
                'There are unapplied changes. The node checks configuration and certificate; the main bot tests traffic. Failed checks preserve the previous configuration.');
            $data[] = [['text' => $this->t('✅ Применить', '✅ Apply'), 'callback_data' => "/nodeApply $id"],
                ['text' => $this->t('Отменить правки', 'Discard edits'), 'callback_data' => "/nodeDiscard $id"]];
        }
        if ($group === 'domains') $text[] = $this->t('Свой сайт — та же заглушка с неизвестным случайным паролем. Домен должен указывать на ноду. TCP/80 открывается только для ACME; SSH и VPN остаются ограничены списками доступа.',
            'Own site uses a cover with an unknown random password. The domain must point to the node. TCP/80 opens only for ACME; SSH and VPN retain their access lists.');
        if ($group === 'crypto') $text[] = $this->t('ML-DSA требует подходящего сертификата сайта маскировки. Отпечаток задаётся клиенту — основному боту.',
            'ML-DSA needs a suitable camouflage site certificate. The fingerprint belongs to the client: the main bot.');
        if ($group === 'reserve') $text[] = $this->t('WireGuard работает внутри Xray; AmneziaWG использует отдельный минимальный контейнер и передаёт VLESS или Trojan с выбранным транспортом и шифрованием. Сначала разрешите канал, затем выберите его для связи основного бота. Одновременно активен один канал. UDP/51820 и UDP/51821 доступны только из MyServer. Переключение подтверждается проверкой трафика. Протокол каждого внешнего подключения выбирается отдельно.',
            'WireGuard runs inside Xray; AmneziaWG uses a separate minimal container and carries VLESS or Trojan with the selected transport and encryption. Enable a channel, then select it for the main bot link. One channel can be active. UDP/51820 and UDP/51821 are restricted to MyServer. A traffic test confirms the switch. Each external peer selects its own protocol.');
        if ($group === 'reserve') $text[] = $this->t('MyServer — это основной бот и адреса из раздела «Серверы для VPN (без SSH)».',
            'MyServer means the main bot and the addresses in “VPN servers (no SSH)”.');
        if ($group === 'smux') {
            $probe = $this->xrayCoreProbe();
            $label = fn($state) => match ($state) {
                true => $this->t('доступен', 'available'), false => $this->t('недоступен', 'unavailable'),
                default => $this->t('нет данных', 'unknown'),
            };
            $text[] = 'Brutal · '.$this->t('бот — ', 'bot — ').$label(!empty($probe['ok']) ? ($probe['brutal'] ?? null) : null)
                .$this->t(', нода — ', ', node — ').$label($node['status']['brutal_available'] ?? null);
        }
        if ($group === 'smux') $text[] = $this->t('SMUX требует fork на ноде и основном боте. При maxStreams > 0 maxConnections и minStreams не используются. Для h2mux половинное закрытие должно быть off.',
            'SMUX requires the fork on both servers. maxStreams > 0 disables maxConnections and minStreams. h2mux requires half-close off.');
        if ($notice !== '') $text[] = self::esc($notice);
        if ($group !== 'root') $data[] = $this->menuHelpButton('nodeconfig', $id.'_'.$group);
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => $group === 'root' ? "/node $id" : "/nodeSettings $id"]];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $data);
    }

    public function managedNodeField(string $id, string $path, bool $download = false): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        $field = ManagedNodeFields::all()[$path] ?? null;
        if (!$node || !$node['connected'] || !$field || ($path === 'warp_mode' && empty($node['status']['warp_egress']))) return;
        $signature = preg_match('~^amnezia\.parameters\.I[1-5]$~D', $path);
        if ($download && !$signature && !in_array($path, ['xray.dpi.noise.list', 'xray.finalmask.noise.list'], true)) return;
        if ($node['job']) { $this->managedNodeMenu($id, $this->t('Дождитесь завершения текущего изменения.', 'Wait for the current change to finish.')); return; }
        if ($path === 'vpn_sources') { $this->managedNodeVpnSourcesMenu($id); return; }
        $options = $node['draft'] ?? $node['status']['options'] ?? [];
        if (!ManagedNodeFields::fieldActive($options, $path)) { $this->managedNodeSettingsMenu($id); return; }
        if ($field[3] === 'bool') {
            $this->managedNodeDraft($id, $path, !ManagedNodeFields::get($options, $path));
            return;
        }
        if ($field[3] === 'choice') {
            $data = [];
            foreach ($field[4] as $value) $data[] = [['text' => (ManagedNodeFields::get($options, $path) === $value ? '✓ ' : '')
                . $this->managedNodeValueLabel($id, $path, $value) . ($path === 'xray.fingerprint' && self::managedNodeFingerprintRejected($options, (string) $value) ? ' ⚠' : ''),
                'callback_data' => "/nodeChoice $id $path $value"]];
            $data[] = [['text' => $this->i18n('back'), 'callback_data' => "/nodeSettings $id {$field[0]}"]];
            $this->update($this->input['chat'], $this->input['message_id'], $this->managedNodeFieldTitle($node, $field), $data);
            return;
        }
        $data = [[['text' => $this->t('✏️ Изменить', '✏️ Edit'), 'callback_data' => "/nodeEdit $id $path"]]];
        if ($path === 'mask') $data[] = [['text' => $this->t('🏠 Использовать свой домен', '🏠 Use own domain'), 'callback_data' => "/nodeDomain $id own"]];
        if ($path === 'domain') $data[] = [['text' => $this->t('🌐 Домен nip.io по IP ноды', '🌐 nip.io domain from node IP'), 'callback_data' => "/nodeDomain $id auto"]];
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => "/nodeSettings $id {$field[0]}"]];
        $value = ManagedNodeFields::get($options, $path);
        if ($field[3] === 'json') {
            $json = json_encode($value ?? [], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($download) {
                $sent = $this->sendFile($this->input['from'], new CURLStringFile($json, 'udp-noise.json', 'application/json'));
                if (!empty($sent['ok'])) return;
                $this->managedNodeSettingsMenu($id, $field[0], $this->t('Не удалось отправить JSON.', 'Could not send JSON.'));
                return;
            }
            // Leave room for the title without cutting a packet or an escape sequence.
            if (strlen(mb_convert_encoding($json, 'UTF-16LE', 'UTF-8')) > 6400) {
                array_unshift($data, [['text'=>$this->t('Скачать JSON', 'Download JSON'), 'callback_data'=>"/nodeField $id $path file"]]);
                $body = $this->t('Список слишком длинный для сообщения. Полный JSON доступен в файле.',
                    'The list is too long for a message. Download the complete JSON file.');
            } else $body = '<code>' . self::esc($json) . '</code>';
        } else {
            $display = is_array($value) ? implode("\n", $value) : (string) $value;
            if ($display === '') $display = '—';
            if ($download && $signature) {
                $sent = $this->sendFile($this->input['from'], new CURLStringFile($display, 'signature.txt', 'text/plain'));
                if (empty($sent['ok'])) $this->managedNodeSettingsMenu($id, $field[0], $this->t('Не удалось отправить файл.', 'Could not send the file.'));
                return;
            }
            if ($signature && strlen($display) > 3200) {
                array_unshift($data, [['text'=>$this->t('Скачать значение', 'Download value'), 'callback_data'=>"/nodeField $id $path file"]]);
                $body = $this->t('Значение слишком длинное для сообщения. Скачайте его целиком в файле.',
                    'The value is too long for a message. Download the complete file.');
            } else $body = '<code>' . self::esc($signature ? $display : mb_substr($display, 0, 1800)) . '</code>';
        }
        $this->update($this->input['chat'], $this->input['message_id'], $this->managedNodeFieldTitle($node, $field) . "\n\n" . $body, $data);
    }

    public function managedNodeEditPrompt(string $id, string $path): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        $field = ManagedNodeFields::all()[$path] ?? null;
        if (!$node || !$field || $node['job'] || in_array($field[3], ['choice', 'bool'], true)) return;
        if (!ManagedNodeFields::fieldActive($node['draft'] ?? $node['status']['options'] ?? [], $path)) {
            $this->managedNodeSettingsMenu($id);
            return;
        }
        $hint = match ($field[3]) {
            'int' => $this->t('целое неотрицательное число', 'a non-negative integer'),
            'list' => $path === 'vpn_sources'
                ? $this->t('публичные IPv4/IPv6 через пробел, не больше 32; <code>-</code> очищает список', 'public IPv4/IPv6 addresses separated by spaces, at most 32; <code>-</code> clears the list')
                : $this->t('значения через пробел; <code>-</code> очищает список', 'space-separated values; <code>-</code> clears the list'),
            'json' => $this->t('JSON-массив пакетов: поля type, packet, delay. <code>[]</code> — список по умолчанию', 'a JSON array of packets with type, packet, delay. <code>[]</code> uses the default list'),
            default => $this->t('значение; <code>-</code> означает пустое поле', 'a value; <code>-</code> means an empty field'),
        };
        if ($limits = self::managedNodeAmneziaLimits($node['draft'] ?? $node['status']['options'] ?? [], $path)) $hint .= " ({$limits[0]}–{$limits[1]})";
        $this->exitPrompt($this->t($field[1], $field[2]) . ': ' . $hint, 'saveManagedNodeField', [$id, $path]);
    }

    private static function managedNodeAmneziaLimits(array $options, string $path): ?array
    {
        if (!str_starts_with($path, 'amnezia.parameters.')) return null;
        return array_merge(...ManagedNodeProfile::amneziaLimits($options['amnezia']['version'] ?? '3.1'))[substr($path, strlen('amnezia.parameters.'))] ?? null;
    }

    /** Same rule as the node's validator and the main bot's fingerprintRejected(). */
    private static function managedNodeFingerprintRejected(array $options, string $fingerprint): bool
    {
        $transport = $options['transport'] ?? '';
        if (in_array($transport, ['grpc', 'xhttp', 'trojan-grpc'], true)) return in_array($fingerprint, self::FINGERPRINTS_NO_H2, true);
        if ($transport !== 'reality') return false;
        if (in_array($fingerprint, self::REALITY_NO_TLS13, true)) return true;
        // Нода со старым кодом ещё может называть удалённый слот origin2.
        $mlkem = in_array($options['core'] ?? 'origin', ['origin', 'origin2'], true) || !empty($options['xray']['reality']['requireMlkem']);
        return $mlkem && !in_array($fingerprint, self::REALITY_FINGERPRINTS, true);
    }

    private static function managedNodeDirectLabel(array $options): string
    {
        return ($options['transport'] ?? '') === 'trojan-grpc' ? 'Trojan' : 'VLESS';
    }

    private function managedNodeFieldTitle(array $node, array $field): string
    {
        return $this->t('Ноды → ', 'Nodes → ') . self::esc($node['name']) . ' → '
            . $this->t(...ManagedNodeFields::GROUPS[$field[0]]) . ' → ' . $this->t($field[1], $field[2]);
    }

    private static function managedNodeCoreVersion(array $node, string $core): string
    {
        $version = $node['status']['cores'][$core] ?? '';
        return is_string($version) && preg_match('~^[0-9][A-Za-z0-9.+_-]{0,47}$~D', $version) ? $version : '';
    }

    private static function managedNodePayloadSniffing(array $options): bool
    {
        $sniffing = $options['xray']['sniffing'] ?? [];
        return ($sniffing['enabled'] ?? true) && empty($sniffing['metadataOnly']);
    }

    private static function managedNodeCoreSupports(array $node, array $options, string $minimum): bool
    {
        $core = $options['core'] ?? 'origin';
        $version = self::managedNodeCoreVersion($node, $core);
        // Older agents may lack the inventory. Keep the node's own check authoritative.
        if (!preg_match('~^[0-9]+\.[0-9]+\.[0-9]+~', $version, $match)) return $core !== 'origin3';
        return version_compare($match[0], $minimum, '>=');
    }

    private function managedNodeTorrentWarning(): string
    {
        return $this->t('Для блокировки BitTorrent включите Sniffing и выключите «Только метаданные».',
            'To block BitTorrent, enable Sniffing and turn off Metadata only.');
    }

    private function managedNodeValueLabel(string $id, string $path, $value): string
    {
        if ($path === 'amnezia.version') return $value ?? '3.1';
        if ($path === 'core') {
            $version = self::managedNodeCoreVersion($this->managedNodes()[$id] ?? [], $value);
            if ($version === '') $version = $this->t('версия неизвестна — обновите состояние', 'version unknown — refresh status');
            return ($value === 'fork' ? 'fork (SMUX) ' : 'XTLS ') . $version;
        }
        if (in_array($path, ['family', 'connect_family'], true)) return 'IPv' . $value;
        if ($path === 'transport') return ['reality'=>'REALITY', 'ws'=>'WebSocket + TLS', 'grpc'=>'gRPC + TLS', 'xhttp'=>'XHTTP + TLS', 'trojan-grpc'=>'Trojan + gRPC + TLS'][$value] ?? '—';
        return is_bool($value) ? ($value ? '✅' : '❌') : (is_array($value) ? (string) count($value) : ((string) $value !== '' ? (string) $value : '—'));
    }

    private function managedNodeDomainSummary(array $node): array
    {
        $options = $node['status']['options'] ?? [];
        $result = [];
        $domains = array_values(array_unique(array_filter([$options['domain'] ?? '', ...($options['domain_aliases'] ?? [])])));
        foreach (array_slice($domains, 0, 4) as $domain) {
            $result[] = '🌐 <code>' . self::esc((string) $domain) . '</code>';
        }
        if (count($domains) > 4) $result[] = $this->t('Все домены — в настройках доменов.', 'All domains are listed in domain settings.');
        $expiry = $node['status']['certificate']['expires'] ?? null;
        if (is_int($expiry) && $expiry > 0) $result[] = $this->t('Сертификат до: ', 'Certificate expires: ')
            . date('Y-m-d H:i', $expiry) . ' · ' . max(0, (int) floor(($expiry-time())/86400)) . $this->t(' дн.', ' days');
        elseif (($options['domain'] ?? '') && self::managedNodeUsesCertificate($options)) $result[] = $this->t('Срок сертификата: обновите состояние ноды.', 'Certificate expiry: refresh node status.');
        return $result;
    }

    private function managedNodeChoiceWrite(string $id, callable $edit): bool
    {
        try { $this->managedNodeDraftWrite($id, $edit); }
        catch (RuntimeException $error) {
            if (empty($this->managedNodes()[$id]['job'])) throw $error;
            $this->managedNodeMenu($id, $this->t('Дождитесь завершения текущего изменения.', 'Wait for the current change to finish.'));
            return false;
        }
        return true;
    }

    public function managedNodeChannel(string $id, string $channel): void
    {
        if (!in_array($channel, ['direct', 'wireguard', 'amnezia'], true)) return;
        if (!$this->managedNodeChoiceWrite($id, static function (&$node) use ($channel) {
            if (!$node || empty($node['connected']) || !empty($node['job'])) throw new RuntimeException('Node unavailable');
            if (!isset($node['draft'])) $node['draft_generation'] = $node['status']['generation'] ?? '';
            $options = $node['draft'] ?? $node['status']['options'];
            if ($channel === 'amnezia' && empty($options['amnezia']['active']) && !empty($options['amnezia']['rotation_days'])) $options['amnezia']['generated_at'] = time();
            foreach (['wireguard','amnezia'] as $name) {
                $options[$name]['active'] = $channel === $name;
                if ($channel === $name) $options[$name]['enabled'] = true;
            }
            $node['draft'] = $options;
        })) return;
        $this->managedNodeSettingsMenu($id, 'reserve');
    }

    // Нода проверяет сочетания, как только у неё есть ключи канала, даже если он выключен:
    // тогда набор полный. Отдельные поля ни разу не включённого канала правкам не мешают.
    private function managedNodeAmneziaProblem(array $options): string
    {
        $set = (array) ($options['amnezia']['parameters'] ?? []);
        $known = !empty($options['amnezia']['enabled']) || isset($set['Jc'], $set['S1'], $set['S2'], $set['H1'], $set['H4']);
        $conflict = $known ? ManagedNodeProfile::amneziaConflict($set) : '';
        return $conflict === '' ? '' : $this->t("Параметры AmneziaWG несовместимы: $conflict. Измените их или создайте новый набор по шаблону.",
            "Incompatible AmneziaWG parameters: $conflict. Change them or generate a new set from a template.");
    }

    private function managedNodeNetworkProblem(array $options, array $node): string
    {
        if (($options['warp_mode'] ?? 'off') === 'masque' && !self::managedNodeCoreSupports($node, $options, '26.10.10')) {
            return $this->managedNodeMasqueWarning();
        }
        if (($options['warp_mode'] ?? 'off') !== 'off' && (($options['family'] ?? 4) !== 4 || !empty($options['wireguard']['active']))) {
            return $this->t('Для WARP выберите выход IPv4 и канал VLESS, Trojan или AmneziaWG.', 'WARP requires IPv4 egress and a VLESS, Trojan or AmneziaWG uplink.');
        }
        if (($options['connect_family'] ?? 4) !== 6) return '';
        $network=$this->exitIpv6Network();
        if (empty($network['enabled']) || !filter_var($network['public'] ?? '',FILTER_VALIDATE_IP,FILTER_FLAG_IPV6)) {
            return $this->t('IPv6 для связи с нодой не подготовлен на основном сервере. Нужны публичный IPv6, маршрут и сеть контейнера Xray. Выберите IPv4 → IPv4 или IPv4 → IPv6; выход ноды по IPv6 от этого не зависит.',
                'IPv6 for the node link is not prepared on the main server. A public IPv6, route and Xray container network are required. Use IPv4 → IPv4 or IPv4 → IPv6; node IPv6 egress is independent.');
        }
        $source=inet_pton($network['public']);
        foreach (array_merge($node['status']['sources'] ?? [], $options['vpn_sources'] ?? []) as $allowed) {
            if (filter_var($allowed,FILTER_VALIDATE_IP,FILTER_FLAG_IPV6) && inet_pton($allowed)===$source) return '';
        }
        return sprintf($this->t('Публичный IPv6 основного сервера (%s) не разрешён на ноде. Добавьте его в «🛡 Серверы для VPN (без SSH)» и примените вместе с этим изменением. Firewall автоматически не открывается.',
            'The main server’s public IPv6 (%s) is not allowed on the node. Add it to “🛡 VPN servers (no SSH)” and apply it together with this change. The firewall is not opened automatically.'), $network['public']);
    }

    public function managedNodeNetwork(string $id, string $pair): void
    {
        if (!in_array($pair, ['44', '46', '64', '66'], true)) return;
        if (!$this->managedNodeChoiceWrite($id, static function (&$node) use ($pair) {
            if (!$node || empty($node['connected']) || !empty($node['job'])) throw new RuntimeException('Node unavailable');
            if (!isset($node['draft'])) $node['draft_generation'] = $node['status']['generation'] ?? '';
            $options = $node['draft'] ?? $node['status']['options'];
            $options['connect_family'] = (int) $pair[0]; $options['family'] = (int) $pair[1];
            $node['draft'] = $options;
        })) return;
        $this->managedNodeSettingsMenu($id, 'network');
    }

    public function managedNodeOwnDomain(string $id, string $action): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected'] || $node['job']) return;
        $options = $node['draft'] ?? $node['status']['options'] ?? [];
        if ($action === 'auto') {
            $ip = $node['status']['public4'] ?? '';
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $this->managedNodeSettingsMenu($id, 'domains', $this->t('Для автоматического домена нужен публичный IPv4 ноды.', 'An automatic domain needs the node’s public IPv4.')); return; }
            $this->managedNodeDraft($id, 'domain', str_replace('.', '-', $ip) . '.nip.io');
        } elseif ($action === 'own') {
            if (empty($options['domain'])) { $this->managedNodeSettingsMenu($id, 'domains', $this->t('Сначала задайте собственный домен ноды.', 'Set the node’s own domain first.')); return; }
            $this->managedNodeDraftWrite($id, static function (&$node) {
                if (!$node || empty($node['connected']) || !empty($node['job'])) throw new RuntimeException('Node unavailable');
                $options = $node['draft'] ?? $node['status']['options'];
                if (!ManagedNodeFields::fieldActive($options, 'mask') || empty($options['domain'])) return;
                if (!isset($node['draft'])) $node['draft_generation'] = $node['status']['generation'] ?? '';
                $options['mask'] = $options['domain']; $options['cover'] = true;
                $node['draft'] = $options;
            });
            $this->managedNodeSettingsMenu($id, 'reality');
        }
    }

    public function managedNodeChoice(string $id, string $path, string $value): void
    {
        $field = ManagedNodeFields::all()[$path] ?? null;
        if (!$field || $field[3] !== 'choice' || ($path === 'warp_mode' && empty($this->managedNodes()[$id]['status']['warp_egress']))) return;
        if ($path==='amnezia.version' && in_array($value,$field[4],true)) {
            $this->managedNodeDraftWrite($id, function (&$node) use ($value) {
                $options=$node['draft'] ?? $node['status']['options'];
                if (!isset($node['draft'])) $node['draft_generation']=$node['status']['generation'] ?? '';
                $params=$options['amnezia']['parameters'] ?? [];
                // Ключ header protection остаётся на ноде: отмечаем, что он уже есть,
                // и переход 3.0 ↔ 3.1 не меняет H1–H4 у выданных профилей.
                if ($params && str_starts_with($options['amnezia']['version'] ?? '3.1','3.')) $params['HeaderProtectionKey']='remote';
                $options['amnezia']['version']=$value;
                $template=self::awgTemplateForVer($options['amnezia']['template'] ?? 'standard_3',(int)$value);
                $params=$this->amneziaKeysForVersion($params,(int)$value,$template,static fn()=>'remote');
                unset($params['HeaderProtectionKey']);
                foreach (['H1','H2','H3','H4'] as $name) if (isset($params[$name])) {
                    $header=(string)$params[$name];
                    // The legacy generator accepts all uint32 headers; modern
                    // node ranges are bounded to signed int32 for clients.
                    if ($value!=='1.5' && !str_contains($header,'-') && (int)$header>2147483647) {
                        $fresh=$this->generateAmneziaKeys($template,static fn()=>'remote');
                        foreach (['H1','H2','H3','H4'] as $headerName) $params[$headerName]=(string)$fresh[$headerName];
                        break;
                    }
                    $params[$name]=$header;
                }
                $options['amnezia']['parameters']=$params;
                $options['amnezia']['template']=$template;
                if (!str_starts_with($value,'3.')) $options['amnezia']['keepalive']=(string)(int)($options['amnezia']['keepalive']??25);
                $node['draft']=$options;
            });
            $this->managedNodeSettingsMenu($id,'amnezia',$this->t('Версия и шаблон подготовлены. Ключи и состояние канала сохраняются. Нажмите «Применить».',
                'Version and template prepared. Keys and channel state stay unchanged. Choose Apply.'));
            return;
        }
        foreach ($field[4] as $choice) if ((string) $choice === $value) { $this->managedNodeDraft($id, $path, $choice); return; }
    }

    public function saveManagedNodeField($text, $id, $path): void
    {
        $field = ManagedNodeFields::all()[$path] ?? null;
        if (!$field || !is_string($text) || strlen($text) > 8192) return;
        $text = trim($text);
        try {
            $value = match ($field[3]) {
                'int' => preg_match('~^[0-9]{1,8}$~D', $text) ? (int) $text : null,
                'list' => $text === '-' ? [] : preg_split('~\s+~', $text),
                'json' => str_starts_with($text, '[') ? json_decode($text, true, 8, JSON_THROW_ON_ERROR) : null,
                'string' => $text === '-' ? '' : $text,
                default => null,
            };
            $this->managedNodeDraft($id, $path, $value);
        } catch (Throwable $error) {
            if ($path === 'vpn_sources') {
                $this->managedNodeVpnSourcesMenu($id, $this->t('Нужны публичные IPv4/IPv6 через пробел, не больше 32. Частные, локальные адреса и сети не принимаются. Настройки не изменены.',
                    'Enter public IPv4/IPv6 addresses separated by spaces, at most 32. Private or local addresses and networks are rejected. Settings were not changed.'));
                return;
            }
            $this->managedNodeSettingsMenu($id, $field[0], $this->t('Некорректное значение. Настройки не изменены.', 'Invalid value. Settings were not changed.'));
        }
    }

    private static function validateNodeChannelField(array $options, string $path, $value): void
    {
        if (preg_match('~^xray\.(?:dpi|finalmask)\.(.+)$~D', $path, $match)) {
            $limits = match ($match[1]) {
                'fragment.packets' => $value === 'tlshello' ? null : [1,65535],
                'fragment.length' => [1,16384],
                'fragment.delay' => [0,1000],
                'fragment.maxSplit' => $value === '' ? null : [1,4096],
                'noise.reset' => [1,86400],
                default => null,
            };
            if ($limits) XrayNoise::range($value, ...$limits);
        }
        if ($value !== '' && preg_match('~^amnezia\.parameters\.I[1-5]$~D', $path)) {
            // Keep the editor in sync with node_awg.signature before committing a draft.
            if (!preg_match('~^(?:<b 0x[0-9a-fA-F]+>|<r[cd]? (?:[0-9]{1,3}|0[0-9]{3}|1000)>|<t>)+$~D', $value)
                || substr_count($value, '<t>') > 1) throw new InvalidArgumentException('Invalid AmneziaWG signature');
            XrayNoise::expression($value);
        }
        if ($limits = self::managedNodeAmneziaLimits($options, $path)) {
            // В 1.5 заголовки H1–H4 — одно число. Поля J и S целые: у них диапазона не бывает.
            $range = ($options['amnezia']['version'] ?? '3.1') === '1.5' ? '' : '(?:-([0-9]{1,10}))?';
            if (!preg_match('~^([0-9]{1,10})' . $range . '$~D', (string) $value, $m) || (int) $m[1] < $limits[0]
                || (int) ($m[2] ?? $m[1]) < (int) $m[1] || (int) ($m[2] ?? $m[1]) > $limits[1]) {
                throw new InvalidArgumentException('Invalid AmneziaWG setting');
            }
        }
        if ($path === 'amnezia.keepalive') {
            XrayNoise::range($value, 0, 65535);
            // Выпавший 0 останавливает таймер keepalive до следующего пакета данных.
            if (preg_match('~^0+-~', (string) $value)) throw new InvalidArgumentException('Keepalive range must start at 1 or more');
            if (!str_starts_with($options['amnezia']['version'] ?? '3.1', '3.') && str_contains($value, '-')) {
                throw new InvalidArgumentException('Legacy keepalive must be fixed');
            }
        }
        if (in_array($path, ['wireguard.mtu','amnezia.mtu'], true) && ($value < 1280 || $value > 1420)
            || $path === 'wireguard.keepalive' && $value > 65535) {
            throw new InvalidArgumentException('Invalid channel setting');
        }
        if ($path === 'xray.sniffing.destOverride' && (count($value) > 3 || array_diff($value, ['http','tls','quic']))) {
            throw new InvalidArgumentException('Invalid sniffing protocol');
        }
        if (in_array($path, ['xray.sniffing.ipsExcluded','xray.sniffing.domainsExcluded'], true)) {
            foreach ($value as $item) {
                if ($item === '' || mb_strlen($item) > 253 || preg_match('~[\x00-\x1f]~', $item)
                    || $path === 'xray.sniffing.ipsExcluded' && !self::ipOrCidr($item)) {
                    throw new InvalidArgumentException('Invalid sniffing exclusion');
                }
            }
        }
    }

    private function managedNodeDraft(string $id, string $path, $value): void
    {
        $warning = '';
        $group = ManagedNodeFields::all()[$path][0];
        $this->managedNodeDraftWrite($id, function (&$node) use ($path, $value, &$warning, &$group) {
            if (!$node || empty($node['connected']) || !empty($node['job'])) throw new RuntimeException('Node unavailable');
            $options = $node['draft'] ?? $node['status']['options'] ?? [];
            // A reply or button can arrive after the transport has changed.
            if (!ManagedNodeFields::fieldActive($options, $path)) {
                $group = 'root';
                $warning = $this->t('Поле больше не активно. Черновик сохранён без изменений.', 'Inactive field. Draft unchanged.');
                return;
            }
            if ($value === true && ($path === 'xray.smux.brutal.enabled'
                || ($path === 'xray.smux.enabled' && !empty($options['xray']['smux']['brutal']['enabled'])))
                && $this->managedNodeBrutalBlocked($node)) {
                $warning = $this->managedNodeBrutalWarning();
                return;
            }
            $draft = ManagedNodeFields::change($options, $path, $value);
            self::validateNodeChannelField($draft, $path, $value);
            if (in_array($path, ['mask', 'cover'], true) && ($warning = $this->managedNodeMaskProblem($draft)) !== '') {
                $group = 'reality';
                return;
            }
            if (in_array($path, ['xray.dpi.noise.list', 'xray.finalmask.noise.list'], true)) {
                // The node stores editor fields verbatim. Core defaults must not repair incomplete input here.
                foreach ($value as $packet) {
                    if (!is_array($packet) || count($packet) !== 3 || empty($packet['type'])
                        || ($packet['packet'] ?? '') === '' || ($packet['delay'] ?? '') === '') {
                        throw new InvalidArgumentException('Invalid noise packet');
                    }
                }
                XrayNoise::settings([], $value);
            }
            if (in_array($path, ['xray.reality.minClientVer','xray.reality.maxClientVer'], true)) {
                $r = $draft['xray']['reality'];
                if (($value !== '' && (!self::realityClientVersionValid($value) || substr_count($value, '.') !== 2))
                    || !self::realityVersionsOrdered($r['minClientVer'] ?? '', $r['maxClientVer'] ?? '')) {
                    $warning = $this->t('Нужна версия вида 1.8.0. Минимум не должен превышать максимум.',
                        'Use a version such as 1.8.0. Minimum must not exceed maximum.');
                    return;
                }
            }
            if (!isset($node['draft'])) $node['draft_generation'] = $node['status']['generation'] ?? '';
            $node['draft'] = $draft;
        });
        if ($warning !== '') { $this->managedNodeSettingsMenu($id, $group, $warning); return; }
        if ($path === 'vpn_sources') { $this->managedNodeVpnSourcesMenu($id); return; }
        $this->managedNodeSettingsMenu($id, $group);
    }

    public function managedNodeDiscard(string $id, string $screen = ''): void
    {
        $this->managedNodeDraftWrite($id, static function (&$node) { unset($node['draft'], $node['draft_generation']); });
        if ($screen === 'vpn') { $this->managedNodeVpnSourcesMenu($id); return; }
        $this->managedNodeSettingsMenu($id);
    }

    /** Servers allowed to reach only the node's VPN ports; never SSH. */
    public function managedNodeVpnSourcesMenu(string $id, string $notice = ''): void
    {
        $node = $this->managedNodes()[$id] ?? null;
        if (!$node || !$node['connected']) { $this->managedNodesMenu(); return; }
        $applied = $node['status']['options']['vpn_sources'] ?? [];
        $text = [$this->t('Ноды → ', 'Nodes → ') . self::esc($node['name']) . $this->t(' → Серверы для VPN (без SSH)', ' → VPN servers (no SSH)'),
            $this->t('Публичные адреса других серверов (внешняя панель, ретранслятор), которым нода разрешает только VPN: TCP/443, а при включённых резервных каналах — UDP/51820 и UDP/51821. SSH им закрыт. Основной бот и администраторы задаются при установке ноды и здесь не нужны.',
                'Public addresses of other servers (an external panel, a relay) that the node allows to use VPN only: TCP/443 and, with backup channels enabled, UDP/51820 and UDP/51821. SSH stays closed to them. The main bot and administrators are set when the node is installed and are not needed here.'),
            $this->t('Применено на ноде:', 'Applied on the node:') . "\n<code>" . self::esc($applied ? implode("\n", $applied) : $this->t('список пуст', 'empty list')) . '</code>'];
        $data = [];
        if (isset($node['draft'])) {
            $draft = $node['draft']['vpn_sources'] ?? [];
            if ($draft !== $applied) $text[] = $this->t('В черновике:', 'In the draft:') . "\n<code>" . self::esc($draft ? implode("\n", $draft) : $this->t('список пуст', 'empty list')) . '</code>';
            $text[] = $this->t('«Применить» отправляет весь черновик настроек ноды, включая другие неприменённые правки. Нода проверит конфигурацию, основной бот — трафик; при отказе нода вернёт прежние правила.',
                'Apply sends the whole node settings draft, including other unapplied edits. The node validates the configuration and the main bot tests traffic; on failure the node restores the previous rules.');
        }
        if ($node['job']) $text[] = $this->t('⏳ На ноде выполняется изменение. Дождитесь его завершения.', '⏳ A change is in progress on the node. Wait for it to finish.');
        else {
            $data[] = [['text' => $this->t('✏️ Изменить список', '✏️ Edit list'), 'callback_data' => "/nodeEdit $id vpn_sources"]];
            if (isset($node['draft'])) $data[] = [['text' => $this->t('✅ Применить', '✅ Apply'), 'callback_data' => "/nodeApply $id"],
                ['text' => $this->t('Отменить правки', 'Discard edits'), 'callback_data' => "/nodeDiscard $id vpn"]];
        }
        if ($notice !== '') $text[] = self::esc($notice);
        $data[] = $this->menuHelpButton('nodeconfig', $id.'_vpn');
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => "/node $id"]];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n\n", $text), $data);
    }

    public function managedNodeApply(string $id): void
    {
        try {
            $node = $this->managedNodes()[$id] ?? null;
            if (!$node || !isset($node['draft'])) {
                // Повторное нажатие или старое сообщение: черновик уже отправлен либо отменён.
                $this->managedNodeMenu($id, $node && !$node['job'] ? $this->t('Черновика настроек нет, применять нечего.', 'There is no settings draft to apply.') : '');
                return;
            }
            $problem = $this->managedNodeMaskProblem($node['draft']);
            if ($problem !== '') { $this->managedNodeSettingsMenu($id, 'reality', $problem); return; }
            if (($node['draft']['domain'] ?? '') === '' && self::managedNodeUsesCertificate($node['draft'])) {
                $this->managedNodeSettingsMenu($id, 'domains', $this->t('Нужен домен ноды: для WebSocket, gRPC, XHTTP, Trojan и заглушки на него выпускается сертификат. Откройте «Свой домен», введите имя или выберите nip.io.',
                    'A node domain is required: WebSocket, gRPC, XHTTP, Trojan and the cover use its certificate. Open Own domain, then enter a name or choose nip.io.'));
                return;
            }
            $problem=$this->managedNodeNetworkProblem($node['draft'],$node);
            if ($problem !== '') { $this->managedNodeSettingsMenu($id,'network',$problem); return; }
            $problem = $this->managedNodeAmneziaProblem($node['draft']);
            if ($problem !== '') { $this->managedNodeSettingsMenu($id, 'amnezia', $problem); return; }
            $problem = $this->managedNodeMaskRefusal($node);
            if ($problem !== '') { $this->managedNodeSettingsMenu($id, 'reality', $problem); return; }
            $this->managedNodeSubmitDraft($id);
            $this->managedNodeMenu($id);
        } catch (Throwable $error) {
            if ($error instanceof DomainException && in_array($error->getMessage(), ['dpi_exp','finalmask_exp'], true)) {
                $client = $error->getMessage() === 'dpi_exp';
                $this->managedNodeSettingsMenu($id, $client ? 'dpi' : 'finalmask', $client
                    ? $this->t('Для UDP noise exp нужен Xray 26.9.30 или новее на основном боте. Проверьте его ядро.',
                        'UDP noise exp requires Xray 26.9.30 or later on the main bot. Check its core.')
                    : $this->t('Для UDP noise exp выберите на ноде Xray 26.9.30 или новее.',
                        'Select Xray 26.9.30 or later on the node for UDP noise exp.'));
                return;
            }
            if ($error instanceof DomainException && $error->getMessage() === 'torrent_sniffing') {
                $this->managedNodeSettingsMenu($id, 'sniffing');
                return;
            }
            if ($error instanceof DomainException && in_array($error->getMessage(), ['smux_fork', 'xhttp_fork'], true)) {
                $this->managedNodeSettingsMenu($id, substr($error->getMessage(), 0, -5), sprintf($this->t(
                    'SMUX и Mux.Cool работают, только когда ядро fork выбрано и на ноде, и на основном боте. Сейчас на ноде — %s, на основном боте — %s. Выберите fork на обоих серверах или выключите мультиплексор.',
                    'SMUX and Mux.Cool work only with the fork core on both the node and the main bot. Now the node uses %s and the main bot uses %s. Select fork on both servers or disable multiplexing.'),
                    $this->managedNodes()[$id]['draft']['core'] ?? 'origin', $this->xrayCoreSelection()));
                return;
            }
            if ($error instanceof DomainException && $error->getMessage() === 'brutal_unavailable') {
                $this->managedNodeSettingsMenu($id, 'smux', $this->managedNodeBrutalWarning());
                return;
            }
            $this->managedNodeSettingsMenu($id, 'root', ($this->nodeRoutesError($error) ?: $this->t('Изменение не принято. Проверьте совместимость настроек и доступность SSH.',
            'The change was not accepted. Check option compatibility and SSH availability.')) . $this->t(' Черновик сохранён.', ' The draft is kept.')); }
    }

}
