<?php

trait BotFullDns
{
    /** auto: relay profiles send DoH inside the VPN, other profiles connect to the controller directly. */
    public const FULL_DNS_ROUTES = ['auto', 'tunnel', 'direct', 'off'];
    public const FULL_DNS_NGINX = '10.10.0.2:10443';
    public const FULL_DNS_SERVER_TAG = 'vpnbot-full-doh';
    public const FULL_DNS_RULE = 'vpnbot:exit:full-doh:';
    /** Tunnel DoH dials this port on the controller's own name or address. Nothing listens there,
     * so the controller-side rule never captures other traffic of a full user (sites, MTProxy on 443). */
    public const FULL_DNS_TUNNEL_PORT = 10443;

    public static function fullDnsRoute(array $pac): string
    {
        $route = $pac['full_dns_route'] ?? 'auto';
        return in_array($route, self::FULL_DNS_ROUTES, true) ? $route : 'auto';
    }

    /** Profiles use the tunnel only after the controller's Xray carries the rule that receives it. */
    public static function fullDnsServerActive(array $xray): bool
    {
        foreach ((array) ($xray['routing']['rules'] ?? []) as $rule) {
            if (is_array($rule) && str_starts_with((string) ($rule['ruleTag'] ?? ''), self::FULL_DNS_RULE)) return true;
        }
        return false;
    }

    public static function fullDnsTunnel(array $pac, bool $relayed): bool
    {
        $route = self::fullDnsRoute($pac);
        return $route === 'tunnel' || ($route === 'auto' && $relayed);
    }

    /**
     * Keep all application lookups on the controller. Pin its TLS name before resolving anything.
     * With $tunnel the same DoH request travels inside the profile's VPN connection; the controller's
     * Xray hands it to its own nginx, so a relay works where the main address is unreachable.
     */
    private function applyFullDns(array &$profile, string $type, array $pac, string $uid, string $hash, int $outboundIndex = 0, bool $tunnel = false): bool
    {
        $ip = (string) $this->ip;
        $domains = $this->dnsDomains($pac);
        $host = $domains[0] ?? $ip;
        $ipHost = filter_var($host, FILTER_VALIDATE_IP) !== false;
        if ((!$ipHost && !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) || !filter_var($ip, FILTER_VALIDATE_IP) || $uid === '') return false;
        $path = '/dns-query' . $hash . '/' . $this->dohClientId($uid);
        $literal = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        $authority = str_contains($host, ':') ? '[' . $host . ']' : $host;
        $url = 'https://' . $authority . $path;
        $tunnelUrl = 'https://' . $authority . ':' . self::FULL_DNS_TUNNEL_PORT . $path;
        $hosts = $ipHost ? [] : [$host => $ip];
        if (!empty($pac['relays'])) $hosts += $this->relayTemplateData($pac)['hosts'];
        if ($type === 'v2ray') {
            $ownTags = ['vpnbot-full-doh-transport', 'vpnbot-full-dns'];
            $out = $profile['outbounds'][$outboundIndex] ?? [];
            $carrier = (string) ($out['tag'] ?? '');
            if ($carrier === '' || in_array($carrier, $ownTags, true) || !in_array($out['protocol'] ?? '', ['vless', 'vmess', 'trojan'], true)) return false;
            $profile['outbounds'] = array_values(array_filter($profile['outbounds'] ?? [], static fn($o) => !in_array($o['tag'] ?? '', $ownTags, true)));
            $profile['dns'] = ['servers' => [$tunnel ? $tunnelUrl : $url], 'disableFallback' => true, 'tag' => 'vpnbot-full-doh'];
            if ($hosts) $profile['dns']['hosts'] = $hosts;
            // Direct: pin the HTTPS connection without changing its TLS server name.
            // Tunnel: the carrier sends the same verified HTTPS request to the controller.
            if (!$tunnel) $profile['outbounds'][] = ['tag'=>'vpnbot-full-doh-transport', 'protocol'=>'freedom', 'settings'=>['redirect'=>$literal . ':443']];
            // Xray's built-in DoH handles A/AAAA. Forward other wire queries inside the authenticated VPN to AdGuard.
            $profile['outbounds'][] = ['tag'=>'vpnbot-full-dns', 'protocol'=>'dns', 'streamSettings'=>['sockopt'=>['dialerProxy'=>$carrier]],
                'settings'=>['address'=>'10.10.0.5','port'=>53,'nonIPQuery'=>'skip']];
            $profile['routing']['rules'] = array_merge([
                ['type'=>'field','inboundTag'=>['vpnbot-full-doh'],'outboundTag'=>$tunnel ? $carrier : 'vpnbot-full-doh-transport'],
                ['type'=>'field','network'=>'tcp,udp','port'=>53,'outboundTag'=>'vpnbot-full-dns'],
            ], array_filter($profile['routing']['rules'] ?? [], static fn($r) => !in_array($r['outboundTag'] ?? '', $ownTags, true)
                && ($r['inboundTag'] ?? null) !== ['vpnbot-full-doh']));
            return true;
        }
        if ($type === 'clash') {
            $central = [$url . '#DIRECT'];
            $lookup = $central;
            if ($tunnel) {
                // Mihomo decodes the fragment and then splits it on '&' and '='. A name it cannot
                // carry keeps the strict direct route; an unknown name would bind a network interface.
                $carrier = $profile['proxies'][$outboundIndex]['name'] ?? null;
                if (is_string($carrier) && $carrier !== '' && !preg_match('~[&=]~', $carrier)) $lookup = [$tunnelUrl . '#' . rawurlencode($carrier)];
            }
            $dns = $profile['dns'] ?? [];
            unset($dns['fallback'], $dns['fallback-filter'], $dns['nameserver-policy'], $dns['proxy-server-nameserver-policy'], $dns['hosts']);
            $oldHosts = (array) ($profile['hosts'] ?? []) + (array) ($profile['dns']['hosts'] ?? []);
            foreach ($profile['proxies'] ?? [] as $proxy) {
                $endpoint = $proxy['server'] ?? '';
                if (is_string($endpoint) && isset($oldHosts[$endpoint])) $hosts += [$endpoint => $oldHosts[$endpoint]];
            }
            if ($hosts) $profile['hosts'] = $hosts;
            else unset($profile['hosts']);
            // Application lookups follow $lookup. Endpoint bootstrap stays outside the tunnel: it cannot
            // depend on the connection it is about to open, and hosts already pin the known endpoints.
            $profile['dns'] = ['enable' => true, 'use-hosts' => true, 'use-system-hosts' => false, 'enhanced-mode' => 'redir-host',
                'nameserver' => $lookup, 'direct-nameserver' => $lookup, 'proxy-server-nameserver' => $central,
                // Mihomo requires a literal IP for bootstrap. The main name already has a hosts entry.
                'default-nameserver' => ['https://' . $literal . $path . '#DIRECT'], 'respect-rules' => false,
                'direct-nameserver-follow-policy' => false] + $dns;
            return true;
        }
        $dns = $profile['dns'] ?? [];
        $hostsTag = 'vpnbot-full-dns-hosts';
        $mainTag = 'vpnbot-full-dns';
        $bootTag = 'vpnbot-full-dns-bootstrap';
        $detour = '';
        $carrier = $profile['outbounds'][$outboundIndex] ?? [];
        // appendXrayProtocols moves the primary VPN into its selector. Keep
        // strict DNS pinned to that actual transport, even after a UI switch.
        if ($tunnel && ($carrier['type'] ?? '') === 'selector') {
            $primary = $carrier['default'] ?? null;
            if (is_string($primary) && in_array($primary, (array) ($carrier['outbounds'] ?? []), true)) {
                foreach ($profile['outbounds'] as $candidate) {
                    if (($candidate['tag'] ?? '') === $primary && in_array($candidate['type'] ?? '', ['vless', 'trojan'], true)) {
                        $carrier = $candidate;
                        break;
                    }
                }
            }
        }
        if ($tunnel && is_string($carrier['tag'] ?? null) && $carrier['tag'] !== '' && is_string($carrier['server'] ?? null)) $detour = $carrier['tag'];
        $tunnel = $detour !== '';
        $pins = [];
        foreach ($hosts as $name => $addresses) $pins[$this->hostCanon($name)] = $addresses;
        $cdn = $this->hostCanon((string) ($pac['linkdomain'] ?? ''));
        foreach ($domains as $alias) {
            $name = $this->hostCanon($alias);
            if ($name !== $cdn && filter_var($name, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) && !filter_var($name, FILTER_VALIDATE_IP)) {
                $pins[$name] ??= $ip;
            }
        }
        // A dialer with an explicit resolver bypasses DNS routing rules. Use the known
        // address for the bot's own HTTPS downloads and directly dialled VPN endpoints.
        foreach ($profile['route']['rule_set'] ?? [] as $i => $set) {
            if (!is_string($set['url'] ?? null) || !is_array($set['http_client'] ?? null) || !empty($set['http_client']['detour'])) continue;
            $url = parse_url($set['url']);
            if (str_starts_with($url['path'] ?? '', '/pac' . $hash . '/') && isset($pins[$this->hostCanon($url['host'] ?? '')])) {
                $profile['route']['rule_set'][$i]['http_client']['domain_resolver'] = $hostsTag;
            }
        }
        $boot = false;
        foreach ($profile['outbounds'] ?? [] as $i => $outbound) {
            $server = $outbound['server'] ?? null;
            if (!is_string($server) || !empty($outbound['detour'])) continue;
            $resolver = $outbound['domain_resolver'] ?? null;
            if (isset($pins[$this->hostCanon($server)])) {
                $profile['outbounds'][$i]['domain_resolver'] = is_array($resolver) ? ['server' => $hostsTag] + $resolver : $hostsTag;
            } elseif ($tunnel && !filter_var(trim($server, '[]'), FILTER_VALIDATE_IP)) {
                // An endpoint resolved through its own tunnel never connects. Bootstrap it directly.
                $profile['outbounds'][$i]['domain_resolver'] = is_array($resolver) ? ['server' => $bootTag] + $resolver : $bootTag;
                $boot = true;
            }
        }
        $tags = [$mainTag];
        foreach ($dns['servers'] ?? [] as $server) {
            if (!is_array($server)) continue;
            if (!empty($server['tag'])) $tags[] = $server['tag'];
        }
        // Existing outbound/domain_resolver and DNS rules can refer to any of the old tags.
        $servers = $pins ? [['type' => 'hosts', 'tag' => $hostsTag, 'predefined' => $pins]] : [];
        $https = ['type' => 'https', 'server' => $host, 'path' => $path] + ($ipHost ? [] : ['domain_resolver' => $hostsTag]);
        foreach (array_unique($tags) as $tag) {
            if ($tag === $hostsTag || $tag === $bootTag) continue;
            $servers[] = ['tag' => $tag] + $https + ($detour !== '' ? ['server_port' => self::FULL_DNS_TUNNEL_PORT, 'detour' => $detour] : []);
        }
        if ($boot) $servers[] = ['tag' => $bootTag] + $https;
        // Keep local rejection rules (e.g. disabled query types). Static answers and fake IPs would skip filtering.
        $rules = array_values(array_filter($dns['rules'] ?? [], static fn($rule) =>
            is_array($rule) && ($rule['action'] ?? '') === 'reject'));
        if ($hosts) $rules[] = ['domain' => array_keys($hosts), 'action' => 'route', 'server' => $hostsTag];
        $profile['dns'] = ['servers' => $servers, 'rules' => $rules, 'final' => $mainTag, 'reverse_mapping' => true] + $dns;
        $profile['route']['default_domain_resolver'] = $mainTag;
        return true;
    }

    public function exitDnsBackup(bool $enable, bool $routeMenu = false): void
    {
        if (!$this->admin) return;
        $this->pacConfUpdate(static function (&$pac) use ($enable) {
            if ($enable) $pac['full_dns_backup'] = true;
            else unset($pac['full_dns_backup']);
        });
        $routeMenu ? $this->exitDnsRouteMenu($enable
            ? $this->t('Резерв включён: публичный AdGuard DNS ответит, если AdGuard Home недоступен. Ваши локальные фильтры на резерве не действуют.', 'Backup on: public AdGuard DNS answers when AdGuard Home is unavailable. Your local filters do not apply on the backup.')
            : $this->t('Резерв выключен: при отказе AdGuard Home запросы полных профилей остановятся.', 'Backup off: full-profile lookups stop when AdGuard Home fails.'))
        : $this->exitNodesMenu($enable
            ? $this->t('При недоступности AdGuard запросы полных профилей сможет принять публичный AdGuard DNS. Ваши локальные фильтры на резерве недоступны.', 'Public AdGuard DNS can answer full profiles when AdGuard is unavailable. Local filters are unavailable on the backup.')
            : $this->t('Строгий AdGuard. При отказе DNS запросы полных профилей остановятся.', 'Strict AdGuard. DNS queries from full profiles stop on failure.'));
    }

    public function fullDnsRouteLabel(string $route): string
    {
        return match ($route) {
            'tunnel' => $this->t('через туннель', 'through the tunnel'),
            'direct' => $this->t('напрямую к серверу', 'direct to the server'),
            'off' => $this->t('строгий DNS выключен', 'strict DNS off'),
            default => $this->t('авто', 'auto'),
        };
    }

    public function exitDnsRouteMenu(string $notice = ''): void
    {
        if (!$this->admin) return;
        $pac = $this->getPacConf();
        $route = self::fullDnsRoute($pac);
        $backup = !empty($pac['full_dns_backup']);
        $text = [$this->t('<b>DNS полных профилей</b>', '<b>Full-profile DNS</b>'),
            $this->t("Касается пользователей с полным выходом через узел. Запросы идут в AdGuard Home этого сервера по DoH с идентификатором клиента: фильтры и журнал работают для каждого пользователя.

"
                . "<b>Авто</b> (рекомендуется) — профиль через релей отправляет DNS внутри VPN-соединения через тот же релей, остальные профили — напрямую на адрес сервера.
"
                . "<b>Через туннель</b> — все профили отправляют DNS внутри VPN. Нужен, если основной адрес сервера недоступен из сети пользователя.
"
                . "<b>Напрямую</b> — DoH всегда идёт на адрес основного сервера, минуя туннель. Профиль через релей в сети, где основной адрес закрыт, останется без DNS.
"
                . "<b>Выключить строгий DNS</b> — профили получают DNS из шаблона. Возможна утечка запросов к DNS провайдера или публичным резолверам; фильтры AdGuard не гарантированы.

"
                . "Туннель включается в профилях, когда сервер подготовит приём (обычно в течение нескольких минут); до этого профили получают прямой режим.\n"
                . "Во всех строгих режимах системный DNS устройства не используется. Резерв: при недоступности AdGuard Home сервер может ответить через публичный AdGuard DNS (кнопка ниже). Без резерва запросы при отказе останавливаются, утечки нет.

"
                . "После смены режима пользователи должны обновить подписку.",
                "Applies to users with a full exit through a node. Lookups go to this server’s AdGuard Home over DoH with a client ID, so filters and the query log work per user.

"
                . "<b>Auto</b> (recommended): relay profiles send DNS inside the VPN connection through the same relay; other profiles connect to the server address directly.
"
                . "<b>Through the tunnel</b>: every profile sends DNS inside the VPN. Use it when the main server address is unreachable from users’ networks.
"
                . "<b>Direct</b>: DoH always goes to the main server address outside the tunnel. A relay profile on a network that blocks the main address has no DNS.
"
                . "<b>Strict DNS off</b>: profiles use the template DNS. Lookups may leak to the ISP or public resolvers; AdGuard filters are not guaranteed.

"
                . "Profiles switch to the tunnel once the server is ready to receive it, usually within minutes; until then they get the direct mode.\n"
                . "Strict modes never use the device’s system DNS. Backup: when AdGuard Home is unavailable the server can answer through public AdGuard DNS (button below). Without backup lookups stop on failure, with no leak.

"
                . "Users must refresh their subscription after a change.")];
        if ($notice !== '') $text[] = "\n<b>" . self::esc($notice) . '</b>';
        $data = [];
        foreach (self::FULL_DNS_ROUTES as $value) {
            $data[] = [['text' => ($value === $route ? '🔘 ' : '⚪ ') . $this->fullDnsRouteLabel($value), 'callback_data' => '/exitDnsRoute ' . $value]];
        }
        $data[] = [['text' => ($backup ? '✅ ' : '⬜ ') . $this->t('Резерв: публичный AdGuard DNS', 'Backup: public AdGuard DNS'), 'callback_data' => '/exitDnsBackup ' . ($backup ? '0' : '1') . ' route']];
        $data[] = $this->menuHelpButton('exitnodes', 'dns');
        $data[] = [['text' => $this->i18n('back'), 'callback_data' => '/exits']];
        $this->update($this->input['chat'], $this->input['message_id'], implode("\n", $text), $data);
    }

    public function exitDnsRoute(string $route): void
    {
        if (!$this->admin || !in_array($route, self::FULL_DNS_ROUTES, true)) return;
        $old = self::fullDnsRoute($this->getPacConf());
        if ($old === $route) { $this->exitDnsRouteMenu(); return; }
        // The controller-side route needs nginx's internal TLS listener. Prepare it before profiles use it.
        if (in_array($route, ['auto', 'tunnel'], true) && !$this->ensureNginxPhpMultipartGuard()) {
            $this->exitDnsRouteMenu($this->t('Не удалось подготовить внутренний TLS-вход nginx. Режим не изменён.', 'Could not prepare nginx’s internal TLS listener. The mode is unchanged.'));
            return;
        }
        // Xray reloads only when the controller-side rule appears or disappears.
        $reload = in_array($old, ['auto', 'tunnel'], true) !== in_array($route, ['auto', 'tunnel'], true);
        $error = $this->applyExitTransaction(static function (array &$p) use ($route) {
            if ($route === 'auto') unset($p['full_dns_route']);
            else $p['full_dns_route'] = $route;
            return '';
        }, false, static fn() => $reload);
        if ($error !== '') { $this->exitDnsRouteMenu($this->exitError($error)); return; }
        $this->exitDnsRouteMenu($this->t('Режим: ', 'Mode: ') . $this->fullDnsRouteLabel($route) . $this->t('. Попросите пользователей обновить подписку.', '. Ask users to refresh their subscription.'));
    }

    /** Cron: once nginx has its internal listener, add (or drop) the controller-side rule to match the route. */
    public function ensureFullDnsServerRoute(): void
    {
        $this->withLock('xray', function () {
            $x = $this->getXray();
            if (!is_array($x['inbounds'][0]['settings']['clients'] ?? null)) return;
            $next = $x;
            $this->ensureWgGuard($next);
            if (self::fullDnsServerActive($next) !== self::fullDnsServerActive($x)) $this->restartXray($x);
        }, 20);
    }

    /** Server side of the tunnel route: a full user's DoH to this controller reaches nginx locally, not the exit node. */
    public function fullDnsServerRules(array $fullUsers): array
    {
        if (!$fullUsers || !in_array(self::fullDnsRoute($pac = $this->getPacConf()), ['auto', 'tunnel'], true)
            || !str_contains((string) @file_get_contents($this->protocolNginxFile), 'listen ' . self::FULL_DNS_NGINX . ' ssl')) return [];
        $rules = [];
        $cdn = $this->hostCanon((string) ($pac['linkdomain'] ?? ''));
        $domains = [];
        foreach ($this->dnsDomains($pac) as $domain) {
            $name = $this->hostCanon($domain);
            if ($name !== $cdn && !filter_var($name, FILTER_VALIDATE_IP) && filter_var($name, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) $domains[] = 'full:' . $name;
        }
        // Xray refuses to start when two rules share a ruleTag.
        $base = ['type' => 'field', 'user' => array_values($fullUsers), 'network' => 'tcp', 'port' => (string) self::FULL_DNS_TUNNEL_PORT, 'outboundTag' => self::FULL_DNS_SERVER_TAG];
        if ($domains) $rules[] = ['ruleTag' => self::FULL_DNS_RULE . 'domain'] + $base + ['domain' => array_values(array_unique($domains))];
        if (filter_var((string) $this->ip, FILTER_VALIDATE_IP)) $rules[] = ['ruleTag' => self::FULL_DNS_RULE . 'ip'] + $base + ['ip' => [(string) $this->ip]];
        return $rules;
    }

    public static function fullDnsServerOutbound(): array
    {
        [$ip, $port] = explode(':', self::FULL_DNS_NGINX);
        return ['tag' => self::FULL_DNS_SERVER_TAG, 'protocol' => 'freedom', 'settings' => ['redirect' => self::FULL_DNS_NGINX,
            'finalRules' => [['action' => 'allow', 'network' => 'tcp', 'port' => $port, 'ip' => [$ip . '/32']], ['action' => 'block', 'ip' => ['0.0.0.0/0', '::/0']]]]];
    }

    /** Internal TLS without the PROXY protocol: ShadowTLS and the tunnel DNS route connect here. */
    public static function nginxInternalTls(string $text): string
    {
        return (string) preg_replace_callback('~^([ \t]*)listen 10\\.10\\.0\\.2:443 ssl proxy_protocol([^;\r\n]*);([ \t]*\r?\n)(?![ \t]*listen 10\\.10\\.0\\.2:10443 ssl)~m',
            static fn($m) => $m[0] . $m[1] . 'listen 10.10.0.2:10443 ssl' . (str_contains($m[2], 'default_server') ? ' default_server' : '') . ";\n", $text);
    }

    /**
     * AdGuard trusts X-Real-IP from nginx and allows internal networks (10.10.0.0/24, WireGuard,
     * OpenConnect) without a ClientID. nginx's internal peers are containers that relay other people's
     * traffic: the Reality and ShadowTLS fallbacks forward unauthenticated probes, the tunnel route
     * forwards full users. For DoH such a peer is reported as an address from the discard-only prefix
     * (RFC 6666), so only a valid ClientID admits the request. Real client addresses restored from the
     * PROXY protocol stay as they are. Every address header AdGuard reads is set by nginx, so a client
     * cannot supply its own.
     */
    public const DOH_INTERNAL_PEER = '100::1';

    public static function nginxDohPeer(string $text): string
    {
        $text = self::nginxInternalGuard($text);
        if (!str_contains($text, '$vpnbot_doh_peer {')) {
            $block = <<<'NGINX'
    # DoH: an internal peer is a relaying container, not a client. AdGuard allows internal
    # networks without a ClientID, so it receives a discard-only address instead (RFC 6666).
    geo $vpnbot_doh_internal_peer {
        default 0;
        127.0.0.0/8 1;
        10.0.0.0/8 1;
        172.16.0.0/12 1;
        192.168.0.0/16 1;
        ::1/128 1;
        fc00::/7 1;
        fe80::/10 1;
    }
    map $vpnbot_doh_internal_peer $vpnbot_doh_peer {
        default $remote_addr;
        1 100::1;
    }

NGINX;
            $text = (string) preg_replace('~^http[ \t]*\{[ \t]*\r?\n~m', '$0' . $block, $text, 1);
        }
        return (string) preg_replace_callback('~^([ \t]*(?:\#[ \t]*)?)location /dns-query[0-9a-zA-Z]* \{.*?^[ \t]*(?:\#[ \t]*)?\}~ms', static function ($m) {
            $b = (string) preg_replace('~(proxy_set_header[ \t]+X-(?:Real-IP|Forwarded-For|Forwarded-Host)[ \t]+)\$remote_addr;~', '$1$vpnbot_doh_peer;', $m[0]);
            // AdGuard (dnsproxy) reads CF-Connecting-IP and True-Client-IP before X-Real-IP, and nginx
            // passes client headers on: "CF-Connecting-IP: 10.10.0.5" admitted anyone without a ClientID.
            if (str_contains($b, 'CF-Connecting-IP')) return $b;
            return (string) preg_replace('~^([ \t]*(?:\#[ \t]*)?)(proxy_set_header[ \t]+X-Real-IP[ \t]+\$vpnbot_doh_peer;)[ \t]*$~m',
                "$1$2\n$1proxy_set_header CF-Connecting-IP \$vpnbot_doh_peer;\n$1proxy_set_header True-Client-IP \$vpnbot_doh_peer;\n$1proxy_set_header Forwarded \"\";", $b, 1);
        }, $text);
    }

    /** nginx only dispatches here on a transport or service failure of the primary DoH endpoint. */
    public function fullDnsBackupAllowed(string $id): bool
    {
        if (!preg_match('~^doh-[a-f0-9]{16}$~D', $id) || empty($this->getPacConf()['full_dns_backup'])) return false;
        foreach ($this->getXray()['inbounds'][0]['settings']['clients'] ?? [] as $index => $client) {
            if (!is_array($client) || empty($client['id']) || !preg_match('~^[a-f0-9]{8}$~D', self::exitFullId($client))) continue;
            if (hash_equals($this->dohClientId((string) ($client['id'] ?? '')), $id)
                && $this->deviceClientUsable($client, $index)) return true;
        }
        return false;
    }

    /** Input and output are bounded DNS wire messages. No client headers, URL or client ID reach the backup. */
    public static function fullDnsQuestion(string $method, string $contentType, mixed $encoded, string $body): ?string
    {
        if ($method === 'GET' && is_string($encoded) && strlen($encoded) <= 87380 && preg_match('~^[a-zA-Z0-9_-]+$~D', $encoded)) {
            $body = base64_decode(strtr($encoded, '-_', '+/'), true);
        } elseif ($method !== 'POST' || strtolower(trim(explode(';', $contentType)[0])) !== 'application/dns-message') {
            return null;
        }
        if (!is_string($body) || strlen($body) < 17 || strlen($body) > 65535 || (ord($body[2]) & 0xf8) !== 0
            || substr($body, 4, 6) !== "\x00\x01\x00\x00\x00\x00") return null;
        $end = strlen($body);
        $offset = 12;
        do {
            if ($offset >= $end || $offset - 12 >= 255) return null;
            $label = ord($body[$offset++]);
            if ($label > 63) return null;
            $offset += $label;
        } while ($label !== 0);
        if ($offset + 4 > $end || substr($body, $offset + 2, 2) !== "\x00\x01") return null;
        $offset += 4;
        $additional = unpack('n', substr($body, 10, 2))[1];
        if ($additional === 0) return $offset === $end ? $body : null;
        // Forward only the EDNS UDP size and DNSSEC-OK flag. ECS, cookies and padding belong to the first hop.
        if ($additional !== 1 || $end < $offset + 11 || substr($body, $offset, 3) !== "\x00\x00\x29"
            || $body[$offset + 6] !== "\x00"
            || $end !== $offset + 11 + unpack('n', substr($body, $offset + 9, 2))[1]) return null;
        return substr($body, 0, $offset + 5) . "\x00\x00" . chr(ord($body[$offset + 7]) & 0x80) . "\x00\x00\x00";
    }

    public function fullDnsBackupReply(string $wire): ?string
    {
        $response = '';
        $ch = curl_init('https://dns.adguard-dns.com/dns-query');
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => $wire, CURLOPT_HTTPHEADER => ['Content-Type: application/dns-message', 'Accept: application/dns-message'],
            CURLOPT_RESOLVE => ['dns.adguard-dns.com:443:94.140.14.14'], CURLOPT_PROXY => '', CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2, CURLOPT_TIMEOUT => 5,
            CURLOPT_WRITEFUNCTION => static function ($ch, string $part) use (&$response): int {
                if (strlen($response) + strlen($part) > 65535) return 0;
                $response .= $part;
                return strlen($part);
            },
        ]);
        if (curl_exec($ch) === false || curl_getinfo($ch, CURLINFO_RESPONSE_CODE) !== 200
            || strtolower(trim(explode(';', (string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE))[0])) !== 'application/dns-message'
            || strlen($response) < 12 || (ord($response[2]) & 0x80) === 0 || substr($wire, 0, 2) !== substr($response, 0, 2)) return null;
        return $response;
    }

    public function serveFullDnsBackup(string $id): void
    {
        header('Cache-Control: no-store');
        if (($_SERVER['HTTP_X_VPNBOT_DNS_BACKUP'] ?? '') !== '1' || !$this->fullDnsBackupAllowed($id)) {
            http_response_code(503);
            return;
        }
        $wire = self::fullDnsQuestion($_SERVER['REQUEST_METHOD'], $_SERVER['CONTENT_TYPE'] ?? '', $_GET['dns'] ?? null,
            (string) file_get_contents('php://input', false, null, 0, 65536));
        if ($wire === null) { http_response_code(400); return; }
        $answer = $this->fullDnsBackupReply($wire);
        if ($answer === null) { http_response_code(503); return; }
        header('Content-Type: application/dns-message');
        echo $answer;
    }

    public static function nginxFullDnsBackup(string $text): string
    {
        return (string) preg_replace_callback('~^([ \t]*(?:\#[ \t]*)?)location (/dns-query[0-9a-zA-Z]*) \{\r?\n(?![^\n]*vpnbot-full-dns)~m', static function ($m) {
            $prefix = $m[1];
            $backup = ['    # vpnbot-full-dns', '    proxy_intercept_errors on;', '    error_page 502 503 504 = @vpnbot_full_dns_backup;', '    proxy_connect_timeout 3s;', '    proxy_read_timeout 8s;'];
            $named = ['location @vpnbot_full_dns_backup {', '    access_log off;', '    error_log /dev/null;',
                '    proxy_pass_request_headers off;', '    proxy_set_header Content-Type $http_content_type;',
                '    proxy_set_header X-Vpnbot-Dns-Backup 1;', '    proxy_set_header X-Forwarded-Proto https;',
                '    proxy_pass http://php;', '}'];
            return $prefix . implode("\n" . $prefix, $named) . "\n" . $m[0] . $prefix . implode("\n" . $prefix, $backup) . "\n";
        }, $text);
    }

    public static function nginxInternalGuard(string $text): string
    {
        if (!preg_match('~^http[ \t]*\{[ \t]*\r?$~m', $text)) return $text;
        // The internal TLS listener also serves protocol handshakes. Only
        // the control plane can use it for the management and subscription UI.
        $map = <<<'NGINX'
    map "$server_port|$realip_remote_addr|$uri" $vpnbot_internal_denied {
        default 0;
        ~^10443\|10\.10\.0\.(7|15)\| 0;
        ~^10443\|10\.10\.0\.9\|/dns-query[0-9a-zA-Z]*(/|$) 0;
        ~^10443\|10\.10\.0\.(17|22|25)\|/(override/.*)?$ 0;
        ~^10443\|10\.10\.0\.(17|22|25)\| 2;
        ~^10443\| 1;
    }

NGINX;
        if (str_contains($text, '$vpnbot_internal_denied {')) {
            // Only migrate the entries written by earlier versions. Keep custom rules.
            $site = '~^10443\|10\.10\.0\.(17|22|25)\|/(override/.*)?$ 0;' . "\n" . '        ~^10443\|10\.10\.0\.(17|22|25)\| 2;';
            $text = str_replace(
                ['~^10443\|[^|]+\|/dns-query', '~^10443\|[^|]+\|/$ 0;', '~^10443\|10\.10\.0\.(22|25)\|/$ 0;', '~^10443\|10\.10\.0\.(17|22|25)\|/$ 0;'],
                ['~^10443\|10\.10\.0\.9\|/dns-query', $site, $site, $site],
                $text
            );
        } else {
            $after = str_contains($text, 'zone=vpnbot_decoy_total:')
                ? '~^[ \t]*limit_req_zone .*zone=vpnbot_decoy_total:[^\n]*\n~m'
                : '~^http[ \t]*\{[ \t]*\r?\n~m';
            $text = (string) preg_replace_callback($after, static fn($m) => $m[0] . $map, $text, 1);
        }
        // Upgraded TeleMT virtual hosts may have inherited the internal TLS
        // listener. A DNS path must never be forwarded to the TeleMT backend.
        $text = (string) preg_replace_callback('~^([ \t#]*location / \{[ \t]*\r?\n)([ \t#]*)(proxy_pass http://telemt_web;)~m',
            static fn($m) => $m[1] . $m[2] . 'if ($server_port = 10443) { return 403; }' . "\n" . $m[2] . $m[3], $text);
        // Restrict the TLS server as a whole. The map leaves public ports unchanged.
        $text = (string) preg_replace_callback('~^([ \t]*(?:\#[ \t]*)?)ssl_certificate_key [^;\r\n]*;[ \t]*\r?\n(?![ \t#]*if \(\$vpnbot_internal_denied)~m',
            static fn($m) => $m[0] . $m[1] . 'if ($vpnbot_internal_denied) { return 403; }' . "\n", $text);
        // A cover-site visitor (2) gets the site's own answer for a service path instead of a 403 the public entry never gives.
        return (string) preg_replace_callback('~^(?<!= 2\) \{ rewrite \^ /decoy\$uri last; \}\n)([ \t]*(?:\#[ \t]*)?)if \(\$vpnbot_internal_denied\) \{ return 403; \}~m',
            static fn($m) => $m[1] . 'if ($vpnbot_internal_denied = 2) { rewrite ^ /decoy$uri last; }' . "\n" . $m[0], $text);
    }
}
