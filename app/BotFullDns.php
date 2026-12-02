<?php

trait BotFullDns
{
    /** Keep all application lookups on the controller. Pin its TLS name before resolving anything. */
    private function applyFullDns(array &$profile, string $type, array $pac, string $uid, string $hash, int $outboundIndex = 0): bool
    {
        $ip = (string) $this->ip;
        $domains = $this->dnsDomains($pac);
        $host = $domains[0] ?? $ip;
        $ipHost = filter_var($host, FILTER_VALIDATE_IP) !== false;
        if ((!$ipHost && !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) || !filter_var($ip, FILTER_VALIDATE_IP) || $uid === '') return false;
        $path = '/dns-query' . $hash . '/' . $this->dohClientId($uid);
        $literal = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        $url = 'https://' . (str_contains($host, ':') ? '[' . $host . ']' : $host) . $path;
        $hosts = $ipHost ? [] : [$host => $ip];
        if (!empty($pac['relays'])) $hosts += $this->relayTemplateData($pac)['hosts'];
        if ($type === 'v2ray') {
            $ownTags = ['vpnbot-full-doh-transport', 'vpnbot-full-dns'];
            $out = $profile['outbounds'][$outboundIndex] ?? [];
            $carrier = (string) ($out['tag'] ?? '');
            if ($carrier === '' || in_array($carrier, $ownTags, true) || !in_array($out['protocol'] ?? '', ['vless', 'vmess', 'trojan'], true)) return false;
            $profile['outbounds'] = array_values(array_filter($profile['outbounds'] ?? [], static fn($o) => !in_array($o['tag'] ?? '', $ownTags, true)));
            $profile['dns'] = ['servers' => [$url], 'disableFallback' => true, 'tag' => 'vpnbot-full-doh'];
            if ($hosts) $profile['dns']['hosts'] = $hosts;
            // Pin the HTTPS connection without changing its TLS server name.
            $profile['outbounds'][] = ['tag'=>'vpnbot-full-doh-transport', 'protocol'=>'freedom', 'settings'=>['redirect'=>$literal . ':443']];
            // Xray's built-in DoH handles A/AAAA. Forward other wire queries inside the authenticated VPN to AdGuard.
            $profile['outbounds'][] = ['tag'=>'vpnbot-full-dns', 'protocol'=>'dns', 'streamSettings'=>['sockopt'=>['dialerProxy'=>$carrier]],
                'settings'=>['address'=>'10.10.0.5','port'=>53,'nonIPQuery'=>'skip']];
            $profile['routing']['rules'] = array_merge([
                ['type'=>'field','inboundTag'=>['vpnbot-full-doh'],'outboundTag'=>'vpnbot-full-doh-transport'],
                ['type'=>'field','network'=>'tcp,udp','port'=>53,'outboundTag'=>'vpnbot-full-dns'],
            ], array_filter($profile['routing']['rules'] ?? [], static fn($r) => !in_array($r['outboundTag'] ?? '', $ownTags, true)));
            return true;
        }
        if ($type === 'clash') {
            $central = [$url . '#DIRECT'];
            $dns = $profile['dns'] ?? [];
            unset($dns['fallback'], $dns['fallback-filter'], $dns['nameserver-policy'], $dns['proxy-server-nameserver-policy'], $dns['hosts']);
            $oldHosts = (array) ($profile['hosts'] ?? []) + (array) ($profile['dns']['hosts'] ?? []);
            foreach ($profile['proxies'] ?? [] as $proxy) {
                $endpoint = $proxy['server'] ?? '';
                if (is_string($endpoint) && isset($oldHosts[$endpoint])) $hosts += [$endpoint => $oldHosts[$endpoint]];
            }
            if ($hosts) $profile['hosts'] = $hosts;
            else unset($profile['hosts']);
            $profile['dns'] = ['enable' => true, 'use-hosts' => true, 'use-system-hosts' => false, 'enhanced-mode' => 'redir-host',
                'nameserver' => $central, 'direct-nameserver' => $central, 'proxy-server-nameserver' => $central,
                // Mihomo requires a literal IP for bootstrap. The main name already has a hosts entry.
                'default-nameserver' => ['https://' . $literal . $path . '#DIRECT'], 'respect-rules' => false,
                'direct-nameserver-follow-policy' => false] + $dns;
            return true;
        }
        $dns = $profile['dns'] ?? [];
        $hostsTag = 'vpnbot-full-dns-hosts';
        $mainTag = 'vpnbot-full-dns';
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
        foreach ($profile['outbounds'] ?? [] as $i => $outbound) {
            $server = $outbound['server'] ?? null;
            if (is_string($server) && empty($outbound['detour']) && isset($pins[$this->hostCanon($server)])) {
                $resolver = $outbound['domain_resolver'] ?? null;
                $profile['outbounds'][$i]['domain_resolver'] = is_array($resolver) ? ['server' => $hostsTag] + $resolver : $hostsTag;
            }
        }
        $tags = [$mainTag];
        foreach ($dns['servers'] ?? [] as $server) {
            if (!is_array($server)) continue;
            if (!empty($server['tag'])) $tags[] = $server['tag'];
        }
        // Existing outbound/domain_resolver and DNS rules can refer to any of the old tags.
        $servers = $pins ? [['type' => 'hosts', 'tag' => $hostsTag, 'predefined' => $pins]] : [];
        foreach (array_unique($tags) as $tag) {
            if ($tag === $hostsTag) continue;
            $servers[] = ['type' => 'https', 'tag' => $tag, 'server' => $host, 'path' => $path] + ($ipHost ? [] : ['domain_resolver' => $hostsTag]);
        }
        // Keep local rejection rules (e.g. disabled query types). Static answers and fake IPs would skip filtering.
        $rules = array_values(array_filter($dns['rules'] ?? [], static fn($rule) =>
            is_array($rule) && ($rule['action'] ?? '') === 'reject'));
        if ($hosts) $rules[] = ['domain' => array_keys($hosts), 'action' => 'route', 'server' => $hostsTag];
        $profile['dns'] = ['servers' => $servers, 'rules' => $rules, 'final' => $mainTag, 'reverse_mapping' => true] + $dns;
        $profile['route']['default_domain_resolver'] = $mainTag;
        return true;
    }

    public function exitDnsBackup(bool $enable): void
    {
        if (!$this->admin) return;
        $this->pacConfUpdate(static function (&$pac) use ($enable) {
            if ($enable) $pac['full_dns_backup'] = true;
            else unset($pac['full_dns_backup']);
        });
        $this->exitNodesMenu($enable
            ? $this->t('При недоступности AdGuard запросы полных профилей сможет принять публичный AdGuard DNS. Ваши локальные фильтры на резерве недоступны.', 'Public AdGuard DNS can answer full profiles when AdGuard is unavailable. Local filters are unavailable on the backup.')
            : $this->t('Строгий AdGuard. При отказе DNS запросы полных профилей остановятся.', 'Strict AdGuard. DNS queries from full profiles stop on failure.'));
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
}
