<?php

/** Выход Xray в виде ядра 26.12.22: плоский settings и settings.multiplex вместо mux. */
final class XrayOutbound
{
    private const LISTS = ['vless' => 'vnext', 'vmess' => 'vnext', 'trojan' => 'servers', 'shadowsocks' => 'servers', 'socks' => 'servers', 'http' => 'servers'];

    public static function client(array $outbound): array
    {
        $outbound = self::multiplex(self::flat($outbound));
        unset($outbound['mux']);
        return $outbound;
    }

    // Ядро 26.12.22 не загружает settings.vnext и settings.servers. Поля сервера
    // и пользователя прямо в settings понимают все ядра, начиная с 25.10.15.
    public static function flat(array $outbound): array
    {
        $list = self::LISTS[strtolower((string) ($outbound['protocol'] ?? ''))] ?? '';
        $nested = $outbound['settings'][$list] ?? null;
        // Несколько серверов или пользователей в одном выходе отвергает и прежнее
        // ядро: оставляем как есть, чтобы ошибка шаблона была видна.
        if (!is_array($nested) || count($nested) !== 1 || !is_array($nested[0] ?? null)) return $outbound;
        $users = $nested[0]['users'] ?? [];
        if (!is_array($users) || count($users) > 1) return $outbound;
        $user = (array) ($users[0] ?? []);
        unset($outbound['settings'][$list], $nested[0]['users'], $user['alterId']);
        // Поле, заданное в самом settings, важнее вложенного — как у прежнего ядра.
        $outbound['settings'] += $nested[0] + $user;
        return $outbound;
    }

    public static function multiplex(array $outbound): array
    {
        $mux = $outbound['mux'] ?? null;
        if (!is_array($mux) || empty($mux['enabled']) || isset($outbound['settings']['multiplex'])
            || (self::LISTS[strtolower((string) ($outbound['protocol'] ?? ''))] ?? '') !== 'vnext') return $outbound;
        $limits = ['maxInnerConns' => max(0, (int) ($mux['concurrency'] ?? 0) ?: 8), 'xudpMaxInnerConns' => max(0, (int) ($mux['xudpConcurrency'] ?? 0))];
        if (array_sum($limits) === 0) return $outbound;
        $outbound['settings']['multiplex'] = $limits + (isset($mux['xudpProxyUDP443']) ? ['xudpProxyUDP443' => $mux['xudpProxyUDP443']] : []);
        return $outbound;
    }

    // Ядро 26.12.22 с блоком dns без servers не разрешает ни одного имени
    // (Xray-core #7739); localhost — то же, что прежние ядра подставляли сами.
    public static function dns(array $config): array
    {
        if (is_array($config['dns'] ?? null) && empty($config['dns']['servers'])) $config['dns']['servers'] = ['localhost'];
        return $config;
    }
}
