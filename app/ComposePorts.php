<?php

/** Compose override port entries used by the Telegram configuration screens. */
final class ComposePorts
{
    public static function published(mixed $entry): ?int
    {
        if (is_array($entry)) {
            $value = $entry['published'] ?? null;
        } elseif (is_string($entry) && preg_match('~(?:^|:)([0-9]+):[0-9]+(?:/[a-z]+)?$~D', $entry, $match)) {
            $value = $match[1];
        } else {
            return null;
        }
        if (!is_scalar($value) || !preg_match('/\A[0-9]+\z/', (string) $value)) return null;
        $port = (int) $value;
        return $port > 0 && $port <= 65535 ? $port : null;
    }

    private static function address(mixed $entry): string
    {
        $host = is_array($entry) ? (string) ($entry['host_ip'] ?? '')
            : (is_string($entry) && preg_match('~\A(.+):[0-9-]+:[0-9-]+(?:/[a-z]+)?\z~', $entry, $match) ? trim($match[1], '[]') : '');
        return in_array($host, ['0.0.0.0', '::'], true) ? '' : $host;
    }

    /** Занят ли порт хоста одной из записей. Привязки к разным адресам ($own — записи самой службы) не мешают друг другу. */
    public static function uses(array $entries, int $port, array $protocols, array $own = []): bool
    {
        $hosts = array_map(self::address(...), $own) ?: [''];
        foreach ($entries as $entry) {
            $host = self::address($entry);
            if ($host !== '' && !in_array('', $hosts, true) && !in_array($host, $hosts, true)) continue;
            $transport = is_array($entry) ? ($entry['protocol'] ?? 'tcp')
                : (is_string($entry) && str_contains($entry, '/') ? explode('/', $entry, 2)[1] : 'tcp');
            if (in_array($transport, $protocols, true) && self::published($entry) === $port) return true;
        }
        return false;
    }

    public static function forTarget(array $entries, int $target, ?string $protocol = null): ?int
    {
        foreach ($entries as $entry) {
            $matches = is_array($entry) ? (string) ($entry['target'] ?? '') === (string) $target
                : is_string($entry) && preg_match('~(?:^|:)' . $target . '(?:/[a-z]+)?$~D', $entry);
            $transport = is_array($entry) ? ($entry['protocol'] ?? 'tcp')
                : (is_string($entry) && str_contains($entry, '/') ? explode('/', $entry, 2)[1] : 'tcp');
            if ($protocol !== null && $transport !== $protocol) continue;
            if ($matches && ($port = self::published($entry)) !== null) return $port;
        }
        return null;
    }

    /** Keep bindings and long-form attributes, including unrelated port entries. */
    public static function update(array $entries, int $target, array $protocols, ?int $published): array
    {
        $result = [];
        $found = false;
        foreach ($entries as $entry) {
            if (is_array($entry) && (string) ($entry['target'] ?? '') === (string) $target) {
                $found = true;
                foreach ($protocols as $protocol) {
                    $next = $entry;
                    if ($published !== null) $next['published'] = (string) $published;
                    $next['protocol'] = $protocol;
                    if (!in_array($next, $result, true)) $result[] = $next;
                }
            } elseif (is_scalar($entry) && preg_match('~\A((?:.*:)?)(\d+(?:-\d+)?:)?' . $target . '(?:/[a-z]+)?\z~U', (string) $entry, $m)) {
                $found = true;
                $prefix = $m[1] . ($published === null ? ($m[2] ?? '') : "$published:");
                foreach ($protocols as $protocol) {
                    $next = "$prefix$target/$protocol";
                    if (!in_array($next, $result, true)) $result[] = $next;
                }
            } else {
                $result[] = $entry;
            }
        }
        if (!$found && $published !== null) {
            foreach ($protocols as $protocol) $result[] = "$published:$target/$protocol";
        }
        return $result;
    }
}
