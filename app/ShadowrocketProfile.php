<?php
require_once __DIR__ . '/Lang.php';

/** Правила маршрутизации. Никогда не открывает адреса из загруженных файлов. */
final class ShadowrocketProfile
{
    public const MAX_BYTES = 8388608;
    public const MAX_FILES = 64;
    private const BOOLEAN = [
        'bypass-system','dns-fallback-system','ipv6','prefer-ipv6','dns-direct-system','icmp-auto-reply',
        'always-reject-url-rewrite','private-ip-answer','dns-direct-fallback-proxy','dns-direct-ipv6',
        'dns-follow-rule','dns-direct','prefer-ipv4','include-all-networks','include-local-networks',
    ];
    private const POLICY = 'DIRECT|PROXY|REJECT(?:-DROP|-NO-DROP|-DICT|-ARRAY|-200|-IMG|-TINYGIF)?';

    public static function id(string $name): string
    {
        return substr(hash('sha256', $name), 0, 16);
    }

    public static function name(string $name): string
    {
        if (!preg_match('~^[\pL\pN_][\pL\pN_. -]{0,72}\.(?:list|conf)$~uD', $name) || str_contains($name, '..')) {
            throw new DomainException(Lang::t('Проверьте имя файла .conf или .list', 'Check the .conf or .list file name'));
        }
        return $name;
    }

    public static function archive(array $files): string
    {
        if (!$files) throw new DomainException(Lang::t('Нет файлов для экспорта','No files to export'));
        self::validate($files, false);
        $path = tempnam(sys_get_temp_dir(), 'sr-');
        if (!$path) throw new RuntimeException();
        $zip = new ZipArchive();
        try {
            if ($zip->open($path, ZipArchive::OVERWRITE) !== true) throw new RuntimeException();
            foreach ($files as $name=>$raw) if (!$zip->addFromString($name,$raw)) throw new RuntimeException();
            if (!$zip->close() || !($data = file_get_contents($path))) throw new RuntimeException();
            return $data;
        } finally {
            unset($zip);
            @unlink($path);
        }
    }

    // Разбираем архив по индексам. Ничего не извлекаем в файловую систему.
    public static function upload(string $name, string $data): array
    {
        if ($data === '' || strlen($data) > self::MAX_BYTES) throw new DomainException(Lang::t('Допустимый размер до 8 МиБ', 'Maximum size 8 MiB'));
        if (!str_ends_with(strtolower($name), '.zip')) {
            $files = [self::name($name)=>$data];
        } else {
            $path = tempnam(sys_get_temp_dir(), 'sr-');
            if (!$path) throw new RuntimeException();
            $zip = new ZipArchive();
            try {
                if (file_put_contents($path, $data) !== strlen($data) || $zip->open($path, ZipArchive::RDONLY | ZipArchive::CHECKCONS) !== true
                    || !$zip->numFiles || $zip->numFiles > self::MAX_FILES) throw new DomainException('ZIP (1–64)');
                $files = [];
                $total = 0;
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $stat = $zip->statIndex($i);
                    $entry = self::name($stat['name'] ?? '');
                    $size = $stat['size'];
                    if (isset($files[$entry]) || $size <= 0 || $size > 2097152 || ($total += $size) > self::MAX_BYTES
                        || ($stat['encryption_method'] ?? 0) || !$zip->getExternalAttributesIndex($i, $os, $attr)
                        || ($os === ZipArchive::OPSYS_UNIX && !in_array(($attr >> 16) & 0170000, [0,0100000], true))) {
                        throw new DomainException('ZIP · ' . $entry);
                    }
                    $raw = $zip->getFromIndex($i, $size + 1);
                    if ($raw === false || strlen($raw) !== $size || crc32($raw) !== $stat['crc']) throw new DomainException('ZIP CRC');
                    $files[$entry] = $raw;
                }
            } finally {
                unset($zip);
                unlink($path);
            }
        }
        self::validate($files, false);
        return $files;
    }

    /** В неполном черновике проверяем связи, затронутые обновлением, с обеих сторон. */
    public static function validate(array $files, bool $complete = true, array $touched = []): array
    {
        if (count($files) > self::MAX_FILES) throw new DomainException(Lang::t('До 64 файлов', 'Up to 64 files'));
        $deps = $lists = $names = $origins = $uses = [];
        $bytes = 0;
        foreach ($files as $name=>$raw) {
            if (!is_string($name) || !is_string($raw)) throw new DomainException(Lang::t('Неверный формат', 'Invalid format'));
            $fold = mb_strtolower(self::name($name));
            $conf = str_ends_with($name, '.conf');
            if (isset($names[$fold])) throw new DomainException(Lang::t('Дубликат · ', 'Duplicate · ') . $name);
            $names[$fold] = true;
            if (strlen($raw) > ($conf ? 262144 : 2097152) || ($bytes += strlen($raw)) > self::MAX_BYTES ||
                !mb_check_encoding($raw, 'UTF-8') || preg_match('~[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\p{Cf}\p{Zl}\p{Zp}]~u', preg_replace('/^\xEF\xBB\xBF/', '', $raw))) {
                throw new DomainException(Lang::t('Размер или UTF-8 · ', 'Size or UTF-8 · ') . $name);
            }
            // Originals also enter backups. Refuse recognisable credentials, including in comments.
            if (preg_match('~(?:\b(?:ssr?|vpn|vless|vmess|trojan|wireguard|hysteria2?|hy2|tuic|shadowrocket)://|-----BEGIN [^-\r\n]*PRIVATE KEY|(?:private[-_ ]?key|password|passwd|psk|preshared[-_ ]?key|access[-_ ]?token)\s*[:=]|https?://[^/\s]+@)~i', $raw)) {
                throw new DomainException(Lang::t('Возможные данные доступа · ', 'Possible credentials · ') . $name);
            }
            if ($conf) {
                $deps[$name] = [];
                self::profile($name, $raw, '', function ($file, $ref, $type) use (&$deps, $name, &$origins, &$uses, $complete, $touched) {
                    if (isset($origins[$file]) && $origins[$file] !== $ref && $file !== $ref && $origins[$file] !== $file) {
                        throw new DomainException(Lang::t('Разные URL · ', 'Conflicting URLs · ') . $file);
                    }
                    if ($ref !== $file) $origins[$file] = $ref;
                    if ($complete || isset($touched[$name]) || isset($touched[$file])) $uses[$file][$type] = true;
                    $deps[$name][] = $file;
                    return $file;
                });
                $deps[$name] = array_values(array_unique($deps[$name]));
            } else {
                $lists[$name] = self::ruleList($name, $raw);
            }
        }
        foreach ($uses as $file=>$types) {
            if (!isset($lists[$file])) throw new DomainException(Lang::t('Нет списка · ', 'Missing list · ') . $file);
            foreach ($types as $type=>$_) {
                if ($type !== $lists[$file]) throw new DomainException($file . ' · ' . Lang::t('нужен ', 'use ') . $lists[$file]);
            }
        }
        return $deps;
    }

    private static function lines(string $raw): Generator
    {
        $raw = str_replace(["\r\n", "\r"], "\n", preg_replace('/^\xEF\xBB\xBF/', '', $raw));
        for ($p = 0, $n = 1, $end = strlen($raw); $p < $end; $p = $q + 1, $n++) {
            $q = strpos($raw, "\n", $p);
            if ($q === false) $q = $end;
            if ($q - $p > 8192 || $n > 120000) throw new DomainException(Lang::t('Превышен лимит строк', 'Line limit exceeded'));
            $line = trim(substr($raw, $p, $q - $p));
            if ($line === '' || preg_match('~^(?:#|;|//)~', $line)) continue;
            yield $n => preg_replace('~\s+#.*$~', '', $line);
        }
    }

    private static function network(string $v, int $flags = 0): bool
    {
        [$ip,$bits] = array_pad(explode('/', $v, 2), 2, null);
        return filter_var($ip, FILTER_VALIDATE_IP, $flags) !== false &&
            ($bits === null || (preg_match('/^\d{1,3}$/D', $bits) && (int)$bits <= (str_contains($ip, ':') ? 128 : 32)));
    }

    private static function domain(string $v): bool
    {
        return preg_match('~^[+*.]?[\pL\pN_.*-]{1,253}$~uD', $v) && !str_contains($v, '..') && preg_match('~[\pL\pN]~u', $v);
    }

    private static function rule(string $type, string $value): bool
    {
        if ($value === '' || str_contains($value, '@')) return false;
        if (str_contains($value, '://') && !($type === 'URL-REGEX' && preg_match('~^\^?https?\??://~i', $value))) return false;
        return match ($type) {
            'DOMAIN','DOMAIN-SUFFIX','DOMAIN-WILDCARD' => self::domain($value),
            'IP-CIDR' => self::network($value),
            'IP-CIDR6' => self::network($value, FILTER_FLAG_IPV6),
            'SRC-IP','SRC-IP-CIDR' => self::network($value),
            'IP-ASN' => preg_match('/^(?:AS)?\d{1,10}$/iD', $value) === 1,
            'GEOIP' => preg_match('/^(?:[a-z]{2}|LAN)$/iD', $value) === 1,
            'DST-PORT','SRC-PORT' => preg_match('/^\d{1,5}(?:-\d{1,5})?$/D', $value) && max(array_map('intval', explode('-', $value))) <= 65535,
            'PROTOCOL' => in_array(strtoupper($value), ['TCP','UDP','HTTP','HTTPS','QUIC','ICMP','DNS','TLS'], true),
            'DOMAIN-KEYWORD','USER-AGENT','PROCESS-NAME','URL-REGEX','DOMAIN-REGEX' => !preg_match('~(?:RULE-SET|DOMAIN-SET|SCRIPT|UPDATE-URL|PRIVATE.KEY|PASSWORD\s*=)~i', $value),
            default => false,
        };
    }

    /** Вложенные условия проходят тот же разбор. Ссылки разрешены только внутри .conf. */
    private static function condition(string $expr, string $error, ?callable $list, int $depth = 0): string
    {
        if ($depth > 5) throw new DomainException($error);
        [$type,$value] = array_pad(array_map('trim',explode(',', $expr, 2)),2,'');
        $type = strtoupper($type);
        if (in_array($type,['AND','OR','NOT'],true)) {
            if (!str_starts_with($value,'(') || !str_ends_with($value,')')) throw new DomainException($error);
            $children = [];
            $level = 0;
            $start = 1;
            for ($pos=1, $end=strlen($value)-1; $pos <= $end; $pos++) {
                if ($pos === $end || ($value[$pos] === ',' && !$level)) {
                    $part = trim(substr($value,$start,$pos-$start));
                    if ($level || !str_starts_with($part,'(') || !str_ends_with($part,')')) throw new DomainException($error);
                    $children[] = '(' . self::condition(substr($part,1,-1),$error,$list,$depth+1) . ')';
                    $start = $pos+1;
                } elseif ($value[$pos] === '(') $level++;
                elseif ($value[$pos] === ')' && --$level < 0) throw new DomainException($error);
            }
            if ($type === 'NOT' ? count($children)!==1 : count($children)<2) throw new DomainException($error);
            return $type . ',(' . implode(',',$children) . ')';
        }
        if (str_contains($value,',') || ($type==='PROTOCOL' && !$depth)) throw new DomainException($error);
        if ($type === 'RULE-SET' || $type === 'DOMAIN-SET') {
            if (!$list) throw new DomainException($error);
            $file = $value;
            if (preg_match('~^https://[a-z0-9.-]+(?::\d+)?/(?:[\pL\pN._%-]+/)*([^/?#]+)$~iuD', $value, $m)) $file = rawurldecode($m[1]);
            if (!str_ends_with(self::name($file), '.list')) throw new DomainException($error);
            return $type . ',' . $list($file, $value, $type);
        }
        if (!self::rule($type,$value)) throw new DomainException($error);
        return $expr;
    }

    private static function ruleList(string $name, string $raw): string
    {
        $format = null;
        foreach (self::lines($raw) as $n=>$line) {
            $ip = self::network($line);
            $type = !$ip && self::domain($line) && !preg_match('/^[0-9.]+$/D',$line) ? 'DOMAIN-SET' : 'RULE-SET';
            if ($format !== null && $format !== $type) throw new DomainException("$name · $n · DOMAIN-SET / RULE-SET");
            $format = $type;
            if ($ip || $type === 'DOMAIN-SET') continue;
            self::condition(preg_replace('~,\s*no-resolve$~iD','',$line),"$name · $n",null);
        }
        if (!isset($n)) throw new DomainException(Lang::t('Пустой файл · ', 'Empty file · ') . $name);
        return $format;
    }

    public static function renderList(string $raw): string
    {
        $out = '';
        foreach (self::lines($raw) as $line) $out .= $line . "\n";
        return $out;
    }

    private static function general(string $key, string $value): bool
    {
        if (in_array($key, self::BOOLEAN, true)) return in_array(strtolower($value), ['true','false'], true);
        if ($key === 'udp-policy-not-supported-behaviour') return preg_match('~^(?:' . self::POLICY . ')$~iD', $value) === 1;
        foreach (array_map('trim', explode(',', $value)) as $v) {
            if (!match ($key) {
                'skip-proxy','always-real-ip','fake-ip-filter' => $v === '*' || self::domain($v) || self::network($v),
                'tun-excluded-routes','tun-included-routes' => self::network($v),
                'dns-server','fallback-dns-server' => in_array($v, ['system','default','none'], true) || filter_var($v,FILTER_VALIDATE_IP)
                    || preg_match('~^(?:https://[a-z0-9.-]+(?::[0-9]+)?/dns-query|(?:tls|quic)://[a-z0-9.-]+(?::[0-9]+)?)$~iD', $v),
                'hijack-dns' => preg_match('~^(?:[0-9.]+|\*)?:53$~D', $v),
                default => false,
            }) return false;
        }
        return true;
    }

    public static function renameList(string $name, string $raw, string $old, string $new): string
    {
        $refs = [];
        self::profile($name,$raw,'',static function ($file,$ref) use ($old,&$refs) {
            if ($file===$old) $refs[$ref]=true;
            return $ref;
        });
        if (!$refs) return $raw;
        // Выдача нормализует формат. В исходнике меняем лишь распознанные ссылки
        // до комментария, включая вложенные условия, оставляя переводы строк и BOM.
        $parts = preg_split('/(\r\n|\r|\n)/',$raw,-1,PREG_SPLIT_DELIM_CAPTURE);
        foreach (self::lines($raw) as $n=>$line) {
            $replaced = preg_replace_callback('~(\b(?:RULE|DOMAIN)-SET\s*,\s*)([^,()]+?)(?=\s*[,)]|$)~i',
                static fn($m)=>isset($refs[$m[2]]) ? $m[1].$new : $m[0], $line);
            if ($line===$replaced) continue;
            $i = ($n-1)*2;
            $parts[$i] = substr_replace($parts[$i],$replaced,strpos($parts[$i],$line),strlen($line));
        }
        return implode('',$parts);
    }

    // Одно и то же распознавание ссылок при проверке, переименовании и выдаче.
    public static function profile(string $name, string $raw, string $update, callable $list): string
    {
        $section = '';
        $seen = $keys = [];
        $out = [];
        $final = false;
        foreach (self::lines($raw) as $n=>$line) {
            $error = "$name · $n";
            if (preg_match('~^\[(General|Rule)\]$~iD', $line, $m)) {
                $section = strtolower($m[1]);
                if (isset($seen[$section]) || ($section === 'general' && isset($seen['rule']))) throw new DomainException($error);
                $seen[$section] = true;
                if ($section === 'rule' && !isset($seen['general'])) $out[] = '[General]';
                if ($section === 'rule' && $update !== '') $out[] = 'update-url = ' . $update;
            } elseif ($section === 'general') {
                if (!preg_match('~^([a-z0-9-]+)\s*=\s*(.+)$~iD', $line, $m)) throw new DomainException($error);
                $key = strtolower($m[1]);
                if (isset($keys[$key])) throw new DomainException($error);
                $keys[$key] = true;
                if ($key === 'update-url') {
                    if (!preg_match('~^https://[a-z0-9.-]+(?::\d+)?/[\pL\pN._%/-]+$~iuD', $m[2])) throw new DomainException($error);
                    if ($update !== '') continue;
                } elseif (!self::general($key, $m[2])) throw new DomainException($error . ' · ' . substr($key,0,48));
            } elseif ($section === 'rule' && !$final) {
                $noResolve = preg_match('~,\s*no-resolve$~iD',$line);
                if ($noResolve) $line = rtrim(substr($line,0,strrpos($line,',')));
                $comma = strrpos($line,',');
                if ($comma === false) throw new DomainException($error);
                $expr = trim(substr($line,0,$comma));
                $policy = trim(substr($line,$comma+1));
                $final = strtoupper($expr) === 'FINAL';
                if (!preg_match('~^(?:' . self::POLICY . ')$~iD',$policy) || ($final && $noResolve)) throw new DomainException($error);
                $line = ($final ? 'FINAL' : self::condition($expr,$error,$list)) . ',' . $policy . ($noResolve ? ',no-resolve' : '');
            } else throw new DomainException($error);
            $out[] = $line;
        }
        if (!$final) throw new DomainException("$name · FINAL");
        return implode("\n", $out) . "\n";
    }
}
