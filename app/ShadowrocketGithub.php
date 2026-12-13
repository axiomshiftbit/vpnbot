<?php
require_once __DIR__ . '/ShadowrocketProfile.php';

/** Только явные публичные источники. Локальная загрузка никогда не запускает скачивание. */
final class ShadowrocketGithub
{
    public static function url(string $input): string
    {
        $invalid = new DomainException(Lang::t('Нужна публичная HTTPS-ссылка GitHub на .conf или .list без параметров',
            'Use a public GitHub HTTPS URL to a .conf or .list without query parameters'));
        if (strlen($input)>1024 || !preg_match('~^https://(github\.com|raw\.githubusercontent\.com)/([a-zA-Z0-9_-]+)/([a-zA-Z0-9._-]+)/([^?#]+)$~D',$input,$m)
            || in_array($m[3],['.','..'],true)) throw $invalid;
        $path = explode('/',$m[4]);
        foreach ($path as &$part) {
            $part = rawurldecode($part);
            if (!preg_match('~^[\pL\pN._ +@-]+$~uD',$part) || $part==='.' || $part==='..') throw $invalid;
            $part = rawurlencode($part);
        }
        unset($part);
        ShadowrocketProfile::name(rawurldecode(end($path)));
        $host = 'raw.githubusercontent.com';
        if ($m[1]==='github.com') {
            if (in_array($path[0],['blob','raw'],true)) array_shift($path);
            elseif ($path[0]==='releases' && count($path)===4 &&
                ($path[1]==='download' || ($path[1]==='latest' && $path[2]==='download'))) $host = 'github.com';
            else throw $invalid;
        }
        if (count($path)<2 || ($path[0]==='refs' && count($path)<4)) throw $invalid;
        $url = "https://$host/$m[2]/$m[3]/" . implode('/',$path);
        if (strlen($url)>1024) throw $invalid;
        return $url;
    }

    public static function resolve(string $base, string $ref): string
    {
        if (str_starts_with($ref,'https://')) return self::url($ref);
        $parts = explode('/',dirname($base));
        // Не позволяем относительному пути сменить репозиторий или ветку.
        $floor = $parts[2]==='github.com' || $parts[5]==='refs' ? 8 : 6;
        foreach (explode('/',$ref) as $part) {
            if ($part==='.') continue;
            if ($part==='..' && count($parts)>$floor) { array_pop($parts); continue; }
            if ($part==='' || $part==='..') throw new DomainException(Lang::t('Недопустимый путь списка','Invalid list path'));
            $parts[] = $part;
        }
        return self::url(implode('/',$parts));
    }

    // При экспорте плоского ZIP должна сохраниться привязка к имени списка.
    private static function relativePaths(string $url, string $raw): string
    {
        if (!str_contains($raw,'/')) return $raw;
        return preg_replace_callback('~[^\r\n]+~',static function ($line) use ($url) {
            if (preg_match('~^\s*(?:#|//|;)~',$line[0])) return $line[0];
            return preg_replace_callback('~((?:^|\()\s*(?:RULE-SET|DOMAIN-SET)\s*,\s*)([^\s,()]+/[^,()\r\n]+\.list)(?=\s*[,)])~i',
                static fn($m)=>str_starts_with($m[2],'https://') ? $m[0] : $m[1] . self::resolve($url,$m[2]),$line[0]);
        },$raw);
    }

    /** Пересчитываем SHA-256 даже у локальной копии до использования HTTP 304. */
    public static function collect(array $source, array $current, callable $get): array
    {
        $queue = [$source['url']];
        $files = $manifest = [];
        $size = 0;
        $deadline = microtime(true)+90;
        while ($queue) {
            $url = array_shift($queue);
            $name = rawurldecode(basename($url));
            if (isset($manifest[$name])) {
                if ($manifest[$name]['url']!==$url) throw new DomainException(Lang::t('Разные источники файла · ','Conflicting URLs · ') . $name);
                continue;
            }
            if (count($files)>=ShadowrocketProfile::MAX_FILES) throw new DomainException(Lang::t('До 64 файлов','Up to 64 files'));
            $old = $source['manifest'][$name] ?? [];
            $cached = ($old['url'] ?? '')===$url && isset($current[$name]) && hash('sha256',$current[$name])===$old['sha256'];
            $conf = str_ends_with($name,'.conf');
            try {
                [$body,$headers] = $get($url,$cached ? $old : [],$conf ? 262144 : 2097152,$deadline);
                if ($body===null) {
                    if (!$cached) throw new DomainException('HTTP 304');
                    $raw = $current[$name];
                } else {
                    $raw = $conf ? self::relativePaths($url,$body) : $body;
                }
            } catch (DomainException $e) {
                throw new DomainException($name . ' · ' . $e->getMessage());
            }
            if (($size+=strlen($raw))>ShadowrocketProfile::MAX_BYTES) throw new DomainException($name . ' · 8 MiB');
            $files[$name] = $raw;
            $manifest[$name] = ['url'=>$url,'sha256'=>hash('sha256',$raw)] + $headers;
            if ($conf) {
                ShadowrocketProfile::validate([$name=>$raw],false);
                $refs = [];
                ShadowrocketProfile::profile($name,$raw,'',static function ($file,$ref) use (&$refs,$url) {
                    $resolved = self::resolve($url,$ref);
                    if (isset($refs[$file]) && $refs[$file]!==$resolved) throw new DomainException($file . ' · URL');
                    $refs[$file] = $resolved;
                    return $file;
                });
                $queue = array_values($refs);
            }
        }
        ShadowrocketProfile::validate($files);
        return [$files,$manifest];
    }
}
