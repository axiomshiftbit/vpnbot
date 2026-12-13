<?php
require_once __DIR__ . '/ShadowrocketProfile.php';
require_once __DIR__ . '/ShadowrocketSources.php';

/** Отдельная БД. Черновик, три предыдущих выпуска и рабочий выпуск не попадают в pac.json. */
final class ShadowrocketStore
{
    use ShadowrocketSources;

    private PDO $db;

    public function __construct(string $path)
    {
        $mask = umask(0077);
        try {
            $dir = dirname($path);
            if (is_link($dir) || is_link($path) || (!is_dir($dir) && !@mkdir($dir,0700) && !is_dir($dir))) throw new RuntimeException();
            $this->db = new PDO('sqlite:' . $path, null, null, [PDO::ATTR_TIMEOUT=>5,PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
            $this->db->exec('PRAGMA secure_delete=ON');
            if ($this->db->query('PRAGMA user_version')->fetchColumn() >= 3) return;
            $this->atomic(function () {
                $version = (int)$this->db->query('PRAGMA user_version')->fetchColumn();
                if ($version>=3) return;
                $this->db->exec('CREATE TABLE IF NOT EXISTS report_screen (
                    chat INTEGER PRIMARY KEY, message INTEGER, run INTEGER, page INTEGER, back TEXT);
                    PRAGMA user_version=3');
                if ($version>=2) return;
                $this->db->exec('
                    CREATE TABLE IF NOT EXISTS releases (rev INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER, stamp TEXT);
                    CREATE TABLE IF NOT EXISTS files (rev INTEGER, name TEXT, raw TEXT, PRIMARY KEY(rev,name));
                    CREATE TABLE IF NOT EXISTS grants (source TEXT PRIMARY KEY, id TEXT UNIQUE, profile TEXT, expires INTEGER);
                    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, source TEXT, label TEXT,
                        profile TEXT, file TEXT, kind TEXT, ok INTEGER, ip TEXT, country TEXT, org TEXT, retry INTEGER DEFAULT 0);
                    CREATE INDEX IF NOT EXISTS event_ts ON events(ts);
                    CREATE INDEX IF NOT EXISTS event_source ON events(source,ts);
                    CREATE INDEX IF NOT EXISTS event_pending ON events(ip) WHERE org IS NULL;
                    CREATE TABLE IF NOT EXISTS totals (source TEXT PRIMARY KEY, profiles INTEGER, lists INTEGER);
                    CREATE TABLE file_counts (source TEXT, profile TEXT, kind TEXT, file TEXT, ok INTEGER, n INTEGER, last INTEGER,
                        PRIMARY KEY(source,profile,kind,file,ok));
                    INSERT INTO file_counts SELECT source,profile,kind,file,ok,count(*),max(ts)
                        FROM events GROUP BY source,profile,kind,file,ok;
                    CREATE TABLE sources (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, enabled INTEGER DEFAULT 1,
                        checked INTEGER DEFAULT 0, changed INTEGER DEFAULT 0, error TEXT, manifest TEXT, job INTEGER DEFAULT 0);
                    CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, reason TEXT, results TEXT);
                    CREATE TABLE schedule (period TEXT, next INTEGER)');
                $this->query('INSERT INTO schedule VALUES(?,?)',['7d',time()+604800]);
            });
        } finally { umask($mask); }
    }

    private function query(string $sql, array $args = []): PDOStatement
    {
        $q = $this->db->prepare($sql);
        $q->execute($args);
        return $q;
    }

    private function atomic(callable $fn): mixed
    {
        $this->db->exec('BEGIN IMMEDIATE');
        try {
            $result = $fn();
            $this->db->exec('COMMIT');
            return $result;
        } catch (Throwable $e) {
            $this->db->exec('ROLLBACK');
            throw $e;
        }
    }

    public function revision(): int
    {
        return (int)$this->query('SELECT MAX(rev) FROM releases')->fetchColumn();
    }

    public function history(): array
    {
        return $this->query('SELECT rev,created FROM releases WHERE rev>0 ORDER BY rev DESC')->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    public function stamp(): string
    {
        return $this->query('SELECT stamp FROM releases ORDER BY (rev=0) DESC,rev DESC LIMIT 1')->fetchColumn() ?: 'initial';
    }

    public function draft(): bool
    {
        return (bool)$this->query('SELECT 1 FROM releases WHERE rev=0')->fetchColumn();
    }

    public function files(?int $rev = null): array
    {
        return $this->query('SELECT name,raw FROM files WHERE rev=COALESCE(?,(SELECT MAX(rev) FROM releases WHERE rev>0)) ORDER BY name',
            [$rev])->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    public function profiles(): array
    {
        return $this->query("SELECT name FROM files WHERE rev=(SELECT MAX(rev) FROM releases WHERE rev>0) AND name LIKE '%.conf' ORDER BY name")
            ->fetchAll(PDO::FETCH_COLUMN);
    }

    private function save(array $files, bool $draft): void
    {
        $this->query('DELETE FROM files WHERE rev=0');
        $this->query('DELETE FROM releases WHERE rev=0');
        $this->query('INSERT INTO releases(rev,created,stamp) VALUES(?,?,?)', [$draft ? 0 : null,time(),bin2hex(random_bytes(6))]);
        $rev = $draft ? 0 : (int)$this->db->lastInsertId();
        foreach ($files as $name=>$raw) $this->query('INSERT INTO files VALUES(?,?,?)', [$rev,$name,$raw]);
        if (!$draft) {
            $this->query('DELETE FROM grants WHERE profile NOT IN (SELECT name FROM files WHERE rev=?)', [$rev]);
            $this->query('DELETE FROM releases WHERE rev NOT IN (SELECT rev FROM releases ORDER BY rev DESC LIMIT 4)');
            $this->query('DELETE FROM files WHERE rev NOT IN (SELECT rev FROM releases)');
        }
    }

    public function change(string $stamp, string $op, array $add = [], string $old = '', string $new = ''): void
    {
        $this->atomic(function () use ($stamp,$op,$add,$old,$new) {
            if ($stamp !== $this->stamp()) throw new DomainException(Lang::t('Обновите меню', 'Refresh the menu'));
            $draft = $this->draft();
            if ($op === 'rollback' && !$draft && isset($this->history()[$old]) && (int)$old !== $this->revision()) {
                $files = $this->files((int)$old);
            } elseif ($op === 'discard' && $draft) {
                $this->query('DELETE FROM files WHERE rev=0');
                $this->query('DELETE FROM releases WHERE rev=0');
                return;
            } else {
                $files = $this->files($draft ? 0 : null);
                if ($op === 'upload' && $add) {
                    $files = $add + $files;
                } elseif (in_array($op, ['delete','rename'], true) && isset($files[$old])) {
                    if ($op === 'rename') {
                        if (isset($files[$new]) || pathinfo($old, PATHINFO_EXTENSION) !== pathinfo($new, PATHINFO_EXTENSION)) {
                            throw new DomainException(Lang::t('Имя занято или другое расширение', 'Duplicate name or wrong extension'));
                        }
                        $files[$new] = $files[$old];
                        if (str_ends_with($old,'.list')) foreach ($files as $name=>$raw) {
                            if (!str_ends_with($name,'.conf')) continue;
                            $changed = false;
                            $updated = ShadowrocketProfile::profile($name, $raw, '', function ($file,$ref) use ($old,$new,&$changed) {
                                if ($file !== $old) return $ref;
                                $changed = true;
                                return $new;
                            });
                            if ($changed) $files[$name] = $updated;
                        }
                    }
                    unset($files[$old]);
                } elseif ($op !== 'publish' || !$draft) throw new DomainException(Lang::t('Обновите меню', 'Refresh the menu'));
            }
            ShadowrocketProfile::validate($files, $op === 'publish');
            $this->save($files, $op !== 'publish');
        });
    }

    public function revokeAll(): void
    {
        $this->query('DELETE FROM grants');
    }

    public function wipeStamp(): string
    {
        // Подтверждение относится и к источникам, добавленным без изменения рабочего выпуска.
        $state = [$this->stamp(),$this->revision(),$this->query('SELECT id FROM sources ORDER BY id')->fetchAll(PDO::FETCH_COLUMN),
            $this->query('SELECT id FROM grants ORDER BY id')->fetchAll(PDO::FETCH_COLUMN)];
        return substr(hash('sha256',json_encode($state)),0,20);
    }

    public function wipe(string $expected): void
    {
        $this->atomic(function () use ($expected) {
            if (!hash_equals($this->wipeStamp(),$expected)) throw new DomainException(Lang::t('Состав изменился. Обновите меню','Files changed. Refresh the menu'));
            $this->db->exec('DELETE FROM report_screen; DELETE FROM sources; DELETE FROM grants; DELETE FROM files; DELETE FROM releases');
            $this->save([],false);
        });
    }

    public function restore(array $files, ?array $online = null, ?array $draft = null, array $grants = []): int
    {
        ShadowrocketProfile::validate($files);
        if ($online!==null) self::validateOnlineBackup($online);
        if ($draft!==null) $draft = self::decodeDraft($files,$draft);
        return $this->atomic(function () use ($files,$online,$draft,$grants) {
            $this->db->exec('DELETE FROM report_screen; DELETE FROM sources; DELETE FROM grants; DELETE FROM files; DELETE FROM releases');
            if ($files || $draft===null) $this->save($files,false);
            if ($draft!==null) $this->save($draft,true);
            if ($online!==null) $this->restoreOnline($online);
            $restored = 0;
            foreach ($grants as $grant) {
                if (!self::active($grant)) continue;
                $this->query('INSERT INTO grants(source,id,profile,expires) VALUES(?,?,?,?)',
                    [$grant['source'],$grant['id'],$grant['profile'],$grant['expires']]);
                $restored++;
            }
            return $restored;
        });
    }

    public function grant(string $source): ?array
    {
        return $this->query('SELECT * FROM grants WHERE source=?', [$source])->fetch() ?: null;
    }

    // Старая клавиатура не может отозвать или случайно перевыпустить более новую ссылку.
    public function assign(string $source, ?string $profile, int $expires, ?string $previous, ?int $revision = null): void
    {
        $this->atomic(function () use ($source,$profile,$expires,$previous,$revision) {
            if (($revision !== null && $revision !== $this->revision()) || ($this->grant($source)['id'] ?? null) !== $previous) throw new DomainException(Lang::t('Обновите карточку', 'Refresh the client card'));
            if ($profile === null) {
                $this->query('DELETE FROM grants WHERE source=?', [$source]);
                return;
            }
            if (($expires !== 0 && $expires <= time()) || !in_array($profile,$this->profiles(),true)) throw new DomainException(Lang::t('Недоступно', 'Unavailable'));
            $this->query('INSERT OR REPLACE INTO grants VALUES(?,?,?,?)', [$source,bin2hex(random_bytes(16)),$profile,$expires]);
        });
    }

    public static function active(array $grant): bool
    {
        return $grant['expires'] === 0 || $grant['expires'] > time();
    }

    // В базе только случайный идентификатор. Подписи профиля и каждого списка независимы.
    // nginx блокирует пути с .conf. Имя выдаётся в заголовке Content-Disposition.
    public static function path(array $grant, string $key, string $file = 'profile'): string
    {
        if ($key === '') throw new RuntimeException();
        $data = implode("\0", ['shadowrocket-v1',$grant['id'],$grant['source'],$grant['profile'],$grant['expires'],$file]);
        return $grant['id'] . '/' . hash_hmac('sha256', $data, $key) . '/' . $file;
    }

    public function authenticate(string $path, string $key): ?array
    {
        if (!preg_match('~^([a-f0-9]{32})/[a-f0-9]{64}/(profile|[a-f0-9]{16}\.list)$~D', $path, $m)) return null;
        $g = $this->query('SELECT * FROM grants WHERE id=?', [$m[1]])->fetch();
        return $g && hash_equals(self::path($g, $key, $m[2]), $path) ? $g : null;
    }

    private function raw(int $rev, string $name): string
    {
        $raw = $this->query('SELECT raw FROM files WHERE rev=? AND name=?', [$rev,$name])->fetchColumn();
        if ($raw === false) throw new RuntimeException();
        return $raw;
    }

    /** Повторная проверка назначения и запись события в той же транзакции, что чтение выпуска. */
    public function download(array $grant, string $path, string $key, string $base, ?string $label, string $ip, bool $head): ?string
    {
        return $this->atomic(function () use ($grant,$path,$key,$base,$label,$ip,$head) {
            if ($grant !== $this->authenticate($path, $key) || !str_starts_with($base,'https://')) return null;
            $profile = $grant['profile'];
            $source = $grant['source'];
            $kind = str_ends_with($path,'.list') ? 'list' : 'conf';
            $name = '';
            $content = null;
            if ($label !== null && self::active($grant)) {
                $rev = $this->revision();
                $render = ShadowrocketProfile::profile($profile, $this->raw($rev,$profile), $base . self::path($grant,$key),
                    function ($file) use ($base,$grant,$key,$path,&$name) {
                        $relative = self::path($grant,$key,ShadowrocketProfile::id($file) . '.list');
                        if (hash_equals($relative,$path)) $name = $file;
                        return $base . $relative;
                    });
                if ($kind === 'conf') $content = $render;
                elseif ($name !== '') $content = ShadowrocketProfile::renderList($this->raw($rev,$name));
            }
            if ($head) return $content;
            $ok = $content !== null;
            $this->query('INSERT INTO events(ts,source,label,profile,file,kind,ok,ip) VALUES(?,?,?,?,?,?,?,?)',
                [time(),$source,$label ?? '',$profile,$name,$kind,(int)$ok,$ip]);
            $this->query('INSERT INTO file_counts VALUES(?,?,?,?,?,1,?) ON CONFLICT(source,profile,kind,file,ok)
                DO UPDATE SET n=n+1,last=excluded.last',[$source,$profile,$kind,$name,(int)$ok,time()]);
            if ($ok) $this->query('INSERT INTO totals VALUES(?,?,?) ON CONFLICT(source) DO UPDATE
                SET profiles=profiles+excluded.profiles,lists=lists+excluded.lists',[$source,(int)($kind==='conf'),(int)($kind==='list')]);
            return $content;
        });
    }

    public function totals(string $source): array
    {
        if ($source === '') return $this->query('SELECT coalesce(sum(profiles),0) profiles,coalesce(sum(lists),0) lists FROM totals')->fetch();
        return $this->query('SELECT profiles,lists FROM totals WHERE source=?', [$source])->fetch() ?: ['profiles'=>0,'lists'=>0];
    }

    /** Нулевой период берёт накопительные счётчики, включая доступную на момент миграции историю. */
    public function stats(string $source, string $profile, int $days, int $page): array
    {
        $where = '1';
        $args = [];
        if ($source !== '') { $where .= ' AND source=?'; $args[] = $source; }
        if ($profile !== '') { $where .= ' AND profile=?'; $args[] = $profile; }
        if ($days) {
            $where .= ' AND ts>=?';
            $args[] = time()-$days*86400;
        }
        $table = $days ? 'events' : 'file_counts';
        $n = $days ? '1' : 'n';
        $ts = $days ? 'ts' : 'last';
        $groups = "SELECT ok,kind,CASE WHEN kind='conf' THEN profile ELSE file END AS name,sum($n) AS hits,max($ts) AS recent
            FROM $table WHERE $where GROUP BY ok,kind,name";
        $total = $this->query("SELECT coalesce(sum(CASE WHEN ok AND kind='conf' THEN hits END),0) AS profiles,
            coalesce(sum(CASE WHEN ok AND kind='list' THEN hits END),0) AS lists,coalesce(sum(CASE WHEN NOT ok THEN hits END),0) AS denied,
            count(CASE WHEN ok THEN 1 END) AS n,max(CASE WHEN ok THEN recent END) AS last FROM ($groups)",$args)->fetch();
        $rows = $this->query("SELECT * FROM ($groups) WHERE ok ORDER BY kind,hits DESC,name LIMIT 6 OFFSET " . max(0,$page)*6,$args)->fetchAll();
        return [$total,$rows];
    }

    public function log(string $source, string $profile, int $days, string $filter, int $page): array
    {
        $where = 'ts>=?';
        $args = [time() - min(90,max(1,$days))*86400];
        if ($source !== '') { $where .= ' AND source=?'; $args[] = $source; }
        if ($profile !== '') { $where .= ' AND profile=?'; $args[] = $profile; }
        $where .= match ($filter) {
            'conf'=>" AND ok=1 AND kind='conf'", 'list'=>" AND ok=1 AND kind='list'", 'deny'=>' AND ok=0', default=>'',
        };
        $counts = $this->query("SELECT count(*) AS n,count(CASE WHEN ok=1 AND kind='conf' THEN 1 END) AS profiles,
            count(CASE WHEN ok=1 AND kind='list' THEN 1 END) AS lists,count(CASE WHEN ok=0 THEN 1 END) AS denied FROM events WHERE $where", $args)->fetch();
        $rows = $this->query("SELECT * FROM events WHERE $where ORDER BY id DESC LIMIT 6 OFFSET " . max(0,$page)*6, $args)->fetchAll();
        return [$counts,$rows];
    }

    public function clear(string $source): void
    {
        $this->atomic(function () use ($source) {
            foreach (['events','totals','file_counts'] as $table) $this->query("DELETE FROM $table WHERE ?='' OR source=?", [$source,$source]);
        });
    }

    // Обогащение выполняет только cron. Ограничиваем число запросов и выдерживаем паузу при сбое.
    public function maintain(callable $lookup): void
    {
        $now = time();
        $this->query('DELETE FROM events WHERE ts<?', [$now - 90*86400]);
        $this->query('DELETE FROM runs WHERE ts<? AND id NOT IN (SELECT job FROM sources)',[$now - 90*86400]);
        $ips = $this->query('SELECT DISTINCT ip FROM events WHERE org IS NULL AND retry<=? ORDER BY id DESC LIMIT 8', [$now])->fetchAll(PDO::FETCH_COLUMN);
        foreach ($ips as $ip) {
            $this->query('UPDATE events SET retry=? WHERE ip=? AND org IS NULL', [$now+3600,$ip]);
            $global = filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_GLOBAL_RANGE);
            $geo = $global ? $lookup($ip) : [];
            if ($global && empty($geo['ts'])) continue;
            $this->query('UPDATE events SET country=?,org=? WHERE ip=? AND org IS NULL',
                [substr($geo['country'] ?? '',0,2),mb_substr($geo['org'] ?? '',0,80),$ip]);
        }
    }
}
