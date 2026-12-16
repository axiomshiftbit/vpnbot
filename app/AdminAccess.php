<?php

/** Identity, personal permissions and atomic updates of the installer-owned administrative roster. */
final class AdminAccess
{
    private static array $readSnapshots = [];
    public const ACTIONS = ['create','device','rename','extend','quota','pause','resume','revoke','replace','deliver','diagnose'];
    public const CLIENT = '~^(?:xr\.[a-f0-9]{32}|(?:hy|anytls|mieru|tuic|shadowtls|masque|device)\.[a-f0-9]{16})$~D';

    public static function id(mixed $id): ?string
    {
        return (is_string($id) || is_int($id)) && preg_match('~^[1-9][0-9]{0,15}$~D', (string) $id) ? (string) $id : null;
    }

    public static function owner(array $config): ?string
    {
        $roster = array_values((array) ($config['admin'] ?? []));
        return self::id($roster[0] ?? null);
    }

    /** Recipients of unredacted system and global client notifications. */
    public static function owners(array $config): array
    {
        $owner = self::owner($config);
        return $owner === null ? [] : [(int) $owner];
    }

    public static function role(array $config, mixed $id): string
    {
        $id = self::id($id); $owner = self::owner($config);
        if ($id === null || $owner === null) return 'none';
        if ($id === $owner) return 'owner';
        foreach ((array) $config['admin'] as $entry) if (self::id($entry) === $id) return 'operator';
        return 'none';
    }

    public static function version(array $config, mixed $id): string
    {
        $role = self::role($config, $id);
        if ($role === 'none') return '';
        return $config['admin_access'][(string) $id]['version'] ?? substr(hash('sha256', "initial|$role|$id"), 0, 32);
    }

    private static function load(string $file): array
    {
        if (!is_file($file) || is_link($file)) throw new RuntimeException('Administrative configuration unavailable');
        if (function_exists('opcache_invalidate')) @opcache_invalidate($file, true);
        $c = null;
        require $file;
        if (!is_array($c)) throw new RuntimeException('Invalid administrative configuration');
        return $c;
    }

    /** Readers only see identity data. Atomic rename gives them a complete old or new snapshot. */
    public static function read(string $file): array
    {
        return array_intersect_key(self::load($file), ['admin'=>true,'admin_access'=>true]);
    }

    private static function locked(string $file, int $mode, callable $operation): mixed
    {
        $lockPath = $file . '.lock';
        if (is_link($lockPath) || !($lock = @fopen($lockPath, 'c'))) throw new RuntimeException('Administrative lock unavailable');
        try {
            @chmod($lockPath, 0600);
            if (!flock($lock, $mode)) throw new RuntimeException('Administrative lock unavailable');
            return $operation();
        } finally { fclose($lock); }
    }

    /** Hold the current policy until the authorised local effect is committed or rejected. */
    public static function authorised(string $file, mixed $actor, string $version, callable $operation): mixed
    {
        $run = static function(array $config) use($actor,$version,$operation) {
            if ($version === '' || !hash_equals(self::version($config,$actor),$version)) throw new DomainException('Administrative permission changed');
            return $operation($config);
        };
        if (isset(self::$readSnapshots[$file])) return $run(self::$readSnapshots[$file]);
        return self::locked($file, LOCK_SH, static function () use ($file,$run) {
            self::$readSnapshots[$file] = self::read($file);
            try { return $run(self::$readSnapshots[$file]); }
            finally { unset(self::$readSnapshots[$file]); }
        });
    }

    public static function update(string $file, callable $edit): mixed
    {
        if (isset(self::$readSnapshots[$file])) throw new LogicException('Cannot change the roster during an authorised operation');
        return self::locked($file, LOCK_EX, static function () use ($file,$edit) {
            $config = self::load($file); $previous = $config;
            $result = $edit($config);
            if ($previous === $config) return $result;
            $tmp = tempnam(dirname($file), '.admin-');
            if ($tmp === false || dirname($tmp) !== realpath(dirname($file))) {
                if (is_string($tmp)) @unlink($tmp);
                throw new RuntimeException('Cannot save administrative configuration');
            }
            try {
                $contents = "<?php\n\n\$c = " . var_export($config, true) . ";\n";
                $mode = fileperms($file);
                if ($mode === false || !chmod($tmp, $mode & 0777) || file_put_contents($tmp,$contents) !== strlen($contents)
                    || !rename($tmp,$file)) throw new RuntimeException('Cannot save administrative configuration');
                if (function_exists('opcache_invalidate')) @opcache_invalidate($file,true);
            } finally { if (is_file($tmp)) @unlink($tmp); }
            return $result;
        });
    }

    private static function insert(array &$c, mixed $id): void
    {
        $id = self::id($id);
        if ($id === null) throw new InvalidArgumentException('Invalid Telegram ID');
        if (self::role($c,$id) !== 'none') return;
        $roster = array_values((array) ($c['admin'] ?? []));
        if ($roster !== [] && self::owner($c) === null) throw new DomainException('Invalid owner in administrative configuration');
        $roster[] = (int) $id;
        $c['admin'] = $roster;
        $c['admin_access'][$id] = ['version'=>bin2hex(random_bytes(16))];
    }

    public static function localAdd(string $file, mixed $id): void
    {
        self::update($file, static function (&$c) use ($id) { self::insert($c,$id); });
    }

    public static function add(string $file, mixed $actor, mixed $id): void
    {
        self::update($file, static function (&$c) use ($actor,$id) {
            if (self::role($c,$actor) !== 'owner') throw new DomainException('Owner required');
            self::insert($c,$id);
        });
    }

    public static function remove(string $file, mixed $actor, mixed $id): void
    {
        self::update($file, static function (&$c) use ($actor,$id) {
            if (self::role($c,$actor) !== 'owner' || self::role($c,$id) !== 'operator') throw new DomainException('Operator required');
            $id = self::id($id);
            $c['admin'] = array_values(array_filter((array) $c['admin'], static fn($entry) => self::id($entry) !== $id));
            unset($c['admin_access'][$id]);
        });
    }

    public static function policy(array $config, mixed $id): array
    {
        $policy = (array) ($config['admin_access'][(string) $id]['policy'] ?? []);
        // A retired target must not invalidate unrelated permissions in an old roster.
        $retired = static fn($key) => is_string($key) && preg_match('~^snolc[.][a-f0-9]{16}$~D', $key);
        if (is_array($policy['clients'] ?? null) && array_is_list($policy['clients'])) {
            $policy['clients'] = array_values(array_filter($policy['clients'], static fn($key) => !$retired($key)));
        }
        if (is_array($policy['recipients'] ?? null)) {
            foreach ($policy['recipients'] as $key => $_) if ($retired($key)) unset($policy['recipients'][$key]);
        }
        return self::normalise($policy);
    }

    private static function strings(mixed $items, callable $accept): array
    {
        if (!is_array($items) || !array_is_list($items) || count($items) > 256) throw new InvalidArgumentException('Invalid permission list');
        foreach ($items as $item) if (!is_string($item) || !$accept($item)) throw new InvalidArgumentException('Invalid permission value');
        return array_values(array_unique($items));
    }

    public static function normalise(array $p): array
    {
        $defaults = ['clients'=>[], 'groups'=>[], 'nodes'=>[], 'actions'=>[], 'recipients'=>[], 'templates'=>[], 'max_days'=>0, 'max_bytes'=>0, 'max_places'=>0];
        if (array_diff_key($p,$defaults)) throw new InvalidArgumentException('Unknown permission field');
        $p += $defaults;
        $p['clients'] = self::strings($p['clients'],static fn($s)=>preg_match(self::CLIENT,$s));
        $p['groups'] = self::strings($p['groups'],static fn($s)=>preg_match('~^[a-f0-9]{10}$~D',$s));
        $p['nodes'] = self::strings($p['nodes'],static fn($s)=>preg_match('~^[a-f0-9]{8}$~D',$s));
        $p['actions'] = self::strings($p['actions'],static fn($s)=>in_array($s,self::ACTIONS,true));
        foreach (['max_days'=>36500,'max_bytes'=>PHP_INT_MAX,'max_places'=>10000] as $key=>$max) {
            if (!is_int($p[$key]) || $p[$key]<0 || $p[$key]>$max) throw new InvalidArgumentException('Invalid operator limit');
        }
        if (!is_array($p['recipients']) || count($p['recipients'])>256 || !is_array($p['templates']) || count($p['templates'])>64) throw new InvalidArgumentException('Invalid approved destinations');
        foreach ($p['recipients'] as $client=>$id) {
            if (!is_string($client) || !preg_match(self::CLIENT,$client) || self::id($id)===null) throw new InvalidArgumentException('Invalid linked recipient');
            $p['recipients'][$client]=self::id($id);
        }
        foreach ($p['templates'] as $name=>&$template) {
            if (!is_string($name) || !preg_match('~^[a-z][a-z0-9_-]{0,23}$~D',$name) || !is_array($template)
                || array_diff_key($template,array_flip(['group','protocol','route','recipient'])) || !in_array($template['group']??null,$p['groups'],true)
                || !in_array($template['protocol']??null,['hy','device','xr'],true) || !is_string($template['route']??null)
                || !preg_match('~^[\p{L}\p{N} _.-]{0,48}$~uD',$template['route']) || self::id($template['recipient']??null)===null
                || ($template['protocol']==='hy' && $template['route']!=='')) throw new InvalidArgumentException('Invalid approved template');
            $template['recipient']=self::id($template['recipient']);
        }
        unset($template);
        return $p;
    }

    public static function setPolicy(string $file,mixed $actor,mixed $id,array $policy,?string $expectedVersion=null): void
    {
        $policy=self::normalise($policy);
        self::update($file,static function (&$c) use($actor,$id,$policy,$expectedVersion) {
            if (self::role($c,$actor)!=='owner' || self::role($c,$id)!=='operator') throw new DomainException('Owner and operator required');
            if ($expectedVersion!==null && !hash_equals(self::version($c,$id),$expectedVersion)) throw new DomainException('Policy changed');
            if (self::policy($c,$id)===$policy) return;
            $c['admin_access'][(string)$id]=['version'=>bin2hex(random_bytes(16)), 'policy'=>$policy];
        });
    }

    public static function allows(array $config,mixed $actor,string $action,string $target='',?string $group=null): bool
    {
        $role=self::role($config,$actor);
        if ($role==='owner') return true;
        if ($role!=='operator') return false;
        if ($action==='status') return $target==='';
        if ($action!=='view' && !in_array($action,self::ACTIONS,true)) return false;
        $p=self::policy($config,$actor);
        if ($action!=='view' && !in_array($action,$p['actions'],true)) return false;
        if (str_starts_with($target,'node.')) return in_array($action,['view','diagnose'],true) && in_array(substr($target,5),$p['nodes'],true);
        if (in_array($action,['create','device'],true)) return str_starts_with($target,'template.') && isset($p['templates'][substr($target,9)]) && $p['max_places']>0;
        if (!preg_match(self::CLIENT,$target)) return false;
        return in_array($target,$p['clients'],true) || ($group!==null && in_array($group,$p['groups'],true));
    }

    public static function clientGroup(array $pac, mixed $actor, string $key): ?string
    {
        $group = $pac['access_groups']['members'][$key]['group'] ?? $pac['operator_places'][$key]['group'] ?? null;
        if ($group === null || !isset($pac['access_groups']['groups'][$group])) return null;
        return ($pac['operator_restored_scope'][(string) $actor][$key] ?? null) === $group ? null : $group;
    }

    public static function nodePermitted(array $config, mixed $actor, string $version, string $node, array $request): bool
    {
        if ($version === '' || !preg_match('~^[a-f0-9]{8}$~D', $node) || !hash_equals(self::version($config,$actor),$version)) return false;
        return self::role($config,$actor) === 'owner' || ($request === ['action'=>'status'] && self::allows($config,$actor,'diagnose','node.'.$node));
    }
}
