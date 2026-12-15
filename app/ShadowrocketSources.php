<?php
require_once __DIR__ . '/ShadowrocketGithub.php';

/** Очередь и состояние загрузок в той же БД, что и рабочая версия. Сеть всегда вне транзакции. */
trait ShadowrocketSources
{
    public const PERIODS = ['6h','12h','1d','3d','7d','14d','month','off'];

    public static function nextCheck(string $period, int $now): int
    {
        if (!in_array($period,self::PERIODS,true)) throw new DomainException(Lang::t('Проверьте период','Invalid interval'));
        if ($period==='off') return 0;
        if ($period==='month') {
            $start = (new DateTimeImmutable())->setTimestamp($now);
            $next = $start->modify('first day of next month');
            return $next->modify('+' . (min((int)$start->format('j'),(int)$next->format('t'))-1) . ' days')->getTimestamp();
        }
        return $now + (int)$period * (str_ends_with($period,'h') ? 3600 : 86400);
    }

    public function schedule(): array
    {
        return $this->query('SELECT period,next FROM schedule')->fetch();
    }

    public function setPeriod(string $period, int $now): void
    {
        $this->query('UPDATE schedule SET period=?,next=?',[$period,self::nextCheck($period,$now)]);
    }

    public function backup(?callable $sealLinks = null): array
    {
        return $this->atomic(function () use ($sealLinks) {
            $sources = [];
            foreach ($this->sources() as $source) {
                $files = [];
                foreach ($this->source($source['id'])['manifest'] as $name=>$entry)
                    $files[$name] = ['url'=>$entry['url'],'sha256'=>$entry['sha256']];
                $sources[$source['url']] = $files;
            }
            $live = $this->files();
            $backup = ['shadowrocket'=>$live,'shadowrocket_online'=>['period'=>$this->schedule()['period'],'sources'=>$sources]];
            if ($this->draft()) {
                // Перечень полный, даже если удалён последний файл. Одинаковые байты храним один раз.
                $draft = $this->files(0);
                foreach ($draft as $name=>$raw) {
                    if (($live[$name] ?? null)===$raw) $draft[$name] = ['sha256'=>hash('sha256',$raw)];
                }
                $backup['shadowrocket_draft'] = $draft;
            }
            if ($sealLinks) {
                $grants = $this->query('SELECT source,id,profile,expires FROM grants WHERE expires=0 OR expires>?',[time()])->fetchAll();
                if ($grants && ($box=$sealLinks($grants,$live))!==null) $backup['shadowrocket_links'] = $box;
            }
            return $backup;
        });
    }

    public static function decodeDraft(array $live, array $draft): array
    {
        if (count($draft)>ShadowrocketProfile::MAX_FILES) throw new DomainException('Shadowrocket');
        foreach ($draft as $name=>$entry) {
            if (!is_array($entry)) continue;
            if (!isset($live[$name]) || $entry!==['sha256'=>hash('sha256',$live[$name])])
                throw new DomainException('Shadowrocket · SHA-256');
            $draft[$name] = $live[$name];
        }
        // Незавершённый черновик может ссылаться на ещё не загруженный список.
        ShadowrocketProfile::validate($draft,false);
        return $draft;
    }

    public static function validateOnlineBackup(mixed $online): void
    {
        if (!is_array($online) || !in_array($online['period'] ?? '',self::PERIODS,true)
            || !is_array($online['sources'] ?? null) || count($online['sources'])>ShadowrocketProfile::MAX_FILES)
            throw new DomainException('Shadowrocket · GitHub');
        foreach ($online['sources'] as $url=>$files) {
            if (!is_string($url) || $url!==ShadowrocketGithub::url($url) || !is_array($files) || count($files)>ShadowrocketProfile::MAX_FILES)
                throw new DomainException('Shadowrocket · URL');
            foreach ($files as $name=>$entry) {
                if (!is_array($entry) || count($entry)!==2 || !is_string($entry['url'] ?? null) || !is_string($entry['sha256'] ?? null)
                    || !preg_match('/^[a-f0-9]{64}$/D',$entry['sha256']) || $entry['url']!==ShadowrocketGithub::url($entry['url'])
                    || $name!==rawurldecode(basename($entry['url']))) throw new DomainException('Shadowrocket · SHA-256');
            }
        }
    }

    // Восстановление не запускает сетевых запросов. Источники включает владелец после проверки.
    private function restoreOnline(array $online): void
    {
        $this->setPeriod($online['period'],time());
        foreach ($online['sources'] as $url=>$files)
            $this->query('INSERT INTO sources(url,enabled,manifest) VALUES(?,0,?)',[$url,json_encode($files,JSON_THROW_ON_ERROR)]);
    }

    public function sources(): array
    {
        return $this->query('SELECT id,url,enabled,checked,changed,error,job FROM sources ORDER BY id')->fetchAll();
    }

    public function source(int $id): array
    {
        $row = $this->query('SELECT * FROM sources WHERE id=?',[$id])->fetch();
        if (!$row) throw new DomainException(Lang::t('Источник удалён','Source removed'));
        $row['manifest'] = json_decode($row['manifest'] ?? '{}',true,flags:JSON_THROW_ON_ERROR);
        return $row;
    }

    public function addSource(string $input): int
    {
        $url = ShadowrocketGithub::url($input);
        return $this->atomic(function () use ($url) {
            if (count($this->sources())>=ShadowrocketProfile::MAX_FILES) throw new DomainException(Lang::t('До 64 источников','Up to 64 sources'));
            if (!$this->query('INSERT OR IGNORE INTO sources(url) VALUES(?)',[$url])->rowCount())
                throw new DomainException(Lang::t('Источник уже добавлен','Source already added'));
            return $this->queue('add',(int)$this->db->lastInsertId(),time());
        });
    }

    /** Отключение или удаление отменяет даже уже начатую загрузку. Файлы остаются локальными. */
    public function editSource(int $id, string $op): void
    {
        $sql = match ($op) {
            'pause'=>'UPDATE sources SET enabled=0,job=0 WHERE id=?',
            'resume'=>'UPDATE sources SET enabled=1 WHERE id=?',
            'remove'=>'DELETE FROM sources WHERE id=?',
        };
        if ($op !== 'remove') {
            $this->query($sql,[$id]);
            return;
        }
        $this->atomic(function () use ($id,$sql) {
            // Старые базы могли хранить хеш принятой версии лишь у удаляемого владельца.
            $files = $this->files();
            $accepted = [];
            foreach ($this->source($id)['manifest'] as $name=>$entry) {
                if (isset($files[$name]) && hash('sha256',$files[$name])===$entry['sha256']) $accepted[$name]=$entry;
            }
            $this->shareAcceptedLists($id,$accepted);
            $this->query($sql,[$id]);
        });
    }

    private function shareAcceptedLists(int $id, array $manifest): void
    {
        // Одна копия списка на диске. Все совладельцы этого URL, включая временно
        // выключенных, должны признавать именно её, а не произвольную прошлую версию.
        foreach ($this->query('SELECT id,manifest FROM sources WHERE id<>? AND manifest IS NOT NULL',[$id])->fetchAll() as $row) {
            $files = json_decode($row['manifest'],true,flags:JSON_THROW_ON_ERROR);
            $changed = false;
            foreach (array_intersect_key($files,$manifest) as $name=>$entry) {
                if (!str_ends_with($name,'.list') || $entry['url']!==$manifest[$name]['url'] || $entry===$manifest[$name]) continue;
                $files[$name]=$manifest[$name];
                $changed=true;
            }
            if ($changed) $this->query('UPDATE sources SET manifest=? WHERE id=?',[json_encode($files,JSON_THROW_ON_ERROR),$row['id']]);
        }
    }

    private function queue(string $reason, int $id, int $now): int
    {
        $this->query('INSERT INTO runs(ts,reason,results) VALUES(?,?,?)',[$now,$reason,'[]']);
        $run = (int)$this->db->lastInsertId();
        $n = $this->query('UPDATE sources SET job=? WHERE job=0 AND enabled AND (CAST(? AS INTEGER)=0 OR id=?)',[$run,$id,$id])->rowCount();
        if (!$n) {
            $this->query('DELETE FROM runs WHERE id=?',[$run]);
            return 0;
        }
        $this->query('DELETE FROM runs WHERE id NOT IN (SELECT job FROM sources) AND id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 100)');
        return $run;
    }

    public function requestCheck(int $id = 0): int
    {
        return $this->atomic(function () use ($id) {
            if ($this->query('SELECT 1 FROM sources WHERE job>0 AND (CAST(? AS INTEGER)=0 OR id=?)',[$id,$id])->fetchColumn())
                throw new DomainException(Lang::t('Проверка уже запущена','Check already queued'));
            return $this->queue('manual',$id,time()) ?: throw new DomainException(Lang::t('Нет включённых источников','No enabled sources'));
        });
    }

    public function pending(int $now): ?array
    {
        $schedule = $this->schedule();
        if ($schedule['next'] && $schedule['next']<=$now) {
            $this->atomic(function () use ($now) {
                $s = $this->schedule();
                if (!$s['next'] || $s['next']>$now) return;
                $this->queue('auto',0,$now);
                $this->setPeriod($s['period'],$now);
            });
        }
        $id = $this->query('SELECT id FROM sources WHERE job>0 AND enabled ORDER BY job,id LIMIT 1')->fetchColumn();
        return $id ? $this->source($id) : null;
    }

    public function runs(): array
    {
        return $this->query('SELECT id,ts,reason FROM runs ORDER BY id DESC')->fetchAll();
    }

    public function watchReport(int $chat, int $message, int $run, int $page, string $back): void
    {
        $this->query('INSERT OR REPLACE INTO report_screen VALUES(?,?,?,?,?)',[$chat,$message,$run,$page,$back]);
    }

    public function closeReport(int $chat, ?int $run = null): ?array
    {
        return $this->atomic(function () use ($chat,$run) {
            $row = $this->query('SELECT * FROM report_screen WHERE chat=?',[$chat])->fetch();
            if (!$row || ($run!==null && $row['run']!==$run)) return null;
            $this->query('DELETE FROM report_screen WHERE chat=?',[$chat]);
            return $row;
        });
    }

    public function run(int $id): array
    {
        $row = $this->query('SELECT *, (SELECT count(*) FROM sources WHERE job=runs.id) pending FROM runs WHERE id=?',[$id])->fetch();
        if (!$row) throw new DomainException(Lang::t('Запись устарела','Record expired'));
        $row['results'] = json_decode($row['results'],true,flags:JSON_THROW_ON_ERROR);
        return $row;
    }

    // Проверяем только затронутые имена. Независимые правки черновика переносим на свежую версию.
    private function applySource(array $source, array $files, array $manifest): array
    {
        $current = $this->files();
        $draft = $this->draft() ? $this->files(0) : null;
        $other = [];
        foreach ($this->query('SELECT manifest FROM sources WHERE id<>? AND manifest IS NOT NULL',[$source['id']]) as $row)
            foreach (json_decode($row['manifest'],true,flags:JSON_THROW_ON_ERROR) as $name=>$entry) $other[$name][]=$entry;
        $changed = $removed = [];
        foreach ($files as $name=>$data) {
            $before = $current[$name] ?? null;
            $previous = $source['manifest'][$name] ?? null;
            $shared = $other[$name] ?? [];
            if (array_diff(array_column($shared,'url'),[$manifest[$name]['url']]))
                throw new DomainException(Lang::t('Другое происхождение файла · ','Different file source · ') . $name);
            if ($before===$data) continue;
            if (($previous || $before!==null) && ($before===null || !in_array(hash('sha256',$before),array_column([$previous,...$shared],'sha256'),true)))
                throw new DomainException(Lang::t('Конфликт с локальным файлом · ','Conflict with local file · ') . $name);
            if ($draft!==null && ($draft[$name] ?? null)!==$before && ($draft[$name] ?? null)!==$data)
                throw new DomainException(Lang::t('Отложено из-за черновика · ','Deferred due to draft · ') . $name);
            $current[$name]=$data;
            if ($draft!==null) $draft[$name]=$data;
            $changed[]=$name;
        }
        $obsolete = array_diff_key($source['manifest'],$manifest,$other);
        if (!$changed && !$obsolete) return [[],[]];
        $used = [];
        if ($obsolete) foreach ($current as $name=>$body) {
            if (str_ends_with($name,'.conf')) ShadowrocketProfile::profile($name,$body,'',static function ($file) use (&$used) {
                $used[$file] = true;
                return $file;
            });
        }
        foreach ($obsolete as $name=>$entry) {
            if (!str_ends_with($name,'.list') || !isset($current[$name]) || isset($used[$name]) || hash('sha256',$current[$name])!==$entry['sha256']) continue;
            if ($draft!==null && ($draft[$name] ?? null)!==$current[$name]) throw new DomainException(Lang::t('Конфликт с черновиком · ','Draft conflict · ') . $name);
            unset($current[$name]);
            if ($draft!==null) unset($draft[$name]);
            $removed[]=$name;
        }
        if ($changed || $removed) {
            ShadowrocketProfile::validate($current);
            if ($draft!==null) {
                try {
                    ShadowrocketProfile::validate($draft,false,array_flip([...$changed,...$removed]));
                } catch (DomainException $e) {
                    throw new DomainException(Lang::t('Конфликт с черновиком · ','Draft conflict · ') . $e->getMessage());
                }
            }
            $this->save($current,false);
            if ($draft!==null) $this->save($draft,true);
        }
        return [$changed,$removed];
    }

    /** Даже после сбоя процесса незавершённое задание останется в очереди. */
    public function finish(array $source, array $files, array $manifest, string $error = ''): ?array
    {
        return $this->atomic(function () use ($source,$files,$manifest,$error) {
            $id = $source['id'];
            $job = $source['job'];
            if (!$job || !$this->query('SELECT 1 FROM sources WHERE id=? AND job=? AND enabled',[$id,$job])->fetchColumn()) return null;
            $run = $this->run($job);
            $changed = $removed = [];
            $now = time();
            if ($error==='') {
                try {
                    $source = $this->source($id);
                    [$changed,$removed] = $this->applySource($source,$files,$manifest);
                    $this->shareAcceptedLists($id,$manifest);
                    $this->query('UPDATE sources SET manifest=?,changed=? WHERE id=?',
                        [json_encode($manifest,JSON_THROW_ON_ERROR),($changed || $removed) ? $now : $source['changed'],$id]);
                } catch (DomainException $e) { $error=$e->getMessage(); }
            }
            $this->query('UPDATE sources SET job=0,checked=?,error=? WHERE id=?',[$now,$error,$id]);
            $run['results'][] = ['name'=>rawurldecode(basename($source['url'])),'files'=>array_keys($files),
                'changed'=>$changed,'removed'=>$removed,'error'=>$error];
            $this->query('UPDATE runs SET results=? WHERE id=?',[json_encode($run['results'],JSON_THROW_ON_ERROR),$job]);
            $run['pending']--;
            return $run;
        });
    }
}
