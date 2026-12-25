<?php

/**
 * Хранилище переписки веб-панели.
 *
 * Панель показывает ровно то, что бот отправил бы в Telegram: сообщения с
 * inline-клавиатурой, правки (editMessageText), удаления, вложения. Всё это
 * складывается сюда вместо api.telegram.org (см. PanelTransport).
 *
 * Формат state.json:
 *   rev      — глобальный счётчик изменений; UI опрашивает since=<rev> и
 *              получает только то, что поменялось (новое, правки, удаления)
 *   next_id  — следующий message_id
 *   messages — id => запись сообщения (в т.ч. удалённые: UI должен узнать,
 *              что бабл пропал)
 *   toast    — последний answerCallbackQuery
 *
 * Все записи идут под flock: панельные запросы обслуживаются несколькими
 * процессами unit (см. applications/panel в config/unit.json), и опрос ленты
 * идёт параллельно с длинным обработчиком.
 */
class PanelStoreWriteException extends RuntimeException {}

class PanelStore
{
    /**
     * message_id панели начинаются отсюда. Телеграмные id в личке — небольшие
     * последовательные числа, а карта wg_msg.json и $_SESSION['reply'] общие
     * для обоих интерфейсов: смещение исключает пересечение ключей.
     */
    public const ID_BASE = 1000000000;

    /** Сколько сообщений держим в ленте (старые вытесняются вместе с файлами). */
    private const KEEP = 300;

    private $dir;
    private $file;
    private $filesDir;

    public function __construct($dir = '/config/panel')
    {
        $this->dir      = rtrim($dir, '/');
        $this->file     = $this->dir . '/state.json';
        $this->filesDir = $this->dir . '/files';
        if (!is_dir($this->filesDir)) {
            @mkdir($this->filesDir, 0700, true);
        }
        @chmod($this->dir, 0700);
    }

    public function filesDir()
    {
        return $this->filesDir . '/';
    }

    public function dir()
    {
        return $this->dir;
    }

    private function blank()
    {
        return [
            'rev'      => 0,
            'next_id'  => self::ID_BASE,
            'messages' => [],
            'toast'    => null,
        ];
    }

    /**
     * Чтение без блокировки на запись. Частичная запись невозможна: save()
     * пишет через временный файл и rename(), то есть читатель всегда видит
     * либо старое состояние целиком, либо новое целиком.
     */
    public function read()
    {
        $state = $this->load();
        // Старые версии сохраняли текст удалённого ответа до вытеснения из ленты.
        if ($this->redactDeleted($state)) {
            $this->mutate(static function (&$current) {}); // перечитать и очистить под lock
        }
        return $state;
    }

    private function redactDeleted(array &$state): bool
    {
        $changed = false;
        foreach ($state['messages'] as $key=>$message) {
            if (empty($message['deleted'])) continue;
            $entry = ['id'=>$message['id'], 'rev'=>$message['rev'], 'deleted'=>true];
            if ($message === $entry) continue;
            $state['messages'][$key] = $entry;
            $changed = true;
        }
        return $changed;
    }

    private function load(): array
    {
        $raw = @file_get_contents($this->file);
        $s   = $raw === false ? null : json_decode($raw, true);

        return is_array($s) && isset($s['messages']) ? $s : $this->blank();
    }

    /**
     * Атомарная правка состояния: $fn получает состояние по ссылке и может
     * вернуть значение — оно же вернётся наружу.
     */
    public function mutate(callable $fn)
    {
        $lock = @fopen($this->file . '.lock', 'c');
        if (!$lock) throw new PanelStoreWriteException('Panel storage is unavailable');
        @chmod($this->file . '.lock', 0600);
        if (!flock($lock, LOCK_EX)) { fclose($lock); throw new PanelStoreWriteException('Panel storage is unavailable'); }
        try {
            $state = $this->load();
            $previousFiles = $this->messageFiles($state);
            $state['rev']++;
            $out = $fn($state);
            $this->trim($state);
            $this->redactDeleted($state);
            $this->save($state);
            foreach (array_diff($previousFiles, $this->messageFiles($state)) as $file) {
                @unlink($this->filesDir . '/' . $file);
            }

            return $out;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function messageFiles(array $state): array
    {
        $files = [];
        foreach ($state['messages'] as $message) {
            $file = $message['attach']['file'] ?? null;
            if (is_string($file) && $this->isSafeId($file)) $files[] = $file;
        }
        return array_unique($files);
    }

    private function save(array $state)
    {
        // Текст сообщений — это вывод команд и ssh-проб, то есть сырые байты:
        // невалидный UTF-8 заставляет json_encode() вернуть FALSE, а
        // file_put_contents($f, false) пишет ПУСТОЙ файл и рапортует об успехе —
        // rename() ниже подменил бы всю ленту нулями. Лучше потерять один ответ
        // (SUBSTITUTE подставит U+FFFD), чем всю переписку.
        $json = json_encode($state, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (false === $json) {
            throw new PanelStoreWriteException('Panel state cannot be encoded');
        }
        $this->writeFile($this->file, $json);
    }

    /** Return the revocation state, or persist a revocation when given an expiry. */
    public function sessionRevocation(string $cookie, int $until): bool
    {
        $lock = @fopen($this->dir . '/revoked.lock', 'c');
        if (!$lock) throw new PanelStoreWriteException('Cannot open session registry');
        try {
            if (!flock($lock, $until ? LOCK_EX : LOCK_SH)) throw new PanelStoreWriteException('Cannot lock session registry');
            $path = $this->dir . '/revoked.json';
            $list = [];
            if (is_link($path) || (file_exists($path) && !is_file($path))) throw new PanelStoreWriteException('Invalid session registry');
            if (is_file($path)) {
                $raw = @file_get_contents($path);
                $list = $raw === false ? null : json_decode($raw, true);
                if (!is_array($list)) throw new PanelStoreWriteException('Cannot read session registry');
            }
            $id = hash('sha256', $cookie);
            if (!$until) return ($list[$id] ?? 0) >= time();
            $list = array_filter($list, fn ($expiry) => is_int($expiry) && $expiry >= time());
            $list[$id] = $until;
            $this->writeFile($path, json_encode($list, JSON_THROW_ON_ERROR));
            return true;
        } finally {
            fclose($lock);
        }
    }

    private function writeFile(string $path, string $contents): void
    {
        $tmp = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
        $mask = umask(0077);
        try { $stream = @fopen($tmp, 'x'); }
        finally { umask($mask); }
        if (!$stream) throw new PanelStoreWriteException('Panel storage is unavailable');
        try {
            try {
                $ok = @chmod($tmp, 0600) && fwrite($stream, $contents) === strlen($contents)
                    && fflush($stream) && fsync($stream);
            } finally {
                $closed = fclose($stream);
            }
            if (!$ok || !$closed || !@rename($tmp, $path)) {
                throw new PanelStoreWriteException('Panel data was not saved');
            }
            $directory = @fopen(dirname($path), 'r');
            if (!$directory) throw new PanelStoreWriteException('Panel data durability is unconfirmed');
            try { $synced = fsync($directory); }
            finally { fclose($directory); }
            if (!$synced) throw new PanelStoreWriteException('Panel data durability is unconfirmed');
        } catch (Throwable $error) {
            throw new PanelStoreWriteException('Panel data was not saved');
        } finally {
            if (is_file($tmp)) @unlink($tmp);
        }
    }

    /** Вытесняем самые старые сообщения вместе с их вложениями. */
    private function trim(array &$state)
    {
        $over = count($state['messages']) - self::KEEP;
        if ($over <= 0) {
            return;
        }
        ksort($state['messages'], SORT_NUMERIC);
        foreach (array_slice(array_keys($state['messages']), 0, $over) as $id) {
            unset($state['messages'][$id]);
        }
    }

    /** Новое сообщение. Возвращает его message_id. */
    public function put(array $msg)
    {
        return $this->mutate(function (&$state) use ($msg) {
            $id  = $state['next_id']++;
            $rec = $msg + [
                'id'      => $id,
                'date'    => time(),
                'text'    => '',
                'buttons' => [],
                'reply'   => null,
                'attach'  => null,
                'deleted' => false,
            ];
            $rec['id']  = $id;
            $rec['rev'] = $state['rev'];
            $state['messages'][$id] = $rec;

            return $id;
        });
    }

    /** Правка существующего сообщения. false — такого сообщения нет. */
    public function edit($id, array $fields)
    {
        return $this->mutate(function (&$state) use ($id, $fields) {
            if (empty($state['messages'][$id]) || !empty($state['messages'][$id]['deleted'])) {
                return false;
            }
            $state['messages'][$id] = array_merge($state['messages'][$id], $fields, [
                'rev'    => $state['rev'],
                'edited' => time(),
            ]);

            return true;
        });
    }

    public function delete($id)
    {
        return $this->mutate(function (&$state) use ($id) {
            if (empty($state['messages'][$id])) {
                return false;
            }
            $state['messages'][$id]['deleted'] = true;
            $state['messages'][$id]['rev']     = $state['rev'];

            return true;
        });
    }

    public function toast($text, $alert = false)
    {
        return $this->mutate(function (&$state) use ($text, $alert) {
            $state['toast'] = [
                'text'  => (string) $text,
                'alert' => (bool) $alert,
                'rev'   => $state['rev'],
            ];

            return true;
        });
    }

    /**
     * Кладёт содержимое во внутреннюю папку файлов и возвращает имя, под
     * которым оно там лежит. Это же имя работает как file_id: getFile()
     * отдаёт его как file_path, а Bot::$file в панель-режиме указывает на
     * filesDir(), поэтому существующие file_get_contents($this->file . $path)
     * читают файл без правок.
     */
    public function storeFile($contents, $name)
    {
        $safe = preg_replace('~[^\w.-]~u', '_', (string) $name) ?: 'file';
        $safe = trim(str_replace('..', '_', $safe), '.') ?: 'file';
        // Имя файла на диске — до 255 байт вместе с id и .tmp; конец хранит расширение.
        $safe = mb_strcut($safe, max(0, strlen($safe) - 200), null, 'UTF-8');
        $id   = bin2hex(random_bytes(8)) . '_' . $safe;
        $this->writeFile($this->filesDir . '/' . $id, (string) $contents);

        return $id;
    }

    // Нельзя удалять вместе с сообщением: Bot::reply сначала убирает ответ из
    // ленты, затем читает файл. Блокировка защищает долгий импорт от уборки.
    public function withUpload(string $contents, string $name, callable $consume)
    {
        $id = $this->storeFile($contents,$name);
        $path = $this->filePath($id);
        $handle = @fopen($path,'rb');
        try {
            if (!$handle || !flock($handle,LOCK_EX)) throw new PanelStoreWriteException('Upload unavailable');
            return $consume($id);
        } finally {
            @unlink($path);
            if ($handle) fclose($handle);
        }
    }

    /**
     * Удаляет файлы, на которые не ссылается ни одно сообщение ленты и
     * которые старше суток. Это загруженные через панель конфиги: привязать
     * их к баблу нельзя (Bot::reply() удаляет наше сообщение раньше, чем
     * обработчик прочитает файл), поэтому вытеснение ленты их не трогает.
     */
    public function pruneUploads($olderThan = 86400)
    {
        $used = [];
        foreach ($this->read()['messages'] as $m) {
            if (!empty($m['attach']['file'])) {
                $used[$m['attach']['file']] = true;
            }
        }
        foreach (glob($this->filesDir . '/*') ?: [] as $f) {
            if (isset($used[basename($f)])) {
                continue;
            }
            if (time() - (int) @filemtime($f) > $olderThan) {
                $handle = @fopen($f,'rb');
                if (!$handle) continue;
                if (flock($handle, LOCK_EX | LOCK_NB)) @unlink($f);
                fclose($handle);
            }
        }
    }

    public function fileExists($id)
    {
        return $this->isSafeId($id) && is_file($this->filesDir . '/' . $id);
    }

    public function filePath($id)
    {
        return $this->isSafeId($id) ? $this->filesDir . '/' . $id : false;
    }

    /** Имена файлов приходят из query панели — за пределы папки не выпускаем. */
    private function isSafeId($id)
    {
        return is_string($id) && $id !== '' && !str_contains($id, '/') && !str_contains($id, '..');
    }

    /**
     * Всё, что изменилось после ревизии $since: сообщения (включая удалённые),
     * тост и текущая ревизия. Первый запрос ($since = 0) отдаёт ленту целиком.
     */
    public function since($since)
    {
        $last = $this->dir.'/.pruned';
        if ((int) @filemtime($last) < time()-3600) {
            $this->pruneUploads();
            @touch($last);
        }
        $state = $this->read();
        $reset = $since > $state['rev'] || $since < ($state['reset_rev'] ?? 0);
        if ($reset) $since = 0;
        $out   = [];
        foreach ($state['messages'] as $m) {
            if (($m['rev'] ?? 0) > $since) {
                $out[] = $m;
            }
        }
        usort($out, fn ($a, $b) => $a['id'] <=> $b['id']);
        $toast = $state['toast'] ?? null;
        if ($toast && ($toast['rev'] ?? 0) <= $since) {
            $toast = null;
        }

        return [
            'rev'      => $state['rev'],
            'reset'    => $reset,
            'messages' => $out,
            'toast'    => $toast,
        ];
    }

    /**
     * Полная очистка ленты (кнопка «очистить» в панели).
     *
     * Файлы убираем ВНУТРИ блокировки и только те, на которые ссылается лента:
     * прежний `glob() + unlink` до mutate() сносил в том числе вложение,
     * которое параллельный обработчик уже записал через storeFile(), но ещё не
     * успел прикрепить к сообщению, — в ленте оставался бабл с битой
     * картинкой. Осиротевшие остатки подчищает pruneUploads() ниже: свежие
     * (моложе минуты) переживают очистку, как и должны.
     */
    public function reset()
    {
        $this->mutate(function (&$state) {
            $next             = $state['next_id'];
            $rev              = $state['rev'];
            $state            = $this->blank();
            $state['next_id'] = $next;
            $state['rev']     = $rev;
            $state['reset_rev'] = $rev;

            return true;
        });
        $this->pruneUploads(60);
    }
}
