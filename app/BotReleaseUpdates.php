<?php

trait BotReleaseUpdates
{
    private ?bool $updateFetchSucceeded = null;
    private int $nextVersionCheck = 0;
    private ?string $waitingForRelease = null;
    private string $autoUpdateNotice = '';

    protected function updateRepository(): string { return '/'; }

    private static function releaseGit(string $repo, string $args): ?array
    {
        exec('GIT_TERMINAL_PROMPT=0 timeout 10 git -C ' . escapeshellarg($repo) . ' ' . $args . ' 2>/dev/null', $lines, $rc);
        return $rc === 0 ? $lines : null;
    }

    protected function fetchUpdates(): void
    {
        $this->updateFetchSucceeded = self::releaseGit($this->updateRepository(), 'fetch -q --prune origin') !== null;
    }

    // A count alone is positive even after a divergent change. Bind all
    // subsequent reads to the verified objects, including the message text.
    private static function releaseRange(string $repo): ?array
    {
        $branch = self::releaseGit($repo, 'rev-parse --abbrev-ref HEAD')[0] ?? '';
        if (!in_array($branch, ['dev','master'], true)) return null;
        $refs = self::releaseGit($repo, "rev-parse HEAD refs/remotes/origin/$branch");
        if (count($refs ?? []) !== 2 || !preg_match('/^[a-f0-9]{40}$/D', $refs[0]) || !preg_match('/^[a-f0-9]{40}$/D', $refs[1])) return null;
        [$head, $target] = $refs;
        if (self::releaseGit($repo, "merge-base --is-ancestor $head $target") === null) return null;
        $count = self::releaseGit($repo, "rev-list --count $head..$target")[0] ?? '';
        if (!preg_match('/^\d+$/D', $count)) return null;
        return ['branch'=>$branch, 'head'=>$head, 'target'=>$target, 'count'=>(int) $count];
    }

    private static function releaseText(string $text): string
    {
        if (!mb_check_encoding($text, 'UTF-8')) $text = mb_convert_encoding($text, 'UTF-8', 'Windows-1251');
        return trim(preg_replace('/[\x00-\x1F\x7F\x{FEFF}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u', ' ', $text));
    }

    private function releaseMessages(array $range): array
    {
        $log = self::releaseGit($this->updateRepository(), 'log --no-decorate --date=short --max-count=30 '
            . '--format=%ad%x09%s ' . $range['head'] . '..' . $range['target']);
        if (!$log) throw new RuntimeException('Release history unavailable');
        $message = '<b>' . $this->i18n('have updates') . '</b> · ' . $range['branch'] . ' · ' . substr($range['target'], 0, 9);
        $parts = [];
        $day = '';
        foreach ($log as $line) {
            [$date, $subject] = array_pad(explode("\t", $line, 2), 2, '');
            $title = self::releaseText($subject);
            if (mb_strlen($title) > 450) $title = mb_substr($title, 0, 449) . '…';
            $row = "\n• " . htmlspecialchars($title, ENT_NOQUOTES | ENT_SUBSTITUTE, 'UTF-8');
            if (strlen($message) + strlen($row) > 3600) {
                $parts[] = $message; $message = ''; $day = '';
            }
            if ($date !== $day) {
                $day = $date;
                $message .= "\n<b>" . self::esc($date) . '</b>';
            }
            $message .= $row;
        }
        $left = $range['count'] - count($log);
        if ($left > 0) $message .= "\n" . $this->t("Ещё изменений — $left", "$left more changes");
        $parts[] = $message;
        return $parts;
    }

    private function sendReleaseNotes(array $range, array $owners): bool
    {
        $file = dirname($this->update) . '/notification-progress.json';
        $state = json_decode((string) @file_get_contents($file), true);
        $parts = $this->releaseMessages($range);
        $id = $range['branch'] . ':' . $range['target'];
        if (($state['id'] ?? null) !== $id) $state = ['id'=>$id, 'sent'=>[]];
        $all = true;
        foreach ($owners as $owner) {
            $key = hash('sha256', (string) $owner);
            for ($i = (int) ($state['sent'][$key] ?? 0); $i < count($parts); $i++) {
                $buttons = $i !== array_key_last($parts) ? false : [[
                    ['text' => $this->i18n('changelog'), 'web_app' => ['url' => $this->changelogUrl()]],
                    ['text'=>$this->i18n('update bot'), 'callback_data'=>'/applyupdatebot'],
                ]];
                $r = $this->send($owner, $parts[$i], 0, $buttons);
                if (empty($r['ok'])) {
                    $all = false;
                    $this->nextVersionCheck = max($this->nextVersionCheck, time() + min(86400, (int) ($r['parameters']['retry_after'] ?? 0)));
                    break;
                }
                $state['sent'][$key] = $i+1;
                if (!$this->writePrivateKey($file, json_encode($state, JSON_THROW_ON_ERROR))) return false;
            }
        }
        return $all;
    }

    private function scheduleRelease(array $range, int $owner): bool
    {
        $dir = dirname($this->update);
        $branch = $range['branch'];
        $wanted = $branch . ':' . $range['target'];
        $track = trim((string) @file_get_contents("$dir/branch"));
        if (($track !== '' && $track !== $branch) || str_starts_with((string) getenv('VPNBOT_TAG'), 'sha-')) return false;
        if (!$this->updateWorkerReady() || file_exists($this->update)) return false;
        // A host that has not been upgraded to the probe protocol cannot
        // acknowledge it. Never send a new opcode to such a worker.
        if (@file_get_contents("$dir/release-ready") !== $wanted || (int) @filemtime("$dir/release-ready") < time()-600) {
            if (!file_exists("$dir/release-check") && $this->writePrivateKey("$dir/release-check", $wanted)) {
                $this->waitingForRelease = $wanted;
            }
            return false;
        }
        return (bool) $this->withLock('update-command', function () use ($owner, $wanted, $dir, $range) {
            if (!$this->updateWorkerReady() || file_exists($this->update) || empty($this->getPacConf()['autoupdate'])) return false;
            $previous = $this->input;
            $queued = false;
            try {
                $this->input = ['chat'=>$owner, 'from'=>$owner];
                if (!$this->pinBackup($this->update . '.auto')) {
                    // Попытка повторяется каждые 5 минут; о причине пишем один раз на выпуск.
                    $notice = $wanted . $this->backupRefusal;
                    if ($this->autoUpdateNotice !== $notice && !empty($this->send($owner, $this->t('⚠️ Автообновление отложено: бэкап не создан. Бот повторяет попытку каждые 5 минут.',
                        '⚠️ Auto-update is postponed: the backup was not created. The bot retries every 5 minutes.') . $this->backupRefusal)['ok'])) $this->autoUpdateNotice = $notice;
                    return false;
                }
                if (empty($this->getPacConf()['autoupdate']) || self::releaseRange($this->updateRepository()) !== $range
                    || !$this->updateWorkerReady() || @file_get_contents("$dir/release-ready") !== $wanted) return false;
                $queued = $this->queueUpdateCommand('auto:' . $wanted, []);
                return $queued;
            } finally {
                if (!$queued) @unlink($this->update . '.auto');
                $this->input = $previous;
            }
        }, 1, false);
    }

    public function checkVersion()
    {
        if (time() < $this->nextVersionCheck && ($this->waitingForRelease === null
            || @file_get_contents(dirname($this->update) . '/release-ready') !== $this->waitingForRelease)) return;
        $this->waitingForRelease = null;
        $this->nextVersionCheck = time()+300;
        try {
            $this->withLock('release-check', function () {
                $owners = AdminAccess::owners($this->administrativeConfig());
                if (!$owners) return;
                $this->fetchUpdates();
                if (!$this->updateFetchSucceeded || !($range = self::releaseRange($this->updateRepository()))) return;
                if ($range['count'] > 0) {
                    $notified = $this->sendReleaseNotes($range, $owners);
                    if (!empty($this->getPacConf()['autoupdate']) && !$this->scheduleRelease($range, $owners[0])) return;
                    if (!$notified) return;
                }
                $this->nextVersionCheck = time()+3600;
            }, 1);
        } catch (Throwable $error) {
            error_log('checkVersion: ' . get_class($error));
        }
    }
}
