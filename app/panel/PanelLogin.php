<?php

/** Five-minute login requests. Telegram sees only the public challenge, the browser holds a separate nonce. */
final class PanelLogin
{
    private string $dir;

    public function __construct(string $root)
    {
        $this->dir = $root . '/challenges';
    }

    public function start(): array
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            throw new RuntimeException('Login storage unavailable');
        }
        $now = time();
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            if (($mtime = @filemtime($file)) !== false && $mtime < $now - 600) @unlink($file);
        }
        $challenge = bin2hex(random_bytes(12));
        $browser = bin2hex(random_bytes(24));
        $path = $this->dir . '/' . $challenge;
        $handle = fopen($path, 'xb');
        if (!$handle) throw new RuntimeException('Login storage unavailable');
        try {
            if (!chmod($path, 0600)) throw new RuntimeException('Login storage unavailable');
            $this->write($handle, ['expires'=>$now + 300, 'browser'=>hash('sha256', $browser), 'tries'=>0]);
        } finally { fclose($handle); }
        return ['challenge'=>$challenge, 'browser'=>$browser];
    }

    public function confirm(string $challenge, string $actor, string $version): ?string
    {
        if ($version === '' || !preg_match('/\A[1-9][0-9]{0,15}\z/', $actor)) return null;
        return $this->change($challenge, static function (&$row) use ($actor, $version) {
            if (isset($row['actor']) && $row['actor'] !== $actor) return null;
            $code = (string) random_int(10000000, 99999999);
            $row['actor'] = $actor;
            $row['version'] = $version;
            $row['proof'] = password_hash($code, PASSWORD_DEFAULT);
            return $code;
        });
    }

    public function consume(string $challenge, string $browser, string $code): ?array
    {
        return $this->change($challenge, static function (&$row) use ($browser, $code) {
            if (!isset($row['actor']) || !hash_equals($row['browser'], hash('sha256', $browser))) return null;
            $row['tries']++;
            if (!preg_match('/\A[0-9]{8}\z/', $code) || !password_verify($code, $row['proof'])) return null;
            $row['used'] = true;
            return ['actor'=>$row['actor'], 'version'=>$row['version']];
        });
    }

    private function change(string $challenge, callable $action): mixed
    {
        if (!preg_match('/\A[a-f0-9]{24}\z/', $challenge)) return null;
        $handle = @fopen($this->dir . '/' . $challenge, 'r+b');
        if (!$handle) return null;
        try {
            if (!flock($handle, LOCK_EX)) return null;
            $row = json_decode(stream_get_contents($handle), true);
            if (!is_array($row) || ($row['expires'] ?? 0) <= time() || !empty($row['used']) || ($row['tries'] ?? 5) >= 5) return null;
            $result = $action($row);
            $this->write($handle, $row);
            return $result;
        } finally { fclose($handle); }
    }

    private function write($handle, array $row): void
    {
        $json = json_encode($row, JSON_THROW_ON_ERROR);
        if (!rewind($handle) || !ftruncate($handle, 0) || fwrite($handle, $json) !== strlen($json) || !fflush($handle) || !fsync($handle)) {
            throw new RuntimeException('Login storage unavailable');
        }
    }
}
