<?php
require_once __DIR__ . '/../app/bot.php';

class ExternalCacheFixture extends Bot
{
    public bool $storageAvailable = true;
    public array|string $response = [];
    public ?Closure $beforeFetch = null;
    public function doFetchExtSub(string $url): array|string {
        if ($this->beforeFetch !== null) ($this->beforeFetch)();
        return $this->response;
    }
    public function __construct(string $dir) {
        $this->lockDir = $dir . '/';
        $this->extSubCachePath = $dir . '/extsub.cache';
    }
    public function writePrivateKey(string $path, string $data): bool {
        return $this->storageAvailable && parent::writePrivateKey($path, $data);
    }
}

$dir = sys_get_temp_dir() . '/vpnbot-extcache-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$file = $dir . '/extsub.cache';
$bot = new ExternalCacheFixture($dir);
$url = 'https://provider.example.test/list';
$link = 'vless://fixture@node.example.test:443';
$row = ['at' => time(), 'links' => [$link]];
$check = static function (bool $ok, string $label) { if (!$ok) throw new RuntimeException($label); };
try {
    file_put_contents($file, 'true');
    $check($bot->readExtSubCache() === [], 'scalar cache does not interrupt subscription delivery');
    $bot->updateExtSubCache($url, $row);
    clearstatcache(true, $file);
    $check((fileperms($file) & 0777) === 0600 && $bot->fetchExtSubLinks($url) === [$link], 'private cache recovers on refresh');
    $invalid = $link . chr(255);
    $check($bot->decodeExtSubBody($link . "\n" . $invalid) === [$link], 'only valid text links are cached');
    $bot->updateExtSubCache($url . '/other', ['at' => time(), 'links' => [$invalid]]);
    $check($bot->readExtSubCache() === [$url => $row], 'encoding failure preserves the previous snapshot');
    $bot->storageAvailable = false;
    $bot->pruneExtSubCache([]);
    $check($bot->readExtSubCache() === [$url => $row], 'failed file replacement preserves the previous snapshot');
    $bot->storageAvailable = true;
    if (function_exists('pcntl_fork')) {
        $children = [];
        for ($i = 0; $i < 4; $i++) {
            $pid = pcntl_fork();
            if ($pid < 0) throw new RuntimeException('fork failed');
            if ($pid === 0) { $bot->updateExtSubCache($url . '/' . $i, $row); exit(0); }
            $children[] = $pid;
        }
        foreach ($children as $pid) { pcntl_waitpid($pid, $status); $check(pcntl_wifexited($status) && pcntl_wexitstatus($status) === 0, 'writer failed'); }
        $check(count($bot->readExtSubCache()) === 5, 'concurrent writers preserve every provider');

        // Two workers refresh the same provider. Its later empty list must remain authoritative.
        $parallelUrl = $url . '/concurrent';
        $started = $dir . '/started';
        $completed = $dir . '/completed';
        $pid = pcntl_fork();
        if ($pid < 0) throw new RuntimeException('fork failed');
        if ($pid === 0) {
            $bot->response = [$link];
            $bot->beforeFetch = static function () use ($started, $completed) {
                touch($started);
                $deadline = microtime(true) + 1;
                while (!is_file($completed) && microtime(true) < $deadline) usleep(10000);
            };
            $bot->refreshExtSubOne($parallelUrl);
            exit(0);
        }
        try {
            $deadline = microtime(true) + 5;
            while (!is_file($started) && microtime(true) < $deadline) usleep(10000);
            $check(is_file($started), 'first refresh started');
            $bot->response = [];
            $bot->refreshExtSubOne($parallelUrl);
            touch($completed);
        } finally {
            pcntl_waitpid($pid, $status);
            foreach ([$started, $completed] as $path) if (is_file($path)) unlink($path);
        }
        $check(pcntl_wifexited($status) && pcntl_wexitstatus($status) === 0
            && $bot->fetchExtSubLinks($parallelUrl) === [], 'a slower earlier fetch cannot restore the superseded list');

    }
    $bot->pruneExtSubCache([$url => true]);
    $check($bot->readExtSubCache() === [$url => $row], 'removed sources are pruned');
    foreach ([401, 403, 404, 410] as $status) {
        $bot->response = [$link];
        $bot->refreshExtSubOne($url);
        $check($bot->fetchExtSubLinks($url) === [$link], 'restored provider is included again');
        $bot->response = 'http ' . $status;
        $bot->refreshExtSubOne($url);
        $check($bot->fetchExtSubLinks($url) === [] && $bot->readExtSubCache()[$url]['links'] === [], 'withdrawn provider data is removed');
        $legacy = [$url => ['ts' => time(), 'err' => 'http ' . $status, 'links' => [$link]]];
        $check($bot->fetchExtSubLinks($url, $legacy) === [], 'legacy cache respects provider withdrawal immediately');
        file_put_contents($file, json_encode($legacy, JSON_THROW_ON_ERROR));
        $bot->response = 'http 503';
        $bot->refreshExtSubOne($url);
        $check($bot->fetchExtSubLinks($url) === [] && $bot->readExtSubCache()[$url]['links'] === [], 'outage after migration preserves previous withdrawal');
    }
    $bot->response = [$link];
    $bot->refreshExtSubOne($url);
    $bot->response = 'http 503';
    $bot->refreshExtSubOne($url);
    $check($bot->fetchExtSubLinks($url) === [$link], 'transient outage preserves a recent successful response');
    $bot->updateExtSubCache($url, ['ts' => time()-172800]);
    $check($bot->fetchExtSubLinks($url) === [], 'repeated attempts do not extend the life of old credentials');
    $bot->refreshExtSubOne($url);
    $check($bot->readExtSubCache()[$url]['links'] === [], 'stale credentials are removed on refresh');
} finally {
    foreach (array_merge([$file], glob($dir . '/.lock.extsub*') ?: []) as $path) if (is_file($path)) unlink($path);
    rmdir($dir);
}
echo "external_cache_test OK\n";
