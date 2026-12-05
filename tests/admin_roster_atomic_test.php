<?php
declare(strict_types=1);
require __DIR__ . '/../app/AdminAccess.php';

if (($argv[1] ?? '') === 'worker') {
    for ($i = 0; $i < 15; $i++) {
        AdminAccess::update($argv[2], static function (&$config) use ($argv) {
            $config[$argv[3]]++;
            usleep(1500);
        });
    }
    exit;
}

$dir = sys_get_temp_dir() . '/vpnbot-roster-lock-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$path = $dir . '/roster.php';
try {
    file_put_contents($path, '<?php $c = ["admin"=>[101,202], "a"=>0, "b"=>0];');
    $processes = [];
    foreach (['a', 'b'] as $counter) {
        $processes[] = proc_open([PHP_BINARY, __FILE__, 'worker', $path, $counter], [], $pipes);
    }
    foreach ($processes as $process) {
        if (!is_resource($process) || proc_close($process) !== 0) throw new RuntimeException('Counter worker failed');
    }
    require $path;
    if ($c !== ['admin'=>[101,202], 'a'=>15, 'b'=>15]) throw new RuntimeException('Concurrent, unrelated updates were lost');
    echo "admin_roster_atomic_test OK\n";
} finally {
    foreach (glob("$dir/*") as $file) unlink($file);
    rmdir($dir);
}
