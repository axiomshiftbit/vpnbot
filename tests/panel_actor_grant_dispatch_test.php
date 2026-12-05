<?php
declare(strict_types=1);

// auth() uses the installer-owned path next to bot.php. Provide only this test's roster.
$root = sys_get_temp_dir() . '/vpnbot-panel-dispatch-' . bin2hex(random_bytes(8));
mkdir($root . '/app/panel', 0700, true);
try {
    foreach (['app/*.php', 'app/panel/*.php'] as $pattern) {
        foreach (glob(dirname(__DIR__) . '/' . $pattern) as $path) {
            if (basename($path) === 'config.php' || is_link($path)) continue;
            $relative = substr($path, strlen(dirname(__DIR__)) + 1);
            copy($path, $root . '/' . $relative);
        }
    }
    $file = $root . '/app/config.php';
    file_put_contents($file, '<?php $c = ["admin"=>[111,222]];');
    require $root . '/app/bot.php';
    require $root . '/app/panel/Panel.php';
    require __DIR__ . '/panel_fixture_session.php';
    $bot = new class extends Bot {
        public function __construct() {}
        public function getHashBot($notset = false) { return 'fixture'; }
        public function getPacConf() { return []; }
    };
    $roster = AdminAccess::read($file);
    $panel = new Panel($bot, ['key'=>'synthetic'] + $roster, new PanelStore($root . '/panel'));
    $_COOKIE['panel'] = panelFixtureSession($panel, time()+300, 222);
    if (!$panel->authed()) throw new RuntimeException('Synthetic operator did not authenticate');
    $panel->attach();
    $bot->input = ['from'=>222, 'chat'=>222];
    $bot->auth();
    if ($bot->adminRole !== 'operator') throw new RuntimeException('Current attached grant was rejected');
    // The owner replaces this grant after Panel checks the request, before Bot dispatches it.
    AdminAccess::remove($file, 111, 222);
    AdminAccess::add($file, 111, 222);
    $bot->auth();
    if ($bot->adminRole !== 'none' || $bot->adminVersion !== '') {
        throw new RuntimeException('A previously attached request must not switch to the replacement grant');
    }
    echo "PASS panel grant pinned through dispatch\n";
} finally {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $entry) {
        if ($entry->isDir()) rmdir($entry->getPathname()); else unlink($entry->getPathname());
    }
    rmdir($root);
}
