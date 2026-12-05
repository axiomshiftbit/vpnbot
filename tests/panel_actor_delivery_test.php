<?php
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/panel/Panel.php';
require_once __DIR__ . '/panel_fixture_session.php';

final class PanelDeliveryFixture extends Bot
{
    public function __construct() {}
    public function getHashBot($notset = false) { return 'fixture'; }
    public function getPacConf() { return []; }
}
$check = static function (bool $ok, string $name): void {
    if (!$ok) throw new RuntimeException($name);
};
$root = sys_get_temp_dir() . '/panel-delivery-' . bin2hex(random_bytes(6));
$roster = ['admin'=>[111,222], 'key'=>'synthetic'];
$bot = new PanelDeliveryFixture();
try {
    $store = new PanelStore($root);
    $file = new CURLStringFile('fixture-content', 'sample.txt', 'text/plain');
    $transport = new PanelTransport($store, '222');
    $rejected = $transport->call('sendDocument', ['chat_id'=>111, 'document'=>$file]);
    $check(empty($rejected['ok']) && !$store->read()['messages'] && !glob($store->filesDir() . '/*'), 'wrong recipient must not create a message or a file');
    $panel = new Panel($bot, $roster, $store);
    $_COOKIE['panel'] = panelFixtureSession($panel, time()+300, 111);
    $check($panel->authed(), 'owner authenticates');
    $panel->attach();
    $created = $bot->sendFile(111, $file);
    $check(!empty($created['ok']), 'owner receives their document');
    $message = $panel->store()->read()['messages'][$created['result']['message_id']];
    $id = $message['attach']['file'];
    $check(is_file($panel->store()->filePath($id)), 'file persisted in owner feed');

    $_COOKIE['panel'] = panelFixtureSession($panel, time()+300, 222);
    $check($panel->authed(), 'operator authenticates');
    $check(!$panel->store()->read()['messages'] && !is_file($panel->store()->filesDir() . '/' . $id), 'separate actor feed and files');
    $panel->attach();
    $check(!empty($bot->send(222, 'own message')['ok']), 'operator has their own feed');
    $roster['admin_access'][222]['version'] = 'new-grant';
    $changed = new Panel($bot, $roster, $store);
    $check(!$changed->authed(), 'previous grant is revoked');
    $fresh = Panel::actorStore($store, '222', 'new-grant');
    $check(!$fresh->read()['messages'], 'changed scope does not inherit old feed');
    mkdir($root . '/revoked.json');
    $check(!$panel->authed(), 'unavailable revocation registry denies existing session');
    rmdir($root . '/revoked.json');
    echo "PASS personal document delivery\n";
} finally {
    if (is_dir($root)) {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($files as $file) {
            if ($file->isDir()) rmdir($file->getPathname()); else unlink($file->getPathname());
        }
        rmdir($root);
    }
}
