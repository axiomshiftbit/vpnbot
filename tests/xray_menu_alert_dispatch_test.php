<?php
// Настоящие меню и уведомления, только синтетические администраторы и файлы.
$dir = sys_get_temp_dir() . '/vpnbot-xray-menu-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
foreach (glob(__DIR__ . '/../app/*.php') as $source) {
    if (!in_array(basename($source), ['config.php', 'debug.php'], true)) copy($source, $dir . '/' . basename($source));
}
register_shutdown_function(static function () use ($dir) {
    foreach (glob($dir . '/*') as $file) unlink($file);
    foreach (glob($dir . '/.lock.*') as $file) unlink($file);
    rmdir($dir);
});
file_put_contents("$dir/config.php", '<?php $c = ["admin" => [123, 456]];');
file_put_contents("$dir/clients.json", '[]');
require "$dir/bot.php";
require "$dir/i18n.php";

class XrayMenuAlertFixture extends Bot
{
    public array $probes = [];
    public array $settings;
    public array $buttons = [];
    public array $sent = [];
    public array $selected = [];
    public function __construct(array $translations, string $dir)
    {
        $this->i18n = $translations;
        $this->language = 'ru';
        $this->admin = true;
        $this->lockDir = $dir . '/';
        $this->limit = 10;
        $this->input = ['from' => 123, 'chat' => 123, 'message_id' => 1, 'callback' => '', 'message' => ''];
        $this->input_raw = ['callback_query' => ['message' => ['chat' => ['id' => 123, 'type' => 'private']]]];
        $this->settings = self::PAC_DEFAULTS + ['transport' => 'Reality'];
        $this->clients = $this->clients1 = "$dir/clients.json";
    }
    public function getPacConf() { return $this->settings; }
    public function getXray() { return ['inbounds' => [['settings' => ['clients' => array_map(static fn($n) => ['id' => 'synthetic-' . $n, 'email' => 'synthetic-' . $n], range(0, 7))]]]]; }
    public function getXrayVersion() { return 'test'; }
    public function getXrayStats() { return []; }
    public function onlineClients(int $window = 60): array { return []; }
    public function xrayCoreProbe(bool $fresh = false): array { if ($fresh) $this->probes[] = 'core'; return ['ok' => true, 'active' => 'origin', 'running' => 'origin']; }
    public function realityMaskCheck(bool $fresh = false): ?array { if ($fresh) $this->probes[] = 'mask'; return null; }
    public function xrayStatsUser() { $this->probes[] = 'stats'; }
    public function realityRequiresMlkem(): bool { return false; }
    public function getWgMsg() { return null; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null') { throw new RuntimeException('Unexpected remote call'); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') { $this->buttons = $button; return []; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false)
    { $this->sent[] = [$chat, $text, $button]; return []; }
    protected function switchXrLocked($i, $nm = 0, $time = false) { return $this->switchXr($i, $nm, $time); }
    public function switchXr($i, $nm = 0, $time = false) { $this->selected[] = (int) $i; }
    public function notifyLimit(int $client): void { $this->ipLimitAlert('synthetic limit', $client); }
}

$checks = 0;
foreach (['ru', 'en'] as $language) {
    foreach (['Reality', 'Websocket', 'xhttp'] as $transport) {
        $bot = new XrayMenuAlertFixture($i, $dir);
        $bot->language = $language;
        $bot->adminRole = 'owner';
        $bot->settings['transport'] = $transport;
        $bot->xray();
        $rows = array_map(fn($row)=>array_column($row,'callback_data'),$bot->buttons);
        $at = array_search(['/templates v2ray','/templates sing'],$rows,true);
        if ($at===false || $rows[$at+1]!==['/templates clash','/sr']) throw new RuntimeException('VLESS template rows');
        $relay = array_values(array_filter($bot->buttons, static fn($row) => in_array('/relayMenu', array_column($row, 'callback_data'), true)));
        $all = array_column(array_merge(...$bot->buttons), 'callback_data');
        if (count($relay) !== 1 || in_array('/selfFakeDomain', $all, true) !== ($transport === 'Reality')) {
            throw new RuntimeException('Own cover must appear only for Reality');
        }
        if ($transport === 'Reality' && !in_array('/selfFakeDomain', array_column($relay[0], 'callback_data'), true)) {
            throw new RuntimeException('Own cover must share the relay row');
        }
        $row = array_values(array_filter($bot->buttons, static fn($r) => in_array('/onlines', array_column($r, 'callback_data'), true)));
        if (count($row) !== 1 || array_column($row[0], 'callback_data') !== ['/onlines','/xrayRefresh 0']) throw new RuntimeException('refresh not beside Online');
        $bot->input['callback'] = $row[0][1]['callback_data'];
        $bot->action();
        if ($bot->probes !== ($transport === 'Reality' ? ['core','mask','stats'] : ['core','stats'])) throw new RuntimeException('refresh omitted live status');
        $checks++;
    }
    $bot = new XrayMenuAlertFixture($i, $dir);
    $bot->language = $language;
    $bot->notifyLimit(7);
    if (array_column($bot->sent, 0) !== [123]) throw new RuntimeException('Unredacted limit notification belongs to the owner only');
    foreach ($bot->sent as [$chat, $text, $buttons]) {
        $bot->input['callback'] = $buttons[0][0]['callback_data'];
        $bot->action();
    }
    if ($bot->selected !== [7]) throw new RuntimeException('Owner notification must select the affected client once');
    $checks++;
}
echo "PASS $checks main Xray menu and alert dispatch scenarios\n";
