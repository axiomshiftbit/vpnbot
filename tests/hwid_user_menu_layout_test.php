<?php
// Menu → Xray → client → HWID devices: every button sits on its own row, because two long
// labels side by side did not fit. Only the short "<< 1/2 >>" pager keeps three buttons.
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';

class HwidLayoutBot extends Bot
{
    public array $rows = [];
    public string $alert = '';
    public bool $globalHwid = true;
    public int $xrayMenus = 0;
    public array $devices = [];
    public array $xr = ['inbounds' => [['settings' => ['clients' => [
        ['id' => '11111111-1111-4111-8111-111111111111', 'email' => 'alice', 'hwid_limit' => 2],
    ]]]]];
    public function __construct(array $strings, string $language)
    {
        $this->i18n = $strings; $this->language = $language; $this->limit = 3;
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 2, 'callback_id' => ''];
    }
    public function getXray() { return $this->xr; }
    public function xray($page = 0) { $this->xrayMenus++; }
    public function saveXray(array $c): void { $this->xr = $c; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->alert = $notify ? (string) $textNotify : ''; return []; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function getPacConf() { return ['hwid_limit_enabled' => $this->globalHwid, 'hwid_device_count' => 1]; }
    public function pacConfUpdate(callable $fn) {
        $pac = $this->getPacConf(); $fn($pac); $this->globalHwid = (bool) $pac['hwid_limit_enabled'];
    }
    public function getHwidDevicesByUser($uid) { return $this->devices; }
    protected function sessionApply(callable $fn) { return null; }
    protected function getHwidTokenScope($index) { return 'scope'; }
    protected function rememberHwidToken($scope, $hwid) { return substr(hash('sha256', (string) $hwid), 0, 8); }
    public function update($chat, $message_id, $text, $button = false, $mode = 'HTML', $preview = true) { $this->rows = $button ?: []; return []; }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$invalid = new HwidLayoutBot($i, 'ru');
foreach (['text', '-1', '3.7', '4x', '1e4', str_repeat('9', 25)] as $countInput) {
    $invalid->saveHwidUserLimit($countInput, 0);
    $check(($invalid->xr['inbounds'][0]['settings']['clients'][0]['hwid_limit'] ?? null) === 2, 'invalid count does not change a limit');
}
$menu = new ReflectionMethod(Bot::class, 'hwidUserLocked');
foreach (['ru', 'en'] as $language) {
    foreach ([0, 2, 5] as $devices) {
        $b = new HwidLayoutBot($i, $language);
        for ($n = 0; $n < $devices; $n++) $b->devices["hwid-$n"] = ['time' => 1700000000 + $n, 'user_agent' => 'Happ/3.9.1'];
        $menu->invoke($b, 0, 0);
        $commands = array_merge(...array_map(static fn($row) => array_column($row, 'callback_data'), $b->rows));
        $wide = array_filter($b->rows, static fn($row) => count($row) > 1);
        $pager = array_filter($wide, static fn($row) => count($row) === 3 && $row[1]['text'] === '1/' . (int) ceil($devices / 3));
        $check(count($wide) === count($pager) && count($pager) === ($devices > 3 ? 1 : 0), "$language, $devices devices: one button per row except the pager");
        $check((bool) preg_grep('~^/hwidUserToggle 0~', $commands) && (bool) preg_grep('~^/setHwidUserLimit 0~', $commands), "$language, $devices devices: toggle and limit buttons remain");
        $check(count(preg_grep('~^/hwid(?:Block|Allow|UserDel) ~', $commands)) === 2 * min($devices, 3), "$language, $devices devices: block and forget for each shown device");
    }
}
// The client button names its own limit, so it is not mistaken for the default in the Xray menu.
foreach (['ru' => ['Устройств для клиента: 2', 'Устройств для клиента: по умолчанию'], 'en' => ['Devices for client: 2', 'Devices for client: default']] as $language => [$own, $inherited]) {
    $b = new HwidLayoutBot($i, $language);
    $menu->invoke($b, 0, 0);
    $labels = array_merge(...array_map(static fn($row) => array_column($row, 'text'), $b->rows));
    $check(in_array($own, $labels, true), "$language: the client button shows the client's own limit");
    unset($b->xr['inbounds'][0]['settings']['clients'][0]['hwid_limit']);
    $menu->invoke($b, 0, 0);
    $labels = array_merge(...array_map(static fn($row) => array_column($row, 'text'), $b->rows));
    $check(in_array($inherited, $labels, true), "$language: without its own limit the client button says default");
}
$b = new HwidLayoutBot($i, 'ru');
$b->globalHwid = false;
$legacyClient = &$b->xr['inbounds'][0]['settings']['clients'][0];
$uuid = $legacyClient['subtoken'] = $legacyClient['id'];
$source = ManagedProtocol::xraySource($legacyClient);
unset($legacyClient);
$b->hwidUser(0);
$offers = static fn(string $action) => (bool) preg_grep("~^/hwidUserToggle 0 $action !~", array_column(array_merge(...$b->rows), 'callback_data'));
$check($offers('on') && !$offers('default'), 'an inheriting client can enable HWID with global enforcement off');
$b->hwidUserToggle(0, 'on');
$issued = $b->xr['inbounds'][0]['settings']['clients'][0]['subtoken'];
$b->hwidUserToggle(0, 'on');
$client = $b->xr['inbounds'][0]['settings']['clients'][0];
$check($client['id'] === $uuid && $issued !== $uuid && $issued === $client['subtoken']
    && $b->findClientBySid($b->xr, $issued) === 0 && $b->findClientBySid($b->xr, $uuid) === null
    && ManagedProtocol::xraySource($client) === $source, 'enabling HWID replaces a UUID locator once and preserves the protocol identity');
$check(!empty($client['hwid_enabled']) && empty($client['hwid_disabled']) && $offers('off') && $offers('default'), 'the enable button is idempotent and overrides global off');
$b->globalHwid = true;
$b->hwidUserToggle(0, 'off');
$client = $b->xr['inbounds'][0]['settings']['clients'][0];
$check(!empty($client['hwid_disabled']) && empty($client['hwid_enabled']) && $offers('on'), 'individual disable overrides global on');
$b->hwidUserToggle(0, 'default');
$client = $b->xr['inbounds'][0]['settings']['clients'][0];
$check(!isset($client['hwid_disabled']) && !isset($client['hwid_enabled']) && $client['hwid_limit'] === 2
    && !$offers('on') && $offers('off') && !$offers('default'), 'an inheriting client follows global on and can disable protection without changing its count');
foreach (['ru', 'en'] as $language) {
    $display = new HwidLayoutBot($i, $language);
    foreach ([false, true] as $global) {
        $display->globalHwid = $global;
        $display->toggleHwidLimit();
        $check($display->globalHwid === $global &&
            $display->rows[0][0]['callback_data'] === '/toggleHwidLimit ' . ($global ? 'off' : 'on'),
            "$language: the old settings button opens the current global menu");
        $menus = $display->xrayMenus;
        $display->toggleHwidLimit('xray');
        $check($display->globalHwid === $global && $display->xrayMenus === $menus + 1,
            "$language: the old Xray button returns to Xray and keeps the current mode");
        foreach (['default', 'on', 'off'] as $mode) {
            $display->hwidUserToggle(0, $mode);
            $before = $display->xr;
            $display->hwidUserToggle(0);
            $first = $display->xr;
            $display->hwidUserToggle(0);
            $expected = ($mode === 'default' ? $global : $mode === 'on') ? 'off' : 'on';
            $buttons = array_column(array_merge(...$display->rows), 'callback_data');
            $check($first === $before && $display->xr === $before && $display->alert !== '' && (bool) preg_grep("~^/hwidUserToggle 0 $expected !~", $buttons),
                "$language: repeated old client buttons preserve $mode and reopen the current menu");
        }
    }
    foreach (['off', 'on'] as $mode) {
        $display->toggleHwidLimit(null, $mode);
        $display->toggleHwidLimit(null, $mode);
        $switch = $display->rows[0][0];
        $check($display->globalHwid === ($mode === 'on') && str_contains($switch['text'], $mode === 'on' ? '🟢' : '🔴')
            && $switch['callback_data'] === '/toggleHwidLimit ' . ($mode === 'on' ? 'off' : 'on'), "$language: a repeated global button preserves its requested mode");
    }
    foreach ([false, true] as $global) foreach (['default', 'on', 'off'] as $mode) {
        $display->globalHwid = $global;
        $display->hwidUserToggle(0, $mode);
        $enabled = $mode === 'default' ? $global : $mode === 'on';
        $switches = array_values(array_filter(array_merge(...$display->rows), static fn($button) => preg_match('~^/hwidUserToggle 0 (?:on|off)(?: |$)~', $button['callback_data'])));
        $check(count($switches) === 1 && str_contains($switches[0]['text'], $enabled ? '🟢' : '🔴')
            && str_starts_with($switches[0]['callback_data'], '/hwidUserToggle 0 ' . ($enabled ? 'off' : 'on') . ' !'), "$language: one indicator reflects effective protection for $mode");
    }
}
$check($i['set hwid devices count']['ru'] === 'Устройств по умолчанию' && $i['client hwid devices count']['ru'] === 'Устройств для клиента', 'default and client labels differ');
foreach (['ru' => ['on' => 'включена', 'off' => 'выключена', 'default' => 'общую настройку'],
          'en' => ['on' => 'enabled', 'off' => 'disabled', 'default' => 'global HWID setting']] as $language => $states) {
    $b = new HwidLayoutBot($i, $language);
    foreach ($states as $action => $result) {
        $b->hwidUserToggle(0, $action);
        $check(str_contains($b->alert, $result) && mb_strlen($b->alert) <= 200, "$language: $action answers with the resulting HWID setting within the Telegram alert limit");
    }
}
echo $failed ? "hwid_user_menu_layout_test FAILED ($failed of $count)\n" : "hwid_user_menu_layout_test OK ($count)\n";
exit($failed ? 1 : 0);
