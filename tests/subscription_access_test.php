<?php

require_once __DIR__ . '/../app/bot.php';

class SubscriptionPageFixture extends Bot
{
    public array $settings = ['hwid_limit_enabled' => true, 'hwid_device_count' => 1, 'subtoken_strict' => true];
    public array $account = ['id' => 'page-credential', 'email' => 'test', 'subtoken' => 'page-locator'];
    public bool $storageAvailable = true;
    public bool $customPage = true;
    protected function subscriptionPageTemplate(): string { return $this->customPage ? __FILE__ : __DIR__ . '/absent-subscription-template'; }
    public int $reads = 0;

    public function getDomain($cdn = false) { return 'vpn.example.test'; }
    public function getXray() { return ['inbounds' => [['settings' => ['clients' => [$this->account]]]]]; }
    public function getPacConf() { return $this->settings; }
    public function getXrayStats() { $this->reads++; return []; }
    public function subDomain(array $pac): string { return 'vpn.example.test'; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
    public function getHashBot($notset = false) { return 'testhash'; }
    public function subRateLimit($sid, $scope = '') {}
    public function recordSubClient(array $client): void {}
    public function getHwidDevicesByUser($uid) { return []; }
    public function hwidRegister(string $uid, string $hwid, int $limit, array $info): bool {
        if (!$this->storageAvailable) throw new RuntimeException('fixture storage offline');
        return true;
    }
    public function linkXray($i, $s = false) { throw new LogicException('profile'); }
    public function subNotFound($reason = 'Subscription not found or disabled.') { throw new LogicException('rejected'); }
}

$bot = (new ReflectionClass(SubscriptionPageFixture::class))->newInstanceWithoutConstructor();
$failures = [];
$check = static function (bool $ok, string $label) use (&$failures) { if (!$ok) $failures[] = $label; };
$view = static function (string $locator = 'page-locator') use ($bot) {
    $_GET = ['id' => $locator];
    ob_start();
    // Одноразовый nonce страницы меняется на каждый запрос.
    try { $bot->sub(); return preg_replace('~nonce="[^"]+"~', '', ob_get_contents()); }
    catch (LogicException $e) { return $e->getMessage(); }
    finally { ob_end_clean(); }
};

$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0';
$bot->account['time'] = time() - 60;
$check($view() === 'rejected', 'expired account cannot open preview');
$check($bot->reads === 0, 'expired preview avoids reading usage');
unset($bot->account['time']);
$bot->settings['access_groups'] = ['groups' => ['aabbccddee'=>['name'=>'private-report-label','bytes'=>76543210]],'members'=>[]];
$preview = $view();
$check(!str_contains($preview, 'private-report-label') && !str_contains($preview, '76543210'), 'admin group labels and group usage stay out of the subscription page');
$check(str_contains($preview, 'передайте администратору публичный ключ') && str_contains($preview, 'отдельное место с подтверждением')
    && !str_contains($preview, 'import://') && !str_contains($preview, '?t=cla') && !str_contains($preview, 'page-credential'),
    'protected account without an age recipient explains personal key setup and separate owner-approved places');
$bot->account['age_recipient'] = 'incomplete';
$check($view() === $preview, 'an invalid saved recipient cannot expose an unusable encrypted import');
$bot->account['age_recipient'] = 'age1py' . str_repeat('q', 50) . 'q8r66x';
$preview = $view();
$check(substr_count($preview, 'import://') === 1 && str_contains($preview, 'import://Prizrak-Box') && str_contains($preview, '?t=cla&amp;s=page-locator')
    && str_contains($preview, 'автоматически занимает свободное место') && !str_contains($preview, 'page-credential'),
    'protected account with an age recipient offers the Prizrak-Box import and manual HTTPS, both guarded');
$bot->language = 'en';
$check(str_contains($view(), 'takes a free slot automatically') && str_contains($view(), 'a separate place with owner approval'), 'English preview distinguishes automatic and owner-approved registration');
$bot->language = 'ru';
$_SERVER['HTTP_X_HWID'] = 'device-one';
$check($view() === $preview, 'identified browser still receives only imports for encrypted profiles');
$_COOKIE['hwid'] = 'device-one';
foreach (['', 'device one', 'device-one,device-two', str_repeat('a', 129)] as $invalid) {
    $_SERVER['HTTP_X_HWID'] = $invalid;
    $check(!$bot->processHwidRequest($bot->account) && http_response_code() === 429, 'cookie and malformed HWID cannot authorize a profile');
}
unset($_COOKIE['hwid'], $_SERVER['HTTP_X_HWID'], $bot->account['age_recipient']);
$bot->settings['hwid_device_count'] = 0;
$check(!$bot->processHwidRequest($bot->account), 'enabled legacy setting with missing count enforces the displayed minimum');
$bot->settings['hwid_device_count'] = 1;
$_SERVER['HTTP_X_HWID'] = 'device-one';
$bot->storageAvailable = false;
$check(!$bot->processHwidRequest($bot->account) && http_response_code() === 503, 'HWID storage failure prevents profile delivery');
$bot->settings['hwid_limit_enabled'] = false;
unset($_SERVER['HTTP_X_HWID']);
$check($view() === 'profile', 'ordinary account can still open the personal template');
$bot->customPage = false;
$defaultPage = $view();
$check(str_contains($defaultPage, 'https://vpn.example.test/') && str_contains($defaultPage, 'Happ')
    && !str_contains($defaultPage, 'page-credential'), 'built-in subscription page offers only HTTPS imports');
$bot->account['operator_route'] = 'office';
$bot->settings['relays'] = ['office'=>['address'=>'office.example.test'], 'other'=>['address'=>'other.example.test']];
$routePage = $view();
$invite = new ReflectionMethod(Bot::class,'operatorProfileForRecipient');
$target = 'xr.' . ManagedProtocol::xraySource($bot->account);
$check(str_contains($invite->invoke($bot, $target, '1'), 'relay=office'), 'ordinary invitation carries the assigned route');
foreach (['global','individual'] as $limit) {
    $bot->settings['hwid_limit_enabled'] = $limit === 'global';
    if ($limit === 'individual') $bot->account['hwid_enabled'] = true;
    $check(str_ends_with($invite->invoke($bot, $target, '1'), '/sub?id=page-locator'), 'HWID invitation uses protected setup page ' . $limit);
    unset($bot->account['hwid_enabled']);
}
$bot->settings['hwid_limit_enabled'] = false;
$check(str_contains($routePage, 'relay=office') && !str_contains($routePage, 'relay=other'), 'Assigned route is included in every offered import');
foreach (['office'=>'profile', 'other'=>'rejected', ''=>'rejected'] as $route=>$result) {
    $_GET = ['t'=>'vl','s'=>'page-locator'];
    if ($route !== '') $_GET['relay'] = $route;
    try { $bot->subVless(); $actual='unexpected'; } catch (LogicException $e) { $actual=$e->getMessage(); }
    $check($actual === $result, 'Assigned route checked before VLESS profile output');
    if ($route !== 'office') {
        $_GET['t']='s';
        $check($bot->subscription(true) === '', 'Other subscription formats enforce the same assigned route');
    }
}
unset($bot->account['operator_route']);

// Compatibility mode permits ordinary users' old UUID links. One user's opt-in
// must protect both the old locator and the current subscription token.
$bot->settings['subtoken_strict'] = false;
$bot->customPage = true;
$bot->storageAvailable = true;
$ordinary = $bot->account;
$bot->account['hwid_enabled'] = 1;
$check($view($bot->account['id']) === 'rejected', 'per-client HWID rejects the old UUID as a page locator');
$check(str_contains($view(), '/devices'), 'per-client HWID token preview offers protected devices');

$fetch = new ReflectionMethod(Bot::class, 'allowSubscriptionFetch');
unset($_SERVER['HTTP_X_HWID']);
$check(!$fetch->invoke($bot, $bot->account, true), 'per-client encrypted subscription requires a device header');
$_SERVER['HTTP_X_HWID'] = 'device-one';
$check(!$fetch->invoke($bot, $bot->account), 'per-client HWID rejects ordinary formats even for an identified device');
$check($fetch->invoke($bot, $bot->account, true), 'per-client HWID permits an encrypted request by a registered device');
$bot->storageAvailable = false;
$check(!$fetch->invoke($bot, $bot->account, true), 'individual enforcement requires successful device registration');

$bot->account = $ordinary;
unset($_SERVER['HTTP_X_HWID']);
$check($view($bot->account['id']) === 'profile' && $fetch->invoke($bot, $bot->account),
    'unchanged clients inherit global off and retain UUID links and ordinary formats');
$bot->settings['hwid_limit_enabled'] = true;
$check(!$fetch->invoke($bot, $bot->account, true), 'unchanged clients inherit global HWID enforcement');
$bot->account['hwid_disabled'] = 1;
$check($fetch->invoke($bot, $bot->account), 'existing per-client off overrides global on');

$legacy = new class extends Bot {
    public bool $failWrite = false;
    public function __construct() { $this->hwid = tempnam(sys_get_temp_dir(), 'sub-hwid-'); }
    public function store(): ?PDO { return null; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function setHwidStorage(array $storage) { return $this->failWrite ? false : parent::setHwidStorage($storage); }
};
try {
    file_put_contents($legacy->hwid, '{incomplete');
    $rejected = false;
    try { $legacy->hwidRegister('fixture', 'device-one', 1, []); } catch (Throwable $e) { $rejected = true; }
    $check($rejected && file_get_contents($legacy->hwid) === '{incomplete', 'legacy HWID corruption preserves state and rejects registration');
    file_put_contents($legacy->hwid, '{}');
    $legacy->failWrite = true;
    $rejected = false;
    try { $legacy->hwidRegister('fixture', 'device-one', 1, []); } catch (Throwable $e) { $rejected = true; }
    $check($rejected && file_get_contents($legacy->hwid) === '{}', 'legacy HWID write failure cannot approve a new device');
} finally { unlink($legacy->hwid); }

foreach (['192.0.2.10', '198.51.100.10', '203.0.113.10', '224.0.0.1', '[2001:db8::1]', '[ff02::1]'] as $reserved) {
    $check($bot->safeExtUrlIps("https://$reserved/") === [], 'external fetch accepts only public unicast destinations (' . $reserved . ')');
}
$check($bot->safeExtUrlIps('https://1.1.1.1/') === ['1.1.1.1'], 'public address remains eligible');
if ($failures) { echo implode("\n", $failures), "\n"; exit(1); }
echo "subscription_access_test OK\n";
