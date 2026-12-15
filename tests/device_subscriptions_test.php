<?php
require_once __DIR__ . '/../app/bot.php';

final class DeviceTestBot extends Bot
{
    public array $x = ['inbounds' => [['settings' => ['clients' => [['email' => 'old', 'id' => 'legacy', 'subtoken' => 'normal']]]]]];
    public string $url = '';
    public bool $cert = true, $apply = true, $applyLock = true;
    public bool $strict = false;
    public string $geoDir = '';
    public array $geoFiles = [];
    public function datDir(): string { return $this->geoDir; }
    public array $routes = ['fixed' => ['address' => 'relay.example.test']];
    public function __construct() { $this->ip = '192.0.2.1'; $this->key = 'device-fixture'; }
    public function subRateLimit($sid, $scope='') {}
    public function getXray() { return $this->x; }
    public function getPacConf() { return ['domain'=>'vpn.example.test', 'relays' => $this->routes, 'transport' => 'Websocket', 'hwid_limit_enabled' => $this->strict, 'datlist' => $this->geoFiles]; }
    public function exitAutoNodes(?array $p = null): array { return []; }
    public function nginxGetTypeCert() { return $this->cert ? 'test' : ''; }
    public function getHashBot($notset=false) { return 'test'; }
    public function subDomain(array $pac): string { return 'vpn.example.test'; }
    protected function deviceBaseUrl(string $slot, string $token): string { return $this->url = parent::deviceBaseUrl($slot, $token); }
    public function withLock(string $name, callable $fn, int $timeout=0, $busy=null) { return $fn(); }
    protected function withXrayApplyLock(callable $fn) { return $this->applyLock ? $fn() : false; }
    protected function userXrLocked($i) {}
    public function xray($page = 0) {}
    public function saveXray(array $x): void { $this->x = $x; }
    public function restartXray($x,$norestart=false) {
        if (!$this->apply) return false;
        $x['inbounds'][0]['settings']['clients'] = array_values($x['inbounds'][0]['settings']['clients']);
        $this->x = $x; return true; }
    public function linkXray($i,$s=false) { return 'vless://' . $this->x['inbounds'][0]['settings']['clients'][$i]['id'] . '@vpn.example.test:443#test'; }
    public function subscription($return=false) {
        $slot = is_array($return) ? $return['approved_device'] : null;
        $rows = $this->x['inbounds'][0]['settings']['clients'];
        $i = $slot === null ? 1 : array_search($slot, array_column($rows, 'device_slot', 'id'), true);
        $uuid = $slot === null ? $rows[$i]['id'] : $i;
        if (($_GET['t'] ?? '') === 's') return json_encode(['outbounds'=>[['tag'=>'proxy', 'protocol'=>'vless', 'settings'=>['vnext'=>[['users'=>[['id'=>$uuid]]]]]]]]);
        return json_encode(['proxies'=>[['type'=>'vless', 'uuid'=>$uuid, 'name'=>'test', 'server'=>'vpn.example.test', 'port'=>443]]]);
    }
    /** Captures both new messages and edits so tests can assert which Telegram method ran. */
    public array $sent = [];
    public array $updated = [];
    public array $exitStub = [];
    public string $owner = '500';
    public function isOwner(): bool { return (string) ($this->input['from'] ?? '') === $this->owner; }
    public array $requests = [];
    public function request($method, $data, $json = false) { $this->requests[] = [$method, $data]; return []; }
    public function exitNodes(?array $p = null): array { return $this->exitStub ?: parent::exitNodes($p); }
    public function update($chat, $message_id, $text, $button = false, $reply = false, $mode = 'HTML') {
        $this->sent[] = $this->updated = ['method' => 'editMessageText', 'id' => $message_id, 'chat' => (string) $chat, 'text' => (string) $text, 'button' => $button];
        return ['ok' => true, 'result' => ['message_id' => $message_id]];
    }
    public function session() {}
    protected function sessionApply(callable $fn) { return $fn(); }
    public array $ledger = [];
    public function captureAccessGroupUsage(): void {}
    public function getXrayStats() { return $this->ledger; }
    public function setXrayStats($stats) { $this->ledger = $stats; return true; }
    public function deleteHwidUser($uid) {}
    public function deleteWarpClient($email) {}
    public int $dnsSync = 0;
    public function adguardXrayClients() { ++$this->dnsSync; }
    public array $photos = [];
    public array $stashed = [];
    public function sendPhoto($chat, $id_url_cFile, $caption = false, $to = false) { $this->photos[] = ['chat' => (string) $chat, 'caption' => (string) $caption]; }
    public function stashReply($r, array $state) { $this->stashed[] = $state; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) {
        $this->sent[] = ['method' => 'sendMessage', 'chat' => (string) $chat, 'text' => (string) $text, 'button' => $button];
    }
    /** One Telegram update from the current person, as text or as a button press. */
    public function telegram(string $text, bool $callback = false): bool {
        $this->sent = [];
        $this->input['message'] = $callback ? '' : $text;
        $this->input['callback'] = $callback ? $text : false;
        return (new ReflectionMethod(Bot::class, 'deviceTelegramUpdate'))->invoke($this);
    }
    public function person(string $id, bool $admin=false, string $type='private', ?string $username=null): void {
        $this->input = ['chat'=>$id, 'from'=>$id, 'username'=>$username, 'message_id'=>1]; $this->input_raw = ['message'=>['chat'=>['type'=>$type]]]; $this->admin=$admin;
    }
}
// Serve the snapshot of an approved synthetic device through the real HTTP handler.
if (PHP_SAPI === 'cli-server' && getenv('VPNBOT_DEVICE_HTTP_FIXTURE')) {
    $bot = new DeviceTestBot;
    $bot->x = json_decode(file_get_contents(getenv('VPNBOT_DEVICE_HTTP_FIXTURE')), true, flags: JSON_THROW_ON_ERROR);
    $bot->deviceHttp(ltrim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/'));
    return;
}

function dsCheck($ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
    $GLOBALS['deviceChecks']++;
}
function dsReject(callable $fn, string $label): void {
    try { $fn(); } catch (Throwable $e) { dsCheck(true,$label); return; }
    dsCheck(false,$label);
}
function dsHttpChecks(DeviceTestBot $bot, string $path, string $approved): void
{
    $config = tempnam(sys_get_temp_dir(), 'device-qa-');
    file_put_contents($config, json_encode($bot->x, JSON_THROW_ON_ERROR));
    $socket = stream_socket_server('tcp://127.0.0.1:0');
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $process = proc_open([PHP_BINARY, '-S', $address, __FILE__], [0=>['pipe','r'],1=>['file','/dev/null','a'],2=>['file','/dev/null','a']], $pipes,
        null, array_merge(getenv(), ['VPNBOT_DEVICE_HTTP_FIXTURE'=>$config]));
    try {
        for ($i=0; $i<100; $i++) {
            $ready = @stream_socket_client('tcp://' . $address, $err, $msg, 0.05);
            if ($ready) { fclose($ready); break; }
            usleep(20000);
        }
        foreach ([
            [[], 403, true, false],
            [['Cookie: hwid=' . $approved], 403, true, false],
            [['User-Agent: Mozilla/5.0', 'X-HWID: device one'], 403, true, false],
            [['X-HWID: another-device'], 403, false, true],
            [['X-HWID: another-device', 'Cookie: hwid=' . $approved], 403, false, true],
            [['X-HWID: ' . $approved], 200, false, false],
        ] as [$send, $status, $missing, $full]) {
            $headers = [];
            $ch = curl_init('http://' . $address . '/' . $path . '?t=cl&relay=unused');
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER=>true, CURLOPT_TIMEOUT=>3, CURLOPT_HTTPHEADER=>$send,
                CURLOPT_HEADERFUNCTION=>static function ($ch, $line) use (&$headers) {
                    if (str_contains($line, ':')) { [$name,$value]=explode(':',$line,2); $headers[strtolower(trim($name))]=trim($value); }
                    return strlen($line);
                }]);
            $body = curl_exec($ch);
            dsCheck(curl_getinfo($ch, CURLINFO_HTTP_CODE) === $status && ($status === 200 ? str_starts_with($body, '-----BEGIN AGE ENCRYPTED FILE-----') : $body === ''), 'protected HTTP profile body and status');
            dsCheck(isset($headers['announce']) === ($status !== 200) && (!isset($headers['announce']) || base64_decode(substr($headers['announce'], 7), true) !== false), 'refusal explains itself in the app');
            dsCheck(($headers['x-hwid-active'] ?? '') === 'true' && ($headers['x-hwid-not-supported'] ?? '') === ($missing?'true':'false')
                && ($headers['x-hwid-max-devices-reached'] ?? '') === ($full?'true':'false') && str_contains($headers['cache-control'] ?? '', 'no-store'), 'Prizrak response headers and cache policy');
        }
    } finally {
        fclose($pipes[0]); proc_terminate($process); proc_close($process); unlink($config);
    }
}

$deviceChecks=0;
$b = new DeviceTestBot;
$b->person('100',true);
$one = $b->allocateDevice('200','Телефон','fixed');
dsCheck($one === $b->allocateDevice('200','Телефон','fixed'), 'replayed grant does not add capacity');
$two = $b->allocateDevice('200','Ноутбук');
$other = $b->allocateDevice('300','Планшет');
$b->routes['udp-only'] = ['awg_address' => 'wg.example.test'];
dsReject(fn() => $b->allocateDevice('200','No TCP relay','udp-only'), 'fixed relay requires a VLESS channel');
dsCheck(count($b->x['inbounds'][0]['settings']['clients']) === 1, 'grant does not mint a VPN credential');
dsReject(fn() => $b->allocateDevice('200','unsafe','missing'),'relay must exist');
$b->person('200');
dsReject(fn() => $b->allocateDevice('200','extra'),'owner cannot grant capacity');
dsReject(fn() => $b->deviceInvite($other,'happ'),'other owner');
$b->person('200', false, 'supergroup');
dsReject(fn() => $b->deviceInvite($one,'happ'),'group identity');
$b->person('200'); $b->cert=false;
dsReject(fn() => $b->deviceInvite($one,'happ'),'no HTTPS'); $b->cert=true;
$pem = openssl_pkey_get_details(openssl_pkey_get_public('file://' . __DIR__ . '/../app/happ-crypt4-public.pem'));
$der = base64_decode(preg_replace('~-----[^-]+-----|\s~', '', $pem['key']), true);
dsCheck($pem['bits'] === 4096 && hash('sha256',$der) === '562c8a4c0daa23b79db9b6958842b82829e6ce284de2c9e304fd63e22938e69b','pinned v4 public key accepted by native Happ');
$link=$b->deviceInvite($one,'happ');
dsCheck(str_starts_with($link,'happ://crypt4/') && !str_contains($link,'example.test'), 'Happ links sealed locally');
$path=substr((string) parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
$h='lab-phone'; $otherHwid='lab-second';
dsCheck(!str_contains(json_encode($b->x),basename($path)), 'raw URL token not persisted');
dsReject(fn() => $b->deviceInvite($one,'happ'), 'no implicit invite rotation');
dsCheck($b->deviceDocument($path,'POST',$h)[0]===405,'method');
dsCheck($b->deviceDocument($path,'GET','')[0]===403,'no HWID');
dsCheck($b->deviceDocument($path,'GET','a b')[0]===403,'no alias through normalization');
dsCheck($b->deviceDocument($path,'HEAD',$h)[0]===403 && $b->x['vpnbot_devices'][$one]['state']==='invited','HEAD side-effect free');
dsCheck($b->deviceDocument($path,'GET',$h) === [403,'',''],'before approval');
$nonce=$b->x['vpnbot_devices'][$one]['request'];
dsCheck($b->deviceDocument($path,'GET',$otherHwid)[0]===403 && $b->x['vpnbot_devices'][$one]['request']===$nonce,'other request cannot replace pending identity');
dsCheck(!str_contains(json_encode($b->x),$h),'HWID hashed');
$b->person('300'); dsReject(fn() => $b->deviceDecision($one,$nonce,'approve'),'other owner cannot approve');
$b->person('200');
dsCheck(!$b->deviceDecision($one,'stale','approve'),'stale callback');
$b->x['vpnbot_devices'][$one]['expires']=time()-1;
dsCheck(!$b->deviceDecision($one,$nonce,'approve') && $b->deviceDocument($path,'GET',$h)[0]===404,'expired');
$b->x['vpnbot_devices'][$one]['expires']=time()+30;
$b->apply=false; dsReject(fn() => $b->deviceDecision($one,$nonce,'approve'),'failed apply');
dsCheck($b->deviceDocument($path,'GET',$h)[0]===403,'fail closed while applying');
$b->apply=true;
$beforeDns=$b->dnsSync;
dsCheck($b->deviceDecision($one,$nonce,'approve'),'approve retry');
dsCheck($b->dnsSync===$beforeDns+1, 'DNS sync after approve');
dsCheck(!$b->deviceDecision($one,$nonce,'approve'),'approval replay');
$result=$b->deviceDocument($path,'GET',$h);
dsCheck($result[0]===200 && str_contains(base64_decode($result[2]), 'relay.example.test'),'approved relay only');
$oldPath = $path;
$b->refreshDeviceLink($one,$nonce);
$path=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
dsReject(fn() => $b->refreshDeviceLink($one,$nonce),'replayed replace-link button');
$nonce=$b->x['vpnbot_devices'][$one]['request'];
dsCheck($b->deviceDocument($oldPath,'GET',$h)[0]===404 && $b->deviceDocument($path,'GET',$h)[2]===$result[2], 'link rotation preserves VPN identity and device binding');
dsCheck($b->deviceDocument($path,'HEAD',$h)[2]==='' && $b->deviceDocument($path,'GET',$otherHwid)[0]===403,'binding and HEAD');
$b->applyLock = false;
dsReject(fn() => $b->deviceDocument($path,'GET',$h), 'busy apply lock does not return a response');
$b->applyLock = true;
$salt = $b->x['vpnbot_devices'][$one]['binding_salt'];
unset($b->x['vpnbot_devices'][$one]['binding_salt']);
dsCheck($b->deviceDocument($path,'GET',$h)[0] === 403, 'missing HWID binding salt closes the endpoint');
$b->x['vpnbot_devices'][$one]['binding_salt'] = $salt;

$b->person('100',true);
$b->rotateSubToken(1);
dsCheck($b->deviceDocument($path,'GET',$h)[0] === 404, 'admin single-link rotation closes device URL');
$b->person('300'); dsReject(fn() => $b->refreshDeviceLink($one,$nonce), 'other owner cannot reissue rotated URL');
$b->person('200'); $b->refreshDeviceLink($one,$nonce);
$nonce=$b->x['vpnbot_devices'][$one]['request'];
$path=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
dsCheck($b->deviceDocument($path,'GET',$h)[2] === $result[2], 'owner restores individual URL with same VPN credential');
$b->deviceInvite($two,'happ');
$pendingPath=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
$b->deviceDocument($pendingPath,'GET',$otherHwid);
$b->person('100',true); $b->rotateAllSubTokens();
dsCheck($b->deviceDocument($pendingPath,'GET',$otherHwid)[0] === 404 && $b->x['vpnbot_devices'][$two]['state'] === 'idle', 'global rotation cancels outstanding approvals');
dsCheck($b->deviceDocument($path,'GET',$h)[0] === 404, 'global rotation closes active URLs');
$b->person('200'); $b->refreshDeviceLink($one,$nonce);
$nonce=$b->x['vpnbot_devices'][$one]['request'];
$path=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
dsCheck($b->deviceDocument($path,'GET',$h)[2] === $result[2] && $b->deviceDocument($path,'GET',$otherHwid)[0] === 403, 'global rotation preserves identity and approved binding');
$client=$b->x['inbounds'][0]['settings']['clients'][1];
foreach ([false,true] as $strict) foreach ([$client['id'],$client['subtoken']] as $sid)
    dsCheck($b->findClientBySid($b->x,$sid,$strict)===null,'no ordinary subscription alias');
dsCheck($b->findClientBySid($b->x,$b->x['inbounds'][0]['settings']['clients'][0]['subtoken'],true)===0,'ordinary account still available');
$b->routes=[]; dsCheck($b->deviceDocument($path,'GET',$h)[0]===404,'missing fixed relay cannot fall back'); $b->routes=['fixed'=>['address'=>'relay.example.test']];
$b->x['inbounds'][0]['settings']['clients'][1]['time']=time()-1;
dsCheck($b->deviceDocument($path,'GET',$h)[0]===404,'expired VPN access');
unset($b->x['inbounds'][0]['settings']['clients'][1]['time']);
$b->x['inbounds'][0]['settings']['clients'][1]['off']='disabled';
dsCheck($b->deviceDocument($path,'GET',$h)[0]===404,'disabled VPN access'); unset($b->x['inbounds'][0]['settings']['clients'][1]['off']);
$initial=$b->x['inbounds'][0]['settings']['clients'][0];
$b->apply=false; dsReject(fn() => $b->deviceDecision($one,$nonce,'revoke'),'unconfirmed revoke');
dsCheck($b->deviceDocument($path,'GET',$h)[0]!==200,'closed during revoke');
$beforeDns=$b->dnsSync;
$b->apply=true; dsCheck($b->deviceDecision($one,$nonce,'revoke'),'revoke retry');
dsCheck($b->dnsSync===$beforeDns+1, 'DNS sync after revoke');
dsCheck($b->deviceDocument($path,'GET',$h)[0]===404 && $client['id']!==$b->x['inbounds'][0]['settings']['clients'][1]['id'],'old URL and saved VPN credential revoked');
dsCheck($initial===$b->x['inbounds'][0]['settings']['clients'][0],'other account intact');
$b->deviceInvite($two,'happ'); $p=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
$b->deviceDocument($p,'GET',$h); $r=$b->x['vpnbot_devices'][$two]['request'];
dsCheck($b->deviceDecision($two,$r,'deny') && $b->deviceDocument($p,'GET',$h)[0]===404,'explicit deny');
dsReject(fn() => $b->deviceInvite($two,'age','invalid'),'invalid public recipient');
dsCheck(Bot::subscriptionHttps(['HTTPS'=>'on']),'native TLS');
foreach (['127.0.0.1','192.0.2.23','10.10.0.15'] as $ip) dsCheck(!Bot::subscriptionHttps(['REMOTE_ADDR'=>$ip,'HTTP_X_FORWARDED_PROTO'=>'https']),'untrusted forwarder');
foreach (['10.10.0.2','10.10.1.2'] as $ip) {
    dsCheck(Bot::subscriptionHttps(['REMOTE_ADDR'=>$ip,'HTTP_X_FORWARDED_PROTO'=>'https']),'trusted TLS termination');
    dsCheck(!Bot::subscriptionHttps(['REMOTE_ADDR'=>$ip,'HTTP_X_FORWARDED_PROTO'=>'http']),'cleartext edge');
}
dsReject(fn() => $b->subscriptionImportUrl('happ','http://vpn.example.test',[],'test'),'no HTTP in deep link');
dsReject(fn() => $b->subscriptionImportLinks('http://vpn.example.test','id','test'),'no HTTP in HTML');
foreach (['https://', 'https://bad host', 'https://vpn.example.test\\path', "https://vpn.example.test/\n", 'https://user@vpn.example.test'] as $url) {
    dsReject(fn() => $b->subscriptionImportUrl('pb',$url,[],'test'),'invalid import origin');
    dsReject(fn() => $b->subscriptionImportLinks($url,'id','test'),'invalid HTML origin');
}
dsCheck(!Bot::subscriptionDownloadsUseTls(['geox-url'=>['geosite'=>'http://vpn.example.test/site']]),'no HTTP geodata');
dsCheck(Bot::subscriptionDownloadsUseTls(['geox-url'=>['geoip'=>'https://vpn.example.test/list']]),'TLS geodata');
foreach (['https://vpn.example.test/files'=>true, 'http://vpn.example.test/files'=>false] as $url=>$ok) {
    foreach ([['external-ui-url'=>$url], ['experimental'=>['clash_api'=>['external_ui_download_url'=>$url]]],
        ['route'=>['geosite'=>['download_url'=>$url]]], ['route'=>['geoip'=>['download_url'=>$url]]]] as $profile) {
        dsCheck(Bot::subscriptionDownloadsUseTls($profile)===$ok,'auxiliary downloads require HTTPS');
    }
}
foreach (['rule-providers','proxy-providers','route'] as $key) {
    foreach (['https://vpn.example.test/list'=>true,'http://vpn.example.test/list'=>false,'//vpn.example.test/list'=>false] as $url=>$ok) {
        $entries=[['type'=>$key==='route'?'remote':'http','url'=>$url]];
        dsCheck(Bot::subscriptionDownloadsUseTls([$key=>$key==='route'?['rule_set'=>$entries]:$entries])===$ok, 'nested remote subscription requires TLS');
    }
}
dsCheck(Bot::subscriptionDownloadsUseTls(['proxy-providers'=>['inline'=>['type'=>'inline','payload'=>[]]]]),'inline provider has no network request');
dsCheck($b->clashRules(['rules'=>['MATCH,VPN']], 'test','vpn.example.test')['rules']===['MATCH,VPN'],'native Mihomo MATCH retained');
foreach (['prizrak', 'hwid'] as $kind) {
    $b->person('100', true);
    $slot = $b->allocateDevice('200', $kind, 'fixed');
    $b->person('200');
    $recipient = '';
    if ($kind === 'prizrak') {
        $b->strict = true;
        dsReject(fn() => $b->deviceInvite($slot, 'prizrak'), 'Prizrak always needs a valid public recipient');
        dsReject(fn() => $b->deviceInvite($slot, 'hwid'), 'mandatory mode refuses a generic unencrypted invite');
        $identity = tempnam(sys_get_temp_dir(), 'device-age-');
        $keys = proc_open(['age-keygen'], [0 => ['file','/dev/null','r'], 1 => ['file',$identity,'w'], 2 => ['file','/dev/null','w']], $pipes);
        dsCheck(is_resource($keys) && proc_close($keys) === 0, 'local age test identity generated');
        $recipient = trim(shell_exec('age-keygen -y ' . escapeshellarg($identity)) ?: '');
    }
    $invite = $b->deviceInvite($slot, $kind, $recipient);
    if ($kind === 'prizrak') {
        parse_str(parse_url($invite, PHP_URL_QUERY), $q);
        dsCheck(parse_url($invite, PHP_URL_SCHEME) === 'prizrak-box' && $q['url'] === $b->url, 'Prizrak native import contains the protected HTTPS endpoint');
    } else dsCheck($invite === $b->url && str_starts_with($invite, 'https://'), 'generic HWID import');
    $path = substr(parse_url($b->url, PHP_URL_PATH), strlen('/pactest/device/'));
    foreach (['', 'invalid id', str_repeat('a', 129)] as $invalid) {
        $resp = $b->deviceDocument($path, 'GET', $invalid, $flags);
        dsCheck($resp === [403, '', ''] && $flags === ['missing'=>true, 'full'=>false]
            && $b->x['vpnbot_devices'][$slot]['state'] === 'invited', 'missing HWID never reserves the device');
    }
    dsCheck($b->deviceDocument($path, 'GET', $h, $flags) === [403, '', ''] && !$flags['missing'] && !$flags['full'], 'first request awaits approval');
    $request = $b->x['vpnbot_devices'][$slot]['request'];
    if ($kind === 'hwid') {
        $b->strict = true;
        $before = $b->x;
        dsReject(fn() => $b->deviceDecision($slot, $request, 'approve'), 'a stale generic invitation cannot be approved after mandatory HWID starts');
        dsReject(fn() => $b->deviceBindHwid($slot, $otherHwid), 'pre-binding also respects current policy');
        dsCheck($b->x === $before, 'denied approval or pre-bind preserves the pending request and its identity');
        $b->strict = false;
    }
    dsCheck($b->deviceDecision($slot, $request, 'approve'), 'HWID approval');
    $valid = $b->deviceDocument($path, 'GET', $h, $flags);
    dsCheck($valid[0] === 200 && !$flags['full'], 'approved HWID');
    if ($kind === 'prizrak') {
        dsCheck(str_starts_with($valid[2], '-----BEGIN AGE ENCRYPTED FILE-----') && !str_contains($valid[2], 'example.test'), 'Prizrak returns ciphertext only');
        foreach ($b->x['inbounds'][0]['settings']['clients'] as &$deviceClient) {
            if (($deviceClient['device_slot'] ?? '') === $slot) {
                $deviceClient['exit_full'] = '0123abcd';
                $deviceId = $deviceClient['id'];
            }
        }
        unset($deviceClient);
        $valid = $b->deviceDocument($path, 'GET', $h, $flags);
        $dec = proc_open(['age','-d','-i',$identity], [0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']], $pipes);
        fwrite($pipes[0], $valid[2]); fclose($pipes[0]); $yaml = stream_get_contents($pipes[1]); fclose($pipes[1]);
        $profile = yaml_parse($yaml);
        dsCheck(proc_close($dec) === 0 && isset($profile['proxies'][0]['uuid']), 'owner identity decrypts the assigned profile');
        dsCheck(count($profile['dns']['nameserver']) === 1 && str_contains($profile['dns']['nameserver'][0], $b->dohClientId($deviceId))
            && !isset($profile['dns']['fallback']), 'encrypted Prizrak profile carries its personal strict resolver');
        unlink($identity);
        dsHttpChecks($b, $path, $h);
    } else dsCheck(str_contains(base64_decode($valid[2]), 'relay.example.test'), 'generic relay endpoint');
    dsCheck($b->deviceDocument($path, 'GET', $otherHwid, $flags) === [403,'',''] && $flags['full'], 'second device is refused');
    dsCheck($b->deviceDocument($path, 'GET', '', $flags) === [403,'',''] && $flags['missing'], 'turning HWID off blocks refresh');
    if ($kind === 'hwid') {
        $b->strict = true;
        $before = $b->x;
        dsReject(fn() => $b->refreshDeviceLink($slot, $request), 'a restricted profile cannot replace its link');
        dsCheck($b->x === $before && $b->deviceDocument($path, 'GET', $h)[0] === 403, 'active generic link is paused without changing its token');
    }
    dsCheck($b->deviceDecision($slot, $request, 'revoke') && $b->deviceDocument($path, 'GET', $h, $flags) === [404,'',''] && $flags === null, 'revocation hides device status');
    $b->strict = false;
}

$paused = new DeviceTestBot;
$paused->person('800', true);
$pauseSlot = $paused->allocateDevice('800', 'Tablet');
$paused->deviceInvite($pauseSlot, 'hwid');
$pausedPath = substr(parse_url($paused->url, PHP_URL_PATH), strlen('/pactest/device/'));
foreach (['invited'=>'c', 'pending'=>'d', 'applying'=>'r', 'active'=>'r', 'revoking'=>'r'] as $state=>$action) {
    $paused->strict = true;
    dsCheck($paused->telegram('/devices'), "paused $state menu opens");
    dsCheck($paused->x['vpnbot_devices'][$pauseSlot]['state'] === $state, "paused $state is stored");
    $menu = $paused->sent[0];
    $actions = array_column(array_merge(...$menu['button']), 'callback_data');
    $record = $paused->x['vpnbot_devices'][$pauseSlot];
    $nonce = $state === 'invited' ? substr($record['token_hash'], 0, 16) : $record['request'];
    dsCheck(str_contains($menu['text'], 'HWID') && in_array("dev:$action:$pauseSlot:$nonce", $actions, true)
        && !array_filter($actions, static fn($command) => !in_array($command, ["dev:$action:$pauseSlot:$nonce", "dev:x:$pauseSlot:o0", 'dev:list:0', 'dev:help:0', '/deviceAdmin', '/menu'], true)), "paused $state offers only the permitted cleanup and navigation");
    foreach (['m','w'] as $button) {
        dsCheck($paused->telegram("dev:$button:$pauseSlot", true) && !str_contains($paused->sent[0]['text'], '/deviceage')
            && !str_contains($paused->sent[0]['text'], '/devicehwid'), 'old button cannot request input for a prohibited action');
    }
    $paused->strict = false;
    if ($state === 'invited') $paused->deviceDocument($pausedPath, 'GET', 'HWID');
    if ($state === 'pending' || $state === 'active') {
        $paused->apply = false;
        $decision = $state === 'pending' ? 'approve' : 'revoke';
        dsReject(fn() => $paused->deviceDecision($pauseSlot, $nonce, $decision), "pause slot during $decision");
        $paused->apply = true;
    }
    if ($state === 'applying') {
        dsCheck($paused->deviceDecision($pauseSlot, $nonce, 'approve'), 'owner retries after normal policy resumes');
        dsCheck($paused->deviceDocument($pausedPath, 'GET', 'HWID')[0] === 200, 'HTTP still permits an existing exact HWID string');
    }
}
$paused->strict = true;
dsCheck($paused->deviceDecision($pauseSlot, $nonce, 'revoke'), 'a paused revoked slot can finish cleanup');

$b->person('100', true);
$hj=$b->allocateDevice('200','Full profile');
$b->person('200'); $invite=$b->deviceInvite($hj,'happconfig');
dsCheck(str_starts_with($invite, 'happ://crypt4/'), 'Happ full configuration uses a local encrypted import link');
$hp=substr(parse_url($b->url,PHP_URL_PATH),strlen('/pactest/device/'));
dsCheck($b->deviceDocument($hp,'GET','') === [403,'',''] && $b->deviceDocument($hp,'GET',$h)[0]===403,'full Xray download requires HWID and owner approval');
$r=$b->x['vpnbot_devices'][$hj]['request'];dsCheck($b->deviceDecision($hj,$r,'approve'),'full Xray approval');
[$status,$type,$json]=$b->deviceDocument($hp,'GET',$h);$docs=json_decode($json,true,flags:JSON_THROW_ON_ERROR);
dsCheck($status===200 && $type==='application/json' && count($docs)===1 && $docs[0]['remarks']==='Full profile' && count($docs[0]['outbounds'])===1
    && $docs[0]['routing']['rules'][0]['outboundTag']=== $docs[0]['outbounds'][0]['tag'],'Happ subscription contains one complete routed configuration');
dsCheck($b->deviceDocument($hp,'HEAD',$h)[2]==='' && $b->deviceDocument($hp,'GET',$otherHwid)[0]===403, 'full config has the same gate on refresh');
foreach ($b->x['inbounds'][0]['settings']['clients'] as &$deviceClient) {
    if (($deviceClient['device_slot'] ?? '') === $hj) $deviceClient['exit_full'] = '0123abcd';
}
unset($deviceClient);
$fullHapp = json_decode($b->deviceDocument($hp,'GET',$h)[2],true,flags:JSON_THROW_ON_ERROR)[0];
dsCheck($fullHapp['dns']['disableFallback'] && $fullHapp['dns']['hosts']['vpn.example.test'] === '192.0.2.1'
    && end($fullHapp['outbounds'])['streamSettings']['sockopt']['dialerProxy'] === 'VPNBot', 'approved full Happ Xray profile carries the central DNS policy');
$b->strict = true;
dsCheck($b->deviceDocument($hp,'GET',$h)[0] === 200 && $b->deviceDocument($hp,'GET','')[0] === 403
    && $b->deviceDocument($hp,'GET',$otherHwid)[0] === 403, 'only the approved device receives its crypt4 Happ profile in mandatory mode');
$b->strict = false;
dsCheck($b->deviceDecision($hj,$r,'revoke') && $b->deviceDocument($hp,'GET',$h)[0]===404,'revoked full config');
$geo = new DeviceTestBot;
$geo->key = 'local-qa';
$geo->geoDir = sys_get_temp_dir() . '/device-geo-' . bin2hex(random_bytes(6));
mkdir($geo->geoDir, 0700);
try {
    $make = new ReflectionMethod(Bot::class, 'happJsonDocument');
    $node = ['outbounds'=>[['tag'=>'deny','protocol'=>'blackhole'],['tag'=>'vpn','protocol'=>'vless']],
        'routing'=>['rules'=>[['outboundTag'=>'deny','domain'=>['ext:sites.dat:ads']],['outboundTag'=>'vpn','ip'=>['geoip:de']]]]];
    foreach (['geoip.dat','sites.dat'] as $file) {
        $geo->geoFiles[$file . ':https://registry.example.test/' . $file] = true;
        file_put_contents($geo->datPath($file), 'sample');
    }
    $header = null;
    $json = $make->invokeArgs($geo, [$node, 'profile', &$header]);
    $meta = json_decode(base64_decode(substr($header, strlen('happ://routing/onadd/')), true), true, flags:JSON_THROW_ON_ERROR);
    dsCheck($meta['BlockSites'] === ['geosite:ads'] && $meta['ProxyIp'] === ['geoip:de']
        && str_contains($json, 'geosite:ads') && str_contains($json, 'geoip:de'), 'Happ GeoSite and GeoIP categories match both documents');
    foreach (['Geositeurl','Geoipurl'] as $field) {
        dsCheck(parse_url($meta[$field], PHP_URL_HOST) === 'vpn.example.test' && parse_url($meta[$field], PHP_URL_SCHEME)==='https'
            && !str_contains($header,'registry.example.test'), 'geodata is downloaded only from the bot');
    }
    $multiple=$node;
    $multiple['routing']['rules'][0]['domain'][]='geosite:other';
    dsReject(function () use ($make,$geo,$multiple) { $r=null; return $make->invokeArgs($geo, [$multiple,'x',&$r]); }, 'conflicting DAT sources cannot silently alter routing');
    unlink($geo->datPath('sites.dat'));
    dsReject(function () use ($make,$geo,$node) { $r=null; return $make->invokeArgs($geo, [$node,'x',&$r]); }, 'missing required DAT cannot silently alter routing');
} finally {
    foreach (glob($geo->geoDir . '/*.dat') as $f) unlink($f);
    rmdir($geo->geoDir);
}
$sparse = new DeviceTestBot;
$sibling = ['id'=>Bot::xrayUuid(), 'email'=>'sibling', 'subtoken'=>bin2hex(random_bytes(16))];
$sparse->x['inbounds'][0]['settings']['clients'][2] = $sibling;
$sparse->person('100',true);
$slot=$sparse->allocateDevice('100','Phone');
$sparse->deviceInvite($slot,'happ');
$sparsePath=substr(parse_url($sparse->url,PHP_URL_PATH), strlen('/pactest/device/'));
$sparse->deviceDocument($sparsePath,'GET',$h);
dsCheck($sparse->deviceDecision($slot,$sparse->x['vpnbot_devices'][$slot]['request'],'approve'), 'approval after core re-indexing');
$rows=$sparse->x['inbounds'][0]['settings']['clients'];
dsCheck(count($rows)===3 && in_array($sibling,$rows,true), 'allocating in a sparse legacy account list preserves every existing client');
// Telegram commands exactly as clients send them: a line break after the command, repeated spaces, @bot.
$tg = new DeviceTestBot;
$tg->routes = ['edge-SPB' => ['address' => 'relay.example.test'], 'udp-only' => ['awg_address' => 'wg.example.test']];
$tg->person('500', true);
foreach ([["/devicegrant\n600 realme|edge-SPB", 'realme', 'edge-SPB'], ["/devicegrant  600   Ноутбук ", 'Ноутбук', ''],
    ["/devicegrant@VPNBot 600 tablet | edge-spb", 'tablet', 'edge-SPB']] as [$text, $name, $relay]) {
    $count = count($tg->x['vpnbot_devices'] ?? []);
    $placed = $tg->telegram($text) ? end($tg->x['vpnbot_devices']) : [];
    dsCheck(count($tg->x['vpnbot_devices'] ?? []) === $count + 1 && $placed === ['owner'=>'600','name'=>$name,'relay'=>$relay,'state'=>'idle'], 'grant parsed: ' . json_encode($text));
    dsCheck($tg->sent[0]['chat'] === '500' && str_contains($tg->sent[0]['text'], '600') && ($tg->sent[1]['chat'] ?? '') === '600', 'admin confirmation and owner notice');
    $tg->telegram($text);
    dsCheck(count($tg->x['vpnbot_devices']) === $count + 1 && count($tg->sent) === 1 && $tg->sent[0]['chat'] === '500'
        && str_contains($tg->sent[0]['text'], 'уже выделено'), 'a repeated grant does not send a duplicate owner notification');
}
$count = count($tg->x['vpnbot_devices']);
foreach (['/devicegrant 600 phone|missing' => 'edge-SPB', '/devicegrant 600 phone|udp-only' => 'TCP', '/devicegrant 600 bad/name' => '48'] as $text => $hint) {
    dsCheck($tg->telegram($text) && count($tg->x['vpnbot_devices']) === $count && count($tg->sent) === 1 && str_contains($tg->sent[0]['text'], $hint), 'rejected grant names the cause: ' . $text);
}
dsCheck($tg->telegram('/devicegrant') && str_contains($tg->sent[0]['text'], '/devicegrant 123456789'), 'bare command answers with help');
dsCheck($tg->telegram('/deviceAdmin', true) && str_contains($tg->sent[0]['text'], 'realme') && str_contains(json_encode($tg->sent[0]['button']), 'dev:x:'), 'admin sees every place');
$tablet = array_search('tablet', array_column($tg->x['vpnbot_devices'], 'name'), true);
$tablet = array_keys($tg->x['vpnbot_devices'])[$tablet];
$tg->person('600');
dsCheck($tg->telegram("dev:x:$tablet", true) && isset($tg->x['vpnbot_devices'][$tablet]) && $tg->sent === [], 'owner cannot remove a place');
dsCheck($tg->telegram("/devicegrant 600 extra") && count($tg->x['vpnbot_devices']) === $count && $tg->sent === [], 'owner cannot grant');
foreach (['/device', "/devices@VPNBot", "/devices\n"] as $text) dsCheck($tg->telegram($text) && str_contains($tg->sent[0]['text'], 'realme'), 'owner menu: ' . json_encode($text));
$tg->person('500', true);
dsCheck($tg->telegram("dev:x:$tablet", true) && isset($tg->x['vpnbot_devices'][$tablet]), 'a cached remove button opens confirmation');
$confirm = $tg->sent[0]['button'][0][0]['callback_data'];
dsCheck($tg->telegram($confirm, true) && !isset($tg->x['vpnbot_devices'][$tablet])
    && array_column($tg->sent, 'method') === ['editMessageText'], 'admin confirms unused place removal on the same screen');
$tg->person('600');
$realme = array_keys($tg->x['vpnbot_devices'])[0];
foreach (['ru' => 'ПУБЛИЧНЫЙ_КЛЮЧ', 'en' => 'PUBLIC_KEY'] as $language => $placeholder) {
    $tg->language = $language;
    foreach (['p' => 'deviceprizrak', 'm' => 'deviceage'] as $button => $command) {
        $example = "/$command $realme $placeholder";
        dsCheck($tg->telegram("dev:$button:$realme", true) && str_contains($tg->sent[0]['text'], $example),
            "$language: $command prompt names the complete public key");
        dsCheck($tg->telegram($example) && str_contains($tg->sent[0]['text'], $example)
            && $tg->x['vpnbot_devices'][$realme]['state'] === 'idle',
            "$language: pasting the example explains the public key and preserves the slot");
    }
}
$tg->language = 'ru';
dsCheck($tg->telegram("dev:h:$realme", true) && str_contains($tg->sent[0]['text'], 'happ://crypt4/') && str_contains($tg->sent[0]['text'], '15'), 'owner receives the Happ link');
dsCheck($tg->x['vpnbot_devices'][$realme]['expires'] <= time() + 900, 'an ordinary owner keeps the 15-minute window');
dsCheck($tg->telegram("dev:h:$realme", true) && count($tg->sent) === 1 && !str_contains($tg->sent[0]['text'], 'happ://'), 'repeated choice explains the pending invitation');
$realmePath = substr(parse_url($tg->url, PHP_URL_PATH), strlen('/pactest/device/'));
$_SERVER['HTTP_X_DEVICE_MODEL'] = 'realme RMX3630'; $_SERVER['HTTP_X_DEVICE_OS'] = 'Android'; $_SERVER['HTTP_X_VER_OS'] = '14';
$_SERVER['HTTP_USER_AGENT'] = 'Happ/3.9.1 token=' . str_repeat('a', 40);
dsCheck($tg->deviceDocument($realmePath, 'GET', 'f0aa7ccc4a5a1316', $flags) === [403, '', ''] && !empty($flags['pending']) && !$flags['missing'] && !$flags['full'], 'pending refusal is marked');
unset($_SERVER['HTTP_X_DEVICE_MODEL'], $_SERVER['HTTP_X_DEVICE_OS'], $_SERVER['HTTP_X_VER_OS'], $_SERVER['HTTP_USER_AGENT']);
$tg->sent = [];
(new ReflectionMethod(Bot::class, 'notifyDevicePending'))->invoke($tg);
$pending = $tg->x['vpnbot_devices'][$realme];
$fp = substr(hash('sha256', 'f0aa7ccc4a5a1316'), 0, 12);
dsCheck(count($tg->sent) === 1 && $tg->sent[0]['chat'] === '600' && str_contains($tg->sent[0]['text'], 'realme RMX3630 · Android 14 · Happ/3.9.1')
    && str_contains($tg->sent[0]['text'], $fp) && !str_contains($tg->sent[0]['text'], 'token') && !str_contains(json_encode($tg->x), 'f0aa7ccc4a5a1316')
    && str_contains(json_encode($tg->sent[0]['button']), "dev:a:$realme:" . $pending['request']), 'owner is notified with the device and an approve button');
(new ReflectionMethod(Bot::class, 'notifyDevicePending'))->invoke($tg);
dsCheck(count($tg->sent) === 1, 'one notice per registration');
dsCheck($tg->deviceDocument($realmePath, 'GET', 'f0aa7ccc4a5a1316')[0] === 403 && $tg->telegram("dev:a:$realme:" . $pending['request'], true)
    && count($tg->sent) === 1 && $tg->deviceDocument($realmePath, 'GET', 'f0aa7ccc4a5a1316')[0] === 200, 'approval from the notice opens the profile with one response');
$tg->person('500', true);
dsCheck($tg->telegram("dev:x:$realme", true) && isset($tg->x['vpnbot_devices'][$realme]), 'approved place is not removed by the admin list');
// Removing a previously revoked place must also remove its retained Xray client.
$removal = new DeviceTestBot;
$removal->person('800', true);
$place = $removal->allocateDevice('800', 'Phone');
$removal->deviceInvite($place, 'happ');
$urlPath = substr(parse_url($removal->url, PHP_URL_PATH), strlen('/pactest/device/'));
$removal->deviceDocument($urlPath, 'GET', 'fixture-phone');
$request = $removal->x['vpnbot_devices'][$place]['request'];
$removal->deviceDecision($place, $request, 'approve');
$removal->telegram("dev:x:$place:o0", true);
$oldConfirm = $removal->sent[0]['button'][0][0]['callback_data'];
dsCheck($removal->deviceDocument($urlPath, 'GET', 'fixture-phone')[0] === 200, 'opening removal confirmation keeps the subscription working');
$removal->deviceDecision($place, $request, 'revoke');
$removal->telegram($oldConfirm, true);
dsCheck(isset($removal->x['vpnbot_devices'][$place]) && str_contains($removal->sent[0]['text'], 'изменилось'), 'old confirmation cannot remove a changed place');
$neighbor = ['email' => 'neighbor', 'id' => 'stored-neighbor', 'subtoken' => 'neighbor-token'];
$removal->x['inbounds'][0]['settings']['clients'][] = $neighbor;
$removal->ledger = ['users' => [1 => ['used' => 20], 2 => ['used' => 30]]];
$removal->telegram("dev:x:$place:o0", true);
$confirm = $removal->sent[0]['button'][0][0]['callback_data'];
$removal->person('800');
$removal->telegram($confirm, true);
dsCheck($removal->sent === [] && isset($removal->x['vpnbot_devices'][$place]), 'an owner cannot replay an administrator confirmation');
$removal->person('800', true);
$removal->apply = false;
$snapshot = [$removal->x, $removal->ledger];
$removal->telegram($confirm, true);
dsCheck([$removal->x, $removal->ledger] === $snapshot && str_contains($removal->sent[0]['text'], 'не подтвердил удаление'), 'failed Xray apply preserves the place, clients and counters');
$removal->apply = true;
$removal->telegram($confirm, true);
dsCheck(!isset($removal->x['vpnbot_devices'][$place]) && $removal->x['inbounds'][0]['settings']['clients'][1] === $neighbor
    && $removal->ledger['users'] === [1 => ['used' => 30]] && $removal->deviceDocument($urlPath, 'GET', 'fixture-phone')[0] === 404, 'revoked place deletion removes its account and preserves the neighboring account and usage');
$removal->telegram($confirm, true);
dsCheck(array_column($removal->sent, 'method') === ['editMessageText'] && str_contains($removal->sent[0]['text'], 'уже удалено'), 'a repeated removal redraws the same menu');
// A person without Telegram: the administrator owns the place, gets 24 hours, a QR code and pre-binding.
$tg->person('500', true);
$edge = 'dev:s:' . substr(hash('sha256', 'edge-SPB'), 0, 8);
$tg->stashed = [];
$routeKeys = json_encode($tg->telegram('dev:self', true) ? $tg->sent[0]['button'] ?? [] : []);
dsCheck($tg->stashed === [] && $tg->sent[0]['chat'] === '500' && str_contains($routeKeys, 'dev:s:main') && str_contains($routeKeys, $edge)
    && str_contains($routeKeys, 'edge-SPB') && !str_contains($routeKeys, 'udp-only'), 'device without Telegram first offers the main server and VLESS-ready relays');
$tg->sent = [];
dsCheck($tg->telegram($edge, true) && count($tg->stashed) === 1 && $tg->stashed[0]['callback'] === 'deviceSelfReply' && $tg->stashed[0]['args'] === ['edge-SPB']
    && str_contains($tg->sent[0]['text'], 'edge-SPB'), 'a relay button asks for the name and keeps the relay');
$tg->sent = []; $tg->stashed = [];
dsCheck($tg->telegram('dev:s:main', true) && count($tg->stashed) === 1 && $tg->stashed[0]['args'] === [''], 'the main server button asks for the name without a relay');
$tg->sent = []; $tg->stashed = [];
dsCheck($tg->telegram('dev:s:' . substr(hash('sha256', 'udp-only'), 0, 8), true) && $tg->stashed === [] && count($tg->sent) === 1, 'a relay without VLESS address is refused');
$saved = $tg->routes; $tg->routes = []; $tg->sent = []; $tg->stashed = [];
dsCheck($tg->telegram('dev:self', true) && count($tg->stashed) === 1 && $tg->stashed[0]['args'] === [''], 'without relays the name is asked at once');
$tg->routes = $saved;
$tg->person('600'); $tg->sent = []; $tg->stashed = [];
$tg->telegram($edge, true);
dsCheck($tg->stashed === [] && !str_contains(json_encode($tg->sent), 'deviceSelfReply'), 'only the administrator chooses a route');
$tg->person('500', true);
$tg->sent = []; $tg->stashed = [];
$tg->telegram('dev:s:main', true);
preg_match_all('~<code>([^<|]+)~u', $tg->sent[0]['text'], $examples);
dsCheck($examples[1] && !array_filter($examples[1], static fn($n) => !preg_match('~^[\p{L}\p{N} _.-]{1,48}$~uD', $n)), 'the prompt’s example names are accepted');
$before = array_keys($tg->x['vpnbot_devices']);
$tg->sent = [];
(new ReflectionMethod(Bot::class, 'deviceSelfReply'))->invoke($tg, "  Мама  телефон ", 'edge-SPB');
$self = array_values(array_diff(array_keys($tg->x['vpnbot_devices']), $before));
dsCheck(count($self) === 1 && $tg->x['vpnbot_devices'][$self[0]] === ['owner'=>'500','name'=>'Мама телефон','relay'=>'edge-SPB','state'=>'idle','self'=>true]
    && str_contains(json_encode($tg->sent), "dev:h:{$self[0]}"), 'the place belongs to the administrator and offers the apps');
$self = $self[0];
$tg->sent = [];
(new ReflectionMethod(Bot::class, 'deviceSelfReply'))->invoke($tg, 'bad/name|missing');
dsCheck(count($tg->x['vpnbot_devices']) === count($before) + 1 && count($tg->sent) === 1, 'invalid name creates nothing');
$typed = array_keys($tg->x['vpnbot_devices']);
(new ReflectionMethod(Bot::class, 'deviceSelfReply'))->invoke($tg, 'Дача | EDGE-spb', '');
$typed = array_values(array_diff(array_keys($tg->x['vpnbot_devices']), $typed));
dsCheck(count($typed) === 1 && $tg->x['vpnbot_devices'][$typed[0]]['relay'] === 'edge-SPB', 'a relay typed after | still works');
unset($tg->x['vpnbot_devices'][$typed[0]]);
$tg->person('600');
$tg->sent = [];
(new ReflectionMethod(Bot::class, 'deviceSelfReply'))->invoke($tg, 'Чужое');
dsCheck(count($tg->x['vpnbot_devices']) === count($before) + 1 && $tg->sent === [], 'only the administrator creates own places');
$tg->person('500', true);
dsCheck($tg->telegram("/devicehwid $self 1a2b3c") && count($tg->sent) === 1 && $tg->x['vpnbot_devices'][$self]['state'] === 'idle', 'pre-binding needs an issued link');
$tg->photos = [];
dsCheck($tg->telegram("dev:h:$self", true) && str_contains($tg->sent[0]['text'], 'happ://crypt4/') && str_contains($tg->sent[0]['text'], '24'), 'administrator receives the link');
$expires = $tg->x['vpnbot_devices'][$self]['expires'];
dsCheck($expires > time() + 86000 && $expires <= time() + 86400, 'administrator places keep the invitation for 24 hours');
$qr = trim((string) shell_exec('command -v qrencode 2>/dev/null')) !== '';
dsCheck(!$qr || (count($tg->photos) === 1 && $tg->photos[0]['chat'] === '500' && !str_contains($tg->photos[0]['caption'], 'happ://')), 'the QR code follows the link');
$tg->photos = [];
(new ReflectionMethod(Bot::class, 'deviceSendQr'))->invoke($tg, '500', str_repeat('a', Bot::QR_MAX_BYTES + 1), 'long');
dsCheck($tg->photos === [], 'an oversized link has no QR code');
dsCheck($tg->telegram("dev:w:$self", true) && str_contains($tg->sent[0]['text'], "/devicehwid $self"), 'pre-binding explains the command');
foreach (['HWID', '[HWID]'] as $placeholder) {
    $before = $tg->x;
    dsCheck($tg->telegram("/devicehwid $self $placeholder") && str_contains($tg->sent[0]['text'], "/devicehwid $self [HWID]")
        && $tg->x === $before, 'copying either HWID prompt preserves the invitation');
}
dsCheck($tg->telegram("/devicehwid $self bad*hwid") && count($tg->sent) === 1 && $tg->x['vpnbot_devices'][$self]['state'] === 'invited', 'invalid HWID is refused');
$tg->person('600');
dsCheck($tg->telegram("/devicehwid $self 1a2b3c") && $tg->x['vpnbot_devices'][$self]['state'] === 'invited', 'another person cannot pre-bind');
$tg->person('500', true);
$selfPath = substr(parse_url($tg->url, PHP_URL_PATH), strlen('/pactest/device/'));
$tg->deviceDocument($selfPath, 'GET', 'stranger-hwid');
dsCheck($tg->x['vpnbot_devices'][$self]['state'] === 'pending', 'a stranger requested the place first');
dsCheck($tg->telegram("/devicehwid@VPNBot\n$self   Device-1a:2b.3c_d==") && $tg->x['vpnbot_devices'][$self]['state'] === 'active', 'pre-binding approves at once');
dsCheck($tg->deviceDocument($selfPath, 'GET', 'Device-1a:2b.3c_d==')[0] === 200, 'the pre-bound device loads the profile without waiting');
dsCheck($tg->deviceDocument($selfPath, 'GET', 'Device-1a:2b.3c_d', $flags)[0] === 403 && $flags['full'], 'HWID padding is part of the exact device identity');
dsCheck($tg->deviceDocument($selfPath, 'GET', 'stranger-hwid', $flags)[0] === 403 && $flags['full'], 'the owner binding replaced the stranger');
dsCheck($tg->telegram("/devicehwid $self other") && $tg->x['vpnbot_devices'][$self]['state'] === 'active'
    && $tg->deviceDocument($selfPath, 'GET', 'Device-1a:2b.3c_d==')[0] === 200, 'an approved binding is not replaced');
// Help and the numeric ID for a person without places.
$tg->person('700');
dsCheck($tg->telegram('/devices') && str_contains($tg->sent[0]['text'], '<code>700</code>') && str_contains(json_encode($tg->sent[0]['button']), 'dev:help'), 'a person without places sees the ID to send');
dsCheck($tg->telegram('dev:help', true) && str_contains($tg->sent[0]['text'], '/devicehwid') && str_contains($tg->sent[0]['text'], '/deviceprizrak'), 'owner help');
$tg->person('500', true);
dsCheck($tg->telegram('/deviceAdmin', true) && str_contains(json_encode($tg->sent[0]['button']), 'dev:self') && str_contains(json_encode($tg->sent[0]['button']), '/menuhelp devices'), 'admin list offers the new place and help');
$help = (new DeviceTestBot)->menuHelpContent('devices');
dsCheck(count($help[2] ?? []) >= 8 && $help[1] === '/deviceAdmin' && (new DeviceTestBot)->menuHelpContent('devices', 'limit')[1] === '/hwidLimit'
    && max(array_map('mb_strlen', $help[2])) < 3500, 'detailed help fits Telegram');
// Administrator lists show the device name and its owner instead of device-<slot>.
$clientOf = static function (DeviceTestBot $b, string $slot): array {
    foreach ($b->x['inbounds'][0]['settings']['clients'] as $c) if (($c['device_slot'] ?? '') === $slot) return $c;
    return [];
};
dsCheck($tg->xrayClientLabel($clientOf($tg, $self)) === '📱 Мама телефон · без Telegram', 'a place without Telegram is labelled as such');
dsCheck($tg->xrayClientLabel($clientOf($tg, $realme)) === '📱 realme · 600', 'the owner ID labels a device until the username is known');
dsCheck($tg->xrayClientLabel(['email' => 'alice']) === 'alice' && $tg->xrayClientLabel(['email' => 'device-x', 'device_slot' => 'missing']) === 'device-x', 'ordinary accounts and unknown slots keep their name');
$tg->person('600', false, 'private', 'owner_one');
$tg->telegram('/devices');
dsCheck($tg->xrayClientLabel($clientOf($tg, $realme)) === '📱 realme · @owner_one' && empty($tg->x['vpnbot_devices'][$self]['owner_tag']), 'the owner username is remembered for their places only');
$snapshot = $tg->x;
$tg->telegram('/devices');
dsCheck($tg->x === $snapshot, 'an unchanged username is not written again');
$tg->person('600', false, 'private', 'bad name<b>');
$tg->telegram('/devices');
dsCheck($tg->xrayClientLabel($clientOf($tg, $realme)) === '📱 realme · 600', 'an invalid username is not stored');
$tg->person('600', false, 'private', 'owner_one');
$tg->telegram('/devices');
$tg->person('500', true);
$tg->exitStub = ['n1' => ['name' => 'node']];
$tg->exitUsersMenu('n1');
$labels = array_map(static fn($row) => $row[0]['text'], array_filter($tg->updated['button'], static fn($row) => str_starts_with($row[0]['callback_data'] ?? '', '/exitU ')));
dsCheck(in_array('⬜ 📱 realme · @owner_one', $labels, true) && in_array('⬜ 📱 Мама телефон · без Telegram', $labels, true) && !preg_grep('~device-~', $labels), 'exit node users show device names and owners');
$tg->telegram('/deviceAdmin', true);
dsCheck(str_contains($tg->sent[0]['text'], '<code>600</code> @owner_one · realme') && str_contains($tg->sent[0]['text'], '<code>500</code> без Telegram · Мама телефон'), 'the admin device list names owners');
$tg->exitStub = [];
// The command menu and the 📱 My devices button are for the main administrator only; a typed /devices
// still works for owners. Start shows nothing to a non-administrator.
$tg->person('700');
dsCheck(!$tg->telegram('/start') && $tg->sent === [], 'Start does not open the devices for a non-administrator');
$tg->person('700');
dsCheck(!$tg->telegram('/start@VPNBot') && $tg->sent === [], 'Start with the bot name neither');
$tg->person('700');
dsCheck($tg->telegram('/devices', true) && str_contains($tg->sent[0]['text'], '<code>700</code>'), 'the /devices callback opens the menu');
$tg->person('700');
dsCheck($tg->telegram('/devices') && !str_contains(json_encode($tg->sent[0]['button'] ?? []), 'Мои устройства'), 'an owner gets no My devices shortcut');
$tg->person('500', true);
dsCheck(!$tg->telegram('/start') && $tg->sent === [], 'Start keeps the administrator menu');
dsCheck($tg->telegram('/deviceAdmin', true) && str_contains(json_encode($tg->sent[0]['button']), '"\/devices"'), 'the main administrator list links to the own devices');
$tg->person('600', true);
dsCheck($tg->telegram('/deviceAdmin', true) && !str_contains(json_encode($tg->sent[0]['button']), '"\/devices"')
    && str_contains(json_encode($tg->sent[0]['button']), 'dev:self'), 'another administrator gets no devices shortcut');
$tg->person('500', true);
dsCheck($tg->telegram('/devicegrant 800 Планшет', false) && count($tg->sent) === 2 && $tg->sent[1]['chat'] === '800'
    && empty($tg->sent[1]['button']), 'the owner notice carries no devices button');
$tg->requests = [];
$tg->setcommands(['500', '600']);
$public = json_decode($tg->requests[0][1] ?? '{}', true);
$own = json_decode($tg->requests[1][1] ?? '{}', true);
$operator = json_decode($tg->requests[2][1] ?? '{}', true);
dsCheck(count($tg->requests) === 3 && $tg->requests[0][0] === 'deleteMyCommands' && !isset($public['scope']),
    'unprivileged visitors have no advertised administrator commands');
dsCheck(($operator['scope'] ?? null) === ['type'=>'chat', 'chat_id'=>600] && array_column($operator['commands'] ?? [], 'command') === ['menu'],
    'operator menu contains only supported commands');
dsCheck(($own['scope'] ?? null) === ['type' => 'chat', 'chat_id' => 500] && in_array('devices', array_column($own['commands'] ?? [], 'command'), true)
    && in_array('menu', array_column($own['commands'] ?? [], 'command'), true), 'the main administrator menu lists /devices');
// age recipients: hybrid post-quantum (age1pq1…, the default of age 1.4+ and the
// Prizrak-Box generator) and classic X25519. -pq exists since age 1.3; an older
// age-keygen (Ubuntu runner) only makes X25519 keys.
$ageKey = static function (array $flags): ?array {
    $identity = tempnam(sys_get_temp_dir(), 'device-age-');
    $keys = proc_open(array_merge(['age-keygen'], $flags), [0 => ['file','/dev/null','r'], 1 => ['file',$identity,'w'], 2 => ['file','/dev/null','w']], $pipes);
    if (!is_resource($keys) || proc_close($keys) !== 0) { unlink($identity); return null; }
    return [$identity, trim((string) shell_exec('age-keygen -y ' . escapeshellarg($identity)))];
};
preg_match('~(\d+)\.(\d+)~', (string) shell_exec('age --version'), $ageVersion);
$agePq = $ageVersion && [(int) $ageVersion[1], (int) $ageVersion[2]] >= [1, 3];
$ageKeys = ['X25519' => $ageKey($agePq ? ['-pq=false'] : []), 'post-quantum' => $agePq ? $ageKey(['-pq']) : null];
dsCheck($ageKeys['X25519'] !== null && ($agePq ? $ageKeys['post-quantum'] !== null : $ageVersion), 'age test identities generated');
try {
    foreach (array_filter($ageKeys) as $type => [$identity, $recipient]) {
        dsCheck(DeviceProfileCrypto::recipient($recipient) && strlen($recipient) === ($type === 'X25519' ? 62 : 1959)
            && str_starts_with($recipient, 'age1pq1') === ($type !== 'X25519'), "$type recipient accepted");
        $dec = proc_open(['age','-d','-i',$identity], [0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']], $pipes);
        fwrite($pipes[0], DeviceProfileCrypto::encrypt("profile: $type\n", $recipient)); fclose($pipes[0]);
        $plain = stream_get_contents($pipes[1]); fclose($pipes[1]);
        dsCheck(proc_close($dec) === 0 && $plain === "profile: $type\n", "$type identity decrypts the profile");
        foreach ([substr($recipient, 0, -1), $recipient . 'q', strtoupper($recipient), "$recipient\n"] as $bad) {
            dsCheck(!DeviceProfileCrypto::recipient($bad), "$type recipient of a wrong form is refused");
        }
        $tg->person('500', true);
        $place = $tg->allocateDevice('500', "age $type");
        dsCheck($tg->telegram("/deviceage $place $recipient") && $tg->x['vpnbot_devices'][$place]['state'] === 'pending'
            && $tg->x['vpnbot_devices'][$place]['binding'] === $recipient, "/deviceage takes a $type recipient");
        dsCheck(str_contains($tg->sent[0]['text'], 'age-secret-key') && str_contains($tg->sent[0]['text'], '/devices'), 'Mihomo reply explains approval and provider setup');
        $place = $tg->allocateDevice('500', "prizrak $type");
        $badChecksum = substr($recipient, 0, -1) . (str_ends_with($recipient, 'q') ? 'p' : 'q');
        $before = $tg->x;
        dsCheck(DeviceProfileCrypto::recipient($badChecksum) && $tg->telegram("/deviceprizrak $place $badChecksum"), 'a mistyped checksum reaches age');
        $notice = $tg->sent[0]['text'];
        dsCheck($tg->x === $before && str_contains($notice, 'age на сервере') && str_contains($notice, 'Секретный ключ')
            && !str_contains($notice, $badChecksum) && !str_contains($notice, 'HTTPS'), 'age failure explains the key and server checks without echoing input or issuing a link');
        dsCheck($tg->telegram("/deviceprizrak $place $recipient") && $tg->x['vpnbot_devices'][$place]['state'] === 'invited'
            && $tg->x['vpnbot_devices'][$place]['age_recipient'] === $recipient, "/deviceprizrak takes a $type recipient");
        dsCheck(str_contains($tg->sent[0]['text'], 'HTTPS') && str_contains($tg->sent[0]['text'], '/devices') && str_contains($tg->sent[0]['text'], 'HWID'), 'Prizrak reply explains manual HTTPS import and approval');
        $account = array_values(array_filter($tg->x['inbounds'][0]['settings']['clients'], fn($c) => !isset($c['device_slot'])))[0];
        $exported = static fn() => array_column($tg->x['inbounds'][0]['settings']['clients'], 'age_recipient', 'id')[$account['id']] ?? null;
        $tg->telegram('/agekey ' . ManagedProtocol::xraySource($account) . " $recipient");
        dsCheck($exported() === $recipient, "/agekey takes a $type recipient");
        $tg->telegram('/agekey ' . ManagedProtocol::xraySource($account) . ' off');
        dsCheck($exported() === null, "/agekey off removes the $type recipient");
    }
    // A well-formed string with a broken Bech32 checksum: age refuses to encrypt.
    $forged = 'age1pq1' . str_repeat('q', 1952);
    dsCheck(DeviceProfileCrypto::recipient($forged), 'the form check leaves the checksum to age');
    dsReject(fn() => DeviceProfileCrypto::encrypt('x', $forged), 'age refuses a recipient with a broken checksum');
} finally {
    foreach (array_filter($ageKeys) as [$identity]) @unlink($identity);
}
// Pagination retains one screen and reaches all places for both application policies.
foreach ([true, false] as $strict) {
    $menu = new DeviceTestBot; $menu->strict = $strict; $menu->person('900');
    for ($n = 1; $n <= 40; $n++) $menu->x['vpnbot_devices'][sprintf('%016x', $n)] = ['owner' => '900', 'name' => "Phone $n", 'relay' => '', 'state' => 'idle'];
    $menu->x['vpnbot_devices']['aaaaaaaaaaaaaaaa'] = ['owner' => '901', 'name' => 'Other owner', 'relay' => '', 'state' => 'idle'];
    $seen = [];
    for ($page = 0; $page < 10; $page++) {
        $menu->telegram("dev:list:$page", true);
        [$screen] = $menu->sent;
        $actions = array_column(array_merge(...$screen['button']), 'callback_data');
        $labels = array_column(array_merge(...$screen['button']), 'text', 'callback_data');
        foreach (preg_grep('~^dev:p:~', $actions) as $action) {
            $seen[] = $place = substr($action, 6);
            dsCheck(str_contains($labels[$action], $menu->x['vpnbot_devices'][$place]['name']), 'device app choice identifies its place');
        }
        dsCheck(array_column($menu->sent, 'method') === ['editMessageText'] && $screen['id'] === 1
            && in_array("dev:list:$page", $actions, true) && ($page === 9 || in_array('dev:list:' . ($page + 1), $actions, true))
            && count(preg_grep('~^dev:[pmhgj]:~', $actions)) === 4 * ($strict ? 3 : 5)
            && !str_contains($screen['text'], 'Other owner') && count($actions) <= 100 && mb_strlen($screen['text']) <= 4096,
            'owner pages use a single edited message and show only the allowed apps');
    }
    dsCheck(count(array_unique($seen)) === 40, 'every owner place is reachable');
    $fifth = $seen[4];
    $menu->telegram("/deviceprizrak $fifth wrong", false);
    $back = $menu->sent[0]['button'][0][0]['callback_data'];
    $menu->telegram($back,true);
    dsCheck(str_contains($menu->sent[0]['text'],'Phone 5'),'bad key returns to the right page');
    $menu->x['vpnbot_devices'][$fifth] = ['state'=>'invited','expires'=>time()-1,'kind'=>'prizrak'] + $menu->x['vpnbot_devices'][$fifth];
    $menu->telegram("dev:place:$fifth", true);
    dsCheck(str_contains($menu->sent[0]['text'],'истек') || str_contains($menu->sent[0]['text'],'истёк') || str_contains($menu->sent[0]['text'],'expired'),'owner sees expired invite');
    $menu->person('900', true);
    $menu->telegram('dev:admin:0',true);
    dsCheck(str_contains($menu->sent[0]['text'],'истек') || str_contains($menu->sent[0]['text'],'истёк') || str_contains($menu->sent[0]['text'],'expired'),'administrator sees expired invite');
    $menu->telegram('dev:admin:5', true);
    $last = $menu->sent[0]['button'];
    $remove = array_values(preg_grep('~^dev:x:~', array_column(array_merge(...$last), 'callback_data')))[0];
    $menu->telegram($remove, true);
    $confirm = $menu->sent[0]['button'][0][0]['callback_data'];
    $menu->telegram($confirm, true);
    $actions = array_column(array_merge(...$menu->sent[0]['button']), 'callback_data');
    dsCheck(in_array('dev:admin:4', $actions, true) && !in_array('dev:admin:5', $actions, true) && count($menu->x['vpnbot_devices']) === 40,
        'deleting the final item of an admin page returns to the last populated page');
}
$tg->requests = [];
$tg->setcommands([]);
dsCheck(count($tg->requests) === 1, 'no administrator yet: only the public menu');
echo "device_subscriptions_test OK ($deviceChecks)\n";
