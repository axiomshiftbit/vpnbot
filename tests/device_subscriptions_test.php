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
        $x['inbounds'][0]['settings']['clients'] = array_values($x['inbounds'][0]['settings']['clients']);
        $this->x = $x; return $this->apply; }
    public function linkXray($i,$s=false) { return 'vless://' . $this->x['inbounds'][0]['settings']['clients'][$i]['id'] . '@vpn.example.test:443#test'; }
    public function subscription($return=false) {
        $slot = is_array($return) ? $return['approved_device'] : null;
        $rows = $this->x['inbounds'][0]['settings']['clients'];
        $i = $slot === null ? 1 : array_search($slot, array_column($rows, 'device_slot', 'id'), true);
        $uuid = $slot === null ? $rows[$i]['id'] : $i;
        if (($_GET['t'] ?? '') === 's') return json_encode(['outbounds'=>[['tag'=>'proxy', 'protocol'=>'vless', 'settings'=>['vnext'=>[['users'=>[['id'=>$uuid]]]]]]]]);
        return json_encode(['proxies'=>[['type'=>'vless', 'uuid'=>$uuid, 'name'=>'test', 'server'=>'vpn.example.test', 'port'=>443]]]);
    }
    public function person(string $id, bool $admin=false, string $type='private'): void {
        $this->input = ['chat'=>$id, 'from'=>$id]; $this->input_raw = ['message'=>['chat'=>['type'=>$type]]]; $this->admin=$admin;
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
dsCheck($b->deviceDecision($one,$nonce,'approve'),'approve retry');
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
$b->apply=true; dsCheck($b->deviceDecision($one,$nonce,'revoke'),'revoke retry');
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
    dsCheck($b->deviceDecision($slot, $request, 'revoke') && $b->deviceDocument($path, 'GET', $h, $flags) === [404,'',''] && $flags === null, 'revocation hides device status');
    $b->strict = false;
}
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
echo "device_subscriptions_test OK ($deviceChecks)\n";
