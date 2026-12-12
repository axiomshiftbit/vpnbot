<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';
if (!extension_loaded('pdo_sqlite')) { echo "shadowrocket: SKIP sqlite\n"; return; }

function verifySr(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}

class ShadowrocketFixture extends Bot
{
    public array $buttons = [], $xr, $srPac, $cache = [], $scopes = [];
    public string $text = '', $upload = '';
    public bool $tls = true, $enabled = true;
    public int $lookups = 0;
    public function __construct(public string $root, array $strings) {
        $this->key = bin2hex(random_bytes(32));
        $this->lockDir = "$root/";
        $this->hwid = "$root/hwid.json";
        $this->i18n = $strings;
        $this->adminRole = 'owner'; $this->admin = true; $this->language = 'ru';
        $this->input_raw = ['message'=>['chat'=>['type'=>'private']]];
        $this->input = ['from'=>1,'chat'=>1,'message_id'=>11,'callback_id'=>'fixture','message'=>''];
        $this->srPac = ['domain'=>'vpn.example.test','transport'=>'Reality'];
        $this->xr = ['inbounds'=>[['settings'=>['clients'=>[
            ['id'=>self::xrayUuid(),'subtoken'=>bin2hex(random_bytes(16)),'email'=>'client <A>'],
        ]]]]];
    }
    public function protocolModuleEnabled(string $module): bool { return $this->enabled; }
    public function getXray() { return $this->xr; }
    public function getPacConf() { return $this->srPac; }
    public function getHashBot($notset = false) { return 'fixture'; }
    public function getWgMsg() { return null; }
    public function nginxGetTypeCert() { return $this->tls ? 'acme' : ''; }
    public function xrayProtocolUsage(array $client): array { return ['upload'=>200, 'download'=>100]; }
    public function getXrayStats() { return []; }
    public function subRateLimit($sid, $scope = '') { $this->scopes[] = $scope; }
    public function getGeoCache(): array { return $this->cache; }
    public function setGeoCache(array $cache) { $this->cache = $cache; }
    public function geoLookup(string $ip, array &$cache, bool $cacheOnly = false): array {
        if (!$cacheOnly && !isset($cache[$ip])) {
            $this->lookups++;
            $cache[$ip] = ['country'=>'CA','org'=>'Test <ISP>','ts'=>time(),'city'=>''];
        }
        return parent::geoLookup($ip,$cache,true);
    }
    public function telegramGetFile(string $id): ?array { return ['ok'=>true,'result'=>['file_size'=>strlen($this->upload),'file_path'=>'documents/test']]; }
    public function telegramFile(string $path, int $max): string|false { return $this->upload; }
    public function delete($chat,$message_id) { return ['ok'=>true]; }
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) { return ['result'=>['message_id'=>37]]; }
    public function update($chat,$message_id,$text,$button=false,$reply=false,$mode='HTML') {
        $this->text = $text;
        $this->buttons = array_column(array_merge(...$this->xrayIdentityKeyboard($button)),'callback_data');
        foreach ($this->buttons as $b) verifySr(strlen($b)<=64,'callback size');
        verifySr(mb_strlen($text)<4096,'screen size');
    }
    protected function administrativeConfig(): array { return ['admin'=>[1,2]]; }
    protected function sessionApply(callable $fn) { return $fn(); }
    public function xray($page=0) { $this->text = 'stale'; }
    public function answer($callback_id,$textNotify=false,$notify=false) {}
    public function press(string $data): void {
        $this->input['callback']=$data;
        $this->buttons = []; $this->text = '';
        $this->action();
    }
    public function button(string $prefix): string {
        foreach ($this->buttons as $data) if (str_starts_with($data,$prefix)) return $data;
        throw new RuntimeException('missing button');
    }
    public function push(string $prefix): void { $this->press($this->button($prefix)); }
    public function uploadFile(string $name, string $content): void {
        $this->push('/sr upload ');
        $this->input['reply']=37;
        $this->input['file_id']='fixture';
        $this->input['file_name']=$name;
        $this->upload = $content;
        $this->reply();
    }
    public function get(string $url, array $server=[]): string {
        $_SERVER = $server + ['HTTPS'=>'on','REMOTE_ADDR'=>'2606:4700:4700::1111','REQUEST_METHOD'=>'GET','HTTP_X_REAL_IP'=>'192.0.2.9','SERVER_NAME'=>'invalid.example.test'];
        ob_start();
        try { $this->shadowHttp(explode('/sr/',$url,2)[1]); return ob_get_contents(); }
        finally { ob_end_clean(); }
    }
}
$root = sys_get_temp_dir().'/sr-bot-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
    $bot = new ShadowrocketFixture($root,$i);
    $bot->input['chat']=$bot->input['from']=2;
    $bot->press('/sr');
    verifySr(!$bot->buttons && !is_dir("$root/shadowrocket"),'other administrator');
    $bot->input['chat']=$bot->input['from']=1;
    $bot->input_raw['message']['chat']['type']='group';
    $bot->press('/sr');
    verifySr(!$bot->buttons,'no group');
    $bot->input_raw['message']['chat']['type']='private';
    $bot->press('/sr');
    $bot->push('/sr upload ');
    $bot->input += ['reply'=>37,'file_id'=>'fixture','file_name'=>'unauthorized.conf'];
    $bot->upload = "[Rule]\nFINAL,DIRECT\n";
    $bot->adminRole = 'none';
    $bot->reply();
    $bot->adminRole = 'owner';
    $bot->press('/sr');
    verifySr(!str_contains(implode(' ',$bot->buttons),'/sr publish '),'late upload after privilege loss');
    $bot->uploadFile('rules.conf',"[Rule]\nRULE-SET,test.list,PROXY\nFINAL,DIRECT\n");
    verifySr(str_contains($bot->text,'test.list'),'missing file in draft');
    $bot->uploadFile('test.list',"DOMAIN-SUFFIX,example.com\n");
    $bot->push('/sr publish ');
    $bot->push('/sr yes ');
    $db = new ShadowrocketStore("$root/shadowrocket/store.sqlite");
    $client = &$bot->xr['inbounds'][0]['settings']['clients'][0];
    $source = ManagedProtocol::xraySource($client);
    $card = $bot->xrayIdentityButtons([[['callback_data'=>'/srXr 0']]],$bot->xr)[0][0]['callback_data'];
    $bot->press($card);
    $bot->push('/srXr 0 pick ');
    $bot->push('/srXr 0 set ');
    $yes=$bot->button('/sr yes ');
    $bot->press($yes);
    verifySr(preg_match('~<code>(https://vpn\.example\.test/pacfixture/sr/[^<]+)</code>~',$bot->text,$m)===1,'personal URL');
    $url=$m[1];
    $bot->press($yes);
    verifySr(!$bot->text || !str_contains($bot->text,$url),'confirmation consumed');
    $profile = $bot->get($url);
    verifySr(http_response_code()===200 && str_contains($profile,'update-url = '.$url) && !str_contains($profile,$client['id'])
        && !str_contains($profile,$client['subtoken']) && !str_contains($profile,'invalid.example.test'),'no VPN secrets, trusted host');
    verifySr(preg_match('~RULE-SET,(https://[^,]+),PROXY~',$profile,$m)===1,'list URL');
    $list = $m[1];
    verifySr($bot->get($list,['HTTPS'=>'','REMOTE_ADDR'=>'10.10.0.2','HTTP_X_FORWARDED_PROTO'=>'https','HTTP_X_REAL_IP'=>'192.0.2.5'])==="DOMAIN-SUFFIX,example.com\n",'proxy');
    verifySr(!$bot->get($url,['REQUEST_METHOD'=>'HEAD']) && http_response_code()===200, 'HEAD');
    verifySr($db->totals($source)===['profiles'=>1,'lists'=>1] && $bot->lookups===0,'GET only, no geo on download');
    $events = $db->log('','',90,'all',0)[1];
    verifySr(array_column($events,'ip')===['192.0.2.5','2606:4700:4700::1111'],'trusted IP');
    $bot->press('/sr log -');
    verifySr($bot->lookups===0 && str_contains($bot->text,'&lt;A&gt;') && !str_contains($bot->text,$url),'no IP lookup on view');
    $bot->ip = '';
    $bot->warmGeoCache();
    $bot->press('/sr log '.$source);
    verifySr($bot->lookups===1 && str_contains($bot->text,'🇨🇦') && str_contains($bot->text,'&lt;ISP&gt;'),'async geo');
    $bot->push('/srXr 0 !');
    verifySr(str_contains($bot->text,$url),'back to client');
    foreach ([['HTTPS'=>'','HTTP_X_FORWARDED_PROTO'=>'https'], ['REQUEST_METHOD'=>'POST'], ['QUERY_STRING'=>'unexpected=1']] as $bad) {
        verifySr(!$bot->get($url,$bad) && http_response_code()===404,'method, transport, query');
    }
    foreach (['off'=>true,'device_slot'=>'test','exit_relay'=>'test','traffic'=>100,'time'=>time()-1,'hwid_enabled'=>true,'traffic_off'=>true] as $k=>$v) {
        $client[$k]=$v;
        verifySr(!$bot->get($url,['HTTP_X_HWID'=>'test']) && !$bot->get($list) && http_response_code()===404,'blocked '.$k);
        unset($client[$k]);
    }
    $bot->srPac['hwid_limit_enabled']=true;
    verifySr(!$bot->get($url) && !file_exists($bot->hwid),'HWID has no side effects');
    $bot->srPac['hwid_limit_enabled']=false;
    $bot->enabled=false;
    verifySr(!$bot->get($url),'module disabled');
    $bot->enabled=true;
    $domain = $bot->srPac['domain'];
    foreach (['bad..example.test','127.0.0.1','host.example.org/other',''] as $badDomain) {
        $bot->srPac['domain']=$badDomain;
        verifySr(!$bot->get($url),'invalid configured domain');
    }
    $bot->srPac['domain']=$domain;
    $bot->tls=false;
    verifySr(!$bot->get($url),'TLS missing');
    $bot->tls=true;
    $bot->xr['inbounds'][0]['settings']['clients'][]=$client;
    verifySr(!$bot->get($url),'ambiguous identity');
    array_pop($bot->xr['inbounds'][0]['settings']['clients']);
    $old=$client;
    $client=['id'=>Bot::xrayUuid(),'email'=>'replacement'];
    $bot->press($card);
    verifySr(!$bot->get($url) && $bot->text==='stale','stale index');
    $client=$old;
    $bot->press($card);
    $bot->push('/srXr 0 revoke');
    $bot->push('/sr yes ');
    verifySr(!$bot->get($url) && !$bot->get($list) && !$db->grant($source),'revoked');
    verifySr(in_array('sr-list',$bot->scopes,true) && in_array('sr-miss',$bot->scopes,true) && in_array('sr-conf',$bot->scopes,true),'independent limits');
    $bot->press('/sr log -');
    $bot->push('/sr log - 7 ');
    $bot->push('/sr log - 7 deny');
    verifySr(str_contains($bot->text,'⛔') && !str_contains($bot->text,'✓'),'log filters');
    $bot->push('/sr clear -');
    $bot->push('/sr yes ');
    verifySr(!$db->totals($source)['profiles'] && !$db->log('','',90,'all',0)[0]['n'],'clear confirmed');
    $bot->validateBackup(['shadowrocket'=>$db->files()]);
    try { $bot->validateBackup(['shadowrocket'=>['bad.conf'=>'[Proxy]']]); throw new RuntimeException('bad backup accepted'); }
    catch (InvalidArgumentException $e) {}
} finally {
    unset($db);
    foreach (glob("$root/shadowrocket/*") as $file) unlink($file);
    if (is_dir("$root/shadowrocket")) rmdir("$root/shadowrocket");
    foreach (array_merge(glob("$root/*"),glob("$root/.lock.*")) as $file) unlink($file);
    rmdir($root);
}
echo "shadowrocket bot ok\n";
