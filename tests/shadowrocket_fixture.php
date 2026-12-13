<?php
require_once __DIR__ . '/../app/bot.php';
require __DIR__ . '/../app/i18n.php';

function verifySr(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}

class ShadowrocketFixture extends Bot
{
    public array $captions = [], $buttons = [], $xr, $srPac, $cache = [], $scopes = [];
    public string $text = '', $upload = '';
    public bool $tls = true, $enabled = true;
    public int $lookups = 0;
    public array $reports = [];
    public string $zip = '';
    public function sendFile($chat,$id_url_cFile,$caption=false,$to=false) {
        verifySr($chat===1 && $id_url_cFile instanceof CURLStringFile,'ZIP to owner only');
        $this->zip = $id_url_cFile->data;
        return ['ok'=>true];
    }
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
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false) {
        if ($button) {
            verifySr((string)$chat==='1' && mb_strlen($text)<4096,'report recipient and length');
            $this->reports[] = $text;
        }
        return ['result'=>['message_id'=>37]];
    }
    public function update($chat,$message_id,$text,$button=false,$reply=false,$mode='HTML') {
        $this->text = $text;
        $this->captions = array_column(array_merge(...$button),'text');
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
