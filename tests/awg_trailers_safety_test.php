<?php
require_once __DIR__.'/../app/bot.php';
$keys=['RandomTrailers'=>'on','H1'=>'1-100','H2'=>'101-200','H3'=>'201-300','H4'=>'301-400','RekeyTimeout'=>'5-10'];
if(Bot::awgRandomTrailersSafe($keys))throw new RuntimeException('broad headers considered safe');
if(Bot::amneziaKeysUsable($keys,true,true)['RandomTrailers']!=='on')throw new RuntimeException('client export changed before live server');
class TrailersFixture extends Bot {
    public array $state=[];public int $applied=0;public array $notices=[];
    public function __construct(){$this->language='ru';$this->input=['callback_id'=>'test'];}
    public function getInstanceWG($k=false){return $k?'':'wg';}
    public function getPacConf(){return $this->state;}
    public function setPacConf(array $conf){$this->state=$conf;return true;}
    public function awgSupports31():?bool{return true;}
    public function menu($type=false,$arg=false,$return=false){}
    public function answer($id,$textNotify=false,$notify=false){$this->notices[]=$textNotify;}
    public function withWireguardUpdate(callable $fn,$busy=false,int $timeout=120){return $fn();}
    public function awgApplyGuarded(int $page,callable $mutate,bool $silent=false,bool $reset=false):bool{$mutate();$this->applied++;return true;}
}
$bot=new TrailersFixture();$bot->state=['amnezia_keys'=>$keys];$bot->toggleRandomTrailers();
if($bot->applied!==1 || $bot->state['amnezia_keys']['RandomTrailers']!=='off')throw new RuntimeException('cannot explicitly disable legacy unsafe mode');
$bot->toggleRandomTrailers();
$safe=$bot->state['amnezia_keys'];
if($bot->applied!==2 || $bot->notices || $safe['RandomTrailers']!=='on' || !Bot::awgRandomTrailersSafe($safe))throw new RuntimeException('trailers enabled without equal padding');
if($safe['H1']!=='1-100')throw new RuntimeException('headers became plain WireGuard types without header protection');
$bot->toggleRandomTrailers();
if($bot->state['amnezia_keys']['S1']===$bot->state['amnezia_keys']['S2'])throw new RuntimeException('equal padding kept without trailers');
foreach(['H1','H2','H3'] as $key)$keys[$key]=explode('-',$keys[$key])[0];
if(!Bot::awgRandomTrailersSafe($keys))throw new RuntimeException('fixed headers rejected');
foreach(['H1','H2','H3'] as $key)$keys[$key].='-'.$keys[$key];
if(!Bot::awgRandomTrailersSafe($keys))throw new RuntimeException('fixed ranges rejected');
$keys['RandomTrailers']='off';$bot->state=['amnezia_keys'=>$keys];$bot->toggleRandomTrailers();
if($bot->applied!==4 || $bot->state['amnezia_keys']['RandomTrailers']!=='on')throw new RuntimeException('fixed headers cannot enable trailers');
echo "PASS safe trailer toggle, explicit legacy disable and consistent client exports\n";

class TrailersMutationFixture extends TrailersFixture {
    public function awgSupports3(): ?bool { return true; }
    public function genHeaderProtectionKey(): string { return base64_encode(str_repeat('a', 32)); }
    public function switchAmnezia($page=0,$reset=false,$reduce=false,$apply=false,$silent=false) { $this->applied++; }
}
$checks=0;
foreach (array_keys(Bot::AMNEZIA_TEMPLATE_LABELS) as $template) {
    $b=new TrailersMutationFixture();
    $b->state=['amnezia'=>1,'amnezia_tpl'=>'standard_3','amnezia_keys'=>$keys];
    $b->state['amnezia_keys']['RandomTrailers']='on';
    $b->applyAmneziaTemplate($template);
    if (($b->state['amnezia_keys']['RandomTrailers']??'off')==='on') throw new RuntimeException('template retained RandomTrailers with regenerated headers');
    $checks++;
}
foreach ([1,2,3] as $version) {
    $b=new TrailersMutationFixture();
    $fixed=$b->generateAmneziaKeys('standard_3');
    foreach (['H1','H2','H3'] as $name) $fixed[$name]=explode('-', (string)$fixed[$name])[0];
    $fixed['RandomTrailers']='on';
    $b->state=['amnezia'=>1,'amnezia_tpl'=>'standard_3','amnezia_keys'=>$fixed];
    $b->setAmneziaProto($version);
    $next=$b->state['amnezia_keys'];
    if ($version<3 && isset($next['RandomTrailers'])) throw new RuntimeException('downgrade retained 3.1 option');
    if ($version===3 && (!Bot::awgRandomTrailersSafe($next) || $next['RandomTrailers']!=='on')) throw new RuntimeException('version switch changed fixed-header policy');
    $checks++;
}
$b=new TrailersMutationFixture();
$b->state=['amnezia'=>1,'amnezia_tpl'=>'standard_3','amnezia_keys'=>$fixed];
$b->rotateAmneziaJunk(true);
if (!Bot::awgRandomTrailersSafe($b->state['amnezia_keys']) || $b->state['amnezia_keys']['RandomTrailers']!=='on') throw new RuntimeException('rotation changed fixed-header policy');
$b->resetAwg3();
if (isset($b->state['amnezia_keys']['RandomTrailers'])) throw new RuntimeException('reset retained 3.1 option');
echo 'PASS '.($checks+2)." template/version/rotation/reset trailer transitions\n";

// Документация AmneziaWG 3.1: с HeaderProtectionKey H1–H4 = 1–4, с RandomTrailers
// S1 = S2 = S3 = S4. Без ключа стандартные типы видны на проводе — нужны диапазоны.
$check = function (bool $ok, string $what) { if (!$ok) throw new RuntimeException($what); };
$headers = fn(array $k) => array_map('strval', array_values(array_intersect_key($k, Bot::AWG_HPK_HEADERS)));
$masked = fn(array $k) => count(array_filter($headers($k), fn($h) => (int) $h > 4)) === 4;
$padding = fn(array $k) => count(array_unique([$k['S1'], $k['S2'], $k['S3'], $k['S4']]));
$b=new TrailersMutationFixture();
foreach (['standard_3','aggressive_3','mobile_3'] as $template) {
    $legacy=array_replace($b->generateAmneziaKeys($template), array_intersect_key($b->generateAmneziaKeys('standard_2'), Bot::AWG_HPK_HEADERS));
    foreach (['new'=>$b->generateAmneziaKeys($template), 'legacy'=>$legacy] as $name=>$set) {
        $b->state=['amnezia'=>1,'amnezia_tpl'=>$template,'amnezia_keys'=>$set];
        $b->toggleRandomTrailers();
        $on=$b->state['amnezia_keys'];
        $check($on['RandomTrailers']==='on' && $headers($on)===['1','2','3','4'], "$name $template: headers with trailers");
        $check($padding($on)===1 && $on['S4']===$set['S4'] && Bot::awgPacketSizesOk($on) && Bot::awgHeaderProtectionOk($on), "$name $template: equal padding with trailers");
        $b->rotateAmneziaJunk(true);
        $rotated=$b->state['amnezia_keys'];
        $check($rotated['HeaderProtectionKey']!==$set['HeaderProtectionKey'] && $padding($rotated)===1 && $rotated['S1']===$on['S1'], "$name $template: rotation keeps equal padding");
        foreach ([1,2] as $version) {
            $down=$b->amneziaKeysForVersion($on,$version,$template);
            $check(!isset($down['HeaderProtectionKey']) && $masked($down) && $down['S1']!==$down['S2'] && Bot::awgPacketSizesOk($down), "$name $template: downgrade to $version");
            $check(isset($down['S3'])===($version===2), "$name $template: padding fields of version $version");
        }
        $b->state['amnezia_keys']=$on;
        $b->toggleHeaderProtection();
        $check($masked($b->state['amnezia_keys']) && Bot::awgRandomTrailersSafe($b->state['amnezia_keys']), "$name $template: key removed, trailers stay safe");
        $b->toggleHeaderProtection();
        $check($headers($b->state['amnezia_keys'])===['1','2','3','4'], "$name $template: key restored");
        $b->state['amnezia_keys']=$on;
        $b->toggleRandomTrailers();
        $check($padding($b->state['amnezia_keys'])>1 && $b->state['amnezia_keys']['S1']!==$b->state['amnezia_keys']['S2'], "$name $template: padding varies again");
        $b->state['amnezia_keys']=$on;
        $b->resetAwg3();
        $check($masked($b->state['amnezia_keys']) && $b->state['amnezia_keys']['S1']!==$b->state['amnezia_keys']['S2'], "$name $template: reset to 2.0");
    }
    // Повторный выбор 3.0 не меняет заголовки уже выданных конфигов.
    $check($headers($b->amneziaKeysForVersion($legacy,3,$template))===$headers($legacy), "$template: same version keeps headers");
}
$check($headers($b->amneziaKeysForVersion($b->generateAmneziaKeys('standard_2'),3,'standard_2'))===['1','2','3','4'], 'upgrade to 3.0 sets standard headers');
echo "PASS documented headers and padding in every AWG 3.1 transition\n";

// Оба набора валидны по отдельности. При переносе нового S3 старый S2
// даёт совпадение размеров ответа и cookie (92 + 20 = 64 + 48).
class AwgSizeFixture extends TrailersMutationFixture {
    public function generateAmneziaKeys($template = 'standard_2', ?callable $hpk = null) {
        return ['S1'=>31, 'S2'=>25, 'S3'=>48, 'S4'=>18];
    }
}
$bot = new AwgSizeFixture();
$old = ['S1'=>31, 'S2'=>20];
$upgraded = $bot->amneziaKeysForVersion($old, 2, 'standard_2');
$bot->state = ['amnezia'=>1, 'amnezia_tpl'=>'standard_2', 'amnezia_keys'=>$old+['S3'=>21,'S4'=>18]];
$bot->rotateAmneziaJunk(true);
foreach ([$upgraded, $bot->state['amnezia_keys']] as $merged) {
    if ($merged['S1'] !== 31 || $merged['S2'] !== 20 || $merged['S4'] !== 18 || !Bot::awgPacketSizesOk($merged)) {
        throw new RuntimeException('Incompatible packet sizes after merging AmneziaWG parameters');
    }
}
