<?php
declare(strict_types=1);

// Real Telegram update parser, synthetic application configuration and an in-memory response transport.
$dir=sys_get_temp_dir().'/vpnbot-operator-route-'.bin2hex(random_bytes(8)); mkdir($dir,0700);
foreach(glob(__DIR__.'/../app/*.php') as $code) if(basename($code)!=='config.php') copy($code,$dir.'/'.basename($code));
register_shutdown_function(static function()use($dir){foreach(glob($dir.'/*') as $f)unlink($f); rmdir($dir);});
file_put_contents($dir.'/config.php','<?php $c=["admin"=>[101,202,303]];');
require $dir.'/bot.php';
class OperatorRouteFixture extends Bot {
    public array $delivered=[]; public int $legacy=0;
    public function __construct(){ $this->language='ru'; }
    public function session(){ $_SESSION=[]; }
    protected function sessionApply(callable $f){return $f();}
    public function callbackCheck(){}
    public function action(){ $this->legacy++; }
    public function actionFailed(Throwable $e):void{throw $e;}
    public function getPacConf(){return [];}
    public function getXray(){return ['inbounds'=>[['settings'=>['clients'=>[]]]]];}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false){$this->delivered[]=[$chat,$text];return ['result'=>['message_id'=>8]];}
    public function answer($callback_id,$textNotify=false,$notify=false){}
    public function press(int $id,string $data,string $type='private'):void{ $this->input(['callback_query'=>['id'=>'fixture','data'=>$data,'from'=>['id'=>$id,'username'=>'fixture'],
        'message'=>['message_id'=>7,'text'=>'menu','chat'=>['id'=>$type==='private'?$id:-10111,'type'=>$type]]]]); }
}
$b=new OperatorRouteFixture();
$b->press(101,'/menu');
if ($b->legacy!==1) throw new RuntimeException('Owner must retain legacy console');
$b->press(202,'/menu');
if ($b->legacy!==1 || $b->admin || !$b->delivered) throw new RuntimeException('Operator must have a separate read-only console');
$b->press(202,'/menu config'); $b->press(202,'/unsupported'); $b->press(404,'/menu');
if ($b->legacy!==1) throw new RuntimeException('Unassigned command must never enter the administrator dispatcher');
$b->press(101,'/menu config','supergroup');
if ($b->legacy!==1) throw new RuntimeException('Shared chat must not enter the private administrative console');
echo "operator_dispatch_test OK\n";
