<?php
declare(strict_types=1);
require __DIR__.'/../app/bot.php';
final class PrivateDeliveryFixture extends Bot {
    protected function administrativeConfig(): array { return ['admin'=>[101,202]]; }
    public array $deliveries=[]; public int $reads=0;
    public function __construct(){$this->language='ru'; $this->admin=true;}
    public function getPacConf(){ $this->reads++; return []; }
    public function getClientsTt(){ $this->reads++; return []; }
    public function getClientsOc(){ $this->reads++; return []; }
    public function protocolModuleEnabled(string $module):bool { $this->reads++; return false; }
    public function protocolModulesMenu(string $notice=''):void {}
    public function menu($type=false,$arg=false,$return=false){}
    public function answer($callback_id,$textNotify=false,$notify=false){$this->deliveries[]='notice';}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false){$this->deliveries[]=$chat;return [];}
}
$b=new PrivateDeliveryFixture();
foreach(['message','callback_query'] as $kind) foreach(['group','supergroup'] as $type){
    $chat=['id'=>-107,'type'=>$type]; $b->input=['from'=>101,'chat'=>-107,'message_id'=>7,'callback_id'=>$kind==='message'?false:'test'];
    $b->input_raw=$kind==='message'?['message'=>['chat'=>$chat]]:['callback_query'=>['message'=>['chat'=>$chat]]];
    foreach([['panelPswdShow',[]],['telemtUserCard',['fixture']],['dnstt',[]],['ttClientMenu',['fixture']],['ocUser',[0]]] as [$method,$args]){
        $b->deliveries=[];$b->reads=0; $b->{$method}(...$args);
        if($b->reads!==0 || $b->deliveries===[])throw new RuntimeException("$method must return a safe private-dialog notice before reading credentials");
    }
}
$b->input = ['from'=>202,'chat'=>202,'message_id'=>1];
$b->input_raw = ['message'=>['chat'=>['id'=>202,'type'=>'private']]];
foreach ([['panelPswdShow',[]],['telemtUserCard',['fixture']],['dnstt',[]],['ttClientMenu',['fixture']],['ocUser',[0]]] as [$method,$args]) {
    $b->reads=0; $b->{$method}(...$args);
    if ($b->reads !== 0) throw new RuntimeException("Private operator must not load owner data in $method");
}
echo "administrative_private_delivery_test OK\n";
