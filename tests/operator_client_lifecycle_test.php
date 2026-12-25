<?php
declare(strict_types=1);
$root=sys_get_temp_dir().'/vpnbot-operator-clients-'.bin2hex(random_bytes(8)); mkdir($root,0700);
register_shutdown_function(static function()use($root){$iter=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);foreach($iter as $f)$f->isDir()?rmdir($f->getPathname()):unlink($f->getPathname());rmdir($root);});
foreach(glob(__DIR__.'/../app/*.php') as $f) if(basename($f)!=='config.php')copy($f,$root.'/'.basename($f));
file_put_contents($root.'/config.php','<?php $c=["admin"=>[101,202,303]];'); require $root.'/bot.php';
function scopeCheck(bool $ok,string $case): void {if(!$ok)throw new RuntimeException($case);}
final class ScopedLifecycleBot extends Bot {
    public array $pacData=['access_groups'=>['groups'=>['aaaaaaaaaa'=>['name'=>'office','bytes'=>0]],'members'=>[]]];
    public array $messages=[],$direct=[],$sessions=[]; public int $messageNumber=80; public bool $reachable=true;
    public function __construct(string $path){$this->language='ru'; $this->hysteriaUsersRoot=$path;}
    public function getPacConf(){return $this->pacData;}
    public function setPacConf(array $data){$this->pacData=$data;return true;}
    public function getXray(){return ['inbounds'=>[['settings'=>['clients'=>[]]]]];}
    public function hyPersonalReady():bool{return true;}
    public function callbackCheck(){}
    public function session(){$_SESSION=$this->sessions[$this->input['from']]??[];}
    protected function sessionApply(callable $fn){$_SESSION=$this->sessions[$this->input['from']]??[];$r=$fn();$this->sessions[$this->input['from']]=$_SESSION;return $r;}
    public function withLock(string $name,callable $fn,int $timeout=0,$busy=null){return $fn();}
    public function send($chat,$text,?int $to=0,$button=false,$reply=false,$mode='HTML',$disable_notification=false){$id=++$this->messageNumber;$this->messages[]=compact('chat','text','button','id');return ['ok'=>true,'result'=>['message_id'=>$id]];}
    public function request($method, $data, $json_header=0) {
        if (!in_array($method,['sendMessage','editMessageText'],true)) throw new LogicException('Unexpected Telegram method');
        $buttons=json_decode($data['reply_markup']??'[]',true)['inline_keyboard']??[];
        $this->direct[]=[(string)$data['chat_id'],$buttons,$data['text']];
        return ['ok'=>$this->reachable,'result'=>['message_id'=>$data['message_id']??count($this->direct)]];
    }
    public function hyPersonalLink(string $id):string{return 'PUBLIC_FIXTURE_FOR_OWN_RECIPIENT';}
    public function press(int $actor,string $data):void {$this->input(['callback_query'=>['id'=>'fixture','data'=>$data,'from'=>['id'=>$actor], 'message'=>['message_id'=>1,'text'=>'menu','chat'=>['id'=>$actor,'type'=>'private']]]]);}
    public function replyText(int $actor,int $message,string $text):void{$this->input(['message'=>['message_id'=>42,'text'=>$text,'from'=>['id'=>$actor],'chat'=>['id'=>$actor,'type'=>'private'],'reply_to_message'=>['message_id'=>$message]]]);}
    public function review():string{$last=end($this->messages);$cmd=$last['button'][0][0]['callback_data']??'';scopeCheck(str_starts_with($cmd,'/op apply '),'Confirmation required');return $cmd;}
}
if(!class_exists('AdminAccess')) {fwrite(STDERR,"Support operator policy unavailable\n");exit(1);}
$b=new ScopedLifecycleBot($root.'/hy');$store=$b->hysteriaUsersStore(); $id=$store->add('Alpha');$other=$store->add('Beta');$target='hy.'.$id;
$store->edit($id,'expires',time()+86400);$store->edit($id,'quota',1073741824);
$policy=['clients'=>[$target],'groups'=>['aaaaaaaaaa'],'actions'=>['create','pause','resume','rename','quota','extend','replace','deliver','revoke'],
    'max_days'=>20,'max_bytes'=>3*1073741824,'max_places'=>1,'recipients'=>[$target=>'707'],'templates'=>['guest'=>['protocol'=>'hy','route'=>'','recipient'=>'707','group'=>'aaaaaaaaaa']]];
// An unavailable assigned service must not suppress other authorised resources.
require_once __DIR__.'/managed_protocol_fixture.php';
$b->protocolRoot=$root.'/protocols';
$module=$b->protocolStore('anytls');
$moduleTarget='anytls.'.managedProtocolFixtureUser($module,'Secondary client');
$both=$policy; $both['clients'][]=$moduleTarget;
AdminAccess::setPolicy($root.'/config.php','101','202',$both);
$file=$module->directory().'/desired.json';
rename($file,$file.'.saved'); file_put_contents($file,'{');
$b->press(202,'/op');
$listed=array_column(array_merge(...end($b->messages)['button']),'callback_data');
scopeCheck(in_array('/op view '.$target,$listed,true) && in_array('/op request',$listed,true)
    && in_array('/op create template.guest',$listed,true),'Healthy assignments and operator controls survive a service failure');
scopeCheck(!in_array('/op view '.$moduleTarget,$listed,true) && !in_array('/op view hy.'.$other,$listed,true),
    'Unavailable and unassigned entries stay hidden');
$b->press(303,'/op');
scopeCheck(!str_contains(json_encode(end($b->messages)), $target) && !str_contains(json_encode(end($b->messages)), $moduleTarget),
    'Other operators cannot see either assignment');
rename($file.'.saved',$file);
$b->press(202,'/op');
$labels=array_column(array_merge(...end($b->messages)['button']),'text','callback_data');
scopeCheck(($labels['/op view '.$moduleTarget]??null)==='Secondary client · AnyTLS' && ($labels['/op view '.$target]??null)==='Alpha · Hysteria',
    'Recovered service reappears on the next request; clients are listed by name');
AdminAccess::setPolicy($root.'/config.php','101','202',$policy);
$b->press(202,'/op view '.$target); scopeCheck(str_contains(end($b->messages)['text'],'Alpha'),'Assigned client visible');
$b->press(303,'/op view '.$target); scopeCheck(!str_contains(end($b->messages)['text'],'Alpha'),'Separate operator does not see client summary');
$b->press(202,'/op pause '.$target);
$old=$b->review();
$cancel=end($b->messages)['button'][1][0]['callback_data'];
$b->press(202,$cancel);
$b->press(202,$old);
scopeCheck($store->read()['users'][$id]['enabled'],'Cancelled action cannot be applied');
$b->press(202,'/op pause '.$target);
$cancel=end($b->messages)['button'][1][0]['callback_data'];
$b->press(202,'/op pause '.$target);$ok=$b->review();$b->press(202,$cancel); $b->press(202,$ok); scopeCheck(!$store->read()['users'][$id]['enabled'] && $store->read()['users'][$other]['enabled'],'Only the selected access is paused');
$b->press(202,'/op resume '.$target);$stale=$b->review();AdminAccess::setPolicy($root.'/config.php','101','202',[]);$b->press(202,$stale);
scopeCheck(!$store->read()['users'][$id]['enabled'],'Revocation between preview and confirmation denies the pending change');
AdminAccess::setPolicy($root.'/config.php','101','202',$policy); $b->press(202,'/op resume '.$target);$b->press(202,$b->review());
$b->press(202,'/op quota '.$target);$b->replyText(202,end($b->messages)['id'],'2');$b->press(202,$b->review());scopeCheck($store->read()['users'][$id]['quota']===2*1073741824,'Delegated quota applied');
$b->press(202,'/op quota '.$target);$b->replyText(202,end($b->messages)['id'],'9');scopeCheck($store->read()['users'][$id]['quota']===2*1073741824,'Quota bound');
$b->press(202,'/op create template.guest');$b->replyText(202,end($b->messages)['id'],'New');$b->press(202,$b->review());
scopeCheck(count($store->read()['users'])===3 && count($b->pacData['operator_places'])===1,'Template creates one scoped access');
$b->press(202,'/op create template.guest');$b->replyText(202,end($b->messages)['id'],'Over');$b->press(202,$b->review());scopeCheck(count($store->read()['users'])===3,'Seat limit');
$b->press(202,'/op deliver '.$target);$b->press(202,$b->review());$sent=end($b->direct);$claim=$sent[1][0][0]['callback_data']??'';
scopeCheck($sent[0]==='707' && str_starts_with($claim,'/opclaim ') && !str_contains(json_encode($b->messages),'PUBLIC_FIXTURE_FOR_OWN_RECIPIENT'),'Invitation to bound personal recipient only');
$b->press(707,$claim);$n=count($b->direct);scopeCheck(end($b->direct)[0]==='707' && str_contains(end($b->direct)[2],'PUBLIC_FIXTURE_FOR_OWN_RECIPIENT'),'One-time personal delivery');
$b->press(707,$claim);scopeCheck(count($b->direct)===$n,'Consumed invitation stays used');
$created = array_key_first($b->pacData['operator_places']);
$store->edit(explode('.', $created)[1], 'expires',time()-1);
$b->press(202,'/op view '.$created);
scopeCheck(str_contains(end($b->messages)['text'],'Срок истёк'), 'expired place shown as expired');
$b->press(202,'/op create template.guest');$b->replyText(202,end($b->messages)['id'],'Over');$b->press(202,$b->review());
scopeCheck(count($store->read()['users'])===3,'expired place reserved until removal');
$store->edit(explode('.', $created)[1], 'delete');
$policy['actions'] = ['create'];
AdminAccess::setPolicy($root.'/config.php', '101', '202', $policy);
$b->reachable=false;
$b->press(202, '/op create template.guest'); $b->replyText(202, end($b->messages)['id'], 'Replacement seat'); $b->press(202, $b->review());
$retry=end($b->messages)['button'][0][0]['callback_data']??'';
scopeCheck(count($store->read()['users']) === 3 && str_starts_with($retry, '/op retry '), 'Released seat can be reused and failed delivery is recoverable');
$pendingTarget = substr($retry, strlen('/op retry '));
$b->press(202,'/op');
$listed=array_column(array_merge(...end($b->messages)['button']),'callback_data');
scopeCheck(!in_array('/op view '.$created,$listed,true) && in_array('/op view '.$pendingTarget,$listed,true),'hide stale assignment after replacement');
$deadline = time() + 75;
$b->pacData['operator_pending_delivery']['202'][$pendingTarget]['expires'] = $deadline;
$b->reachable=true; $b->press(202,$retry); $latest=end($b->direct); $claim=$latest[1][0][0]['callback_data']??'';
scopeCheck($latest[0]==='707' && str_starts_with($claim,'/opclaim '), 'Create-only grant can retry delivering its own first invitation');
scopeCheck($b->pacData['operator_invites'][hash('sha256', substr($claim, strlen('/opclaim ')))]['expires'] === $deadline, 'Retrying the invitation does not extend the original deadline');
$b->press(707,$claim);
scopeCheck(str_contains(end($b->direct)[2],'PUBLIC_FIXTURE_FOR_OWN_RECIPIENT') && count($store->read()['users'])===3, 'First profile claimed without granting operator a separate export or creating a duplicate');
echo "operator_client_lifecycle_test OK\n";
