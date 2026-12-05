<?php
declare(strict_types=1);
$file=__DIR__.'/../app/AdminAccess.php';
if(!is_file($file)){fwrite(STDERR,"Missing administrative policy\n");exit(1);}require_once $file;
if(!method_exists(AdminAccess::class,'nodePermitted')){fwrite(STDERR,"Missing node authorisation\n");exit(1);}
$id='aaaaaaaa'; $cfg=['admin'=>[101,202,303],'admin_access'=>[202=>['version'=>str_repeat('b',32),'policy'=>['nodes'=>[$id],'actions'=>['diagnose']]]]];
$version=AdminAccess::version($cfg,202);
foreach([[202,$version,$id,['action'=>'status'],true],[202,$version,$id,['action'=>'submit'],false],
    [202,$version,'bbbbbbbb',['action'=>'status'],false],[202,$version,$id,['action'=>'status','parameter'=>'extra'],false],
    [303,AdminAccess::version($cfg,303),$id,['action'=>'status'],false],[101,AdminAccess::version($cfg,101),$id,['action'=>'status'],true]] as [$a,$v,$n,$request,$expected]){
    if(AdminAccess::nodePermitted($cfg,$a,$v,$n,$request)!==$expected)throw new RuntimeException('Incorrect node permission');
}
$cfg['admin']=[101,303];if(AdminAccess::nodePermitted($cfg,202,$version,$id,['action'=>'status']))throw new RuntimeException('Revoked pending operation');
echo "operator_node_job_policy_test OK\n";
