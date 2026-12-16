<?php
declare(strict_types=1);

$source = __DIR__ . '/../app/AdminAccess.php';
if (!is_file($source)) { fwrite(STDERR, "Missing administrator policy\n"); exit(1); }
require_once $source;
function accessCheck(bool $ok, string $name): void { if (!$ok) throw new RuntimeException($name); }
$lab = sys_get_temp_dir() . '/vpnbot-role-policy-' . bin2hex(random_bytes(8));
mkdir($lab, 0700); $file = $lab . '/config.php';
try {
    file_put_contents($file, '<?php $c = ["admin"=>"101", "counter"=>0];');
    foreach ([0,-1,'0001','2.2','202 text','1e2',str_repeat('2',17),null,[],true] as $invalid) accessCheck(AdminAccess::id($invalid) === null, 'Telegram ID rejected');
    foreach ([101,'202','1234567890123456'] as $id) accessCheck(AdminAccess::id($id) === (string) $id, 'canonical ID accepted');
    accessCheck(AdminAccess::role(AdminAccess::read($file),101) === 'owner', 'legacy owner stays owner');
    AdminAccess::add($file, '101', '202');
    AdminAccess::add($file, '101', '303');
    $cfg = AdminAccess::read($file);
    accessCheck(AdminAccess::role($cfg,202)==='operator' && AdminAccess::role($cfg,404)==='none', 'distinct roles');
    $self = 'hy.' . str_repeat('a',16); $other = 'hy.' . str_repeat('b',16);
    accessCheck(AdminAccess::allows($cfg,202,'status') && !AdminAccess::allows($cfg,202,'view',$self), 'default status only');
    $v = AdminAccess::version($cfg,202);
    AdminAccess::setPolicy($file,'101','202',['clients'=>[$self], 'groups'=>[], 'nodes'=>[], 'actions'=>['pause']]);
    $cfg = AdminAccess::read($file);
    accessCheck($v !== AdminAccess::version($cfg,202), 'editing grant revokes existing decisions');
    accessCheck(AdminAccess::allows($cfg,202,'view',$self) && AdminAccess::allows($cfg,202,'pause',$self), 'assigned action');
    accessCheck(!AdminAccess::allows($cfg,202,'pause',$other) && !AdminAccess::allows($cfg,303,'view',$self), 'independent areas');
    accessCheck(!AdminAccess::allows($cfg,202,'export',$self) && !AdminAccess::allows($cfg,202,'unknown',$self), 'unknown and global actions closed');
    $retired = 'snolc.' . str_repeat('c',16);
    $cfg['admin_access'][202]['policy']['clients'][] = $retired;
    $cfg['admin_access'][202]['policy']['recipients'][$retired] = '303';
    accessCheck(AdminAccess::allows($cfg,202,'pause',$self) && !AdminAccess::allows($cfg,202,'pause',$retired)
        && !isset(AdminAccess::policy($cfg,202)['recipients'][$retired]), 'retired grant ignored, existing active grant preserved');
    try { AdminAccess::normalise(['clients'=>[$retired]]); throw new LogicException('retired grant accepted'); }
    catch (InvalidArgumentException) {}
    $previous = AdminAccess::version($cfg,202);
    AdminAccess::remove($file,'101','202');
    accessCheck(AdminAccess::version(AdminAccess::read($file),202) === '', 'removal ends session');
    AdminAccess::add($file,'101','202');
    $cfg = AdminAccess::read($file);
    accessCheck($previous !== AdminAccess::version($cfg,202) && !AdminAccess::allows($cfg,202,'view',$self), 're-added actor starts without old grant');
    AdminAccess::update($file, static function (&$c) { $c['counter']++; });
    unset($c); require $file;
    accessCheck($c['counter'] === 1 && array_map('intval',(array)$c['admin']) === [101,303,202], 'unrelated data and order preserved');
    foreach (['101','0','404'] as $id) {
        try { AdminAccess::remove($file,'101',$id); } catch (InvalidArgumentException|DomainException $e) {}
    }
    accessCheck(AdminAccess::role(AdminAccess::read($file),101) === 'owner', 'owner protected');
} finally { foreach (glob($lab.'/*') as $p) unlink($p); rmdir($lab); }
echo "admin_access_policy_test OK\n";
