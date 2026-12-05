<?php
declare(strict_types=1);
require __DIR__ . '/../app/bot.php';
final class BackupAccessFixture extends Bot {
    public array $roster = [];
    public function __construct() {}
    protected function administrativeConfig(): array { return $this->roster; }
}
$bot = new BackupAccessFixture();
$group = 'aaaaaaaaaa'; $other = 'bbbbbbbbbb';
$first = 'hy.' . str_repeat('a', 16); $second = 'hy.' . str_repeat('b', 16);
$bot->roster = ['admin'=>[101,202], 'admin_access'=>[202=>['policy'=>['groups'=>[$group]]]]];
$groups = [$group=>['name'=>'Delegated','bytes'=>4], $other=>['name'=>'Other','bytes'=>5]];
$member = static fn($g) => ['group'=>$g,'last'=>[]];
$old = ['access_groups'=>['groups'=>$groups, 'members'=>[$first=>$member($group), $second=>$member($group)]],
    'operator_places'=>['old'=>1], 'operator_requests'=>['old'=>1], 'operator_invites'=>['old'=>1], 'operator_pending_delivery'=>['old'=>1]];
$current = ['access_groups'=>['groups'=>$groups, 'members'=>[$first=>$member($group), $second=>$member($other)]], 'operator_places'=>['live'=>1]];
$restored = $bot->preserveBackupSettings($old, $current);
if ($restored['access_groups'] !== $old['access_groups'] || AdminAccess::clientGroup($restored, 202, $first) !== $group
    || AdminAccess::clientGroup($restored, 202, $second) !== null
    || $restored['operator_places'] !== ['live'=>1] || isset($restored['operator_requests']) || isset($restored['operator_invites'])
    || isset($restored['operator_pending_delivery'])) throw new RuntimeException('Old VPN backup must not re-grant access to the delegated area');
$bot->roster['admin_access'][202]['policy']['clients'] = [$second];
if (!AdminAccess::allows($bot->roster, 202, 'view', $second, AdminAccess::clientGroup($restored, 202, $second))) throw new RuntimeException('Owner can explicitly reassign the client');
$bot->roster = ['admin'=>[101]];
$restored = $bot->preserveBackupSettings($old, $current);
if ($restored['access_groups'] !== $old['access_groups']) throw new RuntimeException('Undelegated VPN groups must still restore normally');
echo "admin_backup_scope_test OK\n";
