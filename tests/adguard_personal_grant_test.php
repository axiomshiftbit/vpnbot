<?php
declare(strict_types=1);
require __DIR__.'/../app/bot.php';
final class PersonalAdguardFixture extends Bot {
    public array $roster=['admin'=>[101,202]];
    public function __construct() { $this->key='synthetic-only'; $this->input=['from'=>101,'chat'=>101]; }
    protected function administrativeConfig(): array { return $this->roster; }
    public function getPacConf() { return []; }
}
$bot=new PersonalAdguardFixture(); $own=$bot->adguardGateToken('cookie',120);
if($own==='' || !$bot->adguardGateCheck($own,'cookie')) throw new RuntimeException('Current owner should get a local gate pass');
$bot->input=['from'=>202,'chat'=>202];
if($bot->adguardGateToken('cookie',120)!=='') throw new RuntimeException('Support operator has no global DNS administration');
$bot->roster=['admin'=>[303,202]];
if($bot->adguardGateCheck($own,'cookie')) throw new RuntimeException('Owner grant must expire when this identity leaves the roster');
$bot->input=['from'=>303,'chat'=>303]; $new=$bot->adguardGateToken('cookie',120);
if ($new==='' || !$bot->adguardGateCheck($new,'cookie')) throw new RuntimeException('A distinct current owner obtains a fresh grant');
$bot->roster['admin_access'][303]['version']=str_repeat('a',32);
if($bot->adguardGateCheck($new,'cookie'))throw new RuntimeException('Changed personal policy epoch must revoke prior pass');
echo "adguard_personal_grant_test OK\n";
