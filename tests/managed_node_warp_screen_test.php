<?php
// The node WARP screen: status, masked configuration, mode, official ports, MASQUE transport,
// a WARP+ key and a new account. Every change is a normal node job.
require __DIR__ . '/managed_nodes_test.php';

class WarpScreenBot extends ManagedFixtureBot
{
    public array $submitted = []; public array $info = []; public array $trace = []; public array $prompts = [];
    protected function managedNodeRpc(string $id, array $request): array {
        if ($request['action'] === 'warp_info') { $this->events[] = 'warp_info'; return $this->info; }
        if ($request['action'] === 'submit') $this->submitted[] = $request['request'];
        return parent::managedNodeRpc($id, $request);
    }
    protected function managedNodeWarpTrace(string $id): array { return $this->trace; }
    protected function nodeRoutesProbeAddresses(string $host): array { return ['198.51.100.200']; }
    public function request($method, $data, $json_header = 0) { $this->prompts[] = $data; return ['ok' => true, 'result' => ['message_id' => 7]]; }
    public function stashReply($r, array $state) { $this->prompts[] = $state; }
}
$id = 'aabbccdd';
$check = static function ($ok, $text) { if (!$ok) throw new RuntimeException('FAIL ' . $text); };
$fresh = static function () use ($id): WarpScreenBot {
    $bot = new WarpScreenBot();
    $node = &$bot->pacState['managed_nodes'][$id];
    $node['job'] = null;
    $node['status'] += ['warp_egress' => true, 'warp_account' => true, 'shared_routes' => true];
    $node['status']['pending'] = null;
    $node['status']['options'] = ['transport' => 'reality', 'core' => 'origin', 'family' => 4, 'connect_family' => 4, 'cover' => false,
        'domain' => '', 'mask' => 'mask.example.test', 'warp_mode' => 'wireguard'];
    unset($node);
    $bot->remoteStatus['pending'] = null;
    $bot->info = ['mode' => 'wireguard', 'account' => 'legacy', 'port' => null, 'default_port' => 2408,
        'account_fields' => [['device_id', 'device-1'], ['license_key', '…CCCC'], ['private_key', '…9999']],
        'profile' => [['PrivateKey', '…5678'], ['Address', '172.16.0.2/32'], ['Endpoint', 'engage.cloudflareclient.com:2408']]];
    $bot->trace = ['warp' => 'plus', 'ip' => '203.0.113.9', 'colo' => 'FRA', 'loc' => 'FI'];
    return $bot;
};
$cb = static fn(WarpScreenBot $b) => array_column(array_merge(...end($b->screens)[1]), 'callback_data');

$bot = $fresh();
$bot->managedNodeMenu($id);
$check(in_array("/nodeWarp $id", $cb($bot), true), 'card opens the WARP screen');
$bot->managedNodeWarp($id);
[$text] = end($bot->screens);
$check(str_contains($text, 'WARP+') && str_contains($text, '203.0.113.9') && str_contains($text, 'FRA'), 'status from the trace');
$check(str_contains($text, '2408') && str_contains($text, 'license_key = …CCCC') && str_contains($text, '<pre>'), 'port and masked configuration');
foreach (["/nwMode $id off", "/nwMode $id masque", "/nwPorts $id", "/nwKey $id", "/nwReg $id", "/nlist $id warp 0"] as $button)
    $check(in_array($button, $cb($bot), true), "button $button");
foreach ($cb($bot) as $data) $check(strlen($data) <= 64, 'callback fits Telegram');

// One request gives the live fields and refreshes the stored check: the screen never shows an old failure next to a working WARP.
$live = new class extends ManagedFixtureBot {
    public array $stored = []; public string $answer = '';
    public function exitStatus(): array { return ['aabbccdd' => $this->stored]; }
    protected function exitStatusWrite(string $id, array $status): void { $this->stored = $status + $this->stored; }
    protected function sshInputCommand(string $cmd, string $input, string $service): string { $this->sshFailed = $this->answer === ''; return $this->answer; }
    public function trace(string $id): array { return parent::managedNodeWarpTrace($id); }
};
$live->pacState['exits'] = [$id => ['enabled' => 1, 'managed_profile' => ['warp_uuid' => '44444444-4444-4444-8444-444444444444']] + ($live->pacState['exits'][$id] ?? [])];
$old = ['time' => 1, 'https' => 'timeout', 'udp' => 'timeout'];
$live->stored = ['warp_health' => $old]; $live->answer = "https=ok udp=ok warp=on ip=203.0.113.9 colo=FRA loc=FI\n";
$check($live->trace($id) === ['warp' => 'on', 'ip' => '203.0.113.9', 'colo' => 'FRA', 'loc' => 'FI'], 'live fields');
$check([$live->stored['warp_health']['https'], $live->stored['warp_health']['udp']] === ['ok', 'ok'] && $live->stored['warp_health']['time'] > 1, 'the stored check is refreshed');
$live->answer = "https=timeout udp=ok\n";
$check($live->trace($id) === [] && $live->stored['warp_health']['https'] === 'timeout', 'a failure is stored too');
$live->stored = ['warp_health' => $old]; $live->answer = '';
$check($live->trace($id) === [] && $live->stored['warp_health'] === $old, 'no result keeps the stored check');

// Official ports only; the port belongs to its mode.
$bot->managedNodeWarpPorts($id);
$check(in_array("/nwPort $id 500", $cb($bot), true) && !in_array("/nwPort $id 443", $cb($bot), true), 'WireGuard ports');
$bot->managedNodeWarpPort($id, '500');
$check(($bot->submitted[0]['operation'] ?? '') === 'configure' && ($bot->submitted[0]['value']['warp_port'] ?? 0) === 500, 'port applied by a configure job');
$bot = $fresh();
$bot->managedNodeWarpPort($id, '443');
$check($bot->submitted === [], 'a port of another mode is refused');
$bot = $fresh();
$bot->pacState['managed_nodes'][$id]['status']['options']['warp_port'] = 500;
$bot->managedNodeWarpMode($id, 'masque');
$sent = $bot->submitted[0]['value'] ?? [];
$check(($sent['warp_mode'] ?? '') === 'masque' && !isset($sent['warp_port']), 'switching mode drops the old port');
$bot = $fresh();
$bot->pacState['managed_nodes'][$id]['status']['options'] = ['warp_mode' => 'masque', 'warp_port' => 8443] + $bot->pacState['managed_nodes'][$id]['status']['options'];
$bot->managedNodeWarpHttp($id, 'h2');
$sent = $bot->submitted[0]['value'] ?? [];
$check(($sent['warp_http'] ?? '') === 'h2' && !isset($sent['warp_port']), 'HTTP/2 uses TCP 443');
$bot = $fresh();
$bot->managedNodeWarpMode($id, 'off');
$sent = $bot->submitted[0]['value'] ?? [];
$check(($sent['warp_mode'] ?? '') === 'off' && !isset($sent['warp_port']) && !isset($sent['warp_http']), 'off keeps no WARP choices');

// The host may block the default port of a mode, so another port or HTTP/2 starts the mode at once.
$bot = $fresh();
$bot->pacState['managed_nodes'][$id]['status']['options']['warp_mode'] = 'off';
$bot->managedNodeWarp($id);
$check(in_array("/nwPorts $id wireguard", $cb($bot), true) && in_array("/nwPorts $id masque", $cb($bot), true), 'ports before the first start');
$bot->managedNodeWarpPorts($id, 'masque');
$check(in_array("/nwMode $id masque 4500", $cb($bot), true) && in_array("/nwMode $id masque h2", $cb($bot), true) && !in_array("/nwPort $id default", $cb($bot), true), 'MASQUE ports and HTTP/2 before start');
$bot->managedNodeWarpPorts($id, 'wireguard');
$check(in_array("/nwMode $id wireguard 500", $cb($bot), true) && !in_array("/nwMode $id wireguard h2", $cb($bot), true), 'WireGuard ports before start');
foreach ([['masque', '4500', ['warp_mode' => 'masque', 'warp_port' => 4500]], ['masque', 'h2', ['warp_mode' => 'masque', 'warp_http' => 'h2']],
          ['wireguard', '500', ['warp_mode' => 'wireguard', 'warp_port' => 500]], ['wireguard', '443', null], ['wireguard', 'h2', null], ['off', '500', null]] as [$mode, $way, $want]) {
    $bot = $fresh();
    $bot->pacState['managed_nodes'][$id]['status']['options']['warp_mode'] = 'off';
    $bot->managedNodeWarpMode($id, $mode, $way);
    $sent = $bot->submitted[0]['value'] ?? null;
    $check($want === null ? $sent === null : array_intersect_key($sent ?? [], array_flip(['warp_mode', 'warp_port', 'warp_http'])) == $want, "start $mode on $way");
}

// A pending settings draft never rides along with a WARP change.
$bot = $fresh();
$bot->pacState['managed_nodes'][$id]['draft'] = ['transport' => 'ws'] + $bot->pacState['managed_nodes'][$id]['status']['options'];
$bot->managedNodeWarpPort($id, '500');
$check($bot->submitted === [] && str_contains(end($bot->screens)[0], 'черновик'), 'draft blocks WARP changes');

// A WARP+ key: validated, sent as an account job, never shown on the screen.
$bot = $fresh();
$bot->managedNodeWarpKeyPrompt($id);
$check(($bot->prompts[1]['callback'] ?? '') === 'saveNodeWarpKey' && ($bot->prompts[1]['args'] ?? []) === [$id], 'key prompt');
$bot->saveNodeWarpKey('bad key', $id);
$check($bot->submitted === [] && str_contains(end($bot->screens)[0], '8–64'), 'invalid key refused');
$bot->saveNodeWarpKey(' AAAA-BBBB-CCCC ', $id);
$check(($bot->submitted[0]['operation'] ?? '') === 'warp_account' && ($bot->submitted[0]['value'] ?? []) === ['action' => 'license', 'key' => 'AAAA-BBBB-CCCC'], 'key job submitted');
foreach ($bot->screens as [$screen]) $check(!str_contains($screen, 'AAAA-BBBB-CCCC'), 'key never on a screen');
$check(!str_contains(json_encode($bot->pacState), 'AAAA-BBBB-CCCC'), 'key never stored in the PAC');

// A new account asks first.
$bot = $fresh();
$bot->managedNodeWarpRegister($id, false);
$check($bot->submitted === [] && in_array("/nwRegYes $id", $cb($bot), true), 'new account asks for confirmation');
$bot->managedNodeWarpRegister($id, true);
$check(($bot->submitted[0]['value'] ?? []) === ['action' => 'register'], 'register job submitted');

// Older node code: no account actions, no info request.
$bot = $fresh();
unset($bot->pacState['managed_nodes'][$id]['status']['warp_account']);
$bot->managedNodeWarp($id);
$check(!in_array("/nwKey $id", $cb($bot), true) && !in_array("/nwPorts $id", $cb($bot), true) && !in_array('warp_info', $bot->events, true), 'older nodes keep the basic screen');
$bot->managedNodeWarpPort($id, '500');
$bot->managedNodeWarpHttp($id, 'h2');
$bot->managedNodeWarpMode($id, 'masque', 'h2');
$check(!$bot->submitted, 'stale account controls refused');
foreach (['h2','off','same','current','old','old-draft'] as $case) {
    $bot=$fresh();
    $status=&$bot->pacState['managed_nodes'][$id]['status'];
    if ($case==='h2') {
        $status['options']['warp_mode']='masque';
        $status['options']['warp_http']='h2';
        $bot->managedNodeWarpPort($id,'8443');
    } elseif ($case==='off') {
        $status['options']['warp_mode']='off';
        $bot->managedNodeWarpPort($id,'default');
    } elseif ($case==='same') $bot->managedNodeWarpMode($id,'wireguard');
    elseif ($case==='current') {
        $status['options']['warp_port']=500;
        $bot->managedNodeWarpPort($id,'500');
    } else {
        $status['cores']=['origin'=>'26.11.9','origin3'=>'26.7.28'];
        if ($case==='old') {
            $status['options']['core']='origin3';
            $bot->managedNodeWarp($id);
            $check(!in_array("/nwMode $id masque",$cb($bot),true),'unsupported MASQUE hidden');
            $bot->managedNodeWarpMode($id,'masque');
        } else {
            $status['options']['warp_mode']='masque';
            $bot->managedNodeChoice($id,'core','origin3');
            $bot->managedNodeApply($id);
        }
        $check(str_contains(end($bot->screens)[0],'26.10.10'),'version explained');
    }
    $check(!$bot->submitted,'invalid or unchanged WARP must not queue '.$case);
    unset($status);
}
echo "PASS node WARP screen\n";
