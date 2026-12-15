<?php
require __DIR__ . '/managed_nodes_test.php';
$bot = new ManagedFixtureBot();
$bot->remoteJob = ['state' => 'missing'];
$bot->remoteStatus['pending'] = null;
$bot->managedNodePoll('aabbccdd');
if ($bot->pacState['managed_nodes']['aabbccdd']['job'] !== null
    || $bot->pacState['exits']['aabbccdd']['link'] !== $bot->profile['link']
    || !in_array('probe', $bot->events) || in_array('confirm', $bot->events)) {
    throw new RuntimeException('FAIL restored obsolete job must reconcile to current confirmed node with traffic test');
}
echo "PASS restored obsolete job reconciled\n";
$bot = new ManagedFixtureBot();
$bot->remoteJob = ['state' => 'missing'];
$before = $bot->pacState['exits'];
$bot->managedNodePoll('aabbccdd');
if ($bot->pacState['managed_nodes']['aabbccdd']['job'] === null || $bot->pacState['exits'] !== $before || in_array('confirm', $bot->events)) {
    throw new RuntimeException('FAIL obsolete job must wait for unrelated pending transaction');
}
echo "PASS unrelated node change is not confirmed\n";
foreach ([false,true] as $nextGeneration) {
    $bot = new ManagedFixtureBot();
    $bot->lostConfirm = true;
    try { $bot->managedNodePoll('aabbccdd'); } catch (RuntimeException $error) {}
    $bot->lostConfirm = false;
    $bot->probePass = $nextGeneration;
    $bot->pacState['managed_nodes']['aabbccdd']['job']['started'] = time()-180;
    if ($nextGeneration) {
        $bot->remoteStatus['generation'] = str_repeat('e',32);
        $bot->remoteJob['result']['confirmed_generation'] = str_repeat('b',32);
    }
    $bot->events = [];
    for ($i = 0; $i < 3; $i++) $bot->managedNodePoll('aabbccdd');
    $node = $bot->pacState['managed_nodes']['aabbccdd'];
    $check(!$node['job'] && $bot->pacState['exits']['aabbccdd']['link'] === $bot->profile['link'], 'confirmed client survives lost reply and later renewal');
    $check(in_array('probe',$bot->events,true) && !in_array('confirm',$bot->events,true), 'recheck traffic without double confirmation');
    $check($nextGeneration ? empty($node['error']) : $node['error'] === 'confirmed_traffic_unavailable', 'traffic outage after commit is not a pending rollback');
}
$bot = new ManagedFixtureBot();
$bot->remoteStatus['pending']['nonce'] = str_repeat('f',64);
$bot->managedNodePoll('aabbccdd');
$check(!in_array('confirm',$bot->events,true) && !in_array('core',$bot->events,true), 'unrelated pending operation untouched');

$bot = new ManagedFixtureBot();
$bot->remoteStatus['pending'] = null;
$bot->remoteStatus['generation'] = str_repeat('e', 32);
$bot->managedNodePoll('aabbccdd');
$check($bot->pacState['managed_nodes']['aabbccdd']['error'] === 'generation_changed'
    && $bot->pacState['exits']['aabbccdd']['link'] === $bot->profile['link'], 'older node without a receipt adopts verified profile without claiming success');
$bot = new ManagedFixtureBot();
$bot->remoteJob = ['state' => 'missing'];
$bot->remoteStatus['pending'] = null;
$bot->probePass = false;
$bot->pacState['managed_nodes']['aabbccdd']['job']['started'] = time()-180;
$bot->managedNodePoll('aabbccdd');
$check(!$bot->pacState['managed_nodes']['aabbccdd']['job']
    && $bot->pacState['managed_nodes']['aabbccdd']['error'] === 'confirmed_traffic_unavailable'
    && $bot->pacState['exits']['aabbccdd']['link'] === $bot->profile['link'], 'missing job cannot reinstate a stale client during an outage');
$bot = new class extends ManagedFixtureBot {
    protected function managedNodeRpc(string $id, array $request): array {
        $result = parent::managedNodeRpc($id, $request);
        if ($request['action'] === 'confirm') $this->remoteStatus['generation'] = str_repeat('e', 32);
        return $result;
    }
};
$bot->managedNodePoll('aabbccdd');
$check(!empty($bot->pacState['managed_nodes']['aabbccdd']['job']) && !in_array('snapshot',$bot->events,true),
    'concurrent change after confirm requires revalidation before saving');
