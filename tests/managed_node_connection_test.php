<?php
ob_start(); require __DIR__.'/managed_node_choice_dispatch_test.php'; ob_end_clean();

class NodeConnectionFixture extends NodeChoiceDispatchFixture
{
    public bool $supported = true;
    public function xrayCoreProbe(bool $fresh = false): array
    {
        return ['ok'=>true, 'active'=>'fork', 'brutal'=>$this->supported];
    }
}

$id = 'aabbccdd';
foreach ([[true, false], [false, true], [true, true], [true, null]] as [$local, $remote]) {
    $b = new NodeConnectionFixture();
    $b->supported = $local;
    $node = &$b->pacState['managed_nodes'][$id];
    $node['status']['options']['core'] = 'fork';
    if ($remote !== null) $node['status']['brutal_available'] = $remote;
    $b->click("/nodeField $id xray.smux.brutal.enabled");
    $enabled = !empty($node['draft']['xray']['smux']['brutal']['enabled']);
    if ($enabled !== ($local && $remote !== false)) throw new RuntimeException('Brutal capability ignored');
    $node['draft'] = $node['status']['options'];
    $node['draft']['xray']['smux'] = ['enabled'=>true,'brutal'=>['enabled'=>true]];
    $node['status']['brutal_available'] = false;
    $b->click("/nodeApply $id");
    if ($b->events || !empty($node['job'])) throw new RuntimeException('Unsupported Brutal submitted');
    $b->click("/nodeField $id xray.smux.brutal.enabled");
    if (!empty($node['draft']['xray']['smux']['brutal']['enabled'])) throw new RuntimeException('Cannot disable Brutal');
    unset($node);
}
echo "PASS connection capabilities and draft checks\n";
