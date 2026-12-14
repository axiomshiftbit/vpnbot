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
$b = new NodeConnectionFixture();
$b->click("/nodeField $id xray.encryption.auth");
$b->click("/nodeChoice $id transport trojan-grpc");
$before = $b->pacState;
$b->click("/nodeChoice $id xray.encryption.auth x25519");
if ($b->pacState !== $before) throw new RuntimeException('Stale VLESS choice changed Trojan draft');
$b->click("/nodeChoice $id transport ws");
$before = $b->pacState;
$b->saveManagedNodeField('0-3', $id, 'xray.xhttp.extra.xPaddingBytes');
$b->click("/nodeDomain $id own");
if ($b->pacState !== $before) throw new RuntimeException('Hidden setting modified WS draft');
$b->click("/nodeChoice $id transport reality");
$b->click("/nodeDomain $id own");
$before = $b->pacState;
$b->click("/nodeField $id cover");
$b->saveManagedNodeField('NODE.example.test', $id, 'mask');
if ($b->pacState !== $before) throw new RuntimeException('Own site became the external target');
$b->saveManagedNodeField('external.example.test', $id, 'mask');
$remote = $b->pacState['managed_nodes'][$id]['draft'];
if ($remote['cover'] || $remote['mask'] !== 'external.example.test') throw new RuntimeException('Cannot leave own site');
// A domain or alias can change after the external mask was entered.
$b->saveManagedNodeField('external.example.test', $id, 'domain');
$before = $b->pacState;
$b->click("/nodeApply $id");
if ($b->pacState !== $before || $b->events) throw new RuntimeException('Own domain submitted as an external target');
$b->saveManagedNodeField('node.example.test', $id, 'domain');
$b->saveManagedNodeField('27.0.0', $id, 'xray.reality.minClientVer');
$before = $b->pacState;
$b->saveManagedNodeField('26.0.0', $id, 'xray.reality.maxClientVer');
if ($b->pacState !== $before) throw new RuntimeException('Inverted versions saved to draft');
foreach (['dpi','finalmask'] as $group) {
    $before = $b->pacState;
    $b->saveManagedNodeField('[{"type":"base64","packet":"YR==","delay":"1"}]', $id, "xray.$group.noise.list");
    if ($b->pacState !== $before) throw new RuntimeException('Noncanonical noise saved');
}
echo "PASS connection capabilities and draft checks\n";
