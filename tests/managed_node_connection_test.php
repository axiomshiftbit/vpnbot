<?php
ob_start(); require __DIR__.'/managed_node_choice_dispatch_test.php'; ob_end_clean();

class NodeConnectionFixture extends NodeChoiceDispatchFixture
{
    public bool $supported = true;
    public function xrayCoreInventory(): array
    {
        return ['origin'=>'26.11.9', 'origin3'=>'26.7.28'];
    }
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
foreach (['wireguard.mtu'=>['1279','1421'], 'amnezia.mtu'=>['0','1421'],
          'wireguard.keepalive'=>['65536'], 'amnezia.keepalive'=>['65536','25-10'],
          'xray.sniffing.ipsExcluded'=>['invalid','2001:db8::/129','192.0.2.0/33'],
          'xray.sniffing.destOverride'=>['udp','http tls quic tls'],
          'xray.sniffing.domainsExcluded'=>[str_repeat('x',254)]] as $path=>$inputs) {
    foreach ($inputs as $input) {
        $b=new NodeConnectionFixture();
        $b->saveManagedNodeField($input,$id,$path);
        if (isset($b->pacState['managed_nodes'][$id]['draft'])) throw new RuntimeException('Invalid value saved for '.$path);
    }
}
foreach (['dpi','finalmask'] as $group) {
    foreach (['fragment.packets'=>'0','fragment.length'=>'0','fragment.delay'=>'1001','fragment.maxSplit'=>'4097','noise.reset'=>'86401'] as $suffix=>$bad) {
        $b=new NodeConnectionFixture();
        $b->saveManagedNodeField($bad,$id,"xray.$group.$suffix");
        if (isset($b->pacState['managed_nodes'][$id]['draft'])) throw new RuntimeException('Invalid mask range saved');
    }
}
$b=new NodeConnectionFixture();
foreach (['wireguard.mtu'=>'1280','amnezia.mtu'=>'1420','wireguard.keepalive'=>'65535','amnezia.keepalive'=>'0-65535',
    'xray.dpi.fragment.packets'=>'tlshello','xray.finalmask.fragment.length'=>'1-16384','xray.dpi.fragment.delay'=>'0',
    'xray.dpi.fragment.maxSplit'=>'-','xray.finalmask.noise.reset'=>'86400',
    'xray.sniffing.ipsExcluded'=>'192.0.2.1 2001:db8::/32','xray.sniffing.destOverride'=>'http tls quic'] as $path=>$input) {
    $b->saveManagedNodeField($input,$id,$path);
    if (ManagedNodeFields::get($b->pacState['managed_nodes'][$id]['draft']??[],$path)===null)
        throw new RuntimeException('Valid value refused for '.$path);
}
$b->click("/nodeChoice $id amnezia.version 2.0");
$before=$b->pacState;
$b->saveManagedNodeField('10-20',$id,'amnezia.keepalive');
if ($b->pacState!==$before) throw new RuntimeException('Legacy keepalive must be fixed');
foreach (['enabled','metadataOnly'] as $name) {
    $b=new NodeConnectionFixture();
    $b->pacState['managed_nodes'][$id]['status']['options']['xray']['sniffing']=['enabled'=>true,'metadataOnly'=>false];
    $b->click("/nodeField $id xray.block_torrent");
    $b->click("/nodeField $id xray.sniffing.$name");
    $before=$b->pacState;
    $b->click("/nodeApply $id");
    if ($b->pacState!==$before || $b->events || !str_contains(end($b->screens)[0],'BitTorrent'))
        throw new RuntimeException('Conflicting torrent draft should stay editable without submission');
}
foreach (['ru','en'] as $lang) {
    foreach ([['origin','26.11.9','torrent xray hint origin'],['origin3','26.7.28','torrent xray hint origin old'],
        ['fork','26.11.10-1249','torrent xray hint'],['fork','26.8.20','torrent xray hint fork old']] as [$core,$version,$key]) {
        $b=new NodeConnectionFixture(); $b->language=$lang;
        $b->pacState['managed_nodes'][$id]['status']['cores'][$core]=$version;
        $b->click("/nodeChoice $id core $core");
        $b->click("/nodeSettings $id torrent");
        if (!str_contains(end($b->screens)[0],$b->i18n($key))) throw new RuntimeException('Node torrent hint disagrees with selected core');
    }
}
$packet=['type'=>'exp','packet'=>'<r 3>','delay'=>'1'];
foreach (['dpi','finalmask'] as $group) foreach (['origin','origin3'] as $main) foreach (['origin','origin3'] as $remote) {
    $b=new NodeConnectionFixture();
    $b->pacState['xray_core']=$main;
    $b->pacState['managed_nodes'][$id]['status']['cores']=$b->xrayCoreInventory();
    $b->click("/nodeChoice $id core $remote");
    $b->saveManagedNodeField(json_encode([$packet]),$id,"xray.$group.noise.list");
    $b->click("/nodeField $id xray.$group.noise.enabled");
    $b->click("/nodeApply $id");
    $allowed=($group==='dpi'?$main:$remote)==='origin';
    if (in_array('submit',$b->events,true)!==$allowed) throw new RuntimeException('Wrong core checked for '.$group);
    if (!$allowed && (!isset($b->pacState['managed_nodes'][$id]['draft']) || !str_contains(end($b->screens)[0],'26.9.30')))
        throw new RuntimeException('Missing version warning or lost draft');
}
$b=new NodeConnectionFixture();
$b->pacState['xray_core']='origin3';
$profile=$b->profile;
$profile['outbound']['streamSettings']['finalmask']=['udp'=>[['type'=>'noise','settings'=>['reset'=>'5-10','noise'=>[$packet]]]]];
$before=$b->pacState;
if ($b->managedNodeUseProfile($id,$profile)==='' || $before!==$b->pacState) throw new RuntimeException('Old controller accepted exp profile');
echo "PASS connection capabilities and draft checks\n";
