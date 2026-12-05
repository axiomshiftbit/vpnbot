<?php
require_once __DIR__ . '/../app/ComposePorts.php';
function same($actual, $expected) {
    if ($actual !== $expected) throw new RuntimeException('Compose binding mismatch');
}
foreach (['21194:1194', '127.0.0.1:21194:1194/udp', '[::1]:21194:1194/udp', ['host_ip' => '::1', 'target' => 1194, 'published' => '21194']] as $entry) same(ComposePorts::published($entry), 21194);
same(ComposePorts::published('1194/udp'), null);
same(ComposePorts::update(['[::1]:21194:1194/udp','3000:3000'],1194,['tcp'],null),['[::1]:21194:1194/tcp','3000:3000']);
same(ComposePorts::update(['127.0.0.1:21194:1194/udp'],1194,['tcp'],41194),['127.0.0.1:41194:1194/tcp']);
$long = ['host_ip'=>'::1','target'=>1194,'published'=>'21194','protocol'=>'udp','mode'=>'host'];
same(ComposePorts::update([$long],1194,['udp','tcp'],null),[$long, array_replace($long,['protocol'=>'tcp'])]);
same(ComposePorts::update(['21194:1194/udp','21194:1194/tcp'],1194,['tcp'],null),['21194:1194/tcp']);
same(ComposePorts::forTarget(['3000:3000','[::1]:21194:1194/udp'],1194),21194);
same(ComposePorts::forTarget([['target'=>500,'published'=>'3000'],$long],1194),21194);
same(ComposePorts::forTarget(['3000:3000'],1194),null);
echo "PASS Compose publications\n";
