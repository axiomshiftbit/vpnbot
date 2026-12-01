<?php
require '/app/bot.php';
$bot = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
$config = ['log'=>['loglevel'=>'warning'], 'inbounds'=>[
    ['tag'=>'vless-fixture','port'=>24444,'protocol'=>'vless','settings'=>['decryption'=>'none','clients'=>[
        ['id'=>$argv[1], 'email'=>'ordinary'], ['id'=>$argv[2], 'email'=>'full', 'exit_full'=>'aabbccdd'],
    ]],'streamSettings'=>['network'=>'tcp']],
    ['tag'=>'wg-in','listen'=>'127.0.0.1','port'=>18081,'protocol'=>'socks','settings'=>['auth'=>'noauth','udp'=>true,'ip'=>'127.0.0.1']]],
    'outbounds'=>[['tag'=>'warp','protocol'=>'socks','settings'=>['servers'=>[['address'=>'10.10.0.13','port'=>1080]]]],['tag'=>'direct','protocol'=>'freedom']],
    // Only an actual client-side SOCKS detour can reach the WireGuard peer.
    // A VLESS client forwarding the final test destination directly must fail.
    'routing'=>['rules'=>[['type'=>'field','inboundTag'=>['vless-fixture'],'network'=>'tcp,udp','outboundTag'=>'block']]]];
$bot->ensureWgGuard($config);$bot->ensureFreedomCompat($config);
echo json_encode($config,JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES);
