<?php
// Run only against the private temporary directory supplied by run.py.
[$script, $checkout, $directory, $alpn] = $argv;
require $checkout . '/app/ManagedProtocol.php';
require $checkout . '/tests/managed_protocol_fixture.php';
umask(0077);
$store = new ManagedProtocol('tuic', $directory . '/state');
$store->configure(['host'=>'127.0.0.1', 'sni'=>'tuic.example.test', 'port'=>9443], true);
$id = managedProtocolFixtureUser($store, 'Native test');
if ($alpn !== 'h3') $store->configureOption('server.tls.alpn', [$alpn]);
$server = $store->read()['config'];
$server['inbounds'][0]['tls']['certificate_path'] = $directory . '/cert.pem';
$server['inbounds'][0]['tls']['key_path'] = $directory . '/key.pem';
ManagedProtocol::writeJson($directory . '/server.json', $server);
ManagedProtocol::writeJson($directory . '/client.json', $store->profile($id, 'singbox'));
ManagedProtocol::writeJson($directory . '/mihomo.json', $store->profile($id, 'mihomo'));
