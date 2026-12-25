<?php
require_once __DIR__ . '/../app/ManagedProtocol.php';
require_once __DIR__ . '/managed_protocol_fixture.php';

function ledgerCheck(bool $ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
}
function ledgerRemove(string $path): void {
    if (is_dir($path)) {
        foreach (scandir($path) as $name) if ($name !== '.' && $name !== '..') ledgerRemove($path . '/' . $name);
        rmdir($path);
    } else unlink($path);
}
$root = sys_get_temp_dir() . '/protocol-ledger-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
    foreach (['anytls', 'mieru', 'tuic', 'shadowtls', 'masque'] as $protocol) {
        $store = new ManagedProtocol($protocol, $root);
        $store->configure(['host' => 'vpn.example.test', 'sni' => 'vpn.example.test'], true);
        $path = $store->directory() . '/runtime/usage.json';
        ledgerCheck(is_file($path) && $store->usage()['users'] === [], "$protocol: чистый ledger создан до пользователей");
        ledgerCheck((fileperms($path) & 0777) === 0600, "$protocol: закрытые права ledger");
        $id = managedProtocolFixtureUser($store, 'Synthetic client');
        $snapshot = $store->snapshot();
        unlink($path);
        $store->user($id, ['name' => 'Edited client']);
        ledgerCheck(!file_exists($path), "$protocol: правка не обнуляет потерянные счётчики");
        $rejected = false;
        try { $store->snapshot(); } catch (RuntimeException $error) { $rejected = true; }
        ledgerCheck($rejected, "$protocol: потеря ledger не попадает в backup как нулевой расход");
        $store->restore($snapshot);
        ledgerCheck(isset($store->read()['restore_usage']), "$protocol: явное восстановление доступно");
        ledgerCheck($store->snapshot()['usage']['users'] === [], "$protocol: ожидающее восстановление сохраняется в backup");
        ledgerCheck($store->usage() === ['users' => []], "$protocol: до запуска службы действует расход копии");
        // Служба приняла копию, затем файл утрачен снова: повторно копия не применяется.
        ManagedProtocol::writeJson(dirname($path) . '/restore-applied.json', ['id' => $store->read()['restore_usage']['id']]);
        $lost = static function () use ($store): bool { try { $store->usage(); return false; } catch (RuntimeException $error) { return true; } };
        ledgerCheck($lost(), "$protocol: применённая копия не заменяет утраченные счётчики");
        // Выход есть у владельца: общий сброс передаёт службе нули для всех.
        $store->restartLostUsage();
        $row = ['reset' => $store->read()['users'][$id]['reset'], 'upload' => 0, 'download' => 0];
        ledgerCheck(!$lost() && $store->usage()['users'] === [$id => $row], "$protocol: общий сброс начинает учёт заново");
        ledgerCheck($store->snapshot()['usage']['users'] === [$id => $row], "$protocol: копия снова создаётся");
        $restore = $store->read()['restore_usage'];
        ManagedProtocol::writeJson($path, ['users' => [$id => ['upload' => 5] + $row], 'restored' => $restore['id']]);
        $store->restartLostUsage();
        ledgerCheck($store->read()['restore_usage'] === $restore && $store->usage()['users'][$id]['upload'] === 5, "$protocol: целые счётчики не заменяются");
        file_put_contents($path, '');
        $store->restartLostUsage();
        ledgerCheck(!is_file($path) && $store->read()['restore_usage']['id'] !== $restore['id'] && !$lost(), "$protocol: повреждённый файл заменяется при общем сбросе");
    }
    echo "PASS: bootstrap, loss, backup refusal and explicit restore for 5 protocols\n";
} finally { ledgerRemove($root); }
