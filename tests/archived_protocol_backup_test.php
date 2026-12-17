<?php
require_once __DIR__ . '/../app/bot.php';

class ArchivedProtocolBackupBot extends Bot
{
    public function __construct(string $root)
    {
        $this->protocolRoot = "$root/protocols";
        $this->protocolModulesFile = "$root/protocol-services.json";
    }
}

function archivedBackupCheck(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}

function archivedBackupReject(callable $call, string $message): void
{
    try { $call(); } catch (InvalidArgumentException $error) { return; }
    throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/archived-backup-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
    $bot = new ArchivedProtocolBackupBot("$root/source");
    $copy = new ArchivedProtocolBackupBot("$root/destination");
    $store = new ManagedProtocol('snolc', $bot->protocolRoot, archived: true);
    $client = ['protocol_source'=>bin2hex(random_bytes(16)), 'id'=>Bot::xrayUuid()];
    $store->syncXrayUsers([$client['protocol_source'] => ['name'=>'Fixture','enabled'=>true,'quota'=>null,
        'expires'=>null,'xray_credential'=>ManagedProtocol::xrayCredential($client)]]);
    $id = array_key_first($store->read()['users']);
    $epoch = $store->read()['users'][$id]['reset'];
    $path = $store->directory() . '/runtime/usage.json';

    // Old unused accounts without a cap can lack a ledger. Missing is not a confirmed zero.
    foreach ([null, ['users'=>[]]] as $empty) {
        if ($empty !== null) ManagedProtocol::writeJson($path, $empty);
        $backup = $bot->exportManagedProtocols();
        $copy->importManagedProtocols($backup, false);
        archivedBackupCheck($copy->exportManagedProtocols()['protocols']['snolc']['usage']['users'] === [],
            'Old empty ledger round-trips without inventing readings');
        $backup['protocols']['snolc']['state']['users'][$id]['quota'] = 100;
        archivedBackupReject(fn() => $copy->importManagedProtocols($backup, false), 'A capped client needs a confirmed reading');
    }
    ManagedProtocol::writeJson($path, ['users'=>[$id=>['upload'=>110,'download'=>40,'reset'=>$epoch]]]);
    $backup = $bot->exportManagedProtocols();
    $copy->importManagedProtocols($backup, false);
    archivedBackupCheck(array_sum($copy->xrayProtocolUsage($client)) === 150, 'Existing usage survives without the retired service');

    $bot->resetXrayProtocolUsage($client);
    archivedBackupReject(fn() => $bot->exportManagedProtocols(), 'Cannot save a reset until the host confirms it');
    $backup['protocols']['snolc']['state']['users'][$id]['reset'] = $store->read()['users'][$id]['reset'];
    archivedBackupReject(fn() => $copy->importManagedProtocols($backup, false), 'Reject a stale period even for an unlimited user');
    archivedBackupCheck(array_sum($copy->xrayProtocolUsage($client)) === 150, 'Rejected restore leaves prior counters intact');

    ManagedProtocol::writeJson("$root/source/protocol-services.status.json", ['ok'=>true,'checked_at'=>time(),'settings'=>ProtocolModules::DEFAULTS]);
    $backup = $bot->exportManagedProtocols();
    archivedBackupCheck(!isset($backup['protocols']['snolc']['state']['users'][$id]['offline_reset_from']), 'No pending reset in a confirmed backup');
    $copy->importManagedProtocols($backup, false);
    archivedBackupCheck(array_sum($copy->xrayProtocolUsage($client)) === 0, 'Confirmed zero survives restore without a supervisor');
    $again = $copy->exportManagedProtocols();
    archivedBackupCheck(!isset($again['modules']['snolc']) && !$again['protocols']['snolc']['state']['enabled'], 'Backup never activates the retired module');
    // Older releases could export a stopped, uncapped link with a zero ledger
    // from the preceding period. Keep both periods, including across re-import.
    $legacy = $again;
    $legacy['protocols']['snolc']['state']['users'][$id]['enabled'] = false;
    $legacy['protocols']['snolc']['usage']['users'][$id] = ['reset'=>$epoch, 'upload'=>0, 'download'=>0, 'charged'=>0];
    $old = $legacy['protocols']['snolc'];
    archivedBackupCheck($old['state']['users'][$id]['reset'] !== $epoch, 'Fixture has two periods');
    $copy->validateBackup(['managed_protocols'=>$legacy]);
    $copy->importManagedProtocols($legacy, false);
    $saved = $copy->exportManagedProtocols()['protocols']['snolc'];
    archivedBackupCheck($saved['usage'] === $old['usage'] && $saved['state']['users'] === $old['state']['users']
        && !$saved['state']['enabled'], 'An old zero round-trips without changing the ledger or the reset');
    try {
        $copy->xrayProtocolUsage($client);
        throw new LogicException('A previous zero must not authorize a new quota');
    } catch (RuntimeException $expected) {}

    // Restoring the old zero and then resetting VLESS adds a third period.
    // The pending reset refers to the previous user period, not to the ledger.
    $archive = new ManagedProtocol('snolc', $copy->protocolRoot, archived: true);
    $hostStatus = "$root/destination/protocol-services.status.json";
    $confirmed = ['ok'=>true, 'checked_at'=>time(), 'settings'=>ProtocolModules::DEFAULTS];
    $copy->resetXrayProtocolUsage($client);
    $copy->resetXrayProtocolUsage();
    $pending = $archive->read();
    $u = $pending['users'][$id];
    archivedBackupCheck($u['offline_reset_from'] === $old['state']['users'][$id]['reset']
        && $u['reset'] !== $epoch && $u['reset'] !== $u['offline_reset_from'], 'Three distinct reset periods');
    archivedBackupReject(fn() => $copy->exportManagedProtocols(), 'Unknown host state cannot confirm retirement');
    foreach ([['ok'=>false], ['checked_at'=>time()-180], ['errors'=>['snolc'=>'operation_failed']],
              ['settings'=>[]], ['settings'=>ProtocolModules::DEFAULTS + ['snolc'=>true]]] as $badHost) {
        ManagedProtocol::writeJson($hostStatus, $badHost + $confirmed);
        archivedBackupReject(fn() => $copy->exportManagedProtocols(), 'Require a fresh and complete retirement acknowledgement');
    }
    ManagedProtocol::writeJson($hostStatus, $confirmed);
    $export = $copy->exportManagedProtocols();
    $row = $export['protocols']['snolc'];
    archivedBackupCheck($row['usage'] === $old['usage'] && $row['state']['users'][$id]['reset'] === $u['reset']
        && !isset($row['state']['users'][$id]['offline_reset_from']), 'Keep both distinct periods without confirming new usage');
    archivedBackupCheck($archive->read() === $pending && $archive->snapshot() === $row, 'Export must leave the live archive untouched');
    $restored = new ArchivedProtocolBackupBot("$root/repeated");
    $restored->importManagedProtocols($export, false);
    archivedBackupCheck($restored->exportManagedProtocols()['protocols']['snolc']['usage'] === $row['usage'],
        'The exported old zero survives another restore');
    foreach ([$copy, $restored] as $instance) {
        try {
            $instance->xrayProtocolUsage($client);
            throw new LogicException('Never grant quota from a previous zero after a reset');
        } catch (RuntimeException $expected) {}
    }
    $bad = $row;
    $bad['state']['users'][$id]['offline_reset_from'] = $u['offline_reset_from'];
    archivedBackupReject(fn() => $archive->validateSnapshot($bad), 'Untrusted imports cannot carry an unrelated pending reset');

    // A local pending reset must not hide missing, malformed or positive usage.
    $path = $archive->directory() . '/desired.json';
    foreach (['upload', 'download', 'charged'] as $key) {
        foreach ([1, '0', null] as $value) {
            $invalid = $pending;
            if ($value === null) unset($invalid['restore_usage']['users'][$id][$key]);
            else $invalid['restore_usage']['users'][$id][$key] = $value;
            ManagedProtocol::writeJson($path, $invalid);
            archivedBackupReject(fn() => $archive->snapshot(), 'Reject invalid local ' . $key);
        }
    }
    foreach (['enabled'=>true, 'quota'=>100, 'offline_reset_from'=>'broken'] as $key=>$value) {
        $invalid = $pending;
        $invalid['users'][$id][$key] = $value;
        ManagedProtocol::writeJson($path, $invalid);
        archivedBackupReject(fn() => $archive->snapshot(), 'Reject unsafe local ' . $key);
    }
    $invalid = $pending;
    unset($invalid['restore_usage']['users'][$id]);
    ManagedProtocol::writeJson($path, $invalid);
    archivedBackupReject(fn() => $archive->snapshot(), 'An absent row cannot prove a pending reset');
    ManagedProtocol::writeJson($path, $pending);

    foreach (['upload', 'download', 'charged'] as $key) {
        $bad = $old;
        $bad['usage']['users'][$id][$key] = 1;
        archivedBackupReject(fn() => $store->validateSnapshot($bad), 'Reject a stale positive ' . $key);
        unset($bad['usage']['users'][$id][$key]);
        archivedBackupReject(fn() => $store->validateSnapshot($bad), 'Missing ' . $key . ' is not zero');
    }
    foreach (['quota'=>100, 'enabled'=>true, 'offline_reset_from'=>$epoch] as $key=>$value) {
        $bad = $old;
        $bad['state']['users'][$id][$key] = $value;
        archivedBackupReject(fn() => $store->validateSnapshot($bad), 'Reject a stale zero with ' . $key);
    }
    $bad = $old;
    $bad['state']['enabled'] = true;
    $bad['state']['settings']['host'] = 'vpn.example.test';
    $bad['state']['settings']['server_seed'] = bin2hex(random_bytes(32));
    $store->validate($bad['state']);
    archivedBackupReject(fn() => $store->validateSnapshot($bad), 'An enabled snapshot cannot use a previous zero');
    echo "archived_protocol_backup_test OK\n";
} finally {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    rmdir($root);
}
