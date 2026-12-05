<?php
require_once __DIR__ . '/../app/panel/PanelLogin.php';
if (($argv[1] ?? '') === 'consume') {
    $proof = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
    $result = (new PanelLogin($argv[2]))->consume($proof['challenge'], $proof['browser'], $proof['code']);
    exit($result === null ? 1 : 0);
}
$dir = sys_get_temp_dir() . '/vpn-panel-personal-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
function verifyPersonal($ok, $label) { if (!$ok) throw new RuntimeException($label); }
try {
    $login = new PanelLogin($dir);
    $browser = $login->start();
    $other = $login->start();
    $code = $login->confirm($browser['challenge'], '123', 'grant-1');
    verifyPersonal(is_string($code) && strlen($code) === 8, 'personal confirmation');
    verifyPersonal($login->consume($browser['challenge'], $other['browser'], $code) === null, 'separate browser');
    verifyPersonal($login->confirm($browser['challenge'], '456', 'grant-2') === null, 'challenge identity fixed');
    verifyPersonal($login->consume($browser['challenge'], $browser['browser'], $code) === ['actor'=>'123','version'=>'grant-1'], 'bound identity');
    verifyPersonal($login->consume($browser['challenge'], $browser['browser'], $code) === null, 'single-use');
    $expired = $login->start();
    $code = $login->confirm($expired['challenge'], '123', 'old');
    for ($i=0;$i<5;$i++) verifyPersonal($login->consume($expired['challenge'], $expired['browser'], 'invalid') === null, 'invalid code');
    verifyPersonal($login->consume($expired['challenge'], $expired['browser'], $code) === null, 'bounded attempts');
    $timed = $login->start();
    $code = $login->confirm($timed['challenge'], '123', 'grant');
    $file = "$dir/challenges/" . $timed['challenge'];
    $record = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $record['expires'] = time() - 1;
    file_put_contents($file, json_encode($record));
    verifyPersonal($login->consume($timed['challenge'], $timed['browser'], $code) === null, 'expired proof');
    verifyPersonal($login->confirm($timed['challenge'], '123', 'grant') === null, 'expired request cannot be renewed');
    $race = $login->start();
    $race['code'] = $login->confirm($race['challenge'], '123', 'grant');
    $workers = [];
    for ($i = 0; $i < 2; $i++) {
        $proc = proc_open([PHP_BINARY, __FILE__, 'consume', $dir], [0=>['pipe','r']], $pipes);
        verifyPersonal(is_resource($proc), 'consumer started');
        $workers[] = [$proc, $pipes[0]];
    }
    foreach ($workers as [, $input]) { fwrite($input, json_encode($race)); fclose($input); }
    $exits = array_map(static fn ($worker) => proc_close($worker[0]), $workers);
    sort($exits);
    verifyPersonal($exits === [0,1], 'parallel requests consume proof exactly once');
    echo "PASS personal login\n";
} finally {
    foreach (glob("$dir/challenges/*") as $file) unlink($file);
    if (is_dir("$dir/challenges")) rmdir("$dir/challenges");
    rmdir($dir);
}
