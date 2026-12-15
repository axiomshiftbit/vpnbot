<?php
// Проверяем диспетчер HTTP без сетевых слушателей и настоящих настроек.
// Подпись и права владельца отдельно покрыты audit_fixes и adguard_gate.
if (($argv[1] ?? '') === 'request') {
    class Panel { public static function isPanelListener() { return false; } }
    class AdminAccess {
        public static function read($path) { return []; }
        public static function owner($c) { return '111'; }
    }
    class Bot {
        public const ADGUARD_GATE_TTL = 60;
        public function getHashBot() { return 'fixture'; }
        public static function templateForExport($pac, $type, $name) { return $pac["{$type}templates"][$name] ?? null; }
        public function webappAuth($get, $key, $admins) { return ($get['hash'] ?? '') === 'owner' && $admins === ['111']; }
        public function input() { echo 'accepted'; }
        public function saveTemplate($name, $type, $json) { return ['status' => true]; }
        public function getPacConf() { return array_fill_keys(['singtemplates', 'pactemplates', 'xraytemplates'], ['named' => ['fixture' => true]]); }
        public function adguardExchangeLink($token) { return $token === 'fixture' ? 'fixture' : null; }
        public function adguardTokenUntil($kind, $until, $owner) { return 'fixture'; }
        public function adguardSetGateCookie($hash, $token) { return true; }
    }
    [$path, $verb, $_GET, $_POST, $configured] = json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR);
    $c = ['debug' => false, 'key' => $configured ? bin2hex(random_bytes(16)) : ''];
    if (($_GET['k'] ?? null) === true) $_GET['k'] = $c['key'];
    $i = [];
    $_SERVER['REQUEST_URI'] = $path . '?query';
    $_SERVER['REQUEST_METHOD'] = $verb;
    ob_start();
    register_shutdown_function(static function () {
        $body = ob_get_clean();
        echo json_encode([http_response_code() ?: 200, json_decode($body, true)['status'] ?? $body]);
    });
    require $argv[2];
    exit;
}

$dir = sys_get_temp_dir() . '/web-routes-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
mkdir("$dir/panel", 0700);
$stubs = ['timezone', 'config', 'calc', 'bot', 'i18n', 'panel/Panel'];
try {
    foreach ($stubs as $name) touch("$dir/$name.php");
    copy(__DIR__ . '/../app/index.php', "$dir/index.php");
    $check = static function ($path, $verb, $query, $post, $expected, $configured = true) use ($dir) {
        $p = proc_open([PHP_BINARY, __FILE__, 'request', "$dir/index.php"],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        fwrite($pipes[0], json_encode([$path, $verb, $query, $post, $configured]));
        fclose($pipes[0]);
        $result = json_decode(stream_get_contents($pipes[1]), true);
        fclose($pipes[1]);
        $errors = stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        if (proc_close($p) !== 0 || $errors !== '' || $result !== $expected) {
            throw new RuntimeException("Unexpected response for $verb $path");
        }
    };
    $check('/tlgrm', 'POST', ['k' => true], [], [200, 'accepted']);
    $check('/tlgrm', 'POST', ['k' => true], [], [403, ''], false);
    $check('/tlgrm', 'POST', ['k' => ['invalid']], [], [403, '']);
    $check('/tlgrm/other', 'POST', ['k' => true], [], [403, '']);
    $check('/tlgrm', 'GET', ['k' => true], [], [403, '']);
    $owner = ['hash' => 'owner', 'auth_date' => time()];
    $load = ['ty' => 'sing', 'te' => 'named'];
    $check('/webappfixture/load', 'POST', $owner, $load, [200, true]);
    $check('/webappfixture/load', 'POST', ['hash' => 'client'], $load, [403, false]);
    $check('/webappfixture/load', 'GET', $owner, $load, [403, false]);
    $check('/webappfixture/check', 'GET', $owner, [], [200, '/adguardfixture/']);
    $check('/webappfixture/check', 'GET', [], [], [403, false]);
    $check('/webappfixture/check-other', 'GET', $owner, [], [403, false]);
    $check('/webappfixture/adg', 'POST', ['t' => 'fixture'], [], [403, false]);
    $check('/webappfixture/adg', 'GET', ['t' => 'fixture'], [], [302, '']);
    foreach (['pac', 'xray', ['bad']] as $type) {
        $check('/webappfixture/load', 'POST', $owner, ['ty' => $type, 'te' => 'named'], [200, false]);
    }
    foreach (['sing', 'clash', 'v2ray', 'pac', 'xray', ['bad']] as $type) {
        $save = ['name' => 'named', 'json' => '{}', 'type' => $type];
        $check('/webappfixture/save', 'POST', $owner, $save, [200, in_array($type, ['sing', 'clash', 'v2ray'], true)]);
    }
} finally {
    foreach ($stubs as $name) unlink("$dir/$name.php");
    unlink("$dir/index.php");
    rmdir("$dir/panel");
    rmdir($dir);
}
echo "webapp_routes_test OK\n";
