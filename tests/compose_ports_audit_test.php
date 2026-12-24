<?php
// Compose override и порты: тег !override не зависит от порядка ключей,
// ошибка разбора останавливает запись, соседние настройки и верхние разделы
// сохраняются, проверка бэкапа отвергает невозможные порты, восстановление
// честно сообщает о сбоях записи и очереди (аудит 09.12: № 03, 07–11, 15, 27–29, 34).
require_once __DIR__ . '/../app/bot.php';

final class ComposeAuditBot extends Bot
{
    public array $queued = [];
    public bool $queueOk = true;
    public $interleave = null;
    protected function composeOverrideRead(string $file): array {
        $snapshot = parent::composeOverrideRead($file);
        if ($this->interleave) ($this->interleave)();
        return $snapshot;
    }
    public function menu($type = false, $arg = false, $return = false) {}
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { return []; }
    public array $pacConf = [];
    public array $upstream = [];
    public array $applied = [];
    public string $compose;
    public function __construct(string $dir)
    {
        $this->compose = $this->backupComposeFile = "$dir/compose";
        $this->backupEnvFile = "$dir/.env";
        $this->protocolModulesFile = "$dir/protocol-services.json";
        $this->ports = [];
        $this->portApplyWait = 0;
        $this->admin = true; $this->language = 'ru';
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 10, 'callback_id' => 'x'];
    }
    protected function composeOverridePath(): string { return $this->compose; }
    public function requestPortApply(array $services): bool { $this->queued[] = $services; return $this->queueOk; }
    public function applyPortsNow(array $services): void { $this->applied[] = $services; }
    public function setUpstreamPortTt($port) { $this->upstream['tt'] = (int) $port; }
    public function setUpstreamPortOvpn($port, $proto = null) { $this->upstream['ovpn'] = (int) $port; }
    public function pacConfUpdate(callable $fn) { $fn($this->pacConf); return true; }
    public function getPacConf() { return $this->pacConf; }
    public function call(string $method, ...$args) { return (new ReflectionMethod(Bot::class, $method))->invoke($this, ...$args); }
}

$failed = 0; $count = 0;
$check = static function (bool $ok, string $what) use (&$failed, &$count) { $count++; if (!$ok) { $failed++; echo "FAIL: $what\n"; } };
$root = sys_get_temp_dir() . '/compose-audit-' . bin2hex(random_bytes(4));
mkdir($root, 0700, true);
$bot = new ComposeAuditBot($root);
$f = "$root/compose";
$overrideOf = static function (string $yaml): array {
    $tagged = [];
    $c = yaml_parse($yaml, 0, $n, ['!override' => static function ($v) use (&$tagged) { $tagged[] = $v; return $v; }]);
    return [$c, $tagged];
};
$throws = static function (callable $fn): bool { try { $fn(); return false; } catch (Throwable) { return true; } };

// A new installation can have an explicitly empty Compose services mapping.
foreach (["{}\n", "services: {}\n", "services: { } # defaults\r\nnetworks:\r\n  extra:\r\n    driver: bridge\r\n"] as $empty) {
    $fresh = new ComposeAuditBot($root);
    file_put_contents($f, $empty);
    $defaults = $fresh->backupPorts();
    $check(array_key_exists('wg', $defaults['services']) && !array_filter($defaults['services']) && !$defaults['override'],
        'empty compose exports default ports');
    $check($fresh->call('restoreBackupPorts', $defaults) === 'unchanged' && !$fresh->queued && file_get_contents($f) === $empty,
        'restoring defaults leaves an empty compose intact');
    $defaults['services']['wg'] = ['51999:51820/udp'];
    $defaults['override'] = ['wg'];
    $check($fresh->call('restoreBackupPorts', $defaults) === 'queued' && $fresh->queued === [['wg']] && $fresh->backupPorts() === $defaults,
        'first port in an empty compose keeps the override and only queues its service');
    if (str_contains($empty, 'networks:')) $check(yaml_parse_file($f)['networks']['extra']['driver'] === 'bridge', 'keep adjacent network');
}

// № 03: ports: !override не первым ключом сервиса.
$tagged = "services:\n  tt:\n    restart: always\n    ports: !override\n    - 9555:8443/tcp\n";
file_put_contents($f, $tagged);
$check(in_array('tt', $bot->backupPorts()['override'], true), 'audit 03: export keeps !override after another key');
$bot->turnEnsurePort();
[$c, $tags] = $overrideOf(file_get_contents($f));
$check(($c['services']['tt']['ports'] ?? null) === ['9555:8443/tcp'] && $tags === [['9555:8443/tcp']] && ($c['services']['turn']['ports'] ?? null) === ['56000:56000/udp'],
    'audit 03: enabling TURN keeps !override of another service');

// № 07: ошибка разбора не заменяет файл пустым.
$broken = "services:\n  tt:\n    ports: [\n";
file_put_contents($f, $broken);
$check($throws(fn() => $bot->turnEnsurePort()) && file_get_contents($f) === $broken, 'audit 07: a parse error stops enabling TURN before writing');
$check($throws(fn() => $bot->call('restoreBackupPorts', ['services' => ['wg' => ['51999:51820/udp']], 'override' => [], 'env' => []])) && file_get_contents($f) === $broken,
    'audit 07: a parse error stops the port restore before writing');
$check($throws(fn() => $bot->backupPorts()), 'audit 07: a parse error fails the export instead of exporting nothing');

// № 15: раздел turn без ports — публикация добавляется; явное «ports: []» — решение администратора.
file_put_contents($f, "services:\n  turn:\n    restart: always\n");
$bot->turnEnsurePort();
$c = yaml_parse_file($f);
$check(($c['services']['turn']['ports'] ?? null) === ['56000:56000/udp'] && ($c['services']['turn']['restart'] ?? null) === 'always', 'audit 15: a turn section without ports gets the default publication');
file_put_contents($f, "services:\n  turn:\n    ports: []\n");
$bot->turnEnsurePort();
$check(yaml_parse_file($f)['services']['turn']['ports'] === [], 'audit 15: an explicitly removed TURN publication stays removed');

// № 27: возврат штатного порта последнего сервиса не стирает независимые разделы.
file_put_contents($f, "services:\n  wg:\n    ports:\n    - 51999:51820/udp\nnetworks:\n  extra:\n    driver: bridge\n");
file_put_contents("$root/.env", "VER=1\n");
$bot->call('restoreBackupPorts', ['services' => ['wg' => null], 'override' => [], 'env' => []]);
$c = yaml_parse((string) file_get_contents($f));
$check(is_array($c) && ($c['networks']['extra']['driver'] ?? null) === 'bridge' && empty($c['services']['wg']), 'audit 27: networks survive when the last service section goes away');

// № 08: переключатель порта AdGuard/DNSTT меняет только свою публикацию.
file_put_contents($f, "services:\n  ad:\n    restart: always\n    mem_limit: 256m\n    ports:\n    - 853:853\n");
$bot->hidePort('ad');
$c = yaml_parse_file($f);
$check(($c['services']['ad']['restart'] ?? null) === 'always' && ($c['services']['ad']['mem_limit'] ?? null) === '256m' && empty($c['services']['ad']['ports']), 'audit 08: hiding the port keeps the other keys of the service');
file_put_contents($f, "services:\n  dnstt:\n    restart: always\n");
$bot->hidePort('dnstt');
$c = yaml_parse_file($f);
$check(($c['services']['dnstt']['restart'] ?? null) === 'always' && ($c['services']['dnstt']['ports'] ?? null) === ['53:53/udp'], 'audit 08: a section with only restart gets the port, restart stays');

// № 09, 10: проверка значений портов и IPv6 в короткой записи.
foreach (['70000:51820/udp', '51820:0/udp', '5000-4000:5000-4000', '300.1.1.1:5000:5000', '5000-5002:6000-6001/udp'] as $bad) {
    $check($throws(fn() => $bot->call('validateBackupPorts', ['services' => ['wg' => [$bad]]])), "audit 09: impossible binding $bad is refused");
}
$check($throws(fn() => $bot->call('validateBackupPorts', ['services' => ['wg' => [['target' => 51820, 'published' => '70000']]]])), 'audit 09: impossible long-syntax port is refused');
foreach (['51999:51820/udp', '127.0.0.1:51999:51820/udp', '[::1]:51999:51820/udp', '5000-5002:6000-6002/udp', '51820/udp'] as $good) {
    $check(!$throws(fn() => $bot->call('validateBackupPorts', ['services' => ['wg' => [$good]]])), "audit 09/10: valid binding $good is accepted");
}
file_put_contents($f, "services:\n  wg:\n    ports:\n    - '[::1]:51999:51820/udp'\n");
$check(($bot->backupPorts()['services']['wg'] ?? null) === ['[::1]:51999:51820/udp'], 'audit 10: an IPv6 short binding is exported');

// № 11: смена только тега у одного сервиса пересоздаёт и его.
file_put_contents($f, "services:\n  wg:\n    ports:\n    - 51999:51820/udp\n  tt:\n    ports:\n    - 9555:8443/tcp\n");
$bot->queued = [];
$bot->call('restoreBackupPorts', ['services' => ['wg' => ['51998:51820/udp'], 'tt' => ['9555:8443/tcp']], 'override' => ['tt'], 'env' => []]);
$check(in_array('tt', $bot->queued[0] ?? [], true) && in_array('wg', $bot->queued[0] ?? [], true), 'audit 11: a service whose !override changed is recreated too');

// № 28: эффективная пара IPsec после слияния с целевым .env.
file_put_contents($f, "services:\n  wg:\n    ports:\n    - 51999:51820/udp\n");
file_put_contents("$root/.env", "VER=1\nIPSECNATTPORT=5500\n");
$before = file_get_contents($f);
$check($throws(fn() => $bot->call('restoreBackupPorts', ['services' => ['wg' => ['51990:51820/udp']], 'override' => [], 'env' => ['IPSECIKEPORT' => 5500]]))
    && file_get_contents($f) === $before && !str_contains(file_get_contents("$root/.env"), 'IPSECIKEPORT'), 'audit 28: equal effective IKE and NAT-T ports are refused before any write');

// № 29: отказ записи .env — не успех.
$bot->backupEnvFile = "$root/missing/.env";
$bot->queued = [];
$check($throws(fn() => $bot->call('restoreBackupPorts', ['services' => [], 'override' => [], 'env' => ['CKPORT' => 7444]])) && !$bot->queued, 'audit 29: a failed .env write is an error, nothing is queued');
$bot->backupEnvFile = "$root/.env";

foreach ([
    "services: {}\n---\nservices: {}\n",
    "services: {}\nnetworks:\n  extra: {}\n",
    "services:\n  wg:\n    restart: always\nservices: {}\n",
    "services:\n  ad:\n    ports: !reset []\n",
    "services:\n  ad:\n    labels: [!reset a]\n",
    "services:\n  ad:\n    labels: [one,!reset two]\n",
    "services:\n  ad:\n    privileged: !reset false\n",
    "services:\n  ad:\n    privileged: !vpnbotUnsupported false\n",
    "services:\n  ad:\n    scale: !reset 123\n",
    "services:\n  ad:\n    labels: !other 1.5\n",
    "networks:\n  isolated: {}\n",
    "services:\n  ad:\n    restart: always\n---\nvolumes:\n  cache: {}\n",
    "services:\n  ad:\n    labels:\n      a: !foo bar\n",
    "services:\n  ad:\n    labels:\n      a: !foo\n",
    "services:\n  ad:\n    command: [ !tag x ]\n",
    "services:\n  ad:\n    environment: { }\n",
    "!doc\nservices:\n  ad:\n    restart: always\n",
] as $unsupported) {
    file_put_contents($f, $unsupported);
    $check($throws(fn() => $bot->turnEnsurePort()) && file_get_contents($f) === $unsupported, 'unsupported YAML left intact');
}
// «!» и «{}» в комментарии, строке или блочном тексте — не теги и не пустые карты.
file_put_contents($f, "# !important keep {}\nservices:\n  ad:\n    restart: always # {} !note\n    labels:\n      note: \"x !y {}\"\n      plain: a !b\n      text: |\n        free !text {}\n");
$check(!$throws(fn() => $bot->turnEnsurePort()), 'comment, string and block text with ! and {} are accepted');
$after = yaml_parse_file($f)['services'];
$check(($after['ad']['labels'] ?? null) === ['note' => 'x !y {}', 'plain' => 'a !b', 'text' => "free !text {}\n"] && isset($after['turn']['ports']),
    'text with ! and {} survives the rewrite');
file_put_contents($f, "services:\n  ad:\n    restart: always\n");
$bot->interleave = fn() => (new ComposeAuditBot($root))->turnEnsurePort();
$bot->setPort('53909', 'hy');
$bot->interleave = null;
$after = yaml_parse_file($f)['services'];
$check(isset($after['turn']['ports'], $after['hy']['ports'], $after['ad']['restart']), 'simultaneous TURN and Hysteria edits both survive');
// Shadowsocks нужен и по UDP. Порт, заданный раньше только по TCP, дополняется повторным вводом того же номера.
$bot->ports = ['ss' => '8388', 'ad' => '853'];
file_put_contents($f, "services:\n  ss:\n    restart: always\n    ports: ['8999:8388/tcp']\n");
$bot->setPort('8999', 'ss');
$bot->setPort('8853', 'ad');
$after = yaml_parse_file($f)['services'];
$check($after['ss'] == ['restart' => 'always', 'ports' => ['8999:8388/tcp', '8999:8388/udp']], 'Shadowsocks port is published over TCP and UDP');
$check($after['ad']['ports'] === ['8853:853/tcp'], 'other services keep their own protocol');
$bot->setPort('0', 'ss');
$check(yaml_parse_file($f)['services']['ss'] == ['restart' => 'always'], 'removing the Shadowsocks port removes both protocols');
$bot->ports = [];
$other = "services:\n  turn:\n    ports: ['56001:56000/udp']\n";
file_put_contents($f, "services:\n  turn:\n    restart: always\n");
$bot->interleave = fn() => file_put_contents($f, $other);
$check($throws(fn() => $bot->turnEnsurePort()) && file_get_contents($f) === $other, 'conflicting service edits leave the newer binding untouched');
$bot->interleave = null;
foreach ([['target'=>true], ['target'=>80.0], ['target'=>'5300-5310','published'=>'6300-6310'], '127.0.0.1:80'] as $bad) {
    $check($throws(fn() => $bot->call('validateBackupPorts',['services'=>['wg'=>[$bad]]])), 'invalid long form or missing published port');
}
$bot->queued = [];
$bot->backupEnvFile = "$root/absent/ports";
putenv('IPSECIKEPORT=500');
foreach (['5522xyz', '5522'] as $number) $bot->setIpsecPort($number, 'ike', 'ipsec');
$check(!$bot->queued && getenv('IPSECIKEPORT') === '500', 'failed manual IPsec writes leave runtime untouched');
$bot->backupEnvFile = "$root/.env";
file_put_contents($f, "services:\n  wg:\n    ports: ['51999:51820/udp']\n");

// № 34: отказ очереди — восстановление сообщает о ручном перезапуске.
file_put_contents($f, "services:\n  wg:\n    ports:\n    - 51999:51820/udp\n");
$bot->queueOk = false;
$result = $bot->call('restoreBackupPorts', ['services' => ['wg' => ['51997:51820/udp']], 'override' => [], 'env' => []]);
$check($result === 'manual', 'audit 34: a refused apply request is reported as a manual restart');
$bot->queueOk = true;
$result = $bot->call('restoreBackupPorts', ['services' => ['wg' => ['51996:51820/udp']], 'override' => [], 'env' => []]);
$check($result === 'queued', 'audit 34: a written apply request is reported as queued');
$check($bot->call('restoreBackupPorts', ['services' => ['wg' => ['51996:51820/udp']], 'override' => [], 'env' => []]) === 'unchanged', 'audit 34: nothing to change is reported as unchanged');

file_put_contents($f, "services:\n  ad:\n    ports: [53:53]\n    restart: no\n    environment: {MODE: off, TIME: 12:34.00}\n");
$bot->turnEnsurePort();
$other = yaml_parse_file($f)['services']['ad'];
$check($other === ['ports'=>['53:53'], 'restart'=>'no', 'environment'=>['MODE'=>'off','TIME'=>'12:34.00']], 'Compose strings survive TURN port change');
$check(ComposePorts::forTarget(['5353:53/tcp'], 53, 'udp') === null
    && ComposePorts::forTarget(['127.0.0.1:5353:53/udp'], 53, 'udp') === 5353
    && ComposePorts::forTarget([['target'=>443,'protocol'=>'udp','published'=>9443]],443,'tcp') === null,
    'Only the expected transport selects a binding');
exec('rm -rf ' . escapeshellarg($root));
echo "compose_ports_audit_test: " . ($count - $failed) . "/$count passed\n";
exit($failed ? 1 : 0);
