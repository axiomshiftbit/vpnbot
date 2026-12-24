<?php
require __DIR__ . '/managed_nodes_test.php';
class ResumeFixtureBot extends ManagedFixtureBot {
    public int $attempts = 0;
    public function exitProbe(string $id, bool $full = true, bool $history = true): array {
        $this->events[] = 'probe';
        return ['ok' => ++$this->attempts > 1];
    }
}
$bot = new ResumeFixtureBot();
$bot->managedNodePoll('aabbccdd');
if ($bot->attempts !== 2 || $bot->pacState['managed_nodes']['aabbccdd']['job'] !== null || !in_array('confirm', $bot->events)) {
    throw new RuntimeException('FAIL a failed stale session must be retried before node rollback');
}
echo "PASS stale session gets one verified retry\n";

class WarpProbeFixtureBot extends ManagedFixtureBot {
    public string $result = 'https=ok udp=ok';
    public array $observed = [];
    protected function exitStatusWrite(string $id, array $status): void { $this->observed = $status; }
    protected function sshInputCommand(string $cmd, string $input, string $service): string {
        if (!preg_match('~^python3 /node_warp_probe\.py [0-9]+ --details$~D', $cmd) || $service !== 'xr'
            || !preg_match('~^[0-9a-f]{64}\n$~D', $input)) throw new RuntimeException('Invalid private probe transport');
        $this->sshFailed = false;
        return $this->result;
    }
}
foreach (['ok','incomplete','https','udp','missing-profile'] as $case) {
    $bot = new WarpProbeFixtureBot();
    $bot->remoteStatus['options']['warp_mode'] = 'masque';
    if ($case !== 'missing-profile') $bot->profile['warp_uuid'] = '44444444-4444-4444-8444-444444444444';
    if ($case === 'incomplete') $bot->result = '';
    if ($case === 'https') $bot->result = 'https=tls udp=ok';
    if ($case === 'udp') $bot->result = 'https=ok udp=timeout';
    $bot->managedNodePoll('aabbccdd');
    $pending = $bot->pacState['managed_nodes']['aabbccdd']['job'];
    if ($case === 'udp' && ($bot->observed['warp_health']['udp'] ?? '') !== 'timeout') throw new RuntimeException('Missing UDP timeout');
    if ($case === 'ok' ? ($pending !== null || !in_array('confirm', $bot->events, true))
        : (($pending['phase'] ?? '') !== 'wait_rollback' || isset($bot->pacState['exits']['aabbccdd']['managed_profile'])
            || in_array('confirm', $bot->events, true))) throw new RuntimeException('Wrong WARP confirmation: '.$case);
    if (!in_array($case, ['https','udp'], true)) continue;
    // The main channel passed and only WARP failed: the result names WARP, not the whole node.
    $bot->remoteStatus['generation'] = str_repeat('a', 32); $bot->remoteStatus['pending'] = null;
    $bot->managedNodePoll('aabbccdd');
    $node = $bot->pacState['managed_nodes']['aabbccdd'];
    $text = (new ReflectionMethod(Bot::class, 'managedNodeFailureText'))->invoke($bot, $node);
    if (($node['error_reason'] ?? '') !== 'warp_probe' || !str_contains($text, 'WARP ноды не ответил')) throw new RuntimeException('WARP refusal is not named: '.$text);
}
$bot = new ManagedFixtureBot(); $bot->probePass = false;
$bot->managedNodePoll('aabbccdd');
$bot->remoteStatus['generation'] = str_repeat('a', 32); $bot->remoteStatus['pending'] = null;
$bot->managedNodePoll('aabbccdd');
$text = (new ReflectionMethod(Bot::class, 'managedNodeFailureText'))->invoke($bot, $bot->pacState['managed_nodes']['aabbccdd']);
if (!str_contains((new ReflectionMethod(Bot::class, 'managedNodeFailureText'))->invoke($bot, ['error'=>'rolled_back', 'error_reason'=>'mldsa_cover']), '3539 байт')) throw new RuntimeException('ML-DSA cover refusal is not named');
if (!str_contains((new ReflectionMethod(Bot::class, 'managedNodeFailureText'))->invoke($bot, ['error'=>'rolled_back', 'error_reason'=>'mask_address']), 'адрес сайта REALITY')) throw new RuntimeException('Mask address refusal is not named');
if (!str_contains($text, 'с новыми настройками проверка трафика через ноду не прошла') || str_contains($text, 'WARP')) throw new RuntimeException('Main channel refusal is wrong: '.$text);
// The node reverted by itself before any confirmation (SSH lost or a reboot): the rollback is complete.
$bot = new ManagedFixtureBot();
$bot->remoteStatus['generation'] = str_repeat('a', 32); $bot->remoteStatus['pending'] = null;
$bot->managedNodePoll('aabbccdd');
$node = $bot->pacState['managed_nodes']['aabbccdd'];
$text = (new ReflectionMethod(Bot::class, 'managedNodeFailureText'))->invoke($bot, $node);
if ($node['job'] !== null || $node['error'] !== 'rolled_back' || in_array('probe', $bot->events, true) || in_array('confirm', $bot->events, true)
    || !str_contains($text, 'не подтвердил его за две минуты') || !str_contains($text, 'Нода работает на прежних настройках')) throw new RuntimeException('Unconfirmed rollback is not named: '.$text);
echo "PASS WARP requires trace, UDP and matching controller profile\n";
