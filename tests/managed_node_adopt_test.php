<?php
// Восстановлен бэкап основного бота, который старше настроек ноды (аудит ноды 24.12.2026, А-10).
ob_start(); require __DIR__ . '/managed_nodes_test.php'; ob_end_clean();

class NodeAdoptFixture extends ManagedFixtureBot
{
    public int $cards = 0;
    public function __construct(public string $root = '')
    {
        parent::__construct();
        $this->managedNodeRoot = $root;
        $node = &$this->pacState['managed_nodes']['aabbccdd'];
        $this->remoteStatus['pending'] = null;
        $empty = Closure::bind(static fn() => self::nodeRoutesDigest([]), null, Bot::class)();
        $this->remoteStatus['options']['policy'] = ['revision' => str_repeat('2', 32), 'routes_digest' => $empty];
        // В бэкапе — поколение «a» с прежним ключом и прежними списками; нода уже на поколении «b».
        $node['job'] = null;
        $node['status'] = ['generation' => str_repeat('a', 32)] + $this->remoteStatus;
        $node['confirmed_snapshot'] = ['generation' => str_repeat('a', 32), 'sha256' => hash('sha256', 'old-copy')];
        $old = $this->profile;
        $old['link'] = $this->pacState['exits']['aabbccdd']['link'];
        $this->pacState['exits']['aabbccdd'] += ['managed_profile' => $old, 'policy' => ['revision' => str_repeat('1', 32), 'routes_digest' => $empty]];
    }
    public function tick(): void { $this->events = []; Closure::bind(function () { $this->managedNodeCronAt = 0; }, $this, Bot::class)(); $this->pacState['managed_nodes']['aabbccdd']['status_attempt'] = 0; $this->checkManagedNodes(); }
    protected function exitCardProbes(string $id): bool { $this->cards++; return true; }
    public function node(): array { return $this->pacState['managed_nodes']['aabbccdd']; }
    public function exit(): array { return $this->pacState['exits']['aabbccdd']; }
    public function card(): string { $this->screens = []; $this->managedNodeMenu('aabbccdd'); return end($this->screens)[0]; }
}
$ok = static function (bool $condition, string $name) use (&$n): void { $n++; if (!$condition) throw new RuntimeException('FAIL ' . $name); };
$root = sys_get_temp_dir() . '/node-adopt-' . bin2hex(random_bytes(6));
mkdir("$root/aabbccdd", 0700, true);
file_put_contents("$root/aabbccdd/snapshot.json", 'old-copy'); file_put_contents("$root/aabbccdd/endpoint.json", '{}');
$refused = static function (Bot $b): string { try { $b->managedNodeBackupMark(); return ''; } catch (RuntimeException $e) { return $e->getCode() === Bot::BACKUP_REFUSED ? $e->getMessage() : 'не для администратора: ' . $e->getMessage(); } };
try {
    $b = new NodeAdoptFixture($root);
    $ok($refused($b) === '', 'копия сразу после восстановления целостна');
    $b->tick();
    $ok($b->exit()['managed_profile'] === $b->profile && $b->exit()['link'] === $b->profile['link'], 'принят текущий профиль ноды');
    $ok($b->exit()['policy'] === $b->remoteStatus['options']['policy'], 'приняты текущие списки ноды');
    $ok($b->cards === 1 && in_array('core', $b->events, true), 'канал собран и проверен');
    $ok(!in_array('submit', $b->events, true) && !in_array('confirm', $b->events, true), 'сама нода не меняется');
    $ok(!in_array('snapshot', $b->events, true) && $b->node()['confirmed_snapshot']['generation'] === str_repeat('a', 32), 'копия на дату бэкапа остаётся');
    $ok(str_contains($b->card(), 'Бот принял её текущие настройки и ключи'), 'карточка объясняет, что произошло');
    $b->tick();
    $ok($b->cards === 1 && !in_array('core', $b->events, true) && !in_array('profile', $b->events, true), 'принятое поколение не проверяется заново');
    $ok(str_contains($refused($b), 'Нода «node»: сохранённая копия не соответствует'), 'несовпадение названо');
    $b->managedNodeBackupRefresh();
    $ok(in_array('snapshot', $b->events, true) && $b->node()['confirmed_snapshot']['generation'] === str_repeat('b', 32), 'общий бэкап сам обновляет копию');
    $ok(!str_contains($b->card(), 'Бот принял её текущие'), 'после новой копии подсказка снята');

    // Продлён сертификат: поколение другое, профиль тот же — ядро не перезапускается.
    $b = new NodeAdoptFixture($root);
    $b->pacState['exits']['aabbccdd'] = ['link' => $b->profile['link'], 'managed_profile' => $b->profile, 'policy' => $b->remoteStatus['options']['policy']] + $b->exit();
    $b->tick();
    $ok($b->cards === 0 && !in_array('core', $b->events, true) && empty($b->node()['adopted']) && $b->node()['client_generation'] === str_repeat('b', 32), 'прежний профиль не переустанавливается');

    // Чужая незавершённая операция, занятая нода и нода после переустановки не принимаются.
    foreach (['pending', 'job', 'recovery'] as $case) {
        $b = new NodeAdoptFixture($root); $before = $b->exit();
        if ($case === 'pending') $b->remoteStatus['pending'] = ['before' => str_repeat('a', 32), 'after' => str_repeat('b', 32), 'nonce' => str_repeat('a', 64)];
        if ($case === 'job') { $b->pacState['managed_nodes']['aabbccdd']['job'] = ['id' => str_repeat('c', 32), 'operation' => 'configure', 'started' => time(), 'phase' => 'waiting']; $b->remoteJob = ['state' => 'running']; }
        if ($case === 'recovery') $b->pacState['managed_nodes']['aabbccdd']['recovery_required'] = true;
        $b->tick();
        $ok($b->exit() === $before && !in_array('profile', $b->events, true), "не принимается: $case");
    }

    // Нода на SMUX, а у восстановленного бота обычное ядро: принять нельзя, но бэкап и обновление бота возможны.
    $b = new NodeAdoptFixture($root); $before = $b->exit();
    $b->profile['outbound']['smux'] = ['enabled' => true, 'protocol' => 'smux', 'maxConnections' => 3, 'minStreams' => 4, 'maxStreams' => 0, 'padding' => false, 'only-tcp' => false];
    $b->tick();
    $ok($b->exit() === $before && $b->node()['error'] === 'adopt_failed' && $b->cards === 0, 'несовместимый профиль не ставится');
    $ok(str_contains($b->card(), 'ядро fork') && str_contains($b->card(), 'Восстановить сохранённую копию ноды'), 'названы оба выхода');
    $ok($refused($b) === '', 'бэкап бота не блокируется');
    unset($b->profile['outbound']['smux']);
    $b->tick();
    $ok(empty($b->node()['error']) && $b->exit()['managed_profile'] === $b->profile, 'после устранения причины профиль принят');
    echo "PASS $n older backup adoption checks\n";
} finally {
    exec('rm -rf ' . escapeshellarg($root));
}
