<?php
require __DIR__.'/managed_nodes_test.php';
class NodeHealthFixture extends ManagedFixtureBot {
    public bool $sshReady = true; public string $refusal = '';
    private function refuse(): Throwable { return $this->refusal === '' ? new RuntimeException('fixture SSH unavailable') : new NodeUnreachableException($this->refusal); }
    protected function managedNodeRpc(string $id, array $request): array {
        if ($request['action'] === 'status' && !$this->sshReady) throw $this->refuse();
        return parent::managedNodeRpc($id, $request);
    }
    protected function managedNodeTransport(string $id, string $action, $value = null): array {
        if ($action === 'restore-source') return ['hash' => str_repeat('a', 16)];
        if (!in_array($action, ['reconnect', 'connect', 'rebind'], true)) return parent::managedNodeTransport($id, $action, $value);
        if (!$this->sshReady) throw $this->refuse();
        return ['status' => $this->remoteStatus];
    }
    public function exitStatus(): array {return [];}
}
foreach (['up','down','stale','ssh-error'] as $case) {
    $b = new NodeHealthFixture(); $n = &$b->pacState['managed_nodes']['aabbccdd'];
    $n['job'] = null; $n['checked'] = time()-($case==='stale'?600:0);
    $n['status']['running'] = $case!=='down'; $n['status_error'] = $case==='ssh-error'; unset($n);
    $b->managedNodeMenu('aabbccdd'); $text = end($b->screens)[0];
    $check(str_contains($text,'🟢')===($case==='up'), 'green status requires fresh positive evidence '.$case);
    $check(str_contains($text,'🔴')===in_array($case,['down','ssh-error'],true), 'red status for failed check '.$case);
}
foreach ([true,false] as $ssh) {
    $b = new NodeHealthFixture(); $b->sshReady=$ssh;
    $b->pacState['managed_nodes']['aabbccdd']['job']=null;
    $b->remoteStatus['running']=false; $b->checkManagedNodes();
    $n=$b->managedNodes()['aabbccdd'];
    $check(!empty($n['status_attempt']),'periodic status attempt persisted');
    $check($ssh ? $n['status']['running']===false : !empty($n['status_error']), 'periodic check records result');
}
// Адрес SSH сменён: свежее состояние снимает отметку прошлой неудачной проверки, отказ её оставляет.
foreach ([true,false] as $ssh) {
    $b = new NodeHealthFixture(); $b->sshReady=$ssh;
    $n = &$b->pacState['managed_nodes']['aabbccdd'];
    $n['job'] = null; $n['status_error'] = true; $n['status_attempt'] = time()-20; $n['checked'] = time()-80; unset($n);
    $b->saveManagedNodeSsh('1.1.1.1 2222','aabbccdd'); $text=end($b->screens)[0];
    $check(str_contains($text,'🟢 работает')===$ssh && str_contains($text,'🔴')!==$ssh && str_contains($text,'Не удалось обновить состояние')!==$ssh, 'SSH endpoint change refreshes the state '.(int)$ssh);
}
// ssh не дошёл до ноды: карточка и экраны подключения называют причину и что сделать на ноде.
$key = 'ssh-ed25519 '.str_repeat('A', 68);
foreach (['host_key_changed' => 'Привязать SSH после переустановки', 'key_rejected' => '--controller-key', 'unreachable' => '--access', 'node_busy' => 'нода занята', '' => ''] as $refusal => $hint) {
    $b = new NodeHealthFixture(); $b->sshReady = false; $b->refusal = $refusal;
    $b->pacState['managed_nodes']['aabbccdd'] = ['job' => null, 'checked' => time()-70] + $b->pacState['managed_nodes']['aabbccdd'];
    $b->checkManagedNodes(); $b->managedNodeMenu('aabbccdd'); $text = end($b->screens)[0];
    $line = current(preg_grep('~Не удалось обновить состояние~u', explode("\n", $text)));
    if ($refusal === 'node_busy') $check($line === false && str_contains($text, '🟢 работает'), 'занятая нода не показана неисправной');
    else $check($hint === '' ? !str_contains($line, ': ') || !preg_match('~--|Привязать~u', $line) : str_contains($line, $hint), 'карточка называет причину отказа SSH '.$refusal);
    foreach (['saveManagedNodeSsh' => '1.1.1.1 2222', 'saveManagedNodeRebind' => "1.1.1.1 22 $key", 'saveManagedNodeEndpoint' => "1.1.1.1 22 $key"] as $save => $input) {
        $b->pacState['managed_nodes']['aabbccdd']['connected'] = $save !== 'saveManagedNodeEndpoint';
        $b->$save($input, 'aabbccdd'); $text = end($b->screens)[0];
        $check(preg_match('~(Не удалось изменить SSH-подключение|Привязка не завершена|Подключение не завершено)(: |\. )~u', $text, $m) === 1 && ($m[2] === ': ') === ($hint !== '')
            && ($hint === '' || substr_count($text, $hint) >= 1), "$save называет причину отказа SSH ".$refusal);
    }
}
// Нода снова отвечает, хотя и занята: отметка прежнего отказа снимается, «Обновить» говорит, что делать.
$b = new NodeHealthFixture(); $b->sshReady = false; $b->refusal = 'node_busy'; $n = &$b->pacState['managed_nodes']['aabbccdd'];
$n['job'] = $n['status']['pending'] = null; $n['status_error'] = 'unreachable'; $n['checked'] = time(); unset($n);
$b->managedNodeRefresh('aabbccdd'); $text = end($b->screens)[0];
$check(str_contains($text, 'состояние ноды (нода занята, повторите через минуту)') && !str_contains($text, 'SSH-порт') && !str_contains($text, '🔴'), 'обновление занятой ноды');
$b=new NodeHealthFixture(); $b->managedNodeMaintenance('aabbccdd'); $rows=end($b->screens)[1];
$check(str_contains($rows[count($rows)-2][0]['callback_data'],'help'), 'help is the last maintenance item before Back');
$b->managedNodeMaintenanceHelp('aabbccdd'); $rows=end($b->screens)[1];
$check(count($rows)>15,'maintenance help lists named sections');
foreach ($rows as $row) foreach ($row as $button) $check(strlen($button['callback_data'])<=64,'help callback fits Telegram');
echo "PASS node status freshness, background checks and named help\n";
