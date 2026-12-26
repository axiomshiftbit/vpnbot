<?php
require __DIR__ . '/managed_nodes_test.php';

class NodeControlPathsFixture extends ManagedFixtureBot
{
    public array $requests = [];
    public string $notice = '';
    public bool $deliver = true, $lostRebind = false;
    public function managedNodeMenu(string $id, string $notice = ''): void { $this->notice = $notice; }
    public function nodeRoutesMenu(string $id, string $kind, int $page = 0, string $notice = ''): void { $this->notice = $notice; }
    public function exitRoutesMenu(string $id, int $page = 0, string $notice = ''): void { $this->notice = $notice; }
    public function sendFile($chat, $file, $caption = false, $to = false) { return ['ok' => $this->deliver]; }
    protected function nodeRoutesProbeAddresses(string $host): array { return []; }
    protected function managedNodeRpc(string $id, array $request): array {
        $this->requests[] = $request;
        return parent::managedNodeRpc($id, $request);
    }
    protected function managedNodeTransport(string $id, string $action, $value = null): array {
        if ($action === 'restore-source') {
            if ($value !== null) {
                // Same pure parser as the local preflight helper; no server, real snapshot or SSH.
                $code = 'import json,sys;sys.path.insert(0,sys.argv[1]);import node_ssh;node_ssh.endpoint(json.load(sys.stdin))';
                $proc = proc_open(['python3','-B','-c',$code,dirname(__DIR__).'/app'],
                    [0=>['pipe','r'],1=>['file','/dev/null','w'],2=>['file','/dev/null','w']],$pipes);
                fwrite($pipes[0],json_encode($value)); fclose($pipes[0]);
                if (proc_close($proc) !== 0) throw new RuntimeException('Invalid endpoint');
            }
            return ['snapshot'=>[]];
        }
        if ($action === 'rebind') {
            $this->events[] = 'rebind';
            if ($this->lostRebind) throw new RuntimeException('lost reply');
            return ['status'=>$this->remoteStatus];
        }
        return parent::managedNodeTransport($id,$action,$value);
    }
}

$id = 'aabbccdd';
$failures = [];
$checkCase = static function ($yes, $name) use (&$failures) { if (!$yes) $failures[] = $name; };
$b = new NodeControlPathsFixture();
$b->language = 'en';
$n = &$b->pacState['managed_nodes'][$id];
$n['job'] = null;
$n['status']['pending'] = null;
$n['status']['shared_routes'] = true;
$n['status']['options']['amnezia'] = ['enabled'=>true,'version'=>'3.1','rotation_days'=>1,'generated_at'=>time()];
$n['status']['options']['policy'] = ['routes'=>['block'=>['domain'=>['full:old.example']]]];
$n['lists'] = ['block'=>['routes'=>['full:new.example'=>1]],'warp'=>['routes'=>['full:other.example'=>1]]];
$rotate = new ReflectionMethod(Bot::class,'managedNodeAutoAmnezia');
$rotate->invoke($b,$id);
$checkCase(!$b->requests, 'rotation before deadline');
$n['status']['options']['amnezia']['generated_at'] -= 86401;
$rotate->invoke($b,$id);
$checkCase(!$b->requests, 'rotation restarts the node only for the channel in use');
$n['status']['options']['amnezia']['active'] = true;
$rotate->invoke($b,$id);
$sent = $b->requests[0]['request']['value']['policy']['routes'] ?? [];
$checkCase($sent === $n['status']['options']['policy']['routes'] && !isset($n['job']['lists_sent']), 'rotation retains applied lists and unsent additions/deletions');

foreach ([true,false] as $ok) {
    $b->deliver = $ok;
    foreach (['block','warp','exit'] as $kind) {
        $b->pacState['exits'][$id]['routes'] = ['full:test.example'=>1];
        if ($kind === 'exit') $b->exitExport($id); else $b->nodeRoutesExport($id,$kind);
        $checkCase($ok ? $b->notice === 'File sent' : str_contains($b->notice,'Retry'),"delivery $kind ".(int)$ok);
    }
}

$key = 'ssh-ed25519 '.base64_encode(pack('N',11).'ssh-ed25519'.pack('N',32).str_repeat('x',32));
foreach (['0 '.$key, '65536 '.$key, '22 ssh-ed25519 not-a-key', '22 '.$key] as $row) {
    $b = new NodeControlPathsFixture(); $b->lostRebind = true;
    $b->saveManagedNodeRebind('1.1.1.1 '.$row,$id);
    $valid = $row === '22 '.$key;
    $checkCase(!empty($b->managedNodes()[$id]['recovery_required']) === $valid && in_array('rebind',$b->events,true) === $valid,
        $valid ? 'lost remote reply preserves recovery' : 'bad form retains original binding');
}
$b = new NodeControlPathsFixture(); $b->saveManagedNodeRebind('1.1.1.1 22 '.$key,$id);
$checkCase(!empty($b->managedNodes()[$id]['recovery_required']) && $b->managedNodes()[$id]['job'] === null, 'valid binding can be restored');

$b = new NodeControlPathsFixture(); $b->language = 'en'; $b->remoteStatus['pending'] = null;
$b->remoteJob = ['state'=>'done','result'=>['restarted'=>true]]; $b->probePass = false;
$n = &$b->pacState['managed_nodes'][$id]; $n['job']['operation'] = 'restart'; $n['job']['started'] = time();
try { $b->managedNodePoll($id); } catch (RuntimeException $error) {}
$checkCase($n['job'] !== null, 'retry confirmed restart while traffic reconnects');
$n['job']['started'] = time() - 86400;
try { $b->managedNodePoll($id); } catch (RuntimeException $error) {}
$checkCase($n['job'] === null && ($n['error'] ?? '') === 'restart_traffic_unavailable', 'release confirmed failed restart and display traffic problem');
try { $b->managedNodeSubmit($id,'restart',null); } catch (RuntimeException $error) {}
$checkCase(($n['job']['id'] ?? '') === str_repeat('d',32), 'recovery operation is available');
if ($failures) throw new RuntimeException(implode('; ', $failures));
echo "PASS node rotation, restart recovery, endpoint validation and export delivery\n";
