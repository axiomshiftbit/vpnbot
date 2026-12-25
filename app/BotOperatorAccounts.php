<?php

/** Single-client reads and effects for the scoped support console. */
trait BotOperatorAccounts
{
    private function operatorRouteAllowed(array $client, array $pac, mixed $requested): bool
    {
        if (!array_key_exists('operator_route', $client)) return true;
        return is_string($requested) && $client['operator_route'] === $requested && $this->deviceRelayReady($requested, $pac['relays'] ?? []);
    }

    private function operatorLocked(callable $work): mixed
    {
        $actor=$this->input['from'];
        return AdminAccess::authorised(__DIR__.'/config.php',$actor,$this->adminVersion,function($c)use($actor,$work){
            if(AdminAccess::role($c,$actor)!=='operator' || !$this->administrativeDialog()) throw new DomainException('Operator required');
            // Match the existing group-edit lock order. A target cannot move between the check and the write.
            return $this->operatorResourcesLocked(fn()=>$work($c,AdminAccess::policy($c,$actor)));
        });
    }

    private function operatorResourcesLocked(callable $work): mixed
    {
        $result=$this->withLock('xray',fn()=>$this->withLock('access-groups',fn()=>[true,$work()],10),15);
        if (!is_array($result)) throw new RuntimeException('Resource busy');
        return $result[1];
    }

    private function operatorResolve(array $cfg,array $policy,string $action,string $target): array
    {
        $actor=$this->input['from']; $pac=$this->getPacConf();
        if(str_starts_with($target,'template.')) {
            $name=substr($target,9); $t=$policy['templates'][$name]??null;
            if(!$t || !isset($pac['access_groups']['groups'][$t['group']]) || !AdminAccess::allows($cfg,$actor,$action,$target)) throw new DomainException('Unassigned template');
            if(($t['protocol']==='device')!==($action==='device') || !in_array($action,['create','device'],true)) throw new DomainException('Wrong template');
            return ['name'=>$name,'group'=>$t['group'],'template'=>$t,'actions'=>[$action],'fingerprint'=>hash('sha256',serialize($t))];
        }
        if(str_starts_with($target,'node.')) {
            if(!AdminAccess::allows($cfg,$actor,$action,$target)) throw new DomainException('Unassigned node');
            $id=substr($target,5); $node=$this->managedNodes()[$id]??null;
            if(!$node) throw new DomainException('Unknown node');
            $available=!empty($node['connected']) && empty($node['status_error']) && !empty($node['checked']);
            if($action==='diagnose') { $status=$this->managedNodeRpc($id,['action'=>'status']); $available=!empty($status['running']); }
            return ['name'=>(string)$node['name'],'group'=>null,'summary'=>$available?$this->t('Доступна', 'Available'):$this->t('Доступность не подтверждена', 'Availability unconfirmed'),'actions'=>['diagnose']];
        }
        if(!preg_match(AdminAccess::CLIENT,$target)) throw new DomainException('Unknown target');
        $group=AdminAccess::clientGroup($pac,$actor,$target);
        if(!AdminAccess::allows($cfg,$actor,$action,$target,$group)) throw new DomainException('Outside assignment');
        [$kind,$id]=explode('.',$target,2);
        if($kind==='xr') {
            $xr=$this->getXray(); $found=$this->uniqueGroupXrayClients($xr['inbounds'][0]['settings']['clients']??[])[$id]??null;
            if(!$found) throw new DomainException('Client unavailable');
            [$index,$u]=$found;
            if(isset($u['device_slot'])) throw new DomainException('Use assigned device slot');
            $name=(string)($u['name']??$u['email']??''); $expires=(int)($u['time']??0); $quota=(int)($u['traffic']??0); $enabled=empty($u['off']);
        } elseif($kind==='device') {
            $u=$this->getXray()['vpnbot_devices'][$id]??null;
            if(!$u) throw new DomainException('Device unavailable');
            $name=(string)$u['name']; $expires=(int)($u['operator_expires']??0); $quota=(int)($u['operator_quota']??0); $enabled=($u['state']??'')==='active';
        } else {
            $u=$this->accessStore($kind)->read()['users'][$id]??null;
            if(!$u || isset($u['xray_source'])) throw new DomainException('Client unavailable');
            $name=$u['name']; $expires=(int)($u['expires']??0); $quota=(int)($u['quota']??0); $enabled=$u['enabled'];
        }
        $actions=$kind==='device'?['deliver']:['rename','extend','quota','pause','resume','revoke','replace','deliver'];
        $recipient=AdminAccess::id($policy['recipients'][$target]??$pac['operator_places'][$target]['recipient']??null);
        if ($recipient===null || ($kind==='device' && AdminAccess::id($u['owner']??null)!==$recipient)) $actions=array_values(array_diff($actions,['deliver','replace']));
        $status = $expires && $expires <= time() ? $this->t('Срок истёк', 'Expired')
            : ($enabled?$this->t('Включён', 'Enabled'):$this->t('Выключен', 'Disabled'));
        $summary=$status.$this->t("\nСрок: ", "\nExpiry: ").($expires?gmdate('Y-m-d H:i',$expires).' UTC':$this->t('без срока', 'no expiry')).$this->t("\nКвота: ", "\nQuota: ").($quota?$this->getBytes($quota):$this->t('без лимита', 'unlimited'));
        return compact('kind','id','name','expires','quota','enabled','group','actions','recipient','summary') + ['index'=>$index??null,'fingerprint'=>hash('sha256',serialize([$u,$group,$recipient]))];
    }

    private function operatorValue(string $action,?string $input,array $p,array $row): int|string|null
    {
        if(in_array($action,['create','device','rename'],true)) {
            if(!is_string($input) || !preg_match('~^[\p{L}\p{N} _.-]{1,48}$~uD',$input) || trim($input)==='') throw new DomainException('Invalid label');
            return trim($input);
        }
        if($action==='extend' || $action==='quota') {
            if(!is_string($input) || !preg_match('~^[1-9][0-9]{0,8}$~D',$input)) throw new DomainException('Invalid limit');
            $n=(int)$input;
            if($action==='extend') {
                $value=time()+$n*86400;
                if($n>$p['max_days'] || $value<=($row['expires']?:PHP_INT_MAX)) throw new DomainException('Expiry outside policy');
            } else {
                $value=$n*1073741824;
                if($value>$p['max_bytes'] || $value<=($row['quota']?:PHP_INT_MAX)) throw new DomainException('Quota outside policy');
            }
            return $value;
        }
        return null;
    }

    private function operatorCommit(string $action,string $target,mixed $value,string $fingerprint): ?string
    {
        return $this->operatorLocked(function($cfg,$p)use($action,$target,$value,$fingerprint){
            $row=$this->operatorResolve($cfg,$p,$action,$target);
            if(!in_array($action,$row['actions'],true) || !hash_equals($row['fingerprint'],$fingerprint)) throw new DomainException('Stale subject');
            if($action==='create' || $action==='device') return $this->operatorCreate($p,$row['template'],$value,$target);
            if($action==='deliver') return $this->operatorInvite($target,$row['recipient'],$action) ? null : $target;
            if($action==='extend' && (!is_int($value)||$value<=time()||$value>time()+86400*$p['max_days']))throw new DomainException('Expiry outside policy');
            if($action==='quota' && (!is_int($value)||$value<1||$value>$p['max_bytes']))throw new DomainException('Quota outside policy');
            if($row['kind']==='xr') $this->operatorXrayEdit($row,$action,$value);
            else $this->operatorProtocolEdit($row,$action,$value);
            if($action==='replace') return $this->operatorInvite($target,$row['recipient'],$action) ? null : $target;
            if($action==='revoke') $this->pacConfUpdate(static function(&$c)use($target){unset($c['operator_places'][$target]);});
            return null;
        });
    }

    private function operatorProtocolEdit(array $row,string $action,mixed $value): void
    {
        $store=$this->accessStore($row['kind']); $id=$row['id'];
        $store->change(function(&$state)use($row,$id,$action,$value){
            $u=&$state['users'][$id];
            if(!is_array($u) || isset($u['xray_source']) || !hash_equals($row['fingerprint'],hash('sha256',serialize([$u,$row['group'],$row['recipient']])))) throw new DomainException('Stale client');
            switch($action){
                case 'rename': $u['name']=$value; break;
                case 'extend': $u['expires']=$value; break;
                case 'quota': $u['quota']=$value; break;
                case 'pause': case 'resume': $u['enabled']=$action==='resume'; break;
                case 'revoke': unset($state['users'][$id]); break;
                case 'replace':
                    $u['password']=$row['kind']==='hy'?HysteriaUsers::password():ManagedProtocol::secret();
                    if($row['kind']!=='hy') $u['token']=bin2hex(random_bytes(32));
                    if($row['kind']==='tuic') $u['uuid']=self::xrayUuid();
                    if($row['kind']==='shadowtls') $u['ss_key']=base64_encode(random_bytes(16));
                    break;
                default: throw new DomainException('Unsupported action');
            }
        });
    }

    private function operatorXrayEdit(array $row,string $action,mixed $value): void
    {
        $x=$this->getXray(); $i=$row['index']; $u=&$x['inbounds'][0]['settings']['clients'][$i];
        if(!is_array($u) || ManagedProtocol::xraySource($u)!==$row['id']) throw new DomainException('Changed client');
        $hwidFrom=self::hwidUid($u);
        switch($action){
            case 'rename':
                foreach ($x['inbounds'][0]['settings']['clients'] as $index => $client) {
                    if ($index !== $i && mb_strtolower((string) ($client['email'] ?? '')) === mb_strtolower($value)) throw new DomainException('Duplicate client');
                }
                $u['email'] = $value;
                if (isset($u['name'])) $u['name'] = $value;
                break;
            case 'extend': $u['time']=$value; $this->resumeXrayClient($x, $i); break;
            case 'quota': $u['traffic']=$value; $this->resumeXrayClient($x, $i); break;
            case 'pause': case 'resume':
                $this->operatorSwitchXray($u, $action === 'resume', $row['id'], $i);
                break;
            case 'replace':
                $u['protocol_source']=$row['id']; $u[empty($u['off'])?'id':'off']=self::xrayUuid(); $u['subtoken']=bin2hex(random_bytes(16));
                if(isset($u['password'])) $u[empty($u['off'])?'password':'off_pwd']=bin2hex(random_bytes(16));
                break;
            case 'revoke':
                if(!$this->delxr($i,false,$row['id'])) throw new RuntimeException('Client removal failed');
                return;
            default: throw new DomainException('Unsupported action');
        }
        $apply = function () use ($x) {
            if ($this->restartXray($x) === false) throw new RuntimeException('Client change unconfirmed');
        };
        if ($action === 'replace') $this->applyHwidMoves([[$hwidFrom, self::hwidUid($u)]], $apply);
        else $apply();
        if ($action === 'replace') $this->syncAdguardIdentities([[$hwidFrom, self::hwidUid($u)]]);
        else $this->adguardXrayClients();
    }

    private function operatorSwitchXray(array &$user, bool $enable, string $source, int $index): void
    {
        if ($enable === empty($user['off'])) return;
        $user['protocol_source'] = $source;
        if (!$enable) {
            $user['off'] = $user['id'];
            $user['id'] = self::xrayUuid();
            if (isset($user['password'])) {
                $user['off_pwd'] = $user['password'];
                $user['password'] = self::xrayUuid();
            }
            return;
        }
        if (!empty($user['traffic_off']) || (!empty($user['time']) && $user['time'] <= time())
            || (!empty($user['traffic']) && $this->xrayQuotaUnavailableOrExhausted($user, $index))) throw new DomainException('Blocked by access policy');
        $user['id'] = $user['off'];
        if (isset($user['password'])) $user['password'] = $user['off_pwd'] ?? $user['off'];
        unset($user['off'], $user['off_pwd'], $user['expired_off']);
    }

    private function operatorCreate(array $p,array $t,string $name,string $template): ?string
    {
        $actor=(string)$this->input['from']; $pac=$this->getPacConf(); $places=$pac['operator_places']??[];
        $issued = array_filter($places, static fn($q) => ($q['issuer'] ?? '') === $actor);
        if (count($issued) >= $p['max_places']) {
            $stale = [];
            foreach ($issued as $key => $record) {
                [$type, $id] = explode('.', $key, 2);
                if ($type === 'hy') {
                    $users ??= $this->accessStore('hy')->read()['users'];
                    $exists = isset($users[$id]);
                } else {
                    $x ??= $this->getXray();
                    if (!is_array($x['inbounds'][0]['settings']['clients'] ?? null)) throw new RuntimeException('Client store unavailable');
                    $clients ??= $this->uniqueGroupXrayClients($x['inbounds'][0]['settings']['clients']);
                    $exists = $type === 'device' ? isset($x['vpnbot_devices'][$id]) : isset($clients[$id]);
                }
                if (!$exists) $stale[$key] = $record;
            }
            if ($stale) $this->pacConfUpdate(static function (&$c) use ($stale) {
                foreach ($stale as $key => $record) {
                    if (($c['operator_places'][$key] ?? null) === $record) unset($c['operator_places'][$key]);
                }
            });
            if (count($issued) - count($stale) >= $p['max_places']) throw new DomainException('Place limit');
        }
        if($p['max_days']<1 || $p['max_bytes']<1 || !isset($pac['access_groups']['groups'][$t['group']])) throw new DomainException('Template limits missing');
        $id=bin2hex(random_bytes($t['protocol']==='xr'?16:8)); $target=$t['protocol'].'.'.$id;
        $place=['issuer'=>$actor,'recipient'=>$t['recipient'],'group'=>$t['group'],'template'=>$template,'created'=>time()];
        $group=$t['group']; $kind=$t['protocol'];
        if (!$this->deviceRelayReady($t['route'], $pac['relays'] ?? [])) throw new DomainException('Unapproved route');
        $this->pacConfUpdate(static function(&$c)use($target,$place,$group,$kind){
            if(isset($c['operator_places'][$target]) || !isset($c['access_groups']['groups'][$group])) throw new DomainException('Assignment changed');
            $c['operator_places'][$target]=$place;
            if($kind!=='device') $c['access_groups']['members'][$target]=['group'=>$group,'last'=>[],'waiting'=>[]];
        });
        try {
            $expires=time()+86400*$p['max_days']; $quota=$p['max_bytes'];
            if($kind==='hy') {
                if(!$this->hyPersonalReady()) throw new DomainException('Personal Hysteria not active');
                $this->accessStore('hy')->change(static function(&$state)use($id,$name,$expires,$quota){
                    if(isset($state['users'][$id])) throw new DomainException('Identity used');
                    $state['users'][$id]=['name'=>$name,'enabled'=>true,'password'=>HysteriaUsers::password(),'expires'=>$expires,'quota'=>$quota,'reset'=>bin2hex(random_bytes(8))];
                });
            } else {
                $x=$this->getXray();
                if(!is_array($x['inbounds'][0]['settings']['clients']??null)) throw new DomainException('Client store unavailable');
                if($kind==='device') {
                    if(!$this->deviceRelayReady($t['route'],$pac['relays']??[]) || isset($x['vpnbot_devices'][$id])) throw new DomainException('Device route unavailable');
                    $x['vpnbot_devices'][$id]=['owner'=>$t['recipient'],'name'=>$name,'relay'=>$t['route'],'state'=>'idle','operator_expires'=>$expires,'operator_quota'=>$quota];
                    $this->saveXray($x);
                } else {
                    foreach($x['inbounds'][0]['settings']['clients'] as $existing) if(mb_strtolower((string)($existing['email']??''))===mb_strtolower($name)) throw new DomainException('Duplicate client');
                    $u=['id'=>self::xrayUuid(),'protocol_source'=>$id,'email'=>$name,'subtoken'=>bin2hex(random_bytes(16)),'time'=>$expires,'traffic'=>$quota,'operator_route'=>$t['route']];
                    if(($pac['transport']??'')==='Reality')$u['flow']='xtls-rprx-vision';
                    if(($pac['transport']??'')==='trojan-grpc')$u['password']=bin2hex(random_bytes(16));
                    $x['inbounds'][0]['settings']['clients'][]=$u;
                    if($this->restartXray($x)===false)throw new RuntimeException('Client setup unconfirmed');
                    $this->adguardXrayClients();
                }
            }
        } catch(Throwable $error) {
            // A remote reload can report failure after saving the desired state. Keep its reservation until the owner reconciles it.
            $exists=$kind==='hy'?isset($this->accessStore('hy')->read()['users'][$id]):($kind==='device'?isset($this->getXray()['vpnbot_devices'][$id]):isset($this->uniqueGroupXrayClients($this->getXray()['inbounds'][0]['settings']['clients']??[])[$id]));
            if(!$exists)$this->pacConfUpdate(static function(&$c)use($target){unset($c['operator_places'][$target],$c['access_groups']['members'][$target]);});
            throw $error;
        }
        return $this->operatorInvite($target, $t['recipient'], $kind === 'device' ? 'device' : 'create', $template) ? null : $target;
    }

    /** A panel can notify the already-bound recipient without putting any credential into its own feed. */
    protected function operatorDirect(string $recipient,string $text,array $buttons=[]): bool
    {
        return !empty($this->operatorTelegramMessage($recipient, $text, $buttons)['ok']);
    }

    private function operatorTelegramMessage(string $recipient, string $text, array $buttons = [], ?int $messageId = null): array
    {
        if (AdminAccess::id($recipient) === null) return [];
        $transport=$this->transport; $this->transport=null;
        try {
            $data=['chat_id'=>$recipient,'text'=>$text,'parse_mode'=>'HTML','disable_web_page_preview'=>true];
            if ($buttons || $messageId !== null) $data['reply_markup'] = json_encode(['inline_keyboard'=>$buttons], JSON_THROW_ON_ERROR);
            if ($messageId !== null) $data['message_id'] = $messageId;
            $result = $this->request($messageId === null ? 'sendMessage' : 'editMessageText', $data);
            return is_array($result) ? $result : [];
        } catch (Throwable $error) { return []; }
        finally { $this->transport=$transport; }
    }

    private function operatorInvite(string $target,string $recipient,string $action,string $template='',?int $expires=null): bool
    {
        $token=bin2hex(random_bytes(16)); $digest=hash('sha256',$token);
        $expires ??= time() + 600;
        if ($expires <= time()) throw new DomainException('Delivery expired');
        $invite=['actor'=>(string)$this->input['from'],'version'=>$this->adminVersion,'recipient'=>$recipient,'target'=>$target,'action'=>$action,'template'=>$template,'expires'=>$expires];
        $this->pacConfUpdate(static function(&$c)use($digest,$invite){
            $c['operator_invites']=array_filter($c['operator_invites']??[],static fn($i)=>($i['expires']??0)>time());
            if(count($c['operator_invites'])>=2048)throw new RuntimeException('Pending invitation limit');
            $c['operator_invites'][$digest]=$invite;
        });
        $text = $this->t('Получите свой профиль до ', 'Claim your profile by ') . gmdate('H:i:s', $expires) . ' UTC.';
        $message = $this->operatorTelegramMessage($recipient, $text, [$this->operatorButton($this->t('Получить профиль', 'Get profile'), "/opclaim $token")]);
        $sent = !empty($message['ok']);
        $messageId = (int) ($message['result']['message_id'] ?? 0);
        $this->pacConfUpdate(static function (&$pac) use ($sent, $messageId, $digest, $invite) {
            $actor = $invite['actor']; $target = $invite['target'];
            if ($sent) {
                if ($messageId > 0 && isset($pac['operator_invites'][$digest])) $pac['operator_invites'][$digest]['message_id'] = $messageId;
                unset($pac['operator_pending_delivery'][$actor][$target]);
                return;
            }
            unset($pac['operator_invites'][$digest]);
            $pending = array_filter($pac['operator_pending_delivery'][$actor] ?? [], static fn($row) => $row['expires'] > time());
            $pending[$target] = $invite;
            $pac['operator_pending_delivery'][$actor] = $pending;
        });
        return $sent;
    }

    private function operatorDeliveryAllowed(array $cfg, array $invite, string $recipient): bool
    {
        $key = $invite['target']; $actor = $invite['actor']; $action = $invite['action'];
        $p = AdminAccess::policy($cfg, $actor); $pac = $this->getPacConf(); $place = $pac['operator_places'][$key] ?? [];
        $group = AdminAccess::clientGroup($pac, $actor, $key);
        if (($invite['expires'] ?? 0) <= time() || $invite['recipient'] !== $recipient || !AdminAccess::allows($cfg, $actor, 'view', $key, $group)) return false;
        if (in_array($action, ['create','device'], true)) {
            $template = $invite['template'] ?? '';
            return ($place['issuer'] ?? '') === $actor && ($place['recipient'] ?? '') === $recipient && ($place['group'] ?? '') === $group
                && ($place['template'] ?? '') === $template && ($p['templates'][substr($template, 9)]['recipient'] ?? null) === $recipient
                && AdminAccess::allows($cfg, $actor, $action, $template);
        }
        return in_array($action, ['deliver','replace'], true)
            && AdminAccess::id($p['recipients'][$key] ?? $place['recipient'] ?? null) === $recipient
            && AdminAccess::allows($cfg, $actor, $action, $key, $group);
    }

    private function operatorRetryDelivery(string $target): void
    {
        $this->operatorLocked(function (array $cfg) use ($target) {
            $actor = (string) $this->input['from'];
            $invite = $this->getPacConf()['operator_pending_delivery'][$actor][$target] ?? [];
            if (($invite['version'] ?? '') !== $this->adminVersion || !$this->operatorDeliveryAllowed($cfg, $invite, $invite['recipient'])) throw new DomainException('Delivery expired');
            $sent = $this->operatorInvite($target, $invite['recipient'], $invite['action'], $invite['template'], $invite['expires']);
            $this->operatorAudit('deliver', $target, $sent ? 'completed' : 'delivery_pending');
            $this->operatorNotice($sent ? $this->t('Приглашение доставлено.', 'Invitation delivered.') : $this->t('Telegram не подтвердил доставку.', 'Telegram did not confirm delivery.'));
        });
    }

    private function operatorClaim(string $token): void
    {
        if ($this->transport || !$this->administrativeDialog()) { $this->privateAdminNotice(); return; }
        $recipient = (string) $this->input['from'];
        $digest = hash('sha256', $token);
        $retryable = false;
        try {
            $invite = $this->getPacConf()['operator_invites'][$digest] ?? null;
            if (($invite['recipient'] ?? '') !== $recipient || ($invite['expires'] ?? 0) <= time()) throw new DomainException('Invitation unavailable');
            AdminAccess::authorised(__DIR__ . '/config.php', $invite['actor'], $invite['version'], function ($cfg) use ($invite, $recipient, $digest, &$retryable) {
                $retryable = true;
                $this->operatorResourcesLocked(function () use ($cfg, $invite, $recipient, $digest, &$retryable) {
                    $current = $this->getPacConf()['operator_invites'][$digest] ?? [];
                    if (($current['actor'] ?? '') !== $invite['actor'] || ($current['version'] ?? '') !== $invite['version']
                        || !$this->operatorDeliveryAllowed($cfg, $current, $recipient)) {
                        $retryable = false;
                        throw new DomainException('Permission changed');
                    }
                    $profile = $this->operatorProfileForRecipient($current['target'], $recipient);
                    if ($profile === '') throw new DomainException('Profile unavailable');
                    $messageId = (int) ($current['message_id'] ?? 0);
                    if ($messageId <= 0) {
                        // A pre-upgrade invitation has no saved message ID. Bind one private card before writing any profile.
                        $messageId = (int) ($this->input_raw['callback_query']['message']['message_id'] ?? 0);
                        if ($messageId <= 0) {
                            $placeholder = $this->operatorTelegramMessage($recipient, $this->t('Подготовка профиля.', 'Preparing your profile.'));
                            $messageId = !empty($placeholder['ok']) ? (int) ($placeholder['result']['message_id'] ?? 0) : 0;
                        }
                        if ($messageId <= 0) throw new RuntimeException('Private delivery unavailable');
                        $this->pacConfUpdate(static function (&$pac) use ($digest, $current, $messageId) {
                            if (($pac['operator_invites'][$digest] ?? null) !== $current) throw new DomainException('Invitation changed');
                            $pac['operator_invites'][$digest]['message_id'] = $messageId;
                        });
                    }
                    if ($current['expires'] <= time()) { $retryable = false; throw new DomainException('Invitation expired'); }
                    // Editing one stable message makes Telegram retries idempotent even when the first acknowledgement was lost.
                    $reply = $this->operatorTelegramMessage($recipient, '<code>' . self::esc($profile) . '</code>', [], $messageId);
                    $alreadyApplied = ($reply['error_code'] ?? 0) === 400 && str_starts_with((string) ($reply['description'] ?? ''), 'Bad Request: message is not modified');
                    if (empty($reply['ok']) && !$alreadyApplied) throw new RuntimeException('Private delivery unconfirmed');
                    $this->pacConfUpdate(static function (&$pac) use ($digest) { unset($pac['operator_invites'][$digest]); });
                });
            });
        } catch (Throwable $error) {
            $this->operatorNotice($retryable
                ? $this->t('Профиль пока недоступен или доставка не подтверждена. Повторите нажатие в этом приглашении до указанного срока.', 'Profile unavailable or delivery unconfirmed. Retry this invitation before its deadline.')
                : $this->t('Приглашение недоступно. Запросите новое.', 'Invitation unavailable. Request a new one.'));
        }
    }

    private function operatorProfileForRecipient(string $key, string $recipient): string
    {
        [$kind, $id] = explode('.', $key, 2);
        if ($kind === 'device') {
            $device = $this->getXray()['vpnbot_devices'][$id] ?? [];
            if (AdminAccess::id($device['owner'] ?? null) !== $recipient
                || (!empty($device['operator_expires']) && $device['operator_expires'] <= time())) throw new DomainException('Device unavailable');
            return '/devices';
        }
        if ($kind === 'hy') return $this->hyPersonalLink($id);
        $domain = $this->getDomain();
        if (!$domain) throw new DomainException('Profile address unavailable');
        $base = 'https://' . $domain . '/pac' . $this->getHashBot();
        if ($kind === 'xr') {
            $clients = $this->uniqueGroupXrayClients($this->getXray()['inbounds'][0]['settings']['clients'] ?? []);
            $user = $clients[$id][1] ?? null;
            if (!$user || !empty($user['off']) || empty($user['subtoken']) || (!empty($user['time']) && $user['time'] <= time())) throw new DomainException('Inactive profile');
            $pac = $this->getPacConf();
            if (!$this->operatorRouteAllowed($user, $pac, $user['operator_route'] ?? '')) throw new DomainException('Profile route unavailable');
            if ($this->subscriptionDeviceLimit($user, $pac)) {
                // This page offers only supported, encrypted imports or the
                // key setup instructions. A normal t=s link cannot be used.
                return $base . '/sub?id=' . rawurlencode($user['subtoken']);
            }
            $query = ['t'=>'s', 's'=>$user['subtoken']];
            if (!empty($user['operator_route'])) $query['relay'] = $user['operator_route'];
            return $base . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }
        $store = $this->accessStore($kind);
        $state = $store->read();
        $user = $state['users'][$id] ?? null;
        if (!$user || isset($user['xray_source']) || empty($state['enabled']) || !$this->protocolModuleEnabled($kind)
            || !$store->allowed($user, $id)) throw new DomainException('Inactive profile');
        $format = $kind === 'masque' ? 'native' : 'mihomo';
        return $base . '/protocol/' . $kind . '/' . $user['token'] . '/' . $format;
    }
}
