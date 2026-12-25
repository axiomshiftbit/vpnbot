<?php

require_once __DIR__ . '/BotOperatorAccounts.php';
require_once __DIR__ . '/BotOperatorRequests.php';

/** The support console uses an explicit set of single-object actions; it never falls through to owner commands. */
trait BotOperators
{
    use BotOperatorAccounts;
    use BotOperatorRequests;

    protected function administrativeConfig(): array { return AdminAccess::read(__DIR__ . '/config.php'); }

    /** Owner-only data may be shown in an authenticated personal panel or private Telegram. */
    private function administrativeOwner(): bool
    {
        if (!$this->administrativeDialog()) return false;
        $actor = (string) $this->input['from'];
        $config = $this->administrativeConfig();
        return AdminAccess::role($config, $actor) === 'owner'
            && (!$this->transport || hash_equals(AdminAccess::version($config, $actor), $this->panelGrant));
    }

    private function requireOwnerScreen(): bool
    {
        if ($this->administrativeOwner()) return true;
        if (!$this->administrativeDialog()) $this->privateAdminNotice();
        elseif (!empty($this->input['chat'])) $this->operatorNotice($this->t('Действие доступно владельцу.', 'This action requires the owner.'));
        return false;
    }

    public function administrativeDialog(): bool
    {
        $actor=AdminAccess::id($this->input['from']??null);
        if ($actor===null || (string)($this->input['chat']??'')!==$actor) return false;
        if ($this->transport) return $this->panelActor===$actor;
        $chat=$this->input_raw['callback_query']['message']['chat']??$this->input_raw['message']['chat']??[];
        return ($chat['type']??'')==='private';
    }

    public function privateAdminNotice(): void
    {
        $notice=$this->t('Откройте личный чат с ботом и повторите действие.', 'Open a private chat with the bot and repeat the action.');
        if (!empty($this->input['callback_id'])) $this->answer($this->input['callback_id'],$notice,true);
        elseif (!empty($this->input['chat'])) $this->send($this->input['chat'],$notice);
    }

    private function offerPrivateAdminDialog(string $command): void
    {
        $actor = AdminAccess::id($this->input['from'] ?? null);
        if ($this->transport || $actor === null) { $this->privateAdminNotice(); return; }
        $button = $this->adminRole === 'operator' ? '/op' : '/menu';
        if ($this->adminRole === 'owner' && strlen($command) <= 64 && preg_match('~^/(?:panelShowPswd|dnstt|ttClientMenu [a-zA-Z0-9_.-]+|ocUser [a-zA-Z0-9_.-]+|tuc [a-f0-9]{12} [0-9]+ (?:direct|[a-f0-9]{12}))$~D',$command)) $button = $command;
        $sent = $this->send($actor,$this->t('Продолжите в этом личном чате.','Continue in this private chat.'),button:[$this->operatorButton($this->t('Открыть','Open'),$button)]);
        if (!empty($sent['ok'])) { $this->privateAdminNotice(); return; }
        $notice=$this->t('Личное сообщение не доставлено. Откройте чат с ботом, нажмите /start и повторите действие.','Private message was not delivered. Open the bot, press /start, and repeat the action.');
        if (!empty($this->input['callback_id'])) $this->answer($this->input['callback_id'],$notice,true);
        else $this->send($this->input['chat'],$notice);
    }

    private function operatorChannel(): string { return $this->transport ? 'panel' : 'telegram'; }

    private function operatorAudit(string $action,string $target,string $result,string $reason=''): void
    {
        $actor=AdminAccess::id($this->input['from']??null)??'0';
        $target=preg_match('~^[a-z0-9_.-]{1,64}$~D',$target)?$target:'-';
        $action=in_array($action,[...AdminAccess::ACTIONS,'view','status','permissions','request','unknown'],true)?$action:'unknown';
        error_log('vpnbot authorization '.json_encode(['time'=>gmdate('c'),'actor'=>$actor,'channel'=>$this->operatorChannel(),'action'=>$action,'target'=>$target,'result'=>$result,'reason'=>$reason]));
    }

    private function operatorNotice(string $text,array $rows=[]): void
    {
        $this->send($this->input['chat'],$text,button:$rows?:false);
    }

    private function operatorButton(string $title,string $callback): array { return [['text'=>$title,'callback_data'=>$callback]]; }

    private function operatorTask(string $action,string $target): string
    {
        return ['view'=>$this->t('Просмотр', 'View'),'diagnose'=>$this->t('Доступность', 'Availability'),'create'=>$this->t('Создать доступ', 'Create access'),'device'=>$this->t('Выдать место устройству', 'Add device slot'),'rename'=>$this->t('Изменить подпись', 'Rename'),'extend'=>$this->t('Продлить срок', 'Extend expiry'),'quota'=>$this->t('Увеличить квоту', 'Increase quota'),'pause'=>$this->t('Приостановить', 'Pause'),'resume'=>$this->t('Возобновить', 'Resume'),'revoke'=>$this->t('Отозвать', 'Revoke'),'replace'=>$this->t('Заменить профиль', 'Replace profile'),'deliver'=>$this->t('Пригласить получателя', 'Invite recipient')][$action]??$action;
    }

    private function operatorUpdate(): void
    {
        if (!$this->administrativeDialog()) { $this->privateAdminNotice(); return; }
        $this->session(); session_write_close();
        $cmd=(string)(($this->input['callback']??'') ?: ($this->input['message']??''));
        $action='unknown'; $target='';
        try {
            if (!empty($this->input['reply']) && empty($this->input['callback'])) {
                $state=$this->takeReply($this->input['reply']);
                if (($state['actor_version']??'')!==$this->adminVersion
                    || ($state['channel']??'')!==$this->operatorChannel()) throw new DomainException('Stale form');
                if (($state['callback'] ?? '') === 'operatorRequestInput') {
                    $this->operatorSubmitRequest((string) $this->input['message']);
                    return;
                }
                if (($state['callback'] ?? '') !== 'operatorInput') throw new DomainException('Stale form');
                [$action,$target]=$state['args'];
                $this->operatorPrepare($action,$target,trim((string)$this->input['message'])); return;
            }
            if (preg_match('~^/(?:start|menu|op)(?:@[a-zA-Z0-9_]+)?$~D',$cmd)) { $this->operatorHome(); $this->operatorAudit('status','','completed'); return; }
            if (preg_match('~^/op page ([0-9]{1,5})$~D',$cmd,$m)) { $this->operatorHome((int)$m[1]); return; }
            if ($cmd === '/op request') { $this->operatorRequestPrompt(); return; }
            if (preg_match('~^/op (apply|cancel) ([a-f0-9]{24})$~D',$cmd,$m)) {
                $preview=$this->takeAdminReview('operator_review',$m[2]);
                if (!$preview || ($preview['version']??'')!==$this->adminVersion || ($preview['channel']??'')!==$this->operatorChannel()) throw new DomainException('Stale review');
                $action=$preview['action']; $target=$preview['target'];
                if ($m[1]==='cancel') {
                    $this->operatorAudit($action,$target,'cancelled');
                    $this->update($this->input['chat'],$this->input['message_id'],$this->t('Отменено.','Cancelled.'),
                        [$this->operatorButton($this->t('Меню', 'Menu'),'/op')]);
                    return;
                }
                $pending = $this->operatorCommit($action,$target,$preview['value'],$preview['fingerprint']);
                $this->operatorAudit($action,$target,$pending ? 'delivery_pending' : 'completed');
                if ($pending) {
                    $this->operatorNotice($this->t('Изменение сохранено. Telegram не подтвердил доставку. Получатель может открыть личный чат с ботом и нажать /start.', 'Change saved. Telegram did not confirm delivery. The recipient can start a private chat with the bot.'),
                        [$this->operatorButton($this->t('Повторить доставку', 'Retry delivery'), "/op retry $pending")]);
                    return;
                }
                $this->operatorNotice($this->t('Готово.','Done.'),[$this->operatorButton($this->t('Меню', 'Menu'),'/op')]); return;
            }
            if (!preg_match('~^/op ([a-z]+) ([a-z0-9_.-]{1,48})$~D',$cmd,$m)) throw new DomainException('Unknown action');
            [, $action,$target]=$m;
            if ($action === 'retry') { $this->operatorRetryDelivery($target); return; }
            if ($action==='view' || $action==='diagnose') {
                $this->operatorShow($target, $action==='diagnose');
                $this->operatorAudit($action, $target, 'completed');
                return;
            }
            $this->operatorPrepare($action,$target,null);
        } catch (Throwable $e) {
            if ($e instanceof AdguardClientSyncException) {
                $this->operatorAudit($action,$target,'unavailable','service');
                $this->operatorNotice($e->getMessage(),[$this->operatorButton($this->t('Меню', 'Menu'),'/op')]);
                return;
            }
            $reason = match ($e->getMessage()) {
                'Stale review', 'Stale form', 'Stale subject', 'Stale client', 'Administrative permission changed' => 'stale',
                'Outside assignment', 'Unassigned node', 'Unassigned template', 'Operator required' => 'scope',
                'Place limit', 'Expiry outside policy', 'Quota outside policy', 'Template limits missing' => 'limit',
                'Invalid label', 'Invalid limit', 'Invalid request' => 'input',
                'Unknown action', 'Unavailable action', 'Unsupported action' => 'action',
                default => $e instanceof DomainException ? 'policy' : 'service',
            };
            $this->operatorAudit($action,$target,$e instanceof DomainException?'denied':'unavailable', $reason);
            $text = match (true) {
                $e->getMessage() === 'Request already pending' => $this->t('Предыдущий запрос ещё рассматривается. Новый можно отправить после ответа владельца или через 10 минут.', 'The previous request is still under review. Send a new one after the owner answers or in 10 minutes.'),
                $e->getMessage() === 'Invalid request' => $this->t('Запрос не распознан. Первая строка: note либо pause/resume и ID клиентов одного протокола. Вторая строка: причина.', 'The request was not recognised. First line: note, or pause/resume and client IDs of one protocol. Second line: the reason.'),
                $reason === 'limit' => $this->t('Значение выходит за пределы, заданные владельцем.', 'The value is outside the limits set by the owner.'),
                $reason === 'input' => $this->t('Значение не подходит. Повторите ввод.', 'The value is not valid. Enter it again.'),
                default => $this->t('Действие недоступно, истёк срок подтверждения или данные изменились. Откройте меню оператора.', 'Action unavailable, confirmation expired, or data changed. Reopen the support menu.'),
            };
            $this->operatorNotice($text,[$this->operatorButton($this->t('Меню', 'Menu'),'/op')]);
        }
    }

    private function operatorHome(int $page=0): void
    {
        $actor=$this->input['from'];
        AdminAccess::authorised(__DIR__.'/config.php',$actor,$this->adminVersion,function($c) use($actor,$page) {
            $rows=[];
            $p=AdminAccess::policy($c,$actor);
            $targets=$p['clients'];
            if ($p['groups']) {
                $pac=$this->getPacConf();
                foreach (($pac['access_groups']['members']??[])+($pac['operator_places']??[]) as $key=>$member) {
                    if (in_array(AdminAccess::clientGroup($pac, $actor, (string) $key), $p['groups'], true) && preg_match(AdminAccess::CLIENT,(string)$key)) $targets[]=(string)$key;
                }
            }
            // Состав группы и явные назначения могут пережить удаление записи.
            // Один снимок на службу, повторная проверка прав и объекта при выборе.
            $available = []; $partial = false;
            foreach (array_unique($targets) as $key) {
                if (!preg_match(AdminAccess::CLIENT,$key)) continue;
                [$kind,$id]=explode('.',$key,2);
                if (!isset($available[$kind])) {
                    $xray = $kind==='xr' || $kind==='device';
                    try {
                        if ($xray) {
                            $xr = $this->getXray();
                            if (!is_array($xr)) throw new RuntimeException('Xray unavailable');
                            $available['xr'] = $this->uniqueGroupXrayClients($xr['inbounds'][0]['settings']['clients'] ?? []);
                            $available['device'] = $xr['vpnbot_devices'] ?? [];
                        } else $available[$kind] = $this->accessStore($kind)->read()['users'] ?? [];
                    } catch (RuntimeException | InvalidArgumentException | TypeError $error) {
                        // Skip only this service for the current menu. Never fall back to stale assignments.
                        $partial = true;
                        if ($xray) $available['xr'] = $available['device'] = [];
                        else $available[$kind] = [];
                    }
                }
                if (isset($available[$kind][$id]) && !isset($available[$kind][$id]['xray_source'])) {
                    $user = $kind==='xr' ? $available[$kind][$id][1] : $available[$kind][$id];
                    $rows[]=$this->operatorButton(mb_substr((string) ($user['name'] ?? $user['email'] ?? $key), 0, 40).' · '
                        .(ManagedProtocol::NAMES[$kind] ?? ['xr'=>'VLESS','hy'=>'Hysteria'][$kind] ?? $this->t('устройство', 'device')),"/op view $key");
                }
            }
            foreach($p['nodes'] as $node) $rows[]=$this->operatorButton($this->t('Нода ', 'Node ').$node,"/op view node.$node");
            foreach($p['templates'] as $name=>$tpl) {
                $a=$tpl['protocol']==='device'?'device':'create';
                if (AdminAccess::allows($c,$actor,$a,'template.'.$name)) $rows[]=$this->operatorButton($this->operatorTask($a,$name).' · '.$name,"/op $a template.$name");
            }
            $count=count($rows); $page=min($page,max(0,(int)ceil($count/12)-1));
            $rows=array_slice($rows,$page*12,12);
            if($page>0)$rows[]=$this->operatorButton('←','/op page '.($page-1));
            if($count>12)$rows[]=$this->operatorButton(($page+1).'/'.(int)ceil($count/12),"/op page $page");
            if(($page+1)*12<$count)$rows[]=$this->operatorButton('→','/op page '.($page+1));
            $rows[] = $this->operatorButton($this->t('Запрос владельцу', 'Request owner review'), '/op request');
            $this->operatorNotice($this->t('Бот доступен. Кабинет оператора поддержки.','Bot online. Support operator console.').
                ($p['templates'] ? $this->t("\nИстёкшие места учитываются до удаления.","\nExpired places count until removed.") : '').
                ($partial ? $this->t("\nНе удалось загрузить часть назначенных объектов.", "\nSome assigned resources could not be loaded.")
                    : ($count?'':$this->t("\nНазначенных объектов нет.","\nNo assigned resources."))),$rows);
        });
    }

    private function operatorShow(string $target,bool $probe=false): void
    {
        $this->operatorLocked(function($c,$p)use($target,$probe){
            $row=$this->operatorResolve($c,$p,$probe?'diagnose':'view',$target);
            $buttons=[];
            foreach($row['actions'] as $a) if (AdminAccess::allows($c,$this->input['from'],$a,$target,$row['group'])) $buttons[]=$this->operatorButton($this->operatorTask($a,$target),"/op $a $target");
            $buttons[]=$this->operatorButton($this->t('Меню', 'Menu'),'/op');
            $text='<code>'.self::esc($target).'</code> · '.self::esc($row['name'])."\n".$row['summary'];
            $this->operatorNotice($text,$buttons);
        });
    }

    private function operatorPrepare(string $action,string $target,?string $input): void
    {
        $this->operatorLocked(function($c,$p)use($action,$target,$input){
            $row=$this->operatorResolve($c,$p,$action,$target);
            if (!in_array($action,$row['actions'],true)) throw new DomainException('Unavailable action');
            $questions=['create'=>$this->t('Введите подпись нового доступа', 'Enter a label for the new account'),'device'=>$this->t('Введите подпись устройства', 'Enter a device name'),'rename'=>$this->t('Введите новую подпись', 'Enter the new name'),
                'extend'=>$this->t('Введите новый оставшийся срок в днях', 'Enter the new number of days from today'),'quota'=>$this->t('Введите новую общую квоту в GiB', 'Enter the new total quota in GiB')];
            if ($input===null && isset($questions[$action])) {
                $r=$this->send($this->input['chat'],$questions[$action],reply:$questions[$action]);
                $this->stashReply($r,['callback'=>'operatorInput','args'=>[$action,$target],'actor_version'=>$this->adminVersion,'channel'=>$this->operatorChannel(),'start_message'=>$this->input['message_id']]); return;
            }
            $value=$this->operatorValue($action,$input,$p,$row);
            $token=$this->rememberAdminReview('operator_review',['action'=>$action,'target'=>$target,'value'=>$value,'fingerprint'=>$row['fingerprint'],'version'=>$this->adminVersion,'channel'=>$this->operatorChannel()]);
            $this->operatorNotice(self::esc($this->operatorTask($action,$target)).' · '.self::esc($row['name'])."\n<code>".self::esc($target).'</code>'.($input!==null?"\n".self::esc($input):''),
                [$this->operatorButton($this->t('Подтвердить', 'Confirm'),"/op apply $token"),$this->operatorButton($this->t('Отмена', 'Cancel'),"/op cancel $token")]);
        });
    }

    /** Privileged policy editor only in the verified owner's private Telegram conversation. */
    public function operatorCatalog(string $id, int $page): void
    {
        if (!$this->isOwner()) return;
        $config = $this->administrativeConfig();
        if (AdminAccess::role($config, $id) !== 'operator') return;
        $policy = AdminAccess::policy($config, $id);
        $pac = $this->getPacConf();
        $xray = $this->getXray();
        $rows = [];
        foreach ($pac['access_groups']['groups'] ?? [] as $key => $group) {
            $rows[] = $this->t('Группа', 'Group') . ' <code>' . self::esc((string) $key) . '</code> · ' . self::esc($group['name']);
        }
        foreach ($this->managedNodes($pac) as $key => $node) {
            $rows[] = $this->t('Нода', 'Node') . ' <code>' . self::esc((string) $key) . '</code> · ' . self::esc($node['name']);
        }
        $names = [];
        foreach ($this->uniqueGroupXrayClients($xray['inbounds'][0]['settings']['clients'] ?? []) as $key => [$index, $client]) {
            if (!isset($client['device_slot'])) $names['xr.' . $key] = $client['name'] ?? $client['email'] ?? (string) $index;
        }
        foreach ($xray['vpnbot_devices'] ?? [] as $key => $device) $names['device.' . $key] = $device['name'];
        foreach (['hy', ...array_keys(ManagedProtocol::NAMES)] as $kind) {
            foreach ($this->accessStore($kind)->read()['users'] as $key => $user) {
                if (!isset($user['xray_source'])) $names["$kind.$key"] = $user['name'];
            }
        }
        foreach ($names as $key => $name) {
            if (preg_match(AdminAccess::CLIENT, $key)) {
                $label = '<code>' . $key . '</code> · ' . self::esc(mb_substr($name, 0, 80));
                if (isset($pac['operator_restored_scope'][$id][$key]) && !in_array($key, $policy['clients'], true)
                    && $pac['operator_restored_scope'][$id][$key] === ($pac['access_groups']['members'][$key]['group'] ?? null)) {
                    $label .= $this->t(' · требуется повторное назначение', ' · reassignment required');
                }
                $rows[] = $label;
            }
        }
        $page = min(max(0, $page), max(0, (int) ceil(count($rows) / 15) - 1));
        $buttons = [$this->operatorButton($this->t('Изменить права', 'Edit permissions'), "/operatorSettings $id")];
        if ($page > 0) $buttons[] = $this->operatorButton('←', "/operatorCatalog $id " . ($page - 1));
        if (count($rows) > 15) $buttons[] = $this->operatorButton(($page + 1) . '/' . (int) ceil(count($rows) / 15), "/operatorCatalog $id $page");
        if (count($rows) > ($page + 1) * 15) $buttons[] = $this->operatorButton('→', "/operatorCatalog $id " . ($page + 1));
        $this->operatorNotice(implode("\n", array_slice($rows, $page * 15, 15)) ?: $this->t('Объектов нет.', 'No resources.'), $buttons);
    }

    public function operatorSettings(string $id): void
    {
        if (!$this->isOwner()) { $this->privateAdminNotice(); return; }
        $config=$this->administrativeConfig();
        if (AdminAccess::role($config,$id)!=='operator') return;
        $policy=AdminAccess::policy($config,$id);
        foreach (mb_str_split(json_encode($policy, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), 3000) as $part) {
            $this->operatorNotice('<pre>' . self::esc($part) . '</pre>');
        }
        $text=$this->t('Права оператора ','Operator policy ').'<code>'.$id.'</code>'
            ."\n".$this->t('Клиенты — устойчивые ID, группы и ноды — их ID. Права действий: ','Clients use stable IDs. Groups and nodes use their IDs. Available permissions: ').implode(', ',AdminAccess::ACTIONS)
            ."\n".$this->t('max_days — срок от сегодня, max_bytes — общая квота, max_places — число созданных мест. Даже после истечения срока место занято до удаления. recipients связывает ID клиента с Telegram ID получателя. Пример шаблона: ','max_days is a term from today; max_bytes is a total quota; max_places counts created places. Expired places are counted until removed. recipients maps client IDs to Telegram recipients. Template example: ')
            .'<code>"office":{"group":"0123456789","protocol":"device","route":"","recipient":"123"}</code>';
        $r=$this->send($this->input['chat'],$text,reply:$this->t('Полный JSON политики текстом или файлом','Full JSON policy as text or document'));
        $this->stashReply($r,['callback'=>'operatorSavePolicy','args'=>[$id,AdminAccess::version($config,$id)],'start_message'=>$this->input['message_id']]);
    }

    public function operatorSavePolicy(string $json,string $operator,string $version): void
    {
        if (!$this->isOwner()) return;
        try {
            if (!empty($this->input['file_id'])) {
                $file = $this->telegramGetFile((string) $this->input['file_id'])['result'] ?? [];
                if (!preg_match('~^documents/[A-Za-z0-9_.-]+$~D', $file['file_path'] ?? '') || ($file['file_size'] ?? 0) > 32768) {
                    throw new InvalidArgumentException('Invalid policy document');
                }
                $json = $this->telegramFile($file['file_path'], 32768);
                if (!is_string($json)) throw new InvalidArgumentException('Unavailable policy document');
            }
            $p=json_decode($json,true,16,JSON_THROW_ON_ERROR);
            if(!is_array($p) || strlen($json)>32768) throw new InvalidArgumentException('Invalid policy');
            AdminAccess::setPolicy(__DIR__.'/config.php',$this->input['from'],$operator,$p,$version);
            $this->operatorAudit('permissions',$operator,'updated');
            $this->operatorNotice($this->t('Полномочия обновлены.','Permissions updated.'));
        } catch(Throwable $e) { $this->operatorNotice($this->t('Политика недействительна или изменилась. Откройте форму заново.','Invalid or outdated policy. Reopen the form.')); }
    }
}
