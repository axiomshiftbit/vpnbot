<?php
require_once __DIR__ . '/ShadowrocketStore.php';
require_once __DIR__ . '/BotShadowrocketOnline.php';
require_once __DIR__ . '/BotShadowrocketBackup.php';

trait BotShadowrocket
{
    use BotShadowrocketOnline, BotShadowrocketBackup;

    private function shadowStore(bool $create = true): ?ShadowrocketStore
    {
        $path = dirname($this->storeFile()) . '/shadowrocket/store.sqlite';
        return $create || is_file($path) ? new ShadowrocketStore($path) : null;
    }

    private function shadowForget(string $source): void
    {
        try {
            $store = $this->shadowStore(false);
            if ($grant = $store?->grant($source)) $store->assign($source,null,0,$grant['id']);
        } catch (Throwable $e) { error_log('Shadowrocket cleanup failed'); }
    }

    private function shadowMaintain(array &$cache): void
    {
        try {
            $this->shadowStore(false)?->maintain(function ($ip) use (&$cache) {
                return $this->geoLookup($ip,$cache);
            });
        } catch (Throwable $e) { error_log('Shadowrocket log maintenance failed'); }
    }

    private function shadowBase(): ?string
    {
        $domain = $this->getPacConf()['domain'] ?? '';
        if (!is_string($domain) || !filter_var($domain,FILTER_VALIDATE_DOMAIN,FILTER_FLAG_HOSTNAME)
            || !str_contains($domain,'.') || filter_var($domain,FILTER_VALIDATE_IP)
            || !$this->nginxGetTypeCert() || !$this->key) return null;
        $hash = $this->getHashBot();
        return preg_match('/^[a-z0-9]{1,64}$/iD',$hash) ? 'https://' . $domain . '/pac' . $hash . '/sr/' : null;
    }

    private function shadowClient(string $source): ?array
    {
        $clients = $this->getXray()['inbounds'][0]['settings']['clients'] ?? [];
        return $this->uniqueGroupXrayClients($clients)[$source] ?? null;
    }

    private function shadowEligible(int $index, array $client): bool
    {
        $pac = $this->getPacConf();
        return is_array($pac) && !empty($client['id']) && empty($client['off']) && empty($client['traffic_off'])
            && empty($client['device_slot']) && empty($client['exit_relay'])
            && (empty($client['time']) || (int)$client['time'] > time())
            && !$this->subscriptionDeviceLimit($client,$pac) && $this->protocolModuleEnabled('xray')
            && $this->operatorRouteAllowed($client,$pac,$client['operator_route'] ?? '')
            && !$this->xrayQuotaUnavailableOrExhausted($client,$index);
    }

    // Не меняем глобальный real_ip_header. Только на маршруте SR принимаем адрес
    // из PROXY, который отправил локальный Xray на штатный PROXY-listener.
    public static function nginxShadowrocketPeer(string $text): string
    {
        if (!str_contains($text,'$vpnbot_sr_peer {')) {
            $block = <<<'NGINX'
    map "$realip_remote_addr|$server_addr|$server_port|$uri" $vpnbot_sr_peer {
        default $remote_addr;
        ~^10\.10\.0\.9\|10\.10\.0\.2\|443\|/pac[0-9A-Za-z]*/sr/ $proxy_protocol_addr;
    }

NGINX;
            $text = (string)preg_replace_callback('~^http[ \t]*\{\r?\n~m',fn($m)=>$m[0] . $block,$text,1);
        }
        if (!str_contains($text,'$vpnbot_sr_peer {')) return $text;
        return (string)preg_replace_callback('~^([ \t]*(?:\#[ \t]*)?)location[ \t]+/pac[0-9A-Za-z]*[ \t]*\{\r?\n.*?^\1\}~ms',
            static fn($m)=>str_replace('proxy_set_header X-Real-IP $remote_addr;','proxy_set_header X-Real-IP $vpnbot_sr_peer;',$m[0]),$text);
    }

    private function srLocalReality(array $xray, array $pac): bool
    {
        $stream = $xray['inbounds'][0]['streamSettings'] ?? [];
        $rs = $stream['realitySettings'] ?? [];
        return ($pac['transport'] ?? '')==='Reality' && ($stream['security'] ?? '')==='reality'
            && ($stream['sockopt']['acceptProxyProtocol'] ?? false)===true
            && empty($rs['xver']) && empty($pac['reality']['xver'])
            && self::realityDest($rs)==='10.10.1.2:443'
            && $this->realitySelfDest((string) ($pac['reality']['destination'] ?? '10.10.1.2:443'), $pac, 0)==='10.10.1.2:443';
    }

    private function srEnableProxy(): void
    {
        $ok = $this->withLock('xray',function () {
            $xray = $this->getXray();
            $pac = $this->getPacConf();
            if (!$this->shadowOwner() || !$this->srLocalReality($xray,$pac)) return false;
            $rs = &$xray['inbounds'][0]['streamSettings']['realitySettings'];
            unset($rs['target']);
            $rs['xver'] = $pac['reality']['xver'] = 1;
            $rs['dest'] = $pac['reality']['destination'] = '10.10.0.2:443';
            $this->commitPacXray($pac,['reality'],fn()=>$this->restartXray($xray));
            return true;
        },5);
        if (!$ok) throw new DomainException($this->t('Обновите журнал и проверьте настройки REALITY','Refresh the log and check REALITY settings'));
    }

    private static function shadowIp(array $server): string
    {
        $ip = $server['REMOTE_ADDR'] ?? '';
        if (in_array($ip, ['10.10.0.2','10.10.1.2'], true)) $ip = $server['HTTP_X_REAL_IP'] ?? '';
        if (!is_string($ip) || !filter_var($ip,FILTER_VALIDATE_IP)) return '';
        return inet_ntop(inet_pton($ip));
    }

    public function shadowHttp(string $path): void
    {
        $this->subSecurityHeaders();
        header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
        header('Content-Type: text/plain; charset=utf-8');
        $method = $_SERVER['REQUEST_METHOD'] ?? '';
        http_response_code(404);
        if (!self::subscriptionHttps($_SERVER) || !in_array($method,['GET','HEAD'],true) || ($_SERVER['QUERY_STRING'] ?? '') !== '') return;
        try {
            $store = $this->shadowStore(false);
            $grant = $store?->authenticate($path, $this->key);
            if (!$grant) { $this->subRateLimit('', 'sr-miss'); return; }
            $list = str_ends_with($path, '.list');
            $this->subRateLimit($grant['id'], $list ? 'sr-list' : 'sr-conf');
            $base = $this->shadowBase();
            if (!$base) return;
            // Без общей блокировки xray: публичная загрузка не задерживает
            // операции администратора. Клиента берём из снимка xray.json (чтение
            // под общим замком файла), а download() заново проверяет доступ под
            // замком хранилища. Удаление клиента отзывает доступ после записи
            // xray.json, поэтому гонка даёт либо 404, либо профиль до удаления.
            $found = $this->shadowClient($grant['source']);
            $label = $found && $this->shadowEligible(...$found) ? mb_substr($this->xrayClientLabel($found[1]),0,64) : null;
            $body = $store->download($grant,$path,$this->key,$base,$label,self::shadowIp($_SERVER),$method === 'HEAD');
            if (!is_string($body)) return;
            header('Content-Disposition: inline; filename="' . ($list ? 'rules.list' : 'profile.conf') . '"');
            http_response_code(200);
            if ($method === 'GET') echo $body;
        } catch (Throwable $e) {
            error_log('Shadowrocket download unavailable');
        }
    }

    private function shadowOwner(): bool
    {
        return !$this->transport && $this->admin && $this->adminRole === 'owner' && $this->administrativeOwner();
    }

    private static function srButton(string $text, string $data): array
    {
        return ['text'=>$text,'callback_data'=>$data];
    }

    private function srScreen(string $text, array $rows = [], string $back = '/sr'): void
    {
        $rows[] = [self::srButton($this->i18n('back'),$back)];
        if ($this->xrayActionSource && preg_match('~^/(?:srXr|userXr) (\d+)~',$back,$m)) {
            $rows = $this->xrayIdentityButtons($rows, ['inbounds'=>[['settings'=>['clients'=>[
                (int)$m[1]=>['protocol_source'=>$this->xrayActionSource],
            ]]]]]);
        }
        $this->update($this->input['chat'],$this->input['message_id'],$text,$rows);
    }

    private static function srPages(array &$rows, int $page, int $count, string $route): void
    {
        $nav = [];
        if ($page > 0) $nav[] = self::srButton('←', $route . ($page - 1));
        if ($count>6) $nav[] = self::srButton(($page+1) . '/' . (int)ceil($count/6),$route . $page);
        if ($count > ($page+1)*6) $nav[] = self::srButton('→', $route . ($page + 1));
        if ($nav) $rows[] = $nav;
    }

    private function srConfirm(array $action, string $message, string $back): void
    {
        $nonce = bin2hex(random_bytes(8));
        $this->sessionApply(function () use ($action,$nonce) {
            $_SESSION['sr_confirm'] = [$nonce,time()+300,$this->input['from'],$this->adminVersion,$action];
        });
        $this->srScreen($message,[[self::srButton($this->i18n('confirm yes'),"/sr yes $nonce")]],$back);
    }

    private function srConfirmed(ShadowrocketStore $store, string $nonce): void
    {
        $action = $this->sessionApply(function () use ($nonce) {
            [$saved,$expiry,$actor,$version,$args] = $_SESSION['sr_confirm'] ?? ['',0,null,null,null];
            if (!$saved || !hash_equals($saved,$nonce) || $expiry < time() || $actor !== $this->input['from'] || $version !== $this->adminVersion) {
                throw new DomainException(Lang::t('Обновите меню', 'Refresh the menu'));
            }
            unset($_SESSION['sr_confirm']);
            return $args;
        });
        if ($action[0] === 'grant') {
            [, $index,$source,$profile,$days,$previous,$rev] = $action;
            $ok = $this->withLock('xray',function () use ($index,$source,$profile,$days,$previous,$store,$rev) {
                [$current,$client] = $this->shadowClient($source) ?? [null,null];
                if ($index !== $current || $store->revision() !== $rev || ($profile && (!$this->shadowBase() || !$this->shadowEligible($index,$client)))) return false;
                $expires = $days ? time()+$days*86400 : 0;
                if ($days && !empty($client['time'])) $expires = min($expires,(int)$client['time']);
                $store->assign($source,$profile,$expires,$previous,$rev);
                return true;
            });
            if (!$ok) throw new DomainException(Lang::t('Обновите карточку', 'Refresh the client card'));
            $this->xrayActionSource = $source;
            $this->srClientScreen($store,$index,[]);
            return;
        }
        if ($action[0] === 'proxy') {
            $this->srEnableProxy();
            $this->srLog($store,[$action[1]]);
            return;
        }
        if ($action[0] === 'clear') {
            $store->clear($action[1]);
            $this->srLog($store,[$action[1] ?: '-']);
            return;
        } elseif ($action[0] === 'wipe') {
            $store->wipe($action[1]);
        } elseif ($action[0] === 'unlink') {
            $store->editSource($action[1],'remove');
            $this->srOnline($store,'sources',[]);
            return;
        } else {
            [, $stamp,$op,$name] = $action;
            $store->change($stamp,$op,[],$name);
        }
        $this->srHome($store,0);
    }

    private function srTotals(array $total): string
    {
        return $this->t('📄 Конфигурации','📄 Configurations') . ' — <b>' . $total['profiles'] . "</b>\n"
            . $this->t('📋 Списки правил','📋 Rule lists') . ' — <b>' . $total['lists'] . "</b>\n"
            . $this->t('Всего скачиваний','Total downloads') . ' — <b>' . ($total['profiles']+$total['lists']) . "</b>\n";
    }

    private function srRefresh(string $route): array
    {
        return self::srButton($this->t('🔄 Обновить','🔄 Refresh'),$route);
    }

    private function srClientScreen(ShadowrocketStore $store, int $index, array $args): void
    {
        $source = $this->xrayActionSource;
        [$current,$client] = $source ? ($this->shadowClient($source) ?? [null,null]) : [null,null];
        if ($index !== $current) { $this->staleXrayAction(); return; }
        $back = "/srXr $index";
        $grant = $store->grant($source);
        $base = $this->shadowBase();
        $allowed = $this->shadowEligible($index,$client);
        $text = "<b>🚀 Shadowrocket</b>\n👤 " . self::esc($this->xrayClientLabel($client)) . "\n\n";
        $link = '';
        if ($grant) {
            $text .= $this->t('<b>📄 Конфигурация</b>','<b>📄 Configuration</b>') . "\n<code>" . self::esc($grant['profile']) . "</code>\n";
            if (!ShadowrocketStore::active($grant)) $text .= $this->t('⏳ Срок ссылки истёк','⏳ Link expired');
            elseif ($allowed && $base) {
                $text .= $this->t('🟢 Ссылка активна','🟢 Active link');
                $link = $base . ShadowrocketStore::path($grant,$this->key);
            } else $text .= $this->t('⛔ Ссылка недоступна','⛔ Link unavailable');
            $text .= "\n" . ($grant['expires'] ? $this->t('📅 До ','📅 Until ') . date('d.m.Y H:i:s T',$grant['expires'])
                : $this->t('♾ Бессрочно','♾ No expiry')) . "\n\n";
        }
        $text .= $this->t('<b>📊 Скачивания с последней очистки</b>','<b>📊 Downloads since last reset</b>') . "\n"
            . $this->srTotals($store->totals($source)) . "\n";
        if ($link) {
            $text .= $this->t('<b>🔗 Ссылка на конфигурацию</b>','<b>🔗 Configuration link</b>') . "\n<code>" . self::esc($link) . "</code>\n\n"
                . $this->t("Добавьте ссылку в раздел конфигураций Shadowrocket.\n⚠️ Любой обладатель ссылки может скачать конфигурацию и её списки.",
                    "Add the link in Shadowrocket under Config.\n⚠️ Anyone with the link can download the configuration and its lists.") . "\n\n";
        }
        $rows = [];
        $op = $args[0] ?? '';
        $profiles = $store->profiles();
        $page = $op==='page' ? min(max(0,(int)($args[1] ?? 0)),max(0,intdiv(count($profiles)-1,6))) : 0;
        if ($op === 'revoke' && $grant) {
            $this->srConfirm(['grant',$index,$source,null,0,$grant['id'],$store->revision()],
                $this->t('Отозвать ссылку и доступ ко всем её спискам?', 'Revoke this link and its lists?'),$back);
            return;
        }
        if (!$base) $text .= $this->t('Нужны домен и HTTPS.','Domain and HTTPS required.');
        elseif (!$allowed) $text .= $this->t('Проверьте доступ, срок, квоту и HWID.','Check access, expiry, quota and HWID.');
        else {
            if (!$profiles) $text .= $this->t('Сначала примените конфигурацию.','Publish a configuration first.');
            else $text .= $this->t('<b>Выберите конфигурацию</b>','<b>Select a configuration</b>');
            if (in_array($op,['pick','set'],true)) {
                $file = self::srFind($profiles,$args[1] ?? '');
                $page = intdiv(array_search($file,$profiles,true),6);
                $duration = $args[2] ?? '';
                $options = ['7','30','90','365'];
                $forever = $this->t('♾ Бессрочно','♾ No expiry');
                if ($op==='set' && in_array($duration,[...$options,'0'],true)) {
                    $period = $duration==='0' ? $forever : $duration . $this->t(' дн.',' days');
                    $this->srConfirm(['grant',$index,$source,$file,(int)$duration,$grant['id'] ?? null,$store->revision()],
                        self::esc($file) . "\n" . $period . "\n\n" . $this->t('Ссылка доступна, пока действует доступ клиента. Выдать новую ссылку? Прежняя перестанет работать.',
                            'Client access must remain active. Issue a new link? The previous one will stop working.'),"$back pick {$args[1]}");
                    return;
                }
                $days = array_map(fn($d)=>self::srButton($d,"$back set {$args[1]} $d"),$options);
                $this->srScreen(self::esc($file) . "\n" . $this->t('Срок в днях','Days'),
                    [$days,[self::srButton($forever,"$back set {$args[1]} 0")]],$page ? "$back page $page" : $back);
                return;
            }
            foreach (array_slice($profiles,$page*6,6) as $file) {
                $rows[] = [self::srButton('＋ ' . $file, "$back pick " . ShadowrocketProfile::id($file))];
            }
            self::srPages($rows,$page,count($profiles),"$back page ");
        }
        $rows[] = [self::srButton($this->t('📊 Статистика','📊 Statistics'),"/sr stats $source"),
            self::srButton($this->t('📋 Журнал','📋 Log'),"/sr log $source")];
        $actions = [$this->srRefresh("$back page $page")];
        if ($grant) $actions[] = self::srButton($this->t('🚫 Отозвать ссылку','🚫 Revoke link'),"$back revoke");
        $rows[] = $actions;
        $this->srScreen($text,$rows,"/userXr $index");
    }

    private static function srFind(array $names, string $id): string
    {
        foreach ($names as $name) if (ShadowrocketProfile::id($name) === $id) return $name;
        throw new DomainException(Lang::t('Файл изменился', 'File changed'));
    }

    private function srDraftIssue(array $files, array $current, string $stamp, array &$rows): string
    {
        try {
            ShadowrocketProfile::validate($files);
            return '';
        } catch (DomainException $e) {
            $issue = $this->t('⚠️ Черновик пока нельзя применить.','⚠️ Cannot publish this draft yet.') . "\n";
            $missing = [];
            foreach (ShadowrocketProfile::validate($files,false) as $profile=>$lists)
                foreach ($lists as $file) if (!isset($files[$file])) $missing[$file][] = $profile;
            if (!$missing) return $issue . self::esc($e->getMessage());
            foreach (array_slice($missing,0,5,true) as $file=>$profiles) {
                $issue .= '<code>' . self::esc($file) . '</code>' . $this->t(' нужен для ',' required by ')
                    . self::esc(implode(', ',array_slice($profiles,0,3))) . (count($profiles)>3?'…':'') . "\n";
                if (isset($current[$file])) $rows[] = [self::srButton($this->t('↩ Вернуть ','↩ Restore ') . $file,
                    "/sr recover $stamp " . ShadowrocketProfile::id($file))];
            }
            if (count($missing)>5) $issue .= $this->t('Всего отсутствует списков — ','Total missing lists — ') . count($missing) . "\n";
            return $issue . $this->t('Верните или загрузите недостающие списки. Чтобы удалить список, сначала загрузите конфигурацию без ссылки на него.',
                'Restore or upload the missing lists. To remove a list, upload the configuration without its reference first.');
        }
    }

    private function srHome(ShadowrocketStore $store, int $page): void
    {
        $stamp = $store->stamp();
        $draft = $store->draft();
        $current = $store->files();
        $files = $draft ? $store->files(0) : $current;
        $conf = count(array_filter(array_keys($files),fn($n)=>str_ends_with($n,'.conf')));
        $text = "<b>🚀 Shadowrocket</b> · v" . $store->revision() . "\n\n"
            . ($draft ? $this->t('<b>✏️ Файлы черновика</b>','<b>✏️ Draft files</b>') : $this->t('<b>📂 Загруженные файлы</b>','<b>📂 Uploaded files</b>'))
            . "\n" . $this->t('Конфигурации','Configurations') . " — $conf\n" . $this->t('Списки правил','Rule lists') . ' — ' . (count($files)-$conf)
            . "\n" . $this->t('Общий размер','Total size') . ' — ' . self::datHumanSize(array_sum(array_map('strlen',$files)))
            . "\n\n" . $this->srOnlineSummary($store) . "\n\n" . $this->t('<b>📊 Скачивания с последней очистки</b>','<b>📊 Downloads since last reset</b>')
            . "\n" . $this->srTotals($store->totals(''));
        $rows = [
            [self::srButton($this->t('📥 Загрузить','📥 Upload'),"/sr upload $stamp"),self::srButton($this->t('🌐 Онлайн','🌐 Online'),'/sr online')],
            [self::srButton($this->t('📦 Экспорт ZIP','📦 Export ZIP'),"/sr zip $stamp"),self::srButton($this->t('🗑 Удалить всё','🗑 Delete all'),"/sr wipe $stamp")],
            [self::srButton($this->t('📊 Статистика','📊 Statistics'),'/sr stats -'),self::srButton($this->t('📋 Общий журнал','📋 All downloads'),'/sr log -')],
            [$this->srRefresh("/sr page $page"),self::srButton($this->t('📖 Справка','📖 Help'),'/sr help')],
        ];
        if ($draft) {
            $text .= "\n" . $this->t('Черновик. Действующие ссылки пока выдают прежние правила.',
                'Draft. Existing links still serve the previous rules.') . "\n";
            $removed = array_keys(array_diff_key($current,$files));
            if ($removed) $text .= $this->t('Убрано','Removed') . ' · ' . self::esc(implode(', ',array_slice($removed,0,6))) . ' (' . count($removed) . ")\n";
            $issue = $this->srDraftIssue($files,$current,$stamp,$rows);
            if ($issue!=='') $text .= "\n" . $issue;
            $rows[] = [self::srButton($this->t('Применить черновик','Publish draft'),"/sr publish $stamp")];
            $rows[] = [self::srButton($this->t('Удалить черновик','Discard draft'),"/sr discard $stamp")];
        }

        $page = min(max(0,$page),max(0,intdiv(count($files)-1,6)));
        foreach (array_slice($files,$page*6,6,true) as $name=>$raw) {
            $prefix = !isset($current[$name]) ? '+ ' : ($current[$name] === $raw ? '' : '✎ ');
            $rows[] = [self::srButton($prefix . $name,'/sr file ' . $stamp . ' ' . ShadowrocketProfile::id($name))];
        }
        self::srPages($rows,$page,count($files),'/sr page ');
        if (!$draft) foreach (array_slice($store->history(),1,null,true) as $rev=>$created) {
            $rows[] = [self::srButton('↶ v' . $rev . ' · ' . date('d.m.Y H:i T',$created),"/sr rollback $stamp $rev")];
        }
        $this->srScreen($text,$rows,'/xray');
    }

    private function srLog(ShadowrocketStore $store, array $args, bool $stats = false): void
    {
        [$id,$d,$filter,$p] = array_pad($args,4,'');
        $days = ($stats && $d==='0') ? 0 : (in_array((int)$d,[1,7,30,90],true) ? (int)$d : 90);
        $filter = !$stats && in_array($filter,['conf','list','deny'],true) ? $filter : 'all';
        $page = min(max(0,(int)$p),999999);
        $source = $profile = '';
        $back = '/sr';
        $text = '<b>' . ($stats ? $this->t('📊 Статистика Shadowrocket','📊 Shadowrocket statistics')
            : $this->t('📋 Журнал скачиваний','📋 Download log')) . "</b>\n";
        if (preg_match('/^[a-f0-9]{32}$/D',$id)) {
            $source = $id;
            $found = $this->shadowClient($source);
            if ($found) {
                $this->xrayActionSource = $source;
                $back = '/srXr ' . $found[0];
            }
            $text .= '👤 ' . ($found ? self::esc($this->xrayClientLabel($found[1])) : $this->t('Удалённый клиент','Removed client')) . "\n";
        } elseif ($id !== '-') {
            $profile = self::srFind($store->profiles(),$id);
            $text .= '📄 <code>' . self::esc($profile) . "</code>\n";
            if (!$store->draft() || isset($store->files(0)[$profile])) $back = "/sr file {$store->stamp()} $id";
        }
        $text .= '📅 ' . ($days ? $days . $this->t(' дн.',' days') : $this->t('С последней очистки','Since last reset')) . ' · ' . date('T') . "\n\n";
        [$summary,$events] = $stats ? $store->stats($source,$profile,$days,$page) : $store->log($source,$profile,$days,$filter,$page);
        if ($page && !$events) {
            $this->srLog($store,[$id,(string)$days,$filter,0],$stats);
            return;
        }
        $total = $stats && !$days && !$profile ? $store->totals($source) : $summary;
        if ($filter!=='all') $text .= $this->t("По выбранному фильтру\n","Selected filter\n");
        $text .= $this->srTotals($total) . $this->t('⛔ Отказов','⛔ Denied') . ' — ' . $summary['denied'] . "\n";
        if ($stats) {
            if (!$days && !$profile) {
                $missing = ($total['profiles']+$total['lists'])-($summary['profiles']+$summary['lists']);
                if ($missing>0) $text .= $this->t('В том числе без детализации по файлам — ','Of these, earlier downloads without details — ') . $missing . "\n";
            }
            $text .= $this->t('Уникальных файлов','Unique files') . ' — ' . $summary['n'] . "\n";
            if ($summary['last']) $text .= $this->t('Последнее скачивание — ','Last download — ') . date('d.m.Y H:i:s',$summary['last']) . "\n";
            $kind = '';
            foreach ($events as $row) {
                if ($kind!==$row['kind']) {
                    $kind = $row['kind'];
                    $text .= "\n<b>" . ($kind==='conf' ? $this->t('📄 Конфигурации','📄 Configurations') :
                        $this->t('📋 Списки правил','📋 Rule lists')) . "</b>\n";
                }
                $text .= '<code>' . self::esc($row['name']) . '</code> — <b>' . $row['hits'] . "</b>\n";
            }
        } else {
            $text .= $this->srEventLines($events);
        }
        if (!$events) $text .= "\n" . $this->t('Записей нет.','No entries.');
        $route = ($stats ? '/sr stats ' : '/sr log ') . $id;
        $rows = [[]];
        foreach ([1,7,30,90] as $n) $rows[0][] = self::srButton(($days===$n?'• ':'') . $n . $this->t(' дн.',' d'),"$route $n $filter");
        if ($stats) $rows[] = [self::srButton(($days?'':'• ') . $this->t('С последней очистки','Since last reset'),"$route 0")];
        else foreach (['all'=>$this->t('Все','All'),'conf'=>$this->t('Конфиги','Configs'),'list'=>$this->t('Списки','Lists'),'deny'=>$this->t('Отказы','Denied')] as $key=>$label) {
            $rows[1][] = self::srButton(($key===$filter?'• ':'') . $label,"$route $days $key");
        }
        self::srPages($rows,$page,$summary['n'],"$route $days $filter ");
        $rows[] = [$this->srRefresh("$route $days $filter $page"),self::srButton(
            $stats ? $this->t('📋 Журнал','📋 Log') : $this->t('📊 Статистика','📊 Statistics'),
            ($stats ? '/sr log ' : '/sr stats ') . $id . ' ' . ($days ?: 90))];
        if (!$stats && $this->srLocalReality($this->getXray() ?: [],$this->getPacConf() ?: [])) {
            $rows[] = [self::srButton($this->t('Передавать IP клиента','Forward client IP'),"/sr proxy $id")];
        }
        if (!$profile && !$stats) $rows[] = [self::srButton($this->t('🗑 Очистить журнал','🗑 Clear log'),"/sr clear $id")];
        $this->srScreen($text,$rows,$back);
    }

    private function srEventLines(array $events): string
    {
        $cache = $this->getGeoCache();
        $clients = $this->uniqueGroupXrayClients($this->getXray()['inbounds'][0]['settings']['clients'] ?? []);
        $text = $last = '';
        foreach ($events as $row) {
            $day = date('d.m.Y',$row['ts']);
            if ($last!==$day) $text .= "\n<b>$day</b>\n";
            $last = $day;
            $user = $clients[$row['source']][1] ?? null;
            $label = $row['label'] ?: ($user ? $this->xrayClientLabel($user) : $this->t('Удалённый клиент','Removed client'));
            $text .= "\n" . ($row['ok'] ? '✅' : '⛔') . ' <b>' . date('H:i:s',$row['ts']) . ' · ' . self::esc(mb_substr($label,0,64)) . "</b>\n";
            if (!$row['ok']) $text .= $this->t("Доступ отклонён\n","Access denied\n");
            if ($row['kind']==='list') $text .= $this->t('📋 Список','📋 List') . ' · <code>' . self::esc($row['file'] ?: '—') . "</code>\n";
            $text .= $this->t('📄 Конфигурация','📄 Configuration') . ' · <code>' . self::esc($row['profile']) . "</code>\n";
            $ip = $row['ip'];
            if (!$ip || in_array($ip,['10.10.1.9','10.10.0.9','10.10.0.10'],true)) {
                $text .= $this->t("IP клиента недоступен\n","Client IP unavailable\n");
                continue;
            }
            $geo = $row['org'] === null ? $this->geoLookup($ip,$cache,true) : $row;
            $text .= $this->countryFlag($geo['country'] ?? '') . ' <code>' . self::esc($ip) . '</code>'
                . (!empty($geo['org']) ? ' · ' . self::esc(mb_substr($geo['org'],0,60)) : '') . "\n";
        }
        return $text;
    }

    private function shadowReply($message, string $stamp, string $old): void
    {
        if (!$this->shadowOwner()) return;
        try {
            $store = $this->shadowStore();
            if ($old !== '') {
                $store->change($stamp,'rename',[],$old,trim((string)$message));
            } else {
                $id = $this->input['file_id'] ?? '';
                $filename = $this->input['file_name'] ?? '';
                if (!$id || !$filename) throw new DomainException('.conf / .list / .zip');
                $file = $this->telegramGetFile($id);
                $result = $file['result'] ?? [];
                $size = $result['file_size'] ?? 0;
                if (empty($file['ok']) || empty($result['file_path']) || $size > ShadowrocketProfile::MAX_BYTES) throw new DomainException('Telegram · 8 MiB');
                $data = $this->telegramFile($result['file_path'],ShadowrocketProfile::MAX_BYTES);
                if ($data === false || ($size && $size !== strlen($data))) throw new DomainException('Telegram · ZIP / UTF-8');
                $files = ShadowrocketProfile::upload($filename,$data);
                if (!$this->shadowOwner()) return;
                $store->change($stamp,'upload',$files);
            }
            $this->srHome($store,0);
        } catch (Throwable $e) { $this->srError($e); }
    }

    private function srError(Throwable $e, string $back = '/sr'): void
    {
        $message = $e instanceof DomainException ? self::esc($e->getMessage()) : $this->t('Операция не выполнена. Проверьте состояние и повторите.',
            'Operation failed. Check the status and retry.');
        $this->srScreen('Shadowrocket · ' . $message,[],$back);
    }

    private function shadowAction(string $callback): void
    {
        if (!$this->shadowOwner()) return;
        try {
            $store = $this->shadowStore();
            $args = explode(' ',$callback);
            $route = array_shift($args);
            if ($route!=='/sr' || ($args[0] ?? '')!=='yes') {
                $this->sessionApply(static function () { unset($_SESSION['sr_confirm']); });
            }
            if ($route === '/srXr') {
                $index = (int)array_shift($args);
                try { $this->srClientScreen($store,$index,$args); }
                catch (DomainException $e) { $this->srError($e,"/srXr $index"); }
                return;
            }
            $op = array_shift($args) ?? '';
            [$stamp,$id] = array_pad($args,2,'');
            if ($op === 'yes') { $this->srConfirmed($store,$stamp); return; }
            if ($op === 'help') {
                $this->srScreen($this->t(
                    "<b>🚀 Shadowrocket · iOS</b>\n\n<b>📥 Локальные файлы</b>\nЗагрузите .conf и все его .list по одному или в ZIP без папок до 8 МиБ. Новый файл с тем же именем заменит его в черновике. Допускаются [General] и [Rule] с FINAL.\n\nПримените черновик, когда все списки на месте. Перед удалением списка уберите ссылки на него из RULE-SET и DOMAIN-SET. «Экспорт ZIP» сохраняет комплект без персональных ссылок бота.\n\n<b>🌐 Онлайн</b>\nДобавьте публичную ссылку GitHub. Бот загрузит конфигурацию и её списки. Общий график действует для всех включённых источников. Конфликтующие изменения откладываются.\n\n<b>💾 Резервная копия бота</b>\nРабочие файлы и черновик восстанавливаются отдельно. Черновик остаётся неопубликованным. Источники GitHub включите вручную в «Онлайн». При прежнем ключе и адресе бота ссылки вернутся на дату копии, включая отозванные позже. Сроки не продлеваются. В старых копиях ссылок нет.\n\n<b>🔗 Доступ клиента</b>\nОткройте карточку клиента VLESS → Shadowrocket. Выберите конфигурацию и срок. Бессрочная ссылка работает, пока активен клиент. В приложении добавьте ссылку в разделе конфигураций, обновите и выберите профиль. VPN добавляется отдельно. При HWID выдача закрыта.\n\n<b>🔒 Конфиденциальность</b>\nПередавайте ссылку лично. Её обладатель может скачать правила. Отзыв блокирует будущие загрузки. Сохранённые копии остаются на устройстве.\n\nЖурнал хранит IP 90 дней. Для определения страны и провайдера публичный IP передаётся ipinfo.io при отсутствии записи в кэше.",
                    "<b>🚀 Shadowrocket · iOS</b>\n\n<b>📥 Local files</b>\nUpload .conf and all referenced .list files separately or in a flat ZIP up to 8 MiB. Matching names replace draft files. Use [General] and [Rule] with FINAL.\n\nPublish when all lists are present. Before deleting a list, remove its RULE-SET and DOMAIN-SET references. Export ZIP saves the files without personal bot links.\n\n<b>🌐 Online</b>\nAdd a public GitHub link. The bot downloads the configuration and its lists. One schedule applies to all enabled sources. Conflicting changes are deferred.\n\n<b>💾 Bot backup</b>\nLive files and the draft are restored separately. The draft stays unpublished. Enable GitHub sources manually under Online. With the same bot key and address, links revert to the backup date, including links revoked later. Expiry dates stay the same. Older backups have no links.\n\n<b>🔗 Client access</b>\nOpen the VLESS client card → Shadowrocket and choose a file and duration. Links without expiry still require active client access. Add the link under Config, refresh and select the profile. Add VPN connections separately. HWID clients are excluded.\n\n<b>🔒 Privacy</b>\nShare links privately. Anyone with the link can download the rules. Revocation blocks future downloads. Existing copies stay on the device.\n\nIP history is retained for 90 days. Uncached public IPs are sent to ipinfo.io for country and provider."
                ));
                return;
            }
            if ($op === 'log' || $op === 'stats') { $this->srLog($store,$args,$op==='stats'); return; }
            if (in_array($op,['online','sources','source','add','check','pause','resume','unlink','period','runs','run','summary'],true)) {
                try { $this->srOnline($store,$op,$args); }
                catch (Throwable $e) { $this->srError($e,'/sr online'); }
                return;
            }
            if ($op==='proxy' && preg_match('~^(?:-|[a-f0-9]{16}|[a-f0-9]{32})$~D',$stamp)) {
                $this->srConfirm(['proxy',$stamp],$this->t(
                    "Включить PROXY protocol для локального сайта REALITY?\n\nXray передаст IP при новых скачиваниях. Параметр xver изменится на 1 для локального сайта, возможен краткий перезапуск Xray. Старые записи останутся без исходного IP.",
                    "Enable PROXY protocol for the local REALITY site?\n\nXray will forward client IPs for new downloads. This sets xver to 1 for the local site and may briefly restart Xray. Earlier IPs cannot be recovered."),"/sr log $stamp");
                return;
            }
            if ($op === 'clear' && preg_match('~^(?:-|[a-f0-9]{32})$~D',$stamp)) {
                $this->srConfirm(['clear',$stamp==='-'?'':$stamp],$stamp==='-' ?
                    $this->t('Удалить весь журнал и все счётчики?', 'Clear all events and counters?') :
                    $this->t('Очистить журнал и счётчики клиента?', 'Clear client events and counters?'),"/sr log $stamp");
                return;
            }
            if ($op === '' || $op === 'page') { $this->srHome($store,(int)$stamp); return; }
            if ($stamp !== $store->stamp()) throw new DomainException(Lang::t('Обновите меню', 'Refresh the menu'));
            $files = $store->files($store->draft() ? 0 : null);
            $name = in_array($op,['file','rename','delete'],true) ? self::srFind(array_keys($files),$id) : '';
            if ($op==='recover' && $store->draft()) {
                $current = $store->files();
                $file = self::srFind(array_keys(array_diff_key($current,$files)),$id);
                $store->change($stamp,'upload',[$file=>$current[$file]]);
                $this->srHome($store,0);
                return;
            }
            if ($op==='publish' && $store->draft()) {
                $rows = [];
                $issue = $this->srDraftIssue($files,$store->files(),$stamp,$rows);
                if ($issue!=='') {
                    $rows[] = [self::srButton($this->t('📥 Загрузить','📥 Upload'),"/sr upload $stamp")];
                    $this->srScreen($issue,$rows);
                    return;
                }
            }
            if ($op==='wipe') {
                $count = count($files+$store->files());
                $sources = count($store->sources());
                $this->srConfirm(['wipe',$store->wipeStamp()],$this->t(
                    "Удалить все конфигурации и списки?\n\nФайлов — $count\nИсточников — $sources\n\nЧерновик и версии будут удалены, все ссылки отозваны. Журнал сохранится.",
                    "Delete all configurations and lists?\n\nFiles — $count\nSources — $sources\n\nThis removes drafts and versions and revokes all links. Logs are kept."),'/sr');
                return;
            }
            if ($op==='zip') {
                if ($store->draft() && !$id) {
                    $this->srScreen($this->t('📦 Выберите версию для экспорта','📦 Select a version to export'),[
                        [self::srButton($this->t('Рабочая версия','Published'),"/sr zip $stamp current"),
                         self::srButton($this->t('Черновик','Draft'),"/sr zip $stamp draft")]]);
                    return;
                }
                $draft = $id==='draft';
                $archive = ShadowrocketProfile::archive($store->files($draft ? 0 : null));
                if (!$this->shadowOwner()) return;
                $filename = 'shadowrocket-' . ($draft?'draft':'v'.$store->revision()) . '.zip';
                $sent = $this->sendFile($this->input['chat'],new CURLStringFile($archive,$filename,'application/zip'));
                if (empty($sent['ok'])) throw new DomainException($this->t('Не удалось отправить ZIP','Could not send ZIP'));
                $this->srHome($store,0);
                return;
            }
            if ($op === 'file') {
                $rows = [[self::srButton($this->t('Переименовать','Rename'),"/sr rename $stamp $id"),
                    self::srButton($this->t('Убрать','Remove'),"/sr delete $stamp $id")]];
                $text = self::esc($name) . ' · ' . strlen($files[$name]) . " B\n";
                $deps = ShadowrocketProfile::validate($files,false);
                $related = $deps[$name] ?? array_keys(array_filter($deps,fn($names)=>in_array($name,$names,true)));
                $text .= (isset($deps[$name]) ? $this->t('Списки','Lists') : $this->t('Используется','Used by'))
                    . ' (' . count($related) . ")\n" . self::esc(implode("\n",array_slice($related,0,36)));
                if (in_array($name,$store->profiles(),true)) $rows[] = [
                    self::srButton($this->t('📊 Статистика','📊 Statistics'),"/sr stats $id"),
                    self::srButton($this->t('📋 Журнал','📋 Log'),"/sr log $id")];
                $this->srScreen($text,$rows,'/sr page ' . intdiv(array_search($name,array_keys($files),true),6));
                return;
            }
            if ($op === 'upload' || $op === 'rename') {
                $prompt = $name ? $this->t('Новое имя с тем же расширением','New file name with the same extension') :
                    $this->t('Отправьте документ .conf, .list или ZIP без папок, до 8 МиБ. Без ключей и паролей.',
                        'Send a .conf, .list or flat ZIP up to 8 MiB. No keys or passwords.');
                $r = $this->send($this->input['chat'],$prompt,$this->input['message_id'],reply:'Shadowrocket');
                $this->stashReply($r,['start_message'=>$this->input['message_id'],'callback'=>'shadowReply','args'=>[$stamp,$name]]);
                return;
            }
            $question = match ($op) {
                'publish'=>$this->t('Применить для всех назначенных клиентов? Удаление и переименование .conf отзовёт его ссылки.',
                    'Publish for all assigned clients? Removing or renaming a .conf revokes its links.'),
                'discard'=>$this->t('Удалить черновик?','Discard this draft?'),
                'rollback'=>$this->t('Загрузить в черновик версию ','Load draft from version ') . (int)$id . '?',
                'delete'=>$this->t('Убрать из черновика ','Remove from draft ') . self::esc($name) . '?',
                default=>throw new DomainException(Lang::t('Обновите меню', 'Refresh the menu')),
            };
            $this->srConfirm(['files',$stamp,$op,$op==='rollback'?$id:$name],$question,$op==='delete' ? "/sr file $stamp $id" : '/sr');
        } catch (Throwable $e) { $this->srError($e); }
    }
}
