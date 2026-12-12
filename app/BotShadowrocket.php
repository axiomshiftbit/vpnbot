<?php
require_once __DIR__ . '/ShadowrocketStore.php';

trait BotShadowrocket
{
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

    private static function shadowIp(array $server): string
    {
        $ip = $server['REMOTE_ADDR'] ?? '';
        if (in_array($ip, ['10.10.0.2','10.10.1.2'], true)) $ip = $server['HTTP_X_REAL_IP'] ?? '';
        return filter_var($ip, FILTER_VALIDATE_IP) ? inet_ntop(inet_pton($ip)) : '';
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
            // Use the same lock order as client deletion, reissue and backup restore.
            $body = $this->withLock('xray', function () use ($store,$grant,$path,$base,$method) {
                $found = $this->shadowClient($grant['source']);
                $label = $found && $this->shadowEligible(...$found) ? mb_substr($this->xrayClientLabel($found[1]),0,64) : null;
                return $store->download($grant,$path,$this->key,$base,$label,self::shadowIp($_SERVER),$method === 'HEAD');
            }, 5);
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
                $expires = time()+$days*86400;
                if (!empty($client['time'])) $expires = min($expires,(int)$client['time']);
                $store->assign($source,$profile,$expires,$previous,$rev);
                return true;
            });
            if (!$ok) throw new DomainException(Lang::t('Обновите карточку', 'Refresh the client card'));
            $this->xrayActionSource = $source;
            $this->srClientScreen($store,$index,[]);
            return;
        }
        if ($action[0] === 'clear') {
            $store->clear($action[1]);
        } else {
            [, $stamp,$op,$name] = $action;
            $store->change($stamp,$op,[],$name);
        }
        $this->srHome($store,0);
    }

    private function srClientScreen(ShadowrocketStore $store, int $index, array $args): void
    {
        $source = $this->xrayActionSource;
        [$current,$client] = $source ? ($this->shadowClient($source) ?? [null,null]) : [null,null];
        if ($index !== $current) { $this->staleXrayAction(); return; }
        $back = "/srXr $index";
        $grant = $store->grant($source);
        $total = $store->totals($source);
        $base = $this->shadowBase();
        $allowed = $this->shadowEligible($index,$client);
        $text = 'Shadowrocket · ' . self::esc($this->xrayClientLabel($client)) . "\n"
            . $this->t('Скачано с последней очистки','Since last reset') . " · .conf {$total['profiles']} · .list {$total['lists']}\n";
        $rows = [];
        if ($grant) {
            $text .= self::esc($grant['profile']) . ' · ' . $this->t('до ','until ') . date('Y-m-d H:i:s T',$grant['expires']) . "\n";
            if ($allowed && $base && $grant['expires'] > time()) {
                $text .= $this->t('Скопируйте ссылку в раздел конфигураций. Любой обладатель ссылки может скачать правила.',
                    'Copy into Config. Anyone with this link can download the rules.') . "\n<code>"
                    . self::esc($base . ShadowrocketStore::path($grant,$this->key)) . "</code>\n";
            }
            if ($grant['expires'] <= time()) $text .= $this->t('Срок ссылки истёк.', 'Link expired.') . "\n";
            $rows[] = [self::srButton($this->t('Отозвать','Revoke'),"$back revoke")];
        }
        $op = $args[0] ?? '';
        if ($op === 'revoke' && $grant) {
            $this->srConfirm(['grant',$index,$source,null,0,$grant['id'],$store->revision()],
                $this->t('Отозвать ссылку и доступ ко всем её спискам?', 'Revoke this link and its lists?'),$back);
            return;
        }
        if (!$base) $text .= $this->t('Нужны домен и HTTPS.','Domain and HTTPS required.');
        elseif (!$allowed) $text .= $this->t('Недоступно. Проверьте доступ, срок, квоту и HWID.','Unavailable. Check access, expiry, quota and HWID.');
        else {
            $profiles = $store->profiles();
            if (!$profiles) $text .= $this->t('Сначала примените конфигурацию.','Publish a configuration first.');
            if (in_array($op,['pick','set'],true)) {
                $file = self::srFind($profiles,$args[1] ?? '');
                $days = (int)($args[2] ?? 0);
                if ($op === 'set' && in_array($days,[7,30,90,365],true)) {
                    $this->srConfirm(['grant',$index,$source,$file,$days,$grant['id'] ?? null,$store->revision()],
                        self::esc($file) . ' · ' . $days . $this->t(" дн., максимум до конца доступа. Выдать ссылку? Прежняя перестанет работать.",
                            " days, capped by access expiry. Issue a link? The previous one will stop working."),$back);
                    return;
                }
                $options = [];
                foreach ([7,30,90,365] as $d) $options[] = self::srButton((string)$d,"$back set {$args[1]} $d");
                $this->srScreen(self::esc($file) . ' · ' . $this->t('Срок в днях','Days'),[$options],$back);
                return;
            }
            $page = min(10,max(0,(int)($args[1] ?? 0)));
            foreach (array_slice($profiles,$page*6,6) as $file) {
                $rows[] = [self::srButton('＋ ' . $file, "$back pick " . ShadowrocketProfile::id($file))];
            }
            self::srPages($rows,$page,count($profiles),"$back page ");
        }
        $rows[] = [self::srButton($this->t('Журнал','Log'),"/sr log $source"),self::srButton('Shadowrocket','/sr')];
        $this->srScreen($text,$rows,"/userXr $index");
    }

    private static function srFind(array $names, string $id): string
    {
        foreach ($names as $name) if (ShadowrocketProfile::id($name) === $id) return $name;
        throw new DomainException(Lang::t('Файл изменился', 'File changed'));
    }

    private function srHome(ShadowrocketStore $store, int $page): void
    {
        $stamp = $store->stamp();
        $draft = $store->draft();
        $current = $store->files();
        $files = $draft ? $store->files(0) : $current;
        $text = 'Shadowrocket · iOS · v' . $store->revision() . "\n"
            . $this->t('Клиент → Shadowrocket → выберите конфигурацию и срок ссылки.',
                'Client → Shadowrocket → select a configuration and link duration.') . "\n";
        $rows = [[self::srButton($this->t('Загрузить','Upload'),"/sr upload $stamp"),
            self::srButton($this->t('Справка','Help'),'/sr help')]];
        if ($draft) {
            $text .= "\n" . $this->t('Черновик. Действующие ссылки пока выдают прежние правила.',
                'Draft. Existing links still serve the previous rules.') . "\n";
            $removed = array_keys(array_diff_key($current,$files));
            if ($removed) $text .= $this->t('Убрано','Removed') . ' · ' . self::esc(implode(', ',array_slice($removed,0,6))) . ' (' . count($removed) . ")\n";
            try {
                ShadowrocketProfile::validate($files);
                $rows[] = [self::srButton($this->t('Применить','Publish'),"/sr publish $stamp")];
            } catch (DomainException $e) { $text .= '⚠ ' . self::esc($e->getMessage()) . "\n"; }
            $rows[] = [self::srButton($this->t('Удалить черновик','Discard draft'),"/sr discard $stamp")];
        }
        $text .= $this->t('Файлов','Files') . ' · ' . count($files);
        $page = min(max(0,$page),max(0,intdiv(count($files)-1,6)));
        foreach (array_slice($files,$page*6,6,true) as $name=>$raw) {
            $prefix = !isset($current[$name]) ? '+ ' : ($current[$name] === $raw ? '' : '✎ ');
            $rows[] = [self::srButton($prefix . $name,'/sr file ' . $stamp . ' ' . ShadowrocketProfile::id($name))];
        }
        self::srPages($rows,$page,count($files),'/sr page ');
        if (!$draft) foreach (array_slice($store->history(),1,null,true) as $rev=>$created) {
            $rows[] = [self::srButton('↶ v' . $rev . ' · ' . date('Y-m-d H:i',$created),"/sr rollback $stamp $rev")];
        }
        $rows[] = [self::srButton($this->t('Общий журнал','All downloads'),'/sr log -')];
        $this->srScreen($text,$rows,'/menu');
    }

    private function srLog(ShadowrocketStore $store, array $args): void
    {
        [$id,$d,$filter,$p] = array_pad($args,4,'');
        $days = in_array((int)$d,[1,7,30,90],true) ? (int)$d : 90;
        $filter = in_array($filter,['conf','list','deny'],true) ? $filter : 'all';
        $page = min(max(0,(int)$p),999999);
        $source = $profile = '';
        $back = '/sr';
        if (preg_match('/^[a-f0-9]{32}$/D',$id)) {
            $source = $id;
            $found = $this->shadowClient($source);
            if ($found) {
                $this->xrayActionSource = $source;
                $back = '/srXr ' . $found[0];
            }
        } elseif ($id !== '-') $profile = self::srFind($store->profiles(),$id);
        [$summary,$events] = $store->log($source,$profile,$days,$filter,$page);
        $text = 'Shadowrocket · ' . $this->t('журнал','log') . ' · ' . date('T') . "\n";
        if ($profile) $text .= self::esc($profile) . "\n";
        if ($source) {
            $totals = $store->totals($source);
            $text .= self::esc($found ? $this->xrayClientLabel($found[1]) : substr($source,0,8)) . ' · '
                . $this->t('всего','total') . " .conf {$totals['profiles']} · .list {$totals['lists']}\n";
        }
        $text .= $days . $this->t(' дн.',' days') . " · .conf {$summary['profiles']} · .list {$summary['lists']} · ⛔ {$summary['denied']}\n";
        $cache = $this->getGeoCache();
        $clients = $this->uniqueGroupXrayClients($this->getXray()['inbounds'][0]['settings']['clients'] ?? []);
        foreach ($events as $row) {
            $ip = $row['ip'];
            $geo = $row['org'] === null ? $this->geoLookup($ip,$cache,true) : $row;
            $user = $clients[$row['source']][1] ?? null;
            $label = $row['label'] ?: ($user ? $this->xrayClientLabel($user) : substr($row['source'],0,8));
            $text .= "\n" . ($row['ok'] ? '✓' : '⛔') . ' ' . date('Y-m-d H:i:s',$row['ts']) . ' · '
                . self::esc(mb_substr($label,0,64)) . ' · Σ .conf ' . (int)$row['lifetime'] . "\n"
                . self::esc($row['profile'] . ($row['kind']==='list' ? ' → ' . ($row['file'] ?: '.list') : '')) . "\n"
                . $this->countryFlag($geo['country'] ?? '') . ' <code>' . self::esc($ip ?: '—') . '</code> '
                . self::esc($geo['org'] ? mb_substr($geo['org'],0,60) : '—') . "\n";
        }
        $rows = [[],[]];
        foreach ([1,7,30,90] as $n) $rows[0][] = self::srButton(($days===$n?'• ':'') . $n . $this->t(' дн.',' d'),"/sr log $id $n $filter");
        foreach (['all'=>$this->t('Все','All'),'conf'=>'.conf','list'=>'.list','deny'=>'⛔'] as $key=>$label) {
            $rows[1][] = self::srButton(($key===$filter?'• ':'') . $label,"/sr log $id $days $key");
        }
        self::srPages($rows,$page,$summary['n'],"/sr log $id $days $filter ");
        $rows[] = [self::srButton('↻',"/sr log $id $days $filter $page")];
        if (!$profile) $rows[] = [self::srButton($this->t('Очистить','Clear'),"/sr clear $id")];
        $this->srScreen($text,$rows,$back);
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

    private function srError(Throwable $e): void
    {
        $message = $e instanceof DomainException ? self::esc($e->getMessage()) : $this->t('Операция не выполнена. Проверьте состояние и повторите.',
            'Operation failed. Check the status and retry.');
        $this->srScreen('Shadowrocket · ' . $message);
    }

    private function shadowAction(string $callback): void
    {
        if (!$this->shadowOwner()) return;
        try {
            $store = $this->shadowStore();
            $args = explode(' ',$callback);
            $route = array_shift($args);
            if ($route === '/srXr') {
                $index = (int)array_shift($args);
                $this->srClientScreen($store,$index,$args);
                return;
            }
            $op = array_shift($args) ?? '';
            [$stamp,$id] = array_pad($args,2,'');
            if ($op === 'yes') { $this->srConfirmed($store,$stamp); return; }
            if ($op === 'help') {
                $this->srScreen($this->t(
                    "Shadowrocket · iOS\n\nЗагрузите .conf и все его .list по одному или плоским ZIP до 8 МиБ. Совпадение имени заменяет файл в черновике. Принимаются [General] и [Rule] с FINAL. Для RULE-SET и DOMAIN-SET используется имя локального списка. Внешние файлы бот не скачивает.\n\nПримените черновик. Откройте карточку Xray → Shadowrocket, выберите файл и срок. Передайте ссылку лично. В приложении добавьте её в разделе конфигураций, обновите и выберите профиль. Подключение VPN добавляется отдельно. При HWID выдача закрыта.\n\nСсылка даёт доступ каждому, кто её знает. Отзыв закрывает новые загрузки. Уже сохранённые копии остаются на устройстве. Журнал хранит IP 90 дней. Для флага и провайдера публичный IP передаётся ipinfo.io при отсутствии записи в кэше. Списки считаются отдельно.",
                    "Shadowrocket · iOS\n\nUpload .conf and all .list files separately or in a flat ZIP up to 8 MiB. Matching names replace draft files. Use [General] and [Rule] with FINAL. RULE-SET and DOMAIN-SET use local file names. The bot never fetches remote files.\n\nPublish the draft. In the Xray client card choose Shadowrocket, file and duration. Share the link privately. Add it in Config, refresh and select the profile. VPN connections are separate. HWID clients are excluded.\n\nAnyone with the link can download the rules. Revocation stops future downloads only. IP history is retained for 90 days. Uncached public IPs are sent to ipinfo.io for country and provider. Lists are counted separately."
                ));
                return;
            }
            if ($op === 'log') { $this->srLog($store,$args); return; }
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
            if ($op === 'file') {
                $rows = [[self::srButton($this->t('Переименовать','Rename'),"/sr rename $stamp $id"),
                    self::srButton($this->t('Убрать','Remove'),"/sr delete $stamp $id")]];
                $text = self::esc($name) . ' · ' . strlen($files[$name]) . " B\n";
                $deps = ShadowrocketProfile::validate($files,false);
                $related = $deps[$name] ?? array_keys(array_filter($deps,fn($names)=>in_array($name,$names,true)));
                $text .= (isset($deps[$name]) ? $this->t('Списки','Lists') : $this->t('Используется','Used by'))
                    . ' (' . count($related) . ")\n" . self::esc(implode("\n",array_slice($related,0,36)));
                if (in_array($name,$store->profiles(),true)) $rows[] = [self::srButton($this->t('Журнал','Log'),"/sr log $id")];
                $this->srScreen($text,$rows);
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
            $this->srConfirm(['files',$stamp,$op,$op==='rollback'?$id:$name],$question,'/sr');
        } catch (Throwable $e) { $this->srError($e); }
    }
}
