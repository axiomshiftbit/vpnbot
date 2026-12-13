<?php
require_once __DIR__ . '/ShadowrocketGithub.php';

trait BotShadowrocketOnline
{
    // Не передаём URL перенаправлений в журнал или БД. Каждый переход проверяется до подключения.
    protected function srFetch(string $url, array $old, int $limit, float $deadline): array
    {
        $url = ShadowrocketGithub::url($url);
        $request = [];
        foreach (['etag'=>'If-None-Match','modified'=>'If-Modified-Since'] as $key=>$header) {
            if (!empty($old[$key]) && preg_match('~^[\x20-\x7e]{1,256}$~D',$old[$key])) $request[] = "$header: $old[$key]";
        }
        for ($hop=0; $hop<=4; $hop++) {
            if (strlen($url)>4096 || !preg_match('~^https://(github\.com|raw\.githubusercontent\.com|release-assets\.githubusercontent\.com|objects\.githubusercontent\.com)/[^\x00-\x20\\\\#]+$~D',$url,$host)
                || !($ips=$this->safeExtUrlIps($url))) throw new DomainException(Lang::t('Недоступный адрес GitHub','GitHub address unavailable'));
            $remaining = (int)ceil($deadline-microtime(true));
            if ($remaining<=0) throw new DomainException(Lang::t('Время ожидания истекло','Timeout'));
            $headers = [];
            $location = $body = '';
            $overflow = false;
            $ch = curl_init($url);
            if (!curl_setopt_array($ch,[
                CURLOPT_RESOLVE=>$this->curlResolveEntries($host[1],443,$ips), CURLOPT_PROXY=>'',
                CURLOPT_FOLLOWLOCATION=>false, CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,
                CURLOPT_CONNECTTIMEOUT=>6, CURLOPT_TIMEOUT=>min(20,$remaining),
                CURLOPT_HTTPHEADER=>$request, CURLOPT_USERAGENT=>'VPNBot Shadowrocket',
                CURLOPT_HEADERFUNCTION=>static function ($ch,$line) use (&$headers,&$location) {
                    if (preg_match('~^location:\s*(\S+)~i',$line,$m)) $location=$m[1];
                    if (preg_match('~^(etag|last-modified):[ \t]*([\x20-\x7e]{1,256})\r?\n$~iD',$line,$m))
                        $headers[strtolower($m[1])==='etag'?'etag':'modified']=$m[2];
                    return strlen($line);
                },
                CURLOPT_WRITEFUNCTION=>static function ($ch,$chunk) use (&$body,&$overflow,$limit) {
                    if (strlen($body)+strlen($chunk)>$limit) { $overflow=true; return 0; }
                    $body.=$chunk;
                    return strlen($chunk);
                },
            ])) throw new RuntimeException();
            $ok = curl_exec($ch);
            $code = curl_getinfo($ch,CURLINFO_RESPONSE_CODE);
            if ($overflow) throw new DomainException(Lang::t('Файл слишком большой','File too large'));
            if (!$ok) throw new DomainException(curl_errno($ch)===CURLE_OPERATION_TIMEDOUT
                ? Lang::t('Время ожидания истекло','Timeout') : Lang::t('Ошибка соединения с GitHub','GitHub connection failed'));
            if (in_array($code,[301,302,303,307,308],true) && $location!=='') {
                $url = str_starts_with($location,'/') ? "https://$host[1]$location" : $location;
                continue;
            }
            if ($code===304 && $request) return [null,$headers+array_intersect_key($old,['etag'=>1,'modified'=>1])];
            if ($code!==200 || $body==='') throw new DomainException($code===200 ? Lang::t('Пустой файл','Empty file') : "HTTP $code");
            return [$body,$headers];
        }
        throw new DomainException(Lang::t('Слишком много перенаправлений','Too many redirects'));
    }

    /** Один комплект за проход maintenance. Блокировка не задерживает выдачу файлов и не касается Xray. */
    public function checkShadowrocketUpdates(): void
    {
        $store = $this->shadowStore(false);
        if (!$store) return;
        $run = $this->withLock('shadowrocket-sync',function () use ($store) {
            $source = $store->pending(time());
            if (!$source) return null;
            try {
                [$files,$manifest] = ShadowrocketGithub::collect($source,$store->files(),$this->srFetch(...));
            } catch (Throwable $e) {
                $error = $e instanceof DomainException ? $e->getMessage() : $this->t('Ошибка проверки файлов','File check failed');
                return $store->finish($source,[],[],$error);
            }
            return $store->finish($source,$files,$manifest);
        },1);
        if (!$run || $run['pending'] || $run['reason']==='auto') return;
        $owner = AdminAccess::owner($this->administrativeConfig());
        if (!$owner) return;
        // Обновляем только ещё открытый экран владельца. Не используем запасную
        // отправку update(): удалённое меню не должно возникать заново.
        $this->withLock('shadowrocket-screen',function () use ($owner,$store,$run) {
            $screen = $store->closeReport($owner,$run['id']);
            if (!$screen) return;
            [$text,$rows] = $this->srReport($store,$run,$screen['page']);
            $rows[] = [self::srButton($this->i18n('back'),$screen['back'])];
            $this->request('editMessageText',[
                'chat_id'=>$owner,'message_id'=>$screen['message'],'text'=>$text,'parse_mode'=>'HTML',
                'link_preview_options'=>'{"is_disabled":true}',
                'reply_markup'=>json_encode(['inline_keyboard'=>$rows],JSON_THROW_ON_ERROR),
            ]);
        });
    }

    private function srLeaveReport(): void
    {
        $this->withLock('shadowrocket-screen',function () {
            $this->shadowStore(false)?->closeReport((int)$this->input['chat']);
            $this->sessionApply(static function () { unset($_SESSION['sr_watching']); });
        });
    }

    private function srPeriod(string $period): string
    {
        return match ($period) {
            '6h'=>$this->t('Каждые 6 часов','Every 6 hours'),
            '12h'=>$this->t('Каждые 12 часов','Every 12 hours'),
            '1d'=>$this->t('Ежедневно','Daily'),
            '3d'=>$this->t('Раз в 3 дня','Every 3 days'),
            '7d'=>$this->t('Раз в неделю','Weekly'),
            '14d'=>$this->t('Раз в две недели','Every 2 weeks'),
            'month'=>$this->t('Раз в месяц','Monthly'),
            'off'=>$this->t('Только вручную','Manual only'),
        };
    }

    private function srOnlineSummary(ShadowrocketStore $store): string
    {
        $sources = $store->sources();
        $s = $store->schedule();
        $last = max([0,...array_column($sources,'checked')]);
        $enabled = array_sum(array_column($sources,'enabled'));
        $text = $this->t('<b>🌐 Онлайн-источники</b>','<b>🌐 Online sources</b>') . "\n"
            . $this->t('Включено','Enabled') . " — $enabled / " . count($sources) . "\n"
            . $this->t('Расписание','Schedule') . ' — ' . $this->srPeriod($s['period']);
        if ($last) $text .= "\n" . $this->t('Последняя проверка','Last check') . ' — ' . date('d.m.Y H:i T',$last);
        if ($enabled && $s['next']) $text .= "\n" . $this->t('Следующая проверка','Next check') . ' — ' . date('d.m.Y H:i T',$s['next']);
        $pending = count(array_filter(array_column($sources,'job')));
        $errors = count(array_filter(array_column($sources,'error')));
        if ($pending) $text .= "\n" . $this->t('⏳ В очереди','⏳ Queued') . " — $pending";
        if ($errors) $text .= "\n" . $this->t('⚠️ Источников с ошибками','⚠️ Sources with errors') . " — $errors";
        return $text;
    }

    private function srSourceReply($message): void
    {
        if (!$this->shadowOwner()) return;
        try {
            $store = $this->shadowStore();
            $id = $store->addSource(trim((string)$message));
            $this->srOnline($store,'run',[$id]);
        } catch (Throwable $e) { $this->srError($e,'/sr online'); }
    }

    private function srReason(string $reason): string
    {
        return match ($reason) {
            'add'=>$this->t('Загрузка','Import'),
            'manual'=>$this->t('Ручная проверка','Manual check'),
            'auto'=>$this->t('По расписанию','Scheduled check'),
        };
    }

    private function srReport(ShadowrocketStore $store, array $run, int $page): array
    {
        $lines = [];
        $checked = $changed = $errors = $configs = $removed = 0;
        foreach ($run['results'] as $result) {
            if ($result['error']!=='') {
                $lines[] = '⚠️ <b>' . self::esc($result['name']) . "</b>\n" . self::esc($result['error']);
                $errors++;
                continue;
            }
            foreach ($result['files'] as $file) {
                $checked++;
                $configs += (int)str_ends_with($file,'.conf');
                $new = in_array($file,$result['changed'],true);
                $changed += (int)$new;
                $lines[] = ($new ? '✅ ' : '➖ ') . '<code>' . self::esc($file) . '</code>';
            }
            foreach ($result['removed'] as $file) {
                $removed++;
                $lines[] = '🗑 <code>' . self::esc($file) . '</code>';
            }
        }
        $text = "<b>🌐 GitHub · " . $this->srReason($run['reason']) . "</b>\n" . date('d.m.Y H:i:s T',$run['ts']) . "\n\n"
            . $this->t('Проверено источников','Sources checked') . ' — ' . count($run['results']) . "\n"
            . $this->t('📄 Конфигурации','📄 Configurations') . " — $configs\n"
            . $this->t('📋 Списки правил','📋 Rule lists') . ' — ' . ($checked-$configs) . "\n"
            . $this->t('Всего проверено файлов','Files verified') . " — $checked\n"
            . $this->t('✅ Загружено или обновлено','✅ Added or updated') . " — $changed\n"
            . $this->t('➖ Без изменений','➖ Unchanged') . ' — ' . ($checked-$changed) . "\n"
            . ($removed ? $this->t('🗑 Убрано','🗑 Removed') . " — $removed\n" : '')
            . $this->t('⚠️ Ошибок','⚠️ Errors') . " — $errors\n\n";
        $rows = [];
        $route = "/sr run {$run['id']} ";
        if ($run['pending']) $text .= $this->t('⏳ В очереди','⏳ Queued') . ' — ' . $run['pending'];
        elseif (!$run['results']) $text .= $this->t('Проверка отменена.','Check cancelled.');
        else {
            if ($changed || $removed) $text .= $this->t("🟢 Рабочая версия обновлена.\n","🟢 Published version updated.\n");
            if ($errors) $text .= $this->t('Изменения источников с ошибками не применены.','Sources with errors were not applied.');
            elseif (!$changed && !$removed) $text .= $this->t('Изменений нет.','No changes.');
        }
        $text .= "\n\n" . implode("\n",array_slice($lines,$page*6,6));
        $next = $store->schedule()['next'];
        if ($next) $text .= "\n\n" . $this->t('Следующая проверка','Next check') . ' — ' . date('d.m.Y H:i T',$next);
        self::srPages($rows,$page,count($lines),$route);
        $rows[] = [$this->srRefresh($route . $page)];
        return [$text,$rows];
    }

    private function srOnline(ShadowrocketStore $store, string $op, array $args): void
    {
        $id = (int)($args[0] ?? 0);
        $back = '/sr online';
        $rows = [];
        if ($op==='online') {
            $text = $this->srOnlineSummary($store);
            $rows = [
                [self::srButton($this->t('➕ Добавить источник','➕ Add source'),'/sr add'),self::srButton($this->t('📂 Источники','📂 Sources'),'/sr sources')],
                [self::srButton($this->t('🔄 Обновить всё','🔄 Update all'),'/sr check'),self::srButton($this->t('🕐 Расписание','🕐 Schedule'),'/sr period')],
                [self::srButton($this->t('📋 Журнал обновлений','📋 Update log'),'/sr runs'),self::srButton($this->t('📊 Статистика','📊 Statistics'),'/sr summary')],
                [$this->srRefresh('/sr online')],
            ];
            $back = '/sr';
        } elseif ($op==='add') {
            $prompt = $this->t('Отправьте публичную HTTPS-ссылку GitHub на .conf или .list без параметров. Бот скачает и применит комплект со всеми списками. Добавляйте только доверенные источники.',
                'Send a public GitHub HTTPS link to a .conf or .list without parameters. The bot will fetch and publish the file and its lists. Use trusted sources only.');
            $r = $this->send($this->input['chat'],$prompt,$this->input['message_id'],reply:'GitHub');
            $this->stashReply($r,['start_message'=>$this->input['message_id'],'callback'=>'srSourceReply','args'=>[]]);
            return;
        } elseif ($op==='period') {
            if (isset($args[0])) $store->setPeriod($args[0],time());
            $s = $store->schedule();
            $text = $this->srOnlineSummary($store) . "\n\n" . $this->t('Один период для всех включённых источников.','One schedule for all enabled sources.');
            $rows = array_chunk(array_map(fn($p)=>self::srButton(($s['period']===$p?'• ':'') . $this->srPeriod($p),"/sr period $p"),ShadowrocketStore::PERIODS),2);
        } elseif ($op==='sources') {
            $sources = $store->sources();
            $page = min(max($id,0),max(0,intdiv(count($sources)-1,6)));
            $text = $this->srOnlineSummary($store);
            foreach (array_slice($sources,$page*6,6) as $source) {
                $icon = !$source['enabled'] ? '⏸' : ($source['job'] ? '⏳' : ($source['error'] ? '⚠️' : '✅'));
                $rows[] = [self::srButton("$icon " . rawurldecode(basename($source['url'])),"/sr source {$source['id']}")];
            }
            self::srPages($rows,$page,count($sources),'/sr sources ');
            $rows[] = [$this->srRefresh("/sr sources $page"),self::srButton($this->t('➕ Добавить','➕ Add'),'/sr add')];
        } elseif (in_array($op,['source','pause','resume','unlink'],true)) {
            $source = $store->source($id);
            if ($op==='unlink') {
                $this->srConfirm(['unlink',$id],$this->t('Отключить и удалить источник? Скачанные файлы останутся в боте.',
                    'Remove this source? Downloaded files will stay in the bot.'),"/sr source $id");
                return;
            }
            if ($op!=='source') {
                $store->editSource($id,$op);
                $source = $store->source($id);
            }
            $enabled = $source['enabled'];
            $text = '<b>GitHub · ' . self::esc(rawurldecode(basename($source['url']))) . "</b>\n<code>" . self::esc($source['url']) . "</code>\n\n"
                . ($enabled ? $this->t('🟢 Включён','🟢 Enabled') : $this->t('⏸ Отключён','⏸ Disabled')) . "\n"
                . $this->t('Файлов','Files') . ' — ' . count($source['manifest']) . "\n";
            foreach (['checked'=>$this->t('Последняя проверка','Last check'),'changed'=>$this->t('Последнее изменение','Last change')] as $key=>$label)
                $text .= $label . ' — ' . ($source[$key] ? date('d.m.Y H:i T',$source[$key]) : '—') . "\n";
            if ($source['error']) $text .= "\n⚠️ " . self::esc($source['error']);
            if ($source['job']) $rows[] = [self::srButton($this->t('⏳ Ход проверки','⏳ Progress'),"/sr run {$source['job']}")];
            elseif ($enabled) $rows[] = [self::srButton($this->t('🔄 Обновить файлы','🔄 Update files'),"/sr check $id")];
            $rows[] = [self::srButton($enabled ? $this->t('⏸ Отключить','⏸ Disable') : $this->t('▶️ Включить','▶️ Enable'),
                $enabled ? "/sr pause $id" : "/sr resume $id"), self::srButton($this->t('🗑 Удалить источник','🗑 Remove source'),"/sr unlink $id")];
            $rows[] = [$this->srRefresh("/sr source $id")];
            $back = '/sr sources ' . intdiv((int)array_search($id,array_column($store->sources(),'id'),true),6);
        } elseif ($op==='runs') {
            $runs = $store->runs();
            $page = min(max($id,0),max(0,intdiv(count($runs)-1,6)));
            $text = $this->t('<b>📋 Журнал обновлений GitHub</b>','<b>📋 GitHub update log</b>') . "\n" . date('T');
            if (!$runs) $text .= "\n" . $this->t('Записей нет.','No entries.');
            foreach (array_slice($runs,$page*6,6) as $run) {
                $rows[] = [self::srButton(date('d.m.Y H:i',$run['ts']) . ' · ' . $this->srReason($run['reason']),"/sr run {$run['id']}")];
            }
            self::srPages($rows,$page,count($runs),'/sr runs ');
            $rows[] = [$this->srRefresh("/sr runs $page")];
        } elseif ($op==='summary') {
            $text = $this->srOnlineSummary($store);
            $count = $changes = $errors = 0;
            $runs = $store->runs();
            foreach ($runs as $run) foreach ($store->run($run['id'])['results'] as $result) {
                if (!$result['error']) $count += count($result['files']);
                $changes += count($result['changed']);
                $errors += (int)($result['error']!=='');
            }
            $text .= "\n\n" . $this->t('<b>📊 По сохранённым запускам</b>','<b>📊 Retained runs</b>') . ' — ' . count($runs)
                . "\n" . $this->t('Проверено файлов','Files verified') . " — $count\n"
                . $this->t('Загружено или обновлено','Added or updated') . " — $changes\n"
                . $this->t('Ошибок','Errors') . " — $errors";
            $rows[] = [$this->srRefresh('/sr summary')];
        } else {
            if ($op==='check') $id = $store->requestCheck($id);
            $page = min(9999,max(0,(int)($args[1] ?? 0)));
            if ($op==='run') $back = '/sr runs ' . intdiv((int)array_search($id,array_column($store->runs(),'id'),true),6);
            // Пока рисуется очередь, загрузка может успеть закончиться.
            // Под этим же коротким замком воркер проверяет, куда отправить итог.
            $this->withLock('shadowrocket-screen',function () use ($store,$id,$page,$back) {
                $run = $store->run($id);
                [$text,$rows] = $this->srReport($store,$run,$page);
                $this->srScreen($text,$rows,$back);
                if ($run['pending'] && $run['reason']!=='auto' && !$this->transport) {
                    $store->watchReport((int)$this->input['chat'],(int)$this->input['message_id'],$id,$page,$back);
                    $this->sessionApply(static function () { $_SESSION['sr_watching']=true; });
                }
            });
            return;
        }
        $this->srScreen($text,$rows,$back);
    }
}
