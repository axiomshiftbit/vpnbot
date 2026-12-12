<?php
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/i18n.php';
ini_set('session.use_cookies', '0');
$root = sys_get_temp_dir() . '/vpnbot-navigation-' . bin2hex(random_bytes(6));
mkdir($root, 0700); session_save_path($root);
set_error_handler(static function ($n,$s,$f,$l) { if (error_reporting() & $n) throw new ErrorException($s,0,$n,$f,$l); return true; });
class NavigationTransport {
    public array $messages = [], $calls = [];
    public int $next = 100;
    public ?array $error = null;
    public array $clearedByUser = [];
    public function call($method, $data, $json = 0) {
        $this->calls[] = [$method,$data];
        $chat = (string) ($data['chat_id'] ?? 1);
        $id = $data['message_id'] ?? ++$this->next;
        // После очистки истории у пользователя Telegram продолжает подтверждать
        // правку: сообщение есть на стороне бота, но человек его не видит.
        if (in_array($id, $this->clearedByUser[$chat] ?? [], true)) {
            if ($method === 'deleteMessage') return ['ok'=>false,'error_code'=>400,'description'=>'Bad Request: message to delete not found'];
            if ($method === 'editMessageText') return ['ok'=>true,'result'=>['message_id'=>$id]];
        }
        if ($method === 'editMessageText') {
            if ($this->error) return $this->error;
            if (!isset($this->messages[$chat][$id])) return ['ok'=>false,'error_code'=>400,'description'=>'Bad Request: message to edit not found'];
        }
        if ($method === 'deleteMessage') unset($this->messages[$chat][$id]);
        elseif (in_array($method,['editMessageText','sendMessage','sendPhoto','sendDocument'],true)) $this->messages[$chat][$id] = $data;
        return ['ok'=>true,'result'=>['message_id'=>$id]];
    }
}
class NavigationBot extends Bot {
    public array $received = [];
    public function __construct($i) { $this->i18n=$i; $this->language='ru'; $this->admin=true; $this->transport=new NavigationTransport(); }
    public function getWgMsg() { return null; }
    public function setWgMsg($inst) {}
    public function getPacConf() { return self::PAC_DEFAULTS; }
    public function getHashBot($notset=false) { return 'fixture'; }
    public function collect($value) { $this->received[] = [$this->input['chat'],$value]; }
    public function begin($chat=1, $id=1) {
        $this->input=['from'=>987654,'chat'=>$chat,'message_id'=>$id,'callback_id'=>'fixture','callback'=>'/menu','message'=>'','reply'=>false];
        $this->chatNavigationStart();
    }
    public function stop() { $this->chatNavigationActive=false; }
}
// Use normal Telegram update dispatch, sessions and message cleanup with an in-memory Bot API.
class DeviceNavigationBot extends NavigationBot {
    public NavigationTransport $wire;
    public string $issuedPath = '';
    public array $state = ['inbounds' => [['settings' => ['clients' => []]]]];
    public function __construct($i) {
        parent::__construct($i);
        $this->pac = session_save_path() . '/unused-pac.json';
        $this->wire = $this->transport;
        $this->transport = null;
    }
    public function auth() {
        $this->admin = $this->input['from'] === 710;
        $this->adminRole = $this->admin ? 'owner' : 'none';
    }
    public function isOwner(): bool { return $this->admin; }
    public function request($method, $data, $json_header = 0) { return $this->wire->call($method, $data, $json_header); }
    public function getXray() { return $this->state; }
    protected function deviceBaseUrl(string $slot, string $token): string {
        $this->issuedPath = "$slot/$token";
        return 'https://vpn.example.test/device/' . $this->issuedPath;
    }
    public function saveXray(array $x): void { $this->state = $x; }
    public function exitAutoNodes(?array $p = null): array { return []; }
    public function restartXray($x, $norestart = false) { $this->state = $x; return true; }
    public function withLock(string $name, callable $fn, int $timeout=0, $busy=null) { return $fn(); }
    protected function withXrayApplyLock(callable $fn) { return $fn(); }
    public function menu($type = false, $arg = false, $return = false) {
        // Stand-in for the root menu's service inventory; its dispatch and Telegram calls are real.
        return parent::menu('lang', $arg, $return);
    }
    public function click(int $chat, int $id, string $data): void {
        $this->input(['callback_query' => ['id' => 'fixture', 'from' => ['id' => $chat], 'data' => $data,
            'message' => ['message_id' => $id, 'chat' => ['id' => $chat, 'type' => 'private']]]]);
    }
    public function type(int $chat, string $text, ?int $reply = null): void {
        $id = ++$this->wire->next;
        $this->wire->messages[$chat][$id] = ['text' => $text];
        $message = ['message_id' => $id, 'text' => $text, 'from' => ['id' => $chat], 'chat' => ['id' => $chat, 'type' => 'private']];
        if ($reply) $message['reply_to_message'] = ['message_id' => $reply];
        $this->input(['message' => $message]);
    }
}
$n=0;
$check=static function($ok,$why) use (&$n) { $n++; if (!$ok) throw new RuntimeException($why); };
$b = new NavigationBot($i); $t=$b->transport;
$buttons=[[['text'=>'Назад','callback_data'=>'/menu']]];
$t->messages[1][1]=['text'=>'Menu'];
try {
    $flow = new DeviceNavigationBot($i);
    $wire = $flow->wire;
    $flow->type(710, '/menu');
    $anchor = array_key_first($wire->messages[710]);
    $rootText = $wire->messages[710][$anchor]['text'];
    $flow->click(710, $anchor, '/deviceAdmin');
    $flow->click(710, $anchor, 'dev:self');
    $prompt = array_key_last($wire->messages[710]);
    $check($prompt !== $anchor && isset($wire->messages[710][$anchor]), 'Запрос имени оставляет меню на месте');
    $flow->type(710, 'Телефон', $prompt);
    $slot = array_key_first($flow->state['vpnbot_devices']);
    $check(array_keys($wire->messages[710]) === [$anchor] && str_contains($wire->messages[710][$anchor]['text'], 'Телефон'), 'После ввода остаётся исходное меню с новым устройством');
    $wire->calls = [];
    foreach (['dev:list', 'dev:list:0', 'dev:help:0', 'dev:list:0', 'dev:list:0', "dev:p:$slot", "dev:place:$slot"] as $click) $flow->click(710, $anchor, $click);
    $check(array_keys($wire->messages[710]) === [$anchor] && !array_intersect(['sendMessage','deleteMessage'], array_column($wire->calls, 0)), 'Обновление, справка и выбор Prizrak-Box редактируют одно сообщение');
    $flow->type(710, "/deviceprizrak $slot ПУБЛИЧНЫЙ_КЛЮЧ");
    $check(array_keys($wire->messages[710]) === [$anchor] && str_contains($wire->messages[710][$anchor]['text'], 'ПУБЛИЧНЫЙ_КЛЮЧ'), 'Ответ на введённую команду редактирует меню и убирает обработанную команду');
    $flow->click(710, $anchor, 'dev:list');
    $flow->click(710, $anchor, "dev:x:$slot:o0");
    $confirm = json_decode($wire->messages[710][$anchor]['reply_markup'], true)['inline_keyboard'][0][0]['callback_data'];
    $flow->click(710, $anchor, $confirm);
    $flow->click(710, $anchor, $confirm);
    $keys = array_column(array_merge(...json_decode($wire->messages[710][$anchor]['reply_markup'], true)['inline_keyboard']), 'callback_data');
    $check(array_keys($wire->messages[710]) === [$anchor] && !$flow->state['vpnbot_devices'] && in_array('/menu', $keys, true), 'Повторное удаление оставляет переход в главное меню');
    $flow->click(710, $anchor, '/menu');
    $check(array_keys($wire->messages[710]) === [$anchor] && $wire->messages[710][$anchor]['text'] === $rootText, 'Главное меню возвращается в исходное сообщение без /start');
    $flow->type(711, '/devices');
    $userMenu = array_key_first($wire->messages[711]);
    $flow->click(711, $userMenu, 'dev:help');
    $flow->click(711, $userMenu, 'dev:list');
    $keys = array_column(array_merge(...json_decode($wire->messages[711][$userMenu]['reply_markup'], true)['inline_keyboard']), 'callback_data');
    $check(array_keys($wire->messages[711]) === [$userMenu] && !array_intersect(['/menu','/deviceAdmin'], $keys) && isset($wire->messages[710][$anchor]), 'У владельца свой экран с возвратом из справки без административных кнопок');
    $flow->state['vpnbot_devices'][$slot] = ['name' => 'Phone', 'owner' => '711', 'relay' => '', 'state' => 'idle'];
    $flow->click(711, $userMenu, "dev:h:$slot");
    $check($flow->deviceDocument($flow->issuedPath, 'GET', 'fixture-phone')[0] === 403, 'Первый импорт ожидает подтверждения');
    (new ReflectionMethod(Bot::class, 'notifyDevicePending'))->invoke($flow);
    $notification = array_key_last($wire->messages[711]);
    $check($notification !== $userMenu && isset($wire->messages[711][$userMenu]), 'Подписка и уведомление о запросе оставляют меню на месте');
    $approve = json_decode($wire->messages[711][$notification]['reply_markup'], true)['inline_keyboard'][0][0]['callback_data'];
    $wire->calls = [];
    $flow->click(711, $notification, $approve);
    $check(array_keys($wire->messages[711]) === [$userMenu] && str_contains($wire->messages[711][$userMenu]['text'], 'Устройство подтверждено')
        && !in_array('sendMessage', array_column($wire->calls, 0), true), 'Подтверждение из отдельного уведомления возвращает владельца в его меню и убирает QR и обработанное уведомление');
    $second = '0000000000000002';
    $flow->state['vpnbot_devices'][$second] = ['name' => 'Tablet', 'owner' => '711', 'relay' => '', 'state' => 'idle'];
    $flow->click(711, $userMenu, "dev:h:$second");
    $flow->deviceDocument($flow->issuedPath, 'GET', 'fixture-tablet');
    (new ReflectionMethod(Bot::class, 'notifyDevicePending'))->invoke($flow);
    $noticeId = array_key_last($wire->messages[711]);
    $flow->click(711, $userMenu, 'dev:list');
    $actions = array_column(array_merge(...json_decode($wire->messages[711][$userMenu]['reply_markup'], true)['inline_keyboard']), 'callback_data');
    $reject = array_values(preg_grep("~^dev:d:$second:~", $actions))[0];
    $flow->click(711, $userMenu, $reject);
    $check($noticeId !== $userMenu && array_keys($wire->messages[711]) === [$userMenu] && $flow->state['vpnbot_devices'][$second]['state'] === 'idle', 'Решение через список убирает отдельное уведомление о том же запросе');
    $flow->state['vpnbot_devices'][$second] = ['name' => 'Tablet', 'owner' => '712', 'relay' => '', 'state' => 'pending', 'request' => '0123456789abcdef'];
    $onlyNotice = $wire->call('sendMessage', ['chat_id' => 712, 'text' => 'Новый запрос устройства'])['result']['message_id'];
    $flow->click(712, $onlyNotice, "dev:d:$second:0123456789abcdef");
    $flow->delete(712, $onlyNotice); // A late send acknowledgement discovers the request is already resolved.
    $check(count($wire->messages[712]) === 1 && !isset($wire->messages[712][$onlyNotice]), 'Запоздалое удаление уведомления сохраняет меню даже при первом входе владельца');
    foreach ([710,711] as $who) {
        foreach (['/device','/devices'] as $command) {
            $wire->clearedByUser[$who] = array_keys($wire->messages[$who]);
            $flow->type($who, $command);
            $visible = array_diff_key($wire->messages[$who], array_flip($wire->clearedByUser[$who]));
            $check(count($visible) === 1 && isset(reset($visible)['reply_markup']), "Новое меню после очистки истории $who $command");
        }
    }
    $flow->wire = $wire = new class extends NavigationTransport {
        public int $attempts = 0;
        public function call($method, $data, $json = 0) {
            if ($method === 'sendMessage' && ($data['chat_id'] ?? 0) == 713 && ++$this->attempts === 1)
                return ['ok'=>false,'error_code'=>429,'parameters'=>['retry_after'=>60]];
            return parent::call($method, $data, $json);
        }
    };
    $flow->type(710, '/devicegrant 713 Device');
    $slot = array_key_last($flow->state['vpnbot_devices']);
    $flow->type(710, '/devicegrant 713 Device');
    $check($wire->attempts === 1 && !empty($flow->state['vpnbot_devices'][$slot]['grant_retry']), 'Учитываем задержку Telegram');
    $flow->state['vpnbot_devices'][$slot]['grant_retry'] = time() - 1;
    $flow->type(710, '/devicegrant 713 Device');
    $flow->type(710, '/devicegrant 713 Device');
    $check($wire->attempts === 2 && count($wire->messages[713]) === 1, 'Повтор только после отказа, без дублей');
    $flow->type(713, '/devices');
    $menu = array_key_last($wire->messages[713]);
    $wire->error = ['ok'=>false,'error_code'=>429];
    $flow->click(713, $menu, "dev:h:$slot");
    $check($flow->state['vpnbot_devices'][$slot]['state'] === 'idle', 'Неотправленное приглашение можно повторить');
    $wire->error = null;
    $flow->click(713, $menu, "dev:h:$slot");
    $check($flow->state['vpnbot_devices'][$slot]['state'] === 'invited', 'Повторная выдача после отказа Telegram');
    for ($r=0;$r<5;$r++) {
        $b->begin();
        $b->update(1,1,str_repeat('Строка\n',1600),$buttons);
        $check(count($t->messages[1])>1,'Длинный экран имеет продолжение');
        $b->begin(); $b->update(1,1,'Menu',$buttons);
        $check(count($t->messages[1])===1,'Продолжения удалены при переходе');
        $b->send(1,'Ошибка ввода'); $b->sendPhoto(1,'fixture-photo');
        $b->begin(); $b->update(1,1,'Menu',$buttons);
        $check(count($t->messages[1])===1,'Подсказка и QR удалены при возврате');
    }
    $b->sendFile(1,'backup-fixture'); $backup=$t->next;
    $b->send(2,'Уведомление в другом чате'); $notification=$t->next;
    $b->stop(); $b->send(1,'Уведомление cron'); $cron=$t->next;
    $b->begin();
    $check(isset($t->messages[1][$backup],$t->messages[1][$cron],$t->messages[2][$notification]),'Бэкап, cron и другой чат сохранены');
    $b->send(1,'Временный ответ'); $temporary=$t->next;
    $b->begin(2); $check(isset($t->messages[1][$temporary]),'В другом чате временный ответ не удаляется');
    $b->begin(); $check(!isset($t->messages[1][$temporary]),'Возврат в исходный чат удаляет ответ');
    foreach ([1,2] as $chat) {
        $b->begin($chat); $t->messages[$chat][500]=['text'=>'Prompt'];
        $b->stashReply(['result'=>['message_id'=>500]],['start_message'=>1,'callback'=>'collect','args'=>[]]);
    }
    foreach ([2,1] as $chat) {
        $b->begin($chat,501); $b->input['reply']=500; $b->input['message']='chat'.$chat;
        $b->reply();
    }
    $check($b->received===[[2,'chat2'],[1,'chat1']],'Одинаковые номера запросов в разных чатах независимы');
    $b->begin();
    foreach (range(0,2) as $repeat) {
        $count=count($t->messages[1]);
        $cmd=++$t->next; $t->messages[1][$cmd]=['text'=>'/menu'];
        $b->input['message_id']=$cmd; $b->input['callback_id']=false; $b->input['message']='/menu';
        $b->menu('lang');
        $sent=array_filter($t->calls,static fn($call)=>$call[0]==='sendMessage');
        $check(!isset($t->messages[1][$cmd]) && count($t->messages[1])===$count,'Команда удаляется, меню остаётся одно');
        $check(empty(end($sent)[1]['reply_to_message_id']),'Меню не отвечает на удаляемую команду');
    }
    foreach (['/start','/menu'] as $command) {
        $t->clearedByUser[1]=array_map('intval',array_keys($t->messages[1]));
        $b->begin(); $cmd=++$t->next; $t->messages[1][$cmd]=['text'=>$command];
        $b->input['message_id']=$cmd; $b->input['callback_id']=false; $b->input['message']=$command;
        $b->menu('lang');
        $visible=array_diff(array_map('intval',array_keys($t->messages[1])),$t->clearedByUser[1]);
        $check(count($visible)===1 && !empty($t->messages[1][reset($visible)]['reply_markup']),"$command показывает меню после очистки истории");
    }
    $t->clearedByUser=[];
    $b->begin(); unset($t->messages[1][1]);
    $b->update(1,1,'Restored',$buttons); $restored=$b->input['message_id'];
    $check($restored!==1 && isset($t->messages[1][$restored]),'Удалённый экран заменяется одним новым');
    foreach ([['ok'=>false,'error_code'=>429,'description'=>'retry later'],['ok'=>false,'error_code'=>400,'description'=>'Bad Request: message is not modified'],['ok'=>false,'error_code'=>500,'description'=>'timeout']] as $error) {
        $t->error=$error; $before=$t->next; $b->update(1,$restored,'Restored',$buttons);
        $check($before===$t->next,'Неопределённый отказ/тот же текст не создаёт дубликат');
    }
    $t->error=null;
    preg_match_all("~case '([^']+)':~",file_get_contents(__DIR__.'/../app/BotMenuHelp.php'),$topics);
    foreach (['ru','en'] as $lang) {
        $b->language=$lang; Lang::$en=$lang==='en';
        foreach (array_unique($topics[1]) as $topic) {
            $help=$b->menuHelpContent($topic);
            if (!$help) continue; // контекстные темы проверяются menu_help_test
            foreach (range(0,count($help[2])) as $page) {
                $b->begin(1,$restored); $before=count($t->messages[1]);
                $b->menuHelp($topic,$page);
                $check(count($t->messages[1])===$before,"$lang/$topic/$page: справка редактирует один экран");
                $b->menuHelp($topic,$page);
                $check(count($t->messages[1])===$before,'Повторное нажатие не размножает справку');
            }
        }
    }
} finally {
    if (session_status()===PHP_SESSION_ACTIVE) session_write_close();
    foreach (glob($root.'/*') as $file) unlink($file); rmdir($root);
}
echo "chat_navigation_test: $n OK\n";
