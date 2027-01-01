<?php
// Обход всех кнопок бота с неверным вводом (2026-12-24): бот не должен молчать.
// Telegram отвергает окно длиннее 200 символов и текст с чужим «<», а кнопка
// удалённой ноды или пустого списка раньше не давала никакого ответа.
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/calc.php';
require __DIR__ . '/../app/i18n.php';

final class ReplyFeedbackBot extends Bot
{
    public array $calls = [], $conf = [];
    public string $screen = "";
    public function __construct(array $strings) { $this->i18n = $strings; $this->admin = true; $this->adminRole = 'owner'; $this->limit = 5;
        $this->input = ['chat' => 5, 'from' => 5, 'message_id' => 3, 'callback_id' => 'cb', 'username' => 'u', 'message' => '']; }
    public function getPacConf(): array { return $this->conf; }
    public function pacConfUpdate(callable $fn) { $r = $fn($this->conf); return $r; }
    public function menu($type = false, $arg = false, $return = false) { $this->screen = (string) $type; }
    public function managedNodesMenu(string $notice = ''): void { $this->screen = 'nodes'; }
    public function managedNodeSettingsMenu(string $id, string $group = 'root', string $notice = ''): void { $this->screen = "settings $id"; }
    public function managedNodes(?array $pac = null): array { return ['aaaaaaaa' => ['name' => 'n', 'connected' => 1, 'job' => null, 'status' => ['options' => []]]]; }
    public function managedNodeTrackScreen(): void {}
    public function chatNavigationStart(): void {}
    public function stashReply($r, array $entry): void {}
    public function withShadowsocksLock(callable $fn) { return $fn(); }
    public function request($method, $data, $json_header = 0) { $this->calls[] = [$method, $data]; return ['ok' => true, 'result' => ['message_id' => 9]]; }
    public function subnet($wgpage = 0, $page = 0, $openconnect = 0) { $this->screen = 'subnet'; }
    public function take(): array { $c = $this->calls; $this->calls = []; return $c; }
    public function text(): string { return implode("\n", array_map(static fn($c) => (string) ($c[1]['text'] ?? ''), $this->take())); }
    public function press(string $data): void { $this->input['callback'] = $data; $this->screen = ''; $this->action(); }
}

$failed = $n = 0;
$check = static function (bool $ok, string $name) use (&$failed, &$n) { $n++; if (!$ok) { $failed++; echo "FAIL: $name\n"; } };

foreach (['ru', 'en'] as $lang) {
    $b = new ReplyFeedbackBot($i); $b->language = $lang;
    $b->answer('cb', str_repeat('я', 300), true);
    $check(mb_strlen($b->calls[0][1]['text']) === 200, "$lang: окно не длиннее 200 символов"); $b->take();
    foreach (['torrent xray hint', 'torrent xray hint origin', 'torrent xray hint origin old', 'torrent xray hint fork old', 'torrent needs sniffing'] as $key) {
        $check(mb_strlen($b->i18n('torrent xray on') . "\n\n" . $b->i18n($key)) <= 200, "$lang: {$key} помещается в окно целиком");
    }

    // Введённое значение возвращается в ответе экранированным.
    foreach (['chOcSubdomain', 'chNpSubdomain', 'chocdns', 'addDomainAlias', 'chStlsSNI', 'chCloakDomain', 'setAutoScanTimeout', 'setBackup'] as $method) {
        $b->$method('<b>&');
        $text = $b->text();
        $check(str_contains($text, '&lt;b&gt;&amp;') && !str_contains($text, '<b>'), "$lang: $method показывает отказ с экранированным вводом");
    }
    // Пустое сообщение Telegram не отправит: расписание выключает «0».
    $b->conf = ['backup' => 'now / 1 day', 'autocleanlogs' => 'now / 1 day'];
    $b->setBackup('0'); $b->setAutoCleanLogs(' 0 ');
    $check($b->conf['backup'] === '' && $b->conf['autocleanlogs'] === '', "$lang: «0» выключает автобэкап и автоочистку журналов");
    $b->take(); $b->backup(); $b->autoCleanLogs();
    $check(substr_count($b->text(), $lang === 'ru' ? '0 — выключить' : '0 to turn off') === 2, "$lang: подсказка говорит, как выключить расписание");
    $b->chStlsSNI(str_repeat('x', 300));
    $check($b->text() !== '', "$lang: имя сервера длиннее 253 символов отвергается");

    // Калькулятор подсетей: ошибка видна, адрес сети выравнивается по маске.
    foreach (['-1', '10.0.0.0/99', '10.0.0.0/33', '999.1.1.1/8', '10.0.0.0/24 мусор', '10.0.0.0/24,,'] as $bad) {
        $b->calcSubnet($bad);
        $check(str_contains($b->text(), '10.0.0.0/24, -10.0.0.5/32'), "$lang: calc CIDR объясняет отказ: $bad");
    }
    foreach (['10.0.0.0/24, -10.0.0.0/25' => '<pre>10.0.0.128/25</pre>', '10.0.0.5/24' => '<pre>10.0.0.0/24</pre>', '10.0.0.0/8,-10.128.0.0/9' => '<pre>10.0.0.0/9</pre>',
        '10.0.0.0/30,10.0.0.4/30' => '<pre>10.0.0.0/29</pre>'] as $in => $out) {
        $b->calcSubnet($in);
        $check($b->text() === $out, "$lang: calc CIDR считает $in");
    }
    $b->calcSubnet('10.0.0.0/24,-10.0.0.0/8');
    $check($b->text() !== '', "$lang: пустой остаток тоже получает ответ");

    $b->conf = ['subnets' => ['10.0.0.0/8']];
    $b->subnetSave('10.1.0.0/16, <b>', 0, 0, 0);
    $check($b->text() !== '' && $b->conf['subnets'] === ['10.0.0.0/8'], "$lang: неверная сеть не попадает в общий список");
    $b->subnetSave('10.1.0.0/16, fd00::/64', 0, 0, 0);
    $check($b->conf['subnets'] === ['10.0.0.0/8', '10.1.0.0/16', 'fd00::/64'], "$lang: верные сети добавляются"); $b->take();

    $b->conf = [];
    $b->exportList('blocklist');
    $check($b->text() !== '', "$lang: экспорт пустого списка отвечает");
    $b->searchLogs('149.154.160.0/20', 'denyList', 0, 1);
    $check($b->text() !== '', "$lang: кнопка подсети в списке адресов отвечает");

    // Устройства подтверждаются только в личном чате: веб-панель объясняет это, а не молчит.
    foreach ([new stdClass(), null] as $transport) {
        $b->transport = $transport; $b->input['callback'] = '/deviceAdmin';
        $b->input_raw = ['callback_query' => ['message' => ['chat' => ['type' => 'group']]]];
        (new ReflectionMethod(Bot::class, 'deviceTelegramUpdate'))->invoke($b);
        $check(($b->text() !== '') === ($transport !== null), $lang . ($transport ? ': панель отвечает на кнопку устройств' : ': в группе бот о ней молчит'));
    }

    // Истёкший срок — не «♾»: так список и карточка показывают бессрочный доступ.
    $check($b->getTime(time() - 5) === ($lang === 'ru' ? 'истёк' : 'expired') && $b->getTime(0) === '♾' && $b->getTime(time() + 3600) !== '♾', "$lang: истёкший срок виден");

    // Кнопки ноды, которой больше нет, открывают список нод; действующей — работают.
    foreach (['/nodeField bbbbbbbb transport', '/nodePreset bbbbbbbb finalmask_noise', '/nwMode bbbbbbbb masque h2', '/nodeTls bbbbbbbb', '/nodeCert bbbbbbbb',
        '/menuhelp nodeconfig 0 bbbbbbbb_finalmask', '/menuhelp nodeconfig 1 bbbbbbbb_warp'] as $old) {
        $b->press($old);
        $check($b->screen === 'nodes', "$lang: $old возвращает к списку нод");
    }
    $b->take(); $b->menuHelp('nodepeers', 1, 'aaaaaaaa_0123456789');
    $check($b->text() !== '', "$lang: справка удалённого подключения ноды отвечает");
    $b->press('/nodeSettings aaaaaaaa xray');
    $check($b->screen === 'settings aaaaaaaa', "$lang: кнопка действующей ноды не перехватывается");
}
$source = file_get_contents(__DIR__ . '/../app/bot.php');
$check((bool) preg_match("~'/xrayRefresh ' \. max\(0, \(int\) \\\$page\)~", $source), 'кнопка «Обновить» в меню VLESS без пользователей ведёт на страницу 0');

if ($failed) { echo "bot_reply_feedback_test FAILED: $failed of $n\n"; exit(1); }
echo "bot_reply_feedback_test OK: $n\n";
