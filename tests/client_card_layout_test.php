<?php

require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/panel/PanelTransport.php';
require_once __DIR__ . '/vless_keys_fixture.php';
require __DIR__ . '/../app/i18n.php';

function cardAssert(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}

class CardCaptureTransport
{
    public array $calls = [];
    public function call($method, $data, $json = 0)
    {
        $this->calls[] = [$method, $data];
        return ['ok' => true, 'result' => ['message_id' => 1]];
    }
}

class CardLayoutBot extends Bot
{
    public array $testPac;
    public array $testXr;
    public function __construct(array $translations, string $auth, bool $mldsa)
    {
        $this->language = 'ru';
        $this->i18n = $translations;
        $this->ip = '192.0.2.1';
        $this->input = ['chat' => 1, 'from' => 1, 'message_id' => 1, 'callback_id' => 'test'];
        $key = fn(int $bytes) => rtrim(strtr(base64_encode(str_repeat('a', $bytes)), '+/', '-_'), '=');
        $this->testPac = array_replace(self::PAC_DEFAULTS, [
            'transport' => 'Reality', 'fingerprint' => 'chrome', 'xray' => $key(32),
            'hwid_device_count' => 1, 'defaultsingtemplate' => '', 'defaultv2raytemplate' => '', 'defaultclashtemplate' => '',
            'reality' => ['domain' => 'example.test', 'shortId' => '1234', 'mldsa' => $mldsa,
                'mldsa65Seed' => $key(32), 'mldsa65Verify' => $key(1952)],
            'relays' => ['Реле & # 🇷🇺' => ['address' => 'relay.test', 'awg_address' => '']],
        ]);
        $this->testXr = ['inbounds' => [[
            'protocol' => 'vless', 'settings' => ['clients' => [[
                'id' => '11111111-2222-4333-8444-555555555555', 'subtoken' => str_repeat('c', 32),
                'email' => "Тест 🇷🇺 & # + ' <узел>", 'time' => 0, 'off' => 0, 'hwid_limit' => 0,
                'singtemplate' => '', 'v2raytemplate' => '', 'clashtemplate' => '',
            ]]],
            'streamSettings' => ['realitySettings' => ['serverNames' => ['example.test'], 'shortIds' => ['1234']]],
        ]]];
        if ($auth !== 'off') {
            [$server, $client] = vlessTestKeys($auth);
            $this->testPac['vless_encryption'] = ['enabled' => true, 'auth' => $auth, 'mode' => 'native',
                'decryption' => 'mlkem768x25519plus.native.600s.' . $server,
                'encryption' => 'mlkem768x25519plus.native.0rtt.' . $client];
        }
        VlessEncryption::applyServer($this->testXr, $this->testPac);
    }
    public function getPacConf() { return $this->testPac; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function getXray() { return $this->testXr; }
    public function getDomain($cdn = false) { return 'vpn.example.test'; }
    public function getHashBot($notset = false) { return '12345678'; }
    public function nginxGetTypeCert() { return 'letsencrypt'; }
    public function getHwidDevicesByUser($uid) { return []; }
    public function getXrayStats() { return []; }
    public function readRelayHealth(): array { return []; }
    public function flagName(string $name, string|array $hosts, bool $cacheOnly = true): string { return $name; }
    public function xrayCoreProbe(bool $fresh = false): array
    {
        return ['ok' => true, 'active' => 'origin', 'running' => 'origin', 'version' => 'Xray 26.9.9'];
    }
}

$tmp = sys_get_temp_dir() . '/vpnbot-card-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700);
register_shutdown_function(function () use ($tmp) {
    foreach (glob($tmp . '/*') ?: [] as $dir) {
        foreach (glob($dir . '/*') ?: [] as $file) if (is_file($file)) unlink($file);
        if (is_dir($dir . '/files')) rmdir($dir . '/files');
        rmdir($dir);
    }
    rmdir($tmp);
});

foreach ([['off', false], ['x25519', false], ['mlkem768', false], ['off', true], ['mlkem768', true]] as $n => [$auth, $mldsa]) {
    $bot = new CardLayoutBot($i, $auth, $mldsa);
    $bot->admin = $n !== 0;
    $bot->adminRole = $bot->admin ? 'owner' : 'none';
    $capture = new CardCaptureTransport();
    $bot->transport = $capture;
    $bot->userXr(0);
    cardAssert(count($capture->calls) === 1 && $capture->calls[0][0] === 'editMessageText',
        "$auth/mldsa=$mldsa: карточка не рассыпается на сообщения вокруг кнопок");
    $card = $capture->calls[0][1];
    cardAssert(json_decode($card['link_preview_options'], true)['is_disabled'] === true, 'Telegram не запрашивает предпросмотр карточки');
    if ($n === 0) {
        $capture->calls = [];
        $bot->send(1, 'https://vpn.example.test/pacfixture');
        $bot->send(1, str_repeat("https://vpn.example.test/pacfixture\n", 140));
        cardAssert(count($capture->calls) >= 3, 'проверены одиночная и разбитая отправки');
        foreach ($capture->calls as [$method, $message]) {
            cardAssert($method === 'sendMessage' && json_decode($message['link_preview_options'], true)['is_disabled'] === true, 'предпросмотр отключён для каждого фрагмента');
        }
    }
    $visible = html_entity_decode(strip_tags($card['text']), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    cardAssert(mb_strlen($visible, 'UTF-8') <= 4096, 'карточка укладывается в лимит Telegram');
    foreach (['xray config:', 'sing-box config:', 'mihomo config:', 'Happ / v2rayNG (base64):'] as $label) {
        cardAssert(str_contains($card['text'], $label), "$label остаётся над клавиатурой в том же сообщении");
    }
    cardAssert(substr_count($card['text'], 'import://') === 12 && str_contains($card['text'], 'import://INCY') && str_contains($card['text'], 'import://Happ · crypt4') && str_contains($card['text'], 'import://Prizrak-Box'), 'все ссылки импорта сохранены, включая INCY');
    $buttons = json_decode($card['reply_markup'], true)['inline_keyboard'];
    cardAssert(end($buttons)[0]['callback_data'] === '/xray', 'кнопка возврата сохранена');
    $personal = array_filter(array_column(array_merge(...$buttons), 'callback_data'),
        fn($cb) => preg_match('~^/warpXr 0 ![a-zA-Z0-9_-]{22}$~D', $cb));
    cardAssert(count($personal) === (int) $bot->admin, 'Кнопка WARP доступна только владельцу и адресует конкретного клиента');
    $plainLink = $bot->linkXray(0);
    $fileButton = array_filter(array_merge(...$buttons), fn($b) => preg_match('~^/dw 0 uri ![a-zA-Z0-9_-]{22}$~D', $b['callback_data'] ?? ''));
    if ($fileButton) {
        $capture->calls = [];
        $bot->dw(0, 'uri');
        $file = $capture->calls[0][1]['document'] ?? null;
        cardAssert(count($capture->calls) === 1 && $capture->calls[0][0] === 'sendDocument', 'длинная ссылка скачивается файлом');
        cardAssert($file instanceof CURLStringFile && $file->data === $plainLink, 'URI не обрезан и не разбит переносами');
        cardAssert(str_ends_with($file->postname, '_uri.txt') && !str_contains($file->postname, '/'), 'имя файла безопасно');
    } else {
        cardAssert(str_contains(html_entity_decode($card['text'], ENT_QUOTES | ENT_HTML5, 'UTF-8'), $plainLink), 'короткая ссылка остаётся копируемой');
    }
    if ($auth === 'mlkem768' && $mldsa) cardAssert((bool) $fileButton, 'совмещённые постквантовые ключи выдаются целиком в файле');

    $store = new PanelStore($tmp . '/' . $n);
    $bot->transport = new PanelTransport($store);
    $bot->input['message_id'] = $bot->send(1, 'menu')['result']['message_id'];
    for ($repeat = 0; $repeat < 2; $repeat++) {
        $bot->userXr(0);
        $messages = array_values($store->read()['messages']);
        cardAssert(count($messages) === 1, 'повторное открытие в панели не создаёт хвосты подписок');
        cardAssert($messages[0]['text'] === $card['text'] && !empty($messages[0]['buttons']), 'панель хранит всю карточку и кнопки вместе');
    }
    $capture->calls = [];
    $bot->transport = $capture;
    $bot->relaySub(0, 'Реле & # 🇷🇺');
    cardAssert(count($capture->calls) === 1, 'relay-карточка не делится из-за длинных href');
}

$bot = new CardLayoutBot($i, 'off', false);
$bot->admin = true;
$bot->adminRole = 'owner';
$bot->testPac['hwid_limit_enabled'] = false;
$assignedRelay = 'Реле & # 🇷🇺';
$bot->testXr['inbounds'][0]['settings']['clients'][0]['operator_route'] = $assignedRelay;
$capture = new CardCaptureTransport();
$bot->transport = $capture;
foreach ([false, true] as $global) foreach (['default', 'on', 'off'] as $mode) {
    $bot->testPac['hwid_limit_enabled'] = $global;
    $client = &$bot->testXr['inbounds'][0]['settings']['clients'][0];
    $client['hwid_enabled'] = $mode === 'on';
    $client['hwid_disabled'] = $mode === 'off';
    unset($client);
    $capture->calls = [];
    $bot->userXr(0);
    $buttons = array_merge(...json_decode($capture->calls[0][1]['reply_markup'], true)['inline_keyboard']);
    $hwid = array_values(array_filter($buttons, static fn($button) => str_starts_with($button['callback_data'] ?? '', '/hwidUser 0 !')));
    cardAssert(count($hwid) === 1 && str_contains($hwid[0]['text'], ($mode === 'default' ? $global : $mode === 'on') ? '🟢' : '🔴'), 'Цвет на карточке отражает действующую защиту клиента');
}
$bot->testPac['hwid_limit_enabled'] = false;
unset($bot->testXr['inbounds'][0]['settings']['clients'][0]['hwid_disabled']);
$bot->testXr['inbounds'][0]['settings']['clients'][0]['hwid_enabled'] = 1;
foreach ([1, 2] as $format) {
    $capture->calls = [];
    $bot->qrXray(0, $format);
    cardAssert(count($capture->calls) === 1 && $capture->calls[0][0] === 'answerCallbackQuery'
        && str_contains($capture->calls[0][1]['text'], 'HWID'), 'кнопка QR в старой карточке учитывает текущий HWID');
}
$capture->calls = [];
$bot->dw(0, 'uri');
cardAssert(count($capture->calls) === 1 && $capture->calls[0][0] === 'sendDocument'
    && str_starts_with($capture->calls[0][1]['document']->data, 'vless://'), 'администратор может вручную выгрузить прямой URI при включённом HWID');
cardAssert($bot->linkXray(777) === '', 'удалённый клиент не выдаёт прямую ссылку');
foreach (['', 'incomplete', 'age1py' . str_repeat('q', 50) . 'q8r66x'] as $recipient) {
    $hasKey = str_starts_with($recipient, 'age1');
    $bot->testXr['inbounds'][0]['settings']['clients'][0]['age_recipient'] = $recipient;
    $capture->calls = [];
    $bot->userXr(0);
    $bot->relaySub(0, 'Реле & # 🇷🇺');
    $mainButtons = array_merge(...json_decode($capture->calls[0][1]['reply_markup'], true)['inline_keyboard']);
    cardAssert((bool) preg_grep('~^/qrXray 0 ![a-zA-Z0-9_-]{22}$~D', array_column($mainButtons, 'callback_data')), 'администратору доступен QR прямого подключения');
    foreach ($capture->calls as $n => [, $card]) {
        $text = html_entity_decode($card['text'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $buttons = array_merge(...json_decode($card['reply_markup'], true)['inline_keyboard']);
        // Основная карточка: прямая ссылка, как в QR «short», с предупреждением; relay-карточка — без неё.
        if ($n === 0) {
            cardAssert(substr_count($text, 'vless://') === 1 && str_contains($text, 'не проходит проверку HWID')
                && strpos($text, 'не проходит проверку HWID') < strpos($text, 'vless://'), 'прямая ссылка при HWID показана с предупреждением');
            $text = preg_replace('~vless://\S+~', '', $text);
        }
        cardAssert(!str_contains($text, 'vless://') && !str_contains($text, 'xray config:') && !str_contains($text, 'Happ / v2rayNG')
            && !array_filter($buttons, static fn($b) => isset($b['web_app']) || str_starts_with($b['callback_data'] ?? '', '/qrXray 0_')), 'защищённые карточки содержат только подходящие подписки');
        cardAssert(substr_count($text, 'import://') === (int) $hasKey && str_contains($text, 'import://Prizrak-Box') === $hasKey
            && str_contains($text, '?t=cla&') === $hasKey, 'защищённый импорт и ручная ссылка появляются после задания ключа');
        cardAssert(str_contains($text, 'автоматически занимает свободное место') && str_contains($text, 'отдельное место с подтверждением')
            && str_contains($text, 'передайте администратору публичный ключ') === !$hasKey, 'основная и relay-карточки объясняют персональную регистрацию и отдельное место');
        if ($hasKey) cardAssert(substr_count($text, 'relay=' . rawurlencode($assignedRelay)) === 2,
            'автоматический и ручной импорт в основной и relay-карточках сохраняют назначенный релей');
    }
}

$capture->calls=[];
$bot->userXr(0);
$protected = array_column(array_merge(...json_decode($capture->calls[0][1]['reply_markup'],true)['inline_keyboard']),'callback_data');
cardAssert(!preg_grep('~^/dw 0 (?:s|si|cl|clj) ~',$protected), 'карточка HWID не предлагает незащищённые конфигурации');
foreach (['s','cl','si','clj'] as $type) {
    $capture->calls=[];
    $bot->dw(0,$type);
    cardAssert(count($capture->calls)===1 && $capture->calls[0][0]==='answerCallbackQuery', 'после включения HWID старое скачивание не выдаёт конфигурацию');
}
$bot->adminRole = 'operator';
$bot->admin = false;
$capture->calls = [];
$bot->userXr(0);
$card = $capture->calls[0][1];
cardAssert(!str_contains($card['text'], 'vless://') && !str_contains($card['reply_markup'], 'qrXray')
    && !str_contains($card['reply_markup'], 'dw 0 uri'), 'оператору не показывается прямое подключение при HWID');
$capture->calls = [];
$bot->qrXray(0);
$bot->dw(0, 'uri');
foreach ($capture->calls as [$method]) {
    cardAssert($method === 'answerCallbackQuery', 'старая кнопка не выдаёт оператору прямой QR или файл при HWID');
}

$bot = new CardLayoutBot($i, 'mlkem768', true);
$bot->testPac['vless_encryption']['encryption'] = 'invalid';
$capture = new CardCaptureTransport();
$bot->transport = $capture;
$bot->dw(0, 'uri');
cardAssert(count($capture->calls) === 1 && $capture->calls[0][0] === 'answerCallbackQuery',
    'повреждённые параметры не выдаются пустым файлом или plaintext-ссылкой');
cardAssert($capture->calls[0][1]['show_alert'] === true, 'недоступность ссылки объясняется пользователю');

echo "client_card_layout_test OK\n";
