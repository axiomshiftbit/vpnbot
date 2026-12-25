<?php
// Постквантовая совместимость (07.12.2026): ML-DSA и длина записи сертификата
// маски, подсказки меню отпечатков по ядру и механизму, предупреждения смены
// ядра, shortId без числоподобных значений, fm в ссылках, полная проверка
// пары ML-KEM, noise exp в выходах узлов. Матрица ядер и клиентов снята на
// стенде home-build (FIXES_RU.md аудита pq-compat-2026-12-07).
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/i18n.php';
require_once __DIR__ . '/vless_keys_fixture.php';

$pqChecks = 0;
function pqAssert(bool $ok, string $message): void
{
    global $pqChecks;
    $pqChecks++;
    if (!$ok) throw new RuntimeException('pq_compat_test: ' . $message);
}

class PqCompatBot extends Bot
{
    protected const REALITY_MASK_FILE = '/tmp/vpnbot-pq-compat-mask-test.json';
    public array $p;
    public array $x = [];
    public bool $mlkem = false;
    public array $versions = ['origin' => '26.11.9', 'origin2' => '26.10.31', 'origin3' => '26.7.28', 'fork' => '26.11.10'];
    public array $probeOut = [];
    public array $answers = [];
    public function __construct()
    {
        $this->p = ['transport' => 'Reality'] + self::PAC_DEFAULTS;
        $this->language = 'ru';
        $this->i18n = $GLOBALS['i'];
        $this->input = ['callback_id' => 1, 'chat' => 1, 'message_id' => 1];
    }
    public function getPacConf() { return $this->p; }
    public function setPacConf(array $conf) { $this->p = $conf; return true; }
    public function getXray() { return $this->x; }
    public function realityRequiresMlkem(): bool { return $this->mlkem; }
    public static function maskFile(): string { return static::REALITY_MASK_FILE; }
    public function xrayCoreInventory(): array { return $this->versions; }
    public function answer($callback_id, $textNotify = false, $notify = false) { $this->answers[] = $textNotify; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = false;
        if (str_contains($cmd, 'openssl s_client')) return array_shift($this->probeOut) ?? '';
        throw new RuntimeException('unexpected ssh: ' . $cmd);
    }
}

function pqRecords(string ...$headers): string
{
    $out = '';
    foreach ($headers as $h) $out .= "<<< TLS 1.2, RecordHeader [length 0005]\n    $h\n--\n";
    return $out . "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nALPN protocol: h2\n";
}
$hex = static fn(int $n): string => sprintf('%02x %02x', $n >> 8, $n & 255);
$hello = ['16 03 03 04 ba', '14 03 03 00 01'];

// ── Запись сертификата маски и ML-DSA ────────────────────────────────────────
// Стенд: подпись не влезает при записи 2861 (цепочка 2826 байт), влезает при 4169+.
$separate = static fn(int $cert) => Bot::realityMaskVerdict(pqRecords(...array_merge($hello, ['17 03 03 00 24', '17 03 03 ' . $hex($cert), '17 03 03 01 19', '17 03 03 00 45'])));
$joined = static fn(int $len) => Bot::realityMaskVerdict(pqRecords(...array_merge($hello, ['17 03 03 ' . $hex($len)])));
pqAssert($separate(5914)['cert'] === 5914, 'вторая зашифрованная запись — сертификат');
pqAssert(!Bot::realityMaskMldsaShort($separate(5914)), 'www.microsoft.com (5914) подходит ML-DSA');
pqAssert(Bot::realityMaskMldsaShort($separate(3258)), 'www.apple.com (3258) не подходит ML-DSA');
pqAssert(Bot::realityMaskMldsaShort($separate(2861)), 'стенд: 2861 рвёт рукопожатие');
pqAssert(!Bot::realityMaskMldsaShort($separate(Bot::REALITY_MLDSA_MIN_CERT)), 'граница 3539 подходит');
pqAssert(Bot::realityMaskMldsaShort($separate(Bot::REALITY_MLDSA_MIN_CERT - 1)), 'на байт короче — нет');
pqAssert($joined(2710)['cert'] === 2710 && Bot::realityMaskMldsaShort($joined(2710)), 'склеенная запись Cloudflare 2710 коротка');
pqAssert(!Bot::realityMaskMldsaShort($joined(3719)), 'склеенная запись dl.google.com 3719 подходит');
pqAssert(Bot::realityMaskMldsaShort($joined(3600)), 'склеенной записи нужно место под EE, CV и Finished');
pqAssert(!Bot::realityMaskMldsaShort(['status' => 'fail', 'record' => 0, 'cert' => 0]), 'недоступная маска — не повод отказывать');
pqAssert(!Bot::realityMaskMldsaShort(['status' => 'ok', 'record' => 36]), 'старый кеш без cert — без отказа');
pqAssert(Bot::realityMaskRefusal($separate(2861), false, true) === 'reality mask mldsa', 'отказ при включённом ML-DSA');
pqAssert(Bot::realityMaskRefusal($separate(2861), false, false) === '', 'без ML-DSA короткая запись сертификата не мешает');
pqAssert(Bot::realityMaskRefusal(['status' => 'tls12'], false, true) === 'reality mask tls12', 'TLS 1.2 важнее ML-DSA');

$bot = new PqCompatBot();
@unlink(PqCompatBot::maskFile());
$bot->x = ['inbounds' => [['streamSettings' => ['security' => 'reality', 'realitySettings' => [
    'dest' => 'www.apple.com:443', 'serverNames' => ['www.apple.com'], 'shortIds' => ['a1b2c3d4']]]]]];
$bot->probeOut = [pqRecords(...array_merge($hello, ['17 03 03 00 24', '17 03 03 0c b2']))];
$refuse = $bot->mldsaMaskRefusal($bot->p);
pqAssert($refuse !== '' && mb_strlen($refuse) <= 200 && str_contains($refuse, 'ML-DSA'), 'включение ML-DSA при короткой маске отклонено: ' . $refuse);
$bot->probeOut = [pqRecords(...array_merge($hello, ['17 03 03 00 24', '17 03 03 17 1b']))];
pqAssert($bot->mldsaMaskRefusal($bot->p) === '', 'длинная маска — ML-DSA включается');
$bot->probeOut = [''];
pqAssert($bot->mldsaMaskRefusal($bot->p) === '', 'маска не ответила — не отказ');
pqAssert($bot->mldsaMaskRefusal(['transport' => 'Websocket'] + $bot->p) === '', 'без REALITY маска не проверяется');

// ── Подсказки меню отпечатков по механизму ───────────────────────────────────
$bot = new PqCompatBot();
$bot->mlkem = true;
$notes = $bot->fingerprintPqNotes($bot->p);
pqAssert(count($notes) === 1 && str_contains($notes[0], 'sing-box 1.14.5+') && str_contains($notes[0], 'Mihomo 1.19.34+'), 'ML-KEM обязателен: клиенты и версии');
pqAssert(str_contains($notes[0], 'Shadowrocket 2.2.94+') && str_contains($notes[0], 'не Chrome120'), 'ML-KEM обязателен: отпечаток Shadowrocket');
pqAssert(str_contains($notes[0], 'Hiddify 5.9.15+') && str_contains($notes[0], 'Karing — chrome, firefox, если в профиле включён'), 'ML-KEM обязателен: Hiddify и Karing');
$bot->mlkem = false;
pqAssert(str_contains($bot->fingerprintPqNotes($bot->p)[0], 'не требует ML-KEM'), 'ядро без требования ML-KEM');
pqAssert(str_contains($bot->fingerprintPqNotes($bot->p)[0], 'qq и Shadowrocket подключатся без него'), 'ядро без требования ML-KEM: Shadowrocket');
$bot->p['reality']['mldsa'] = 1;
$bot->p['reality']['mldsa65Seed'] = rtrim(strtr(base64_encode(str_repeat('a', 32)), '+/', '-_'), '=');
$bot->p['reality']['mldsa65Verify'] = rtrim(strtr(base64_encode(str_repeat('b', 1952)), '+/', '-_'), '=');
pqAssert(str_contains(implode("\n", $bot->fingerprintPqNotes($bot->p)), 'ML-DSA-65 включена'), 'подсказка ML-DSA');
[$secret, $public] = vlessTestKeys('mlkem768');
$bot->p['vless_encryption'] = ['enabled' => 1, 'auth' => 'mlkem768', 'mode' => 'native',
    'decryption' => 'mlkem768x25519plus.native.600s.' . $secret, 'encryption' => 'mlkem768x25519plus.native.0rtt.' . $public];
$bot->x = ['inbounds' => [['protocol' => 'vless', 'settings' => ['decryption' => 'mlkem768x25519plus.native.600s.' . $secret, 'clients' => []]]]];
pqAssert(str_contains(implode("\n", $bot->fingerprintPqNotes($bot->p)), 'VLESS Encryption включена'), 'подсказка VLESS Encryption');
pqAssert(count($bot->fingerprintPqNotes(['transport' => 'Websocket'] + $bot->p)) === 1, 'без REALITY — только VLESS Encryption');

// ── Смена ядра: «Требовать ML-KEM» и отпечаток ───────────────────────────────
$bot = new PqCompatBot();
$bot->p['reality']['requireMlkem'] = 1;
$bot->p['xray_core'] = 'origin3';
$warn = $bot->xrayCorePqWarnings();
pqAssert($warn !== [] && str_contains($warn[0], 'Требовать ML-KEM'), 'флаг на 26.7.28 не действует — предупреждение');
$bot->p['xray_core'] = 'fork';
pqAssert($bot->xrayCorePqWarnings() === [], 'на форке флаг действует');
$bot->p['fingerprint'] = 'ios';
$bot->mlkem = true;
pqAssert(str_contains(implode("\n", $bot->xrayCorePqWarnings()), 'ios'), 'ядро с ML-KEM и ios — предупреждение');
$bot->p['transport'] = 'Websocket';
pqAssert($bot->xrayCorePqWarnings() === [], 'не REALITY — без предупреждений');

// ── shortId ──────────────────────────────────────────────────────────────────
foreach (['0e123456', '1234e567', '00123456', '12345678', '9E01'] as $id) pqAssert(Bot::shortIdYamlUnsafe($id), "числоподобный $id");
foreach (['a1b2c3d4', 'e1234567', '1234567e', '12e3e4', '', 'deadbeef'] as $id) pqAssert(!Bot::shortIdYamlUnsafe($id), "безопасный «{$id}»");
for ($n = 0; $n < 2000; $n++) {
    $id = Bot::newShortId(4);
    if (Bot::shortIdYamlUnsafe($id) || !preg_match('~^[0-9a-f]{8}$~D', $id)) pqAssert(false, "newShortId: $id");
}
$bot = new PqCompatBot();
foreach ($bot->realityShortIds('a1b2c3d4e5f60718') as $id) pqAssert(!Bot::shortIdYamlUnsafe($id), "пул: $id");
$x = ['inbounds' => [['streamSettings' => ['realitySettings' => ['shortIds' => ['0e123456', 'a1b2c3d4', '', '1234e567aa']]]]]];
$given = [];
for ($n = 0; $n < 200; $n++) $given[$bot->clientShortId($x, sprintf('00000000-0000-4000-8000-%012d', $n))] = true;
pqAssert(array_keys($given) == ['a1b2c3d4', '1234e567aa'] || array_keys($given) == ['1234e567aa', 'a1b2c3d4'], 'клиентам не раздаются числоподобные и пустые: ' . json_encode(array_keys($given)));
$x['inbounds'][0]['streamSettings']['realitySettings']['shortIds'] = ['0e123456'];
pqAssert($bot->clientShortId($x, 'u') === '0e123456', 'пул только из числоподобного — выдаём его, а не пусто');
$yaml = yaml_emit(['short-id' => $bot->clientShortId(['inbounds' => [['streamSettings' => ['realitySettings' => ['shortIds' => ['0e123456', 'c0ffee00']]]]]], 'u')]);
pqAssert(is_string(yaml_parse($yaml)['short-id'] ?? null), 'YAML Mihomo несёт short-id строкой');

// ── fm в ссылках ─────────────────────────────────────────────────────────────
$bot = new PqCompatBot();
pqAssert($bot->clientFinalmask($bot->p) === null, 'маски DPI выключены — fm нет');
$bot->p['dpi'] = ['format' => 'finalmask', 'fragment' => ['enabled' => 1, 'packets' => 'tlshello', 'length' => '100-200', 'interval' => '10-20'], 'noise' => ['enabled' => 0]];
$fm = $bot->clientFinalmask($bot->p);
pqAssert(($fm['tcp'][0]['type'] ?? '') === 'fragment' && !isset($fm['udp']), 'fragment в finalmask: ' . json_encode($fm));
$parsed = ExitNodeLink::parse('vless://6f1c1b6e-8d6f-4c55-9a59-0d9b3c1e2a47@vpn.example.test:443?security=tls&type=ws&path=%2Fws&sni=vpn.example.test&fp=chrome&encryption=none&fm='
    . rawurlencode(json_encode($fm, JSON_UNESCAPED_SLASHES)) . '#n');
pqAssert(isset($parsed['outbound']['streamSettings']['finalmask']['tcp'][0]), 'ссылка с fm бота разбирается обратно');
$bot->p['dpi']['format'] = 'freedom';
pqAssert($bot->clientFinalmask($bot->p) === null, 'формат freedom в ссылку не переносится');
$c = ['outbounds' => [['protocol' => 'vless', 'streamSettings' => ['finalmask' => ['tcp' => [['type' => 'header-custom']]]]]]];
$bot->p['dpi']['format'] = 'finalmask';
$bot->applyDpiFragment($c, 0, $bot->p);
pqAssert(count($c['outbounds'][0]['streamSettings']['finalmask']['tcp']) === 2, 'JSON-профиль дописывает маски к уже заданным');

// ── Пара ML-KEM целиком ──────────────────────────────────────────────────────
[$secret, $public] = vlessTestKeys('mlkem768');
$raw = static fn(string $v) => base64_decode(strtr($v, '-_', '+/'));
pqAssert(VlessEncryption::halvesMatch('mlkem768', $raw($secret), $raw($public)) === true, 'согласованная пара ML-KEM');
$forged = substr($raw($public), 0, 1151) . chr(ord($raw($public)[1151]) ^ 1) . substr($raw($public), -32);
$probe = @openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode(hex2bin('3054020100300b0609608648016503040402044280') . "\x40" . $raw($secret)), 64, "\n") . "-----END PRIVATE KEY-----\n");
if ($probe !== false) {
    pqAssert(VlessEncryption::halvesMatch('mlkem768', $raw($secret), $forged) === false, 'чужое тело ключа при верном rho отклоняется');
}

// ── noise exp в итоговом конфиге ─────────────────────────────────────────────
$exp = ['type' => 'noise', 'settings' => ['reset' => '5-10', 'noise' => [['type' => 'exp', 'packet' => '<rc 20-40>', 'delay' => '1-3']]]];
pqAssert(XrayNoise::configUsesExpressions(['outbounds' => [['streamSettings' => ['finalmask' => ['udp' => [$exp]]]]]]), 'exp в выходе узла');
pqAssert(XrayNoise::configUsesExpressions(['inbounds' => [['streamSettings' => ['finalmask' => ['udp' => [$exp]]]]]]), 'exp во входе');
$rand = ['type' => 'noise', 'settings' => ['noise' => [['rand' => '10-20', 'delay' => '10-16']]]];
pqAssert(!XrayNoise::configUsesExpressions(['outbounds' => [['streamSettings' => ['finalmask' => ['udp' => [$rand]]]], ['protocol' => 'freedom']]]), 'без exp');
$bot = new PqCompatBot();
pqAssert($bot->xrayCoreSupportsNoiseExp('origin') && !$bot->xrayCoreSupportsNoiseExp('origin3'), 'exp: 26.11.9 да, 26.7.28 нет');

@unlink(PqCompatBot::maskFile());
echo "pq_compat_test: OK ($pqChecks checks)\n";
