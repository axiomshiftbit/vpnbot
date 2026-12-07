<?php
// Аудит дополнительных протоколов 07.12.2026: поздний отказ запуска Xray,
// откат версии ядра, DPI-формы, Happ, ссылки узлов выхода, пары Encryption,
// QR и длинные ссылки, совместимость по работающему ядру.
require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/vless_keys_fixture.php';

$advChecks = 0;
function advAssert(bool $ok, string $message): void
{
    global $advChecks;
    $advChecks++;
    if (!$ok) throw new RuntimeException('FAIL: ' . $message);
}

// Модель контейнера xr: симлинк, процесс (какой бинарь и с каким конфигом
// запущен) и отказы остановки/запуска.
class AdvXrayWorld extends Bot
{
    public array $testPac;
    public string $link = 'origin';
    public ?array $proc = null;
    public int $launchFails = 0;
    public int $stopAckLost = 0;
    public int $stopRefused = 0;
    public int $apiSlow = 0;
    public array $sent = [];
    public function __construct() { $this->testPac = self::PAC_DEFAULTS; $this->admin = true; }
    public function getPacConf() { return $this->testPac; }
    public function setPacConf(array $conf) { $this->testPac = $conf; return true; }
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null) { return $fn(); }
    public function warpSocksIp(): string { return '10.10.0.13/32'; }
    public function validateXrayConfig(array $config, string $binary = 'xray'): bool { return true; }
    public function collectSession() {}
    protected function tryXrayHotApply(array $previous, array $target, string $action = 'apply'): bool { return false; }
    public function syncXrayNginxRoutes(array $config): bool { return true; }
    public function writeCoreMarker(string $core): bool { return true; }
    public function xrayCoreInventory(): array { return ['origin' => '26.11.9', 'origin2' => '26.10.31', 'origin3' => '26.7.28', 'fork' => '26.11.10']; }
    public function xrayCoreProbe(bool $fresh = false): array
    {
        return ['ok' => true, 'fork' => true, 'active' => $this->link === 'fork' ? 'fork' : 'origin', 'brutal' => false,
            'running' => $this->proc === null ? '' : ($this->proc['bin'] === 'fork' ? 'fork' : 'origin'), 'selection' => $this->link,
            'running_selection' => $this->proc['bin'] ?? '', 'version' => 'Xray 26.11.9', 'reality' => '', 'reality_local' => false];
    }
    public function finalmaskMenu() {}
    public function answer($id, $text = false, $alert = false) { $this->sent[] = ['answer', $text]; }
    public function send($chat, $text, ?int $to = 0, $button = false, $reply = false, $mode = 'HTML', $disable_notification = false) { $this->sent[] = ['send', $text]; return ['ok' => true]; }
    public function sendPhoto($chat, $id_url_cFile, $caption = false, $to = false) { $this->sent[] = ['photo', $caption]; return ['ok' => true]; }
    public function sendFile($chat, $id_url_cFile, $caption = false, $to = false) { $this->sent[] = ['file', $id_url_cFile instanceof CURLStringFile ? $id_url_cFile->data : '']; return ['ok' => true]; }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = false;
        if (str_contains($cmd, 'VPNBOT_XRAY_STOPPED')) {
            if ($this->stopRefused > 0) { $this->stopRefused--; return ''; } // процесс жив
            $this->proc = null;
            if ($this->stopAckLost > 0) { $this->stopAckLost--; $this->sshFailed = true; return ''; }
            return 'VPNBOT_XRAY_STOPPED';
        }
        if (str_contains($cmd, 'VPNBOT_XRAY_LAUNCHED')) {
            if ($this->launchFails > 0) { $this->launchFails--; return ''; }
            $this->proc = ['bin' => $this->link, 'cfg' => file_get_contents($this->xrayConf)];
            return 'VPNBOT_XRAY_LAUNCHED';
        }
        if (str_contains($cmd, 'XRAY_STARTED')) {
            if ($this->apiSlow > 0) { $this->apiSlow--; return ''; }
            return $this->proc !== null && str_contains($cmd, escapeshellarg(self::XRAY_BINARIES[$this->proc['bin']])) ? 'XRAY_STARTED' : '';
        }
        if (preg_match('~ln -sf (\S+) /usr/local/bin/xray~', $cmd, $m)) {
            $this->link = array_search($m[1], self::XRAY_BINARIES, true);
            return 'XRAY_LINK_OK';
        }
        return '';
    }
}

$base = ['inbounds' => [['tag' => 'vless', 'protocol' => 'vless', 'port' => 443,
    'settings' => ['clients' => [['id' => '11111111-2222-4333-8444-555555555555', 'email' => 'a']], 'decryption' => 'none'],
    'streamSettings' => ['network' => 'ws', 'wsSettings' => ['path' => '/ws']]]],
    'outbounds' => [['tag' => 'direct', 'protocol' => 'freedom']], 'routing' => ['rules' => []]];
$world = function () use ($base): AdvXrayWorld {
    $w = new AdvXrayWorld();
    $w->xrayConf = tempnam(sys_get_temp_dir(), 'adv-xray-');
    if (!$w->restartXray($base) || $w->proc === null) throw new RuntimeException('исходный запуск');
    return $w;
};
$cleanup = static function (AdvXrayWorld $w): void { @unlink($w->xrayConf); @unlink($w->xrayConf . '.apply.lock'); };

// ── E01: поздний отказ запуска возвращает прежний конфиг и процесс ──────────
$changed = $base;
$changed['inbounds'][0]['settings']['clients'][] = ['id' => '22222222-2222-4333-8444-555555555555', 'email' => 'b'];
foreach ([
    'запуск нового конфига' => ['launchFails' => 1],
    'потеряно подтверждение остановки' => ['stopAckLost' => 1],
    'остановка отклонена, прежний процесс жив' => ['stopRefused' => 1],
    'новый процесс жив, но API ответил поздно' => ['apiSlow' => 1],
] as $case => $fault) {
    $w = $world();
    try {
        $before = file_get_contents($w->xrayConf);
        foreach ($fault as $field => $value) $w->$field = $value;
        advAssert($w->restartXray($changed) === false, "E01 ($case): отказ виден вызывающему");
        advAssert(file_get_contents($w->xrayConf) === $before, "E01 ($case): на диске прежний xray.json");
        advAssert(($w->proc['cfg'] ?? null) === $before, "E01 ($case): работает процесс с прежним конфигом");
    } finally { $cleanup($w); }
}
$w = $world();
try {
    $w->launchFails = 2;
    advAssert($w->restartXray($changed) === false && $w->proc === null, 'E01: двойной отказ — процесса нет, успех не заявлен');
} finally { $cleanup($w); }

// ── K01: откат смены ядра проверяется по запущенному процессу ───────────────
$w = $world();
try {
    $w->launchFails = 2; // новое ядро и повтор прежнего конфига на нём
    $r = $w->applyXrayCore('origin2');
    advAssert($r['ok'] === false && $r['note'] === ['core start failed', 'previous core restored'], 'K01: причина и восстановление: ' . json_encode($r['note']));
    advAssert(($w->proc['bin'] ?? '') === 'origin' && $w->link === 'origin' && $w->xrayCoreSelection() === 'origin', 'K01: работает прежнее ядро, симлинк и PAC согласованы');
} finally { $cleanup($w); }
$w = $world();
try {
    $w->launchFails = 99;
    $r = $w->applyXrayCore('origin2');
    advAssert($r['note'][1] === 'rollback failed', 'K01: без процесса «восстановлено» не сообщается');
} finally { $cleanup($w); }
$w = $world();
try {
    advAssert($w->applyXrayCore('origin2')['ok'] === true && ($w->proc['bin'] ?? '') === 'origin2', 'K01: обычное переключение работает');
} finally { $cleanup($w); }

// ── D05: правка серверной маски применяется к свежему PAC под блокировкой ──
class AdvRaceBot extends AdvXrayWorld
{
    public bool $raced = false;
    public function withLock(string $name, callable $fn, int $timeout = 0, $busy = null)
    {
        if ($name === 'pac' && !$this->raced) {
            // Другой администратор успел сохранить соседнее поле.
            $this->raced = true;
            $this->testPac['finalmask'] = $this->finalmaskSettings($this->testPac);
            $this->testPac['finalmask']['noise']['reset'] = '33';
        }
        return $fn();
    }
}
$r = new AdvRaceBot();
$r->xrayConf = tempnam(sys_get_temp_dir(), 'adv-xray-');
try {
    file_put_contents($r->xrayConf, json_encode($base));
    $r->saveFinalmask('65', 'fragment_length');
    advAssert(($r->testPac['finalmask']['fragment']['length'] ?? '') === '65' && ($r->testPac['finalmask']['noise']['reset'] ?? '') === '33', 'D05: обе параллельные правки сохранены');
    $r->sent = []; $r->input = ['chat' => 1, 'message_id' => 1]; // ответ текстом: callback_id нет
    $r->saveFinalmask('0-10', 'fragment_length');
    advAssert($r->testPac['finalmask']['fragment']['length'] === '65', 'D03: длина fragment 0-10 серверной маски не сохраняется');
    advAssert((bool) array_filter($r->sent, fn($m) => $m[0] === 'send' && str_contains((string) $m[1], 'length')), 'D03: отказ на ответ текстом виден сообщением, а не пустым answerCallbackQuery');
    $r->saveFinalmask('0', 'fragment_delay');
    advAssert($r->testPac['finalmask']['fragment']['delay'] === '0', 'D04: задержка 0 серверной маски сохраняется как 0');
    // Сохранённое прежними версиями «0-3» генератор сам приводит к «1-3»:
    // такая запись не должна блокировать правку соседних полей.
    $r->testPac['finalmask']['fragment']['packets'] = '0-3';
    $r->saveFinalmask('70', 'fragment_length');
    advAssert($r->testPac['finalmask']['fragment']['length'] === '70', 'D03: старое packets 0-3 не блокирует правку длины');
} finally { $cleanup($r); }

// ── D03/D04: значения fragment и noise ──────────────────────────────────────
foreach ([['packets', 'tlshello', true], ['packets', '0-3', false], ['length', '0-10', false], ['length', '40x', false],
    ['length', '10-5', false], ['length', '1-4', true], ['interval', '0', true], ['delay', '0-0', true], ['maxSplit', '0', false]] as [$f, $v, $ok]) {
    advAssert(Bot::fragmentFieldValid($f, $v) === $ok, "D03: fragment $f=$v " . ($ok ? 'принимается' : 'отклоняется'));
}
foreach (['SGVsbG8' => false, 'SGVs bG8=' => false, 'SGVsbG8=' => true] as $packet => $ok) {
    try { XrayNoise::settings([], [['type' => 'base64', 'packet' => $packet, 'delay' => '1']]); $accepted = true; } catch (InvalidArgumentException) { $accepted = false; }
    advAssert($accepted === $ok, "D03: base64 «{$packet}» " . ($ok ? 'принимается' : 'отклоняется, как в ядре'));
}
$b = new AdvXrayWorld();
$pac = $b->testPac;
$pac['dpi'] = ['fragment' => ['enabled' => 1, 'packets' => '1-1', 'length' => '1-4', 'interval' => '0'],
    'noise' => ['enabled' => 1, 'list' => [['type' => 'rand', 'packet' => '10-20', 'delay' => '0']]]];
$c = ['outbounds' => [['tag' => 'proxy', 'protocol' => 'vless'], ['tag' => 'dpi-fragment', 'protocol' => 'freedom']]];
$b->applyDpiFragment($c, 0, $pac);
$added = end($c['outbounds']);
advAssert($added['settings']['fragment']['interval'] === '0' && $added['settings']['noises'][0]['delay'] === '0', 'D04: нулевые задержки Freedom не заменяются умолчаниями');
// ── D06: тег dpi-fragment из шаблона не дублируется ─────────────────────────
advAssert(count(array_unique(array_column($c['outbounds'], 'tag'))) === count($c['outbounds'])
    && $c['outbounds'][0]['streamSettings']['sockopt']['dialerProxy'] === $added['tag'], 'D06: свой тег и ссылка dialerProxy на него');
$pac['dpi']['format'] = 'finalmask';
$c = ['outbounds' => [['tag' => 'proxy', 'protocol' => 'vless']]];
$b->applyDpiFragment($c, 0, $pac);
advAssert($c['outbounds'][0]['streamSettings']['finalmask']['tcp'][0]['settings']['delay'] === '0', 'D04: нулевая задержка FinalMask сохраняется');

// ── D02: Happ принимает подключение вместе с его цепочкой dialerProxy ──────
$single = new ReflectionMethod(Bot::class, 'singleConnectionOutbounds');
$proxy = ['tag' => 'proxy', 'protocol' => 'vless', 'streamSettings' => ['sockopt' => ['dialerProxy' => 'dpi-fragment']]];
advAssert($single->invoke(null, [$proxy, ['tag' => 'dpi-fragment', 'protocol' => 'freedom']]), 'D02: основной outbound и его dialerProxy');
advAssert($single->invoke(null, [['tag' => 'proxy']]), 'D02: один outbound');
advAssert(!$single->invoke(null, [['tag' => 'proxy'], ['tag' => 'other']]), 'D02: лишний независимый outbound отклоняется');
advAssert(!$single->invoke(null, [$proxy, ['tag' => 'dpi-fragment'], ['tag' => 'dpi-fragment']]), 'D02: неоднозначный тег отклоняется');

// ── E02/D07: ссылка узла выхода ─────────────────────────────────────────────
[, $x25519] = vlessTestKeys('x25519');
[, $mlkem] = vlessTestKeys('mlkem768');
$uuid = '0b6e8f8a-3c1d-4f6e-9a2b-1c2d3e4f5a6b';
$link = static fn(string $enc, string $extra = '') => "vless://$uuid@fi.example.org:443?path=%2Fws&security=tls&sni=fi.example.org&type=ws&encryption=" . rawurlencode($enc) . $extra . '#n';
foreach (["mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.$x25519" => true, "mlkem768x25519plus.xorpub.1rtt.$x25519.$mlkem" => true,
    'mlkem768x25519plus.native.0rtt.' . rtrim(strtr(base64_encode(random_bytes(33)), '+/', '-_'), '=') => false,
    "mlkem768x25519plus.native.0rtt.$x25519.100-111" => false, "mlkem768x25519plus.native.600s.$x25519" => false,
    // Правила padding — как у ядер (xray run -test на 26.7.28…26.10): тройки чисел, min первого ≥ 35.
    "mlkem768x25519plus.native.0rtt.100-35-35.0-0-0.$x25519" => true, "mlkem768x25519plus.native.0rtt.abc.$x25519" => false,
    "mlkem768x25519plus.native.0rtt.100-34-34.$x25519" => false, "mlkem768x25519plus.native.0rtt.1-2.$x25519" => false] as $enc => $ok) {
    try { ExitNodeLink::parse($link($enc)); $accepted = true; } catch (InvalidArgumentException) { $accepted = false; }
    advAssert($accepted === $ok, 'E02: ' . substr($enc, 0, 60) . ' ' . ($ok ? 'принимается' : 'отклоняется'));
}
$fm = ['tcp' => [['type' => 'fragment', 'settings' => ['packets' => 'tlshello', 'length' => '100-200', 'delay' => '10-20']]]];
$parsed = ExitNodeLink::parse($link('none', '&fm=' . rawurlencode(json_encode($fm))));
advAssert(($parsed['outbound']['streamSettings']['finalmask'] ?? null) === $fm, 'D07: fm переносится в streamSettings.finalmask');
foreach (['{"tcp":[{"type":"header-custom","settings":{}}]}', 'not-json', '[]'] as $bad) {
    try { ExitNodeLink::parse($link('none', '&fm=' . rawurlencode($bad))); $accepted = true; } catch (InvalidArgumentException) { $accepted = false; }
    advAssert(!$accepted, "D07: неподдерживаемый fm «{$bad}» не теряется молча");
}

// ── E03: половины разных пар не проходят ────────────────────────────────────
foreach (['x25519', 'mlkem768'] as $auth) {
    [$s1, $p1] = vlessTestKeys($auth);
    [, $p2] = vlessTestKeys($auth);
    $pair = fn($public) => ['auth' => $auth, 'mode' => 'native', 'decryption' => "mlkem768x25519plus.native.600s.$s1", 'encryption' => "mlkem768x25519plus.native.0rtt.$public"];
    advAssert(VlessEncryption::pair($pair($p1)) !== null, "E03: настоящая пара $auth принимается");
    advAssert(VlessEncryption::pair($pair($p2)) === null, "E03: половины разных пар $auth отклоняются");
    $cfg = ['inbounds' => [['protocol' => 'vless', 'settings' => ['clients' => []]]]];
    $mixed = ['vless_encryption' => ['enabled' => true] + $pair($p2)];
    advAssert(VlessEncryption::applyServer($cfg, $mixed) && VlessEncryption::client($cfg, $mixed) === null,
        "E03: несогласованная пара $auth не блокирует перезапуск, но ссылка клиенту не выдаётся");
}

// ── E04/E05: QR и длинные ссылки ────────────────────────────────────────────
class AdvLinkBot extends AdvXrayWorld
{
    public string $testLink = '';
    public function linkXray($i, $s = false, ...$rest) { return $this->testLink; }
    public function getPacConf() { return $this->testPac; }
}
$q = new AdvLinkBot();
$q->input = ['chat' => 1, 'callback_id' => 'c', 'message_id' => 1];
$q->qrXray(0, 1);
advAssert(array_column($q->sent, 0) === ['answer'], 'E04: пустая ссылка — сообщение, а не пустой QR');
foreach ([3500 => 'send', 5000 => 'file'] as $size => $kind) {
    $q->sent = [];
    $q->testLink = 'vless://' . str_repeat('a', $size);
    $q->qrXray(0);
    advAssert(array_column($q->sent, 0) === [$kind] && str_contains((string) $q->sent[0][1], $q->testLink), "E04/E05: ссылка $size байт целиком одним объектом ($kind)");
}

// ── K03: версия читается у запущенного ядра; сбой пробы — последняя удачная ─
class AdvProbeBot extends Bot
{
    public bool $fail = false;
    public function __construct() {}
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = $this->fail;
        if ($this->fail) return '';
        // Работает 26.11.9 (/usr/bin/xray), симлинк смотрит на 26.7.28.
        $version = str_contains($cmd, '"$bin" version') ? 'Xray 26.11.9 (Xray, Penetrates Everything.)' : 'Xray 26.7.28 (Xray, Penetrates Everything.)';
        return "1|/usr/bin/xray-3|cubic|/usr/bin/xray|$version\nREALITY_BUILD=";
    }
}
$k = new AdvProbeBot();
$probeDir = sys_get_temp_dir() . '/adv-probe-' . bin2hex(random_bytes(6));
mkdir($probeDir, 0700);
$k->xrayConf = "$probeDir/xray.json";
file_put_contents($k->xrayConf, '{}');
try {
    advAssert($k->realityRequiresMlkem(), 'K03: ML-KEM требует работающее 26.11.9, а не ядро по симлинку');
    $k->fail = true;
    $k->xrayCoreProbe(true);
    advAssert($k->realityRequiresMlkem(), 'K03: сбой пробы не открывает выдачу, закрытую для работающего ядра');
} finally {
    array_map('unlink', glob("$probeDir/*") ?: []);
    @rmdir($probeDir);
}

echo "advanced_protocols_audit_test OK ($advChecks checks)\n";
