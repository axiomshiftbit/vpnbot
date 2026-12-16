<?php

// WARP. Проверено на живом сервере, поэтому фикстуры и допущения — не
// теоретические:
//   * контейнер wp содержит ТОЛЬКО wgcf + wg + microsocks; warp-cli/warp-svc
//     там нет, поэтому вся старая реализация offWarp() была no-op;
//   * microsocks слушает 0.0.0.0 и не умеет ACL, а до него доходит любой
//     контейнер сети проекта. `ip route get 10.10.0.13` изнутри контейнеров:
//        xray -> src 10.10.0.9   (единственный легитимный потребитель)
//        openvpn  -> src 10.10.0.19
//        ipsec    -> src 10.10.0.21
//        wireguard-> src 10.10.0.14
//     Клиент VPN маскируется под адрес СВОЕГО контейнера, то есть все они
//     выглядели как обычный внутренний источник и получали открытый SOCKS5
//     без пароля (проверено: через него отвечал внутренний adguard).

require_once __DIR__ . '/../app/bot.php';

$failed = 0;

function warpAssert(bool $cond, string $msg): void
{
    global $failed;
    if (!$cond) {
        $failed++;
        echo "FAIL: $msg\n";
    }
}

$startWp = file_get_contents(__DIR__ . '/../scripts/start_wp.sh');
$probe   = file_get_contents(__DIR__ . '/../scripts/warp_probe.sh');
$fixup   = file_get_contents(__DIR__ . '/../scripts/warp_fixup.sh');
$botSrc  = file_get_contents(__DIR__ . '/../app/bot.php');

// ── 1. SOCKS закрыт от всех, кроме петли и xray ────────────────────────────
warpAssert(strpos($startWp, 'iptables -A WARP_SOCKS -j DROP') !== false, 'по умолчанию доступ к SOCKS запрещён');
warpAssert(strpos($startWp, 'iptables -A WARP_SOCKS -i lo -j ACCEPT') !== false, 'петля разрешена (probe + healthcheck)');
warpAssert(
    (bool) preg_match('~for ip in \$SOCKS_ALLOW; do\s*\n\s*iptables -A WARP_SOCKS -s "\$ip" -j ACCEPT~', $startWp),
    'разрешены только адреса из allowlist'
);
// Правило обязано стоять ПЕРЕД остальными в INPUT и заводиться идемпотентно.
warpAssert(strpos($startWp, 'iptables -I INPUT -p tcp --dport "$SOCKS_PORT" -j WARP_SOCKS') !== false, 'переход в цепочку вставляется в начало INPUT');
warpAssert(strpos($startWp, 'iptables -C INPUT -p tcp --dport "$SOCKS_PORT" -j WARP_SOCKS') !== false, 'переход не дублируется при рестарте');
warpAssert(strpos($startWp, 'iptables -F WARP_SOCKS') !== false, 'цепочка очищается перед наполнением — правила не копятся');
// Фильтр должен подниматься ДО самого microsocks, иначе есть окно, когда
// прокси уже слушает, а ограничений ещё нет. Запуск теперь идёт через
// socks_start(), поэтому сравниваем с местом ВЫЗОВА, а не определения функции.
warpAssert(
    strpos($startWp, 'iptables -A WARP_SOCKS -j DROP') < strpos($startWp, "if link_ready; then\n    socks_start"),
    'фильтр ставится раньше запуска microsocks'
);

// ── 1b. Kill-switch: прокси живёт только вместе с туннелем ─────────────────
// microsocks слушал независимо от состояния wgcf-profile, а правила выше
// ограничивают только ВХОД в прокси. Без туннеля у контейнера остаётся
// обычный default route через docker-bridge, и трафик xray из outbound «warp»
// уходил с публичного IP сервера — молча, без следа в логах.
warpAssert(strpos($startWp, 'socks_start()') !== false && strpos($startWp, 'socks_stop()') !== false,
    'запуск и остановка прокси вынесены в функции');
warpAssert((bool) preg_match('~if link_ready; then\s*\n\s*socks_start~', $startWp)
    && (bool) preg_match('~link_ready\(\) \{\s*\n\s*if \[ "\$MODE" = masque \]; then \[ "\$MASQUE_READY" = 1 \]; else tunnel_up; fi~', $startWp),
    'на старте прокси поднимается только при живом туннеле');
warpAssert(strpos($startWp, 'link_up || echo') !== false,
    'код возврата поднятия туннеля на старте проверяется');
warpAssert((bool) preg_match('~warp_up\(\) \{\s*\n\s*WGCF_CONF="\$WGCF_CONF" sh "\$\{WARP_FIXUP:-/warp_fixup\.sh\}" up\s*\n\}~', $startWp),
    'warp_up() — общий подъём из warp_fixup.sh up (тот же, что у кнопок бота)');
warpAssert((bool) preg_match('~wg-quick up "\$profile" >/dev/null 2>&1 \|\| return 1~', $fixup) && strpos($fixup, 'latest-handshakes') !== false,
    'warp_fixup.sh up возвращает ошибку без wg-quick и ждёт настоящего рукопожатия: wg-quick up успешен и при мёртвом endpoint');
// Именно окно bounce'а и было главной утечкой.
warpAssert(
    (bool) preg_match('~restarting tunnel[^\n]*\n(?:\s*#[^\n]*\n)*\s*socks_stop\n\s*link_down\n\s*if link_up; then~', $startWp)
    && (bool) preg_match('~link_down\(\) \{\s*\n\s*MASQUE_READY=0\s*\n(?:\s*#[^\n]*\n)*\s*rm -f /run/warp-socks-masque\.json[^\n]*\n\s*WGCF_CONF=.*warp_fixup\.sh\}" down~', $startWp),
    'при пере-поднятии туннеля прокси гасится ДО wg-quick down'
);
warpAssert((bool) preg_match('~if warp_disabled; then\s*\n\s*socks_stop~', $startWp),
    'при warpoff прокси закрыт: отказ вместо выхода мимо туннеля');
// Реальный VPS: после wg-quick down SOCKS отдавал HTTP 200 напрямую до
// следующего тика watchdog. Ограничение должно сохраняться без процесса
// сторожа и без интерфейса; одного проверки wg show недостаточно.
warpAssert(str_contains($startWp, 'for firewall in iptables ip6tables; do')
    && str_contains($startWp, '--uid-owner "$PROXY_UID" -j WARP_PROXY_OUT'),
    'оба семейства IP ограничивают исходящий трафик отдельного UID прокси');
warpAssert(str_contains($startWp, '-A WARP_PROXY_OUT -o "$WGCF_IF" -j RETURN')
    && str_contains($startWp, '-A WARP_PROXY_OUT -j REJECT'),
    'вне интерфейса WARP трафик прокси запрещён');
warpAssert(str_contains($startWp, 'su -s /bin/sh -c "exec warp-socks run -config $socks_config" warp-proxy')
    && str_contains($startWp, "socks_config=/run/warp-socks.json\n"),
    'процесс действительно запускается под UID, к которому применён запрет');
warpAssert(str_contains($startWp, 'wg show "$WGCF_IF" fwmark')
    && str_contains($startWp, '-p udp -m mark --mark "$tunnel_mark" -j RETURN'),
    'зашифрованный UDP WireGuard с тем же UID разрешён по fwmark интерфейса');
warpAssert(str_contains($botSrc, 'private const WARP_STOP = \'pkill -x warp-socks') && substr_count($botSrc, 'self::WARP_STOP') >= 5,
    'ручное и автоматическое выключение останавливают прокси до удаления маршрутов');

// ── 2. Allowlist: резолв, фолбэк, override ─────────────────────────────────
// Логика `${WARP_SOCKS_ALLOW:-${XRAY_IPS:-10.10.0.9}}` — проверяем её на sh.
$sh = function (string $env) {
    $out = [];
    exec($env . ' sh -c \'SOCKS_ALLOW="${WARP_SOCKS_ALLOW:-${XRAY_IPS:-10.10.0.9}}"; printf "%s" "$SOCKS_ALLOW"\'', $out);
    return trim(implode('', $out));
};
warpAssert($sh('XRAY_IPS="10.10.0.9 "') === '10.10.0.9', 'берётся адрес из docker-DNS');
warpAssert($sh('') === '10.10.0.9', 'при неудачном резолве — фолбэк на штатный адрес xray');
warpAssert($sh('WARP_SOCKS_ALLOW="10.20.0.5 10.20.0.6" XRAY_IPS="10.10.0.9"') === '10.20.0.5 10.20.0.6', 'override перекрывает резолв');
warpAssert(
    strpos($startWp, "XRAY_IPS=\$(getent hosts xr") < strpos($startWp, "printf 'nameserver 1.1.1.1"),
    'резолв идёт ДО перезаписи resolv.conf, пока docker-DNS ещё доступен'
);

// ── 3. Выключатель: флаг обязан переживать watchdog ────────────────────────
warpAssert(strpos($startWp, 'warp_disabled()') !== false, 'скрипт умеет читать флаг warpoff');
warpAssert(
    substr_count($startWp, 'if warp_disabled; then') >= 2,
    'флаг проверяется и на старте, и в watchdog (иначе сторож поднимет туннель обратно)'
);
// Ищем именно ВЫЗОВЫ (строковые литералы команд), а не упоминания в
// комментариях: warp-cli/warp-svc в образе wp отсутствуют.
warpAssert(
    !preg_match('~[\'"][^\'"\n]*warp-(cli|svc)\b~', $botSrc),
    'в боте не осталось вызовов warp-cli/warp-svc — их нет в образе wp'
);
warpAssert(
    str_contains($botSrc, "sh /warp_fixup.sh down") && str_contains($fixup, 'wg-quick down "$tmp/$WGCF_IF.conf"'),
    'выключение делается тем же способом, что и включение (wg-quick)'
);

// ── 4. Меню warp: профиль и аккаунт показываются целиком ───────────────────
// Осознанное решение владельца: ключи из меню копируют в сторонние клиенты.
// Тест фиксирует это как намеренное поведение, чтобы вывод не «оптимизировали»
// обратно, и одновременно требует, чтобы чтение не падало на свежей установке.
warpAssert(
    strpos($botSrc, "\$text[] = '<pre>' . \$esc(\$a) . '</pre>';") !== false,
    'wgcf-account.toml печатается в меню целиком'
);
warpAssert(
    strpos($botSrc, "\$text[] = '<pre>' . \$esc(\$c) . '</pre>';") !== false,
    'wgcf-profile.conf печатается в меню целиком'
);
warpAssert(
    (bool) preg_match("~@file_get_contents\('/etc/warp/wgcf-account\.toml'\)~", $botSrc)
        && (bool) preg_match("~@file_get_contents\('/etc/warp/wgcf-profile\.conf'\)~", $botSrc),
    'файлы читаются с подавлением warning — на свежей установке их ещё нет'
);
warpAssert(
    strpos($botSrc, '"key: <code>" . $esc($p[\'warp\'] ?? \'\')') !== false,
    'лицензионный ключ показывается полностью, без Undefined-key при его отсутствии'
);
// Приложение бота работает от root (config/unit.json: "user": "root"),
// поэтому 0600 на файлах warp не мешает меню их прочитать.
warpAssert(
    strpos(file_get_contents(__DIR__ . '/../config/unit.json'), '"user": "root"') !== false,
    'unit запускает приложение от root — иначе профиль 0600 не прочитался бы'
);
warpAssert(strpos($startWp, 'chmod 600 "$WGCF_TOML"') !== false, 'аккаунт wgcf получает права 0600 на диске');

// ── 5. Профиль: разбор и фиксапы ───────────────────────────────────────────
warpAssert(str_contains($fixup, 'key == "DNS"'), 'DNS= вырезается (resolvconf ломает wg-quick в docker)');
warpAssert(strpos($fixup, 'PersistentKeepalive') !== false, 'PersistentKeepalive добавляется — по нему probe судит о живости');
// IPv6 удаляется ИЗ СПИСКА, а не строкой целиком: wgcf >= 2.2.31 пишет
// "Address = <v4>, <v6>" одной строкой, и delete-sed снёс бы и v4.
$tmp = tempnam(sys_get_temp_dir(), 'wgcf');
$fixtureKey = base64_encode(str_repeat('F', 32));
file_put_contents($tmp, "[Interface]\nPrivateKey = $fixtureKey\nAddress = 192.0.2.2/32, 2001:db8::2/128\nDNS = 1.1.1.1\nMTU = 1280\n[Peer]\nPublicKey = $fixtureKey\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\n");
exec('WGCF_CONF=' . escapeshellarg($tmp) . ' sh ' . escapeshellarg(__DIR__ . '/../scripts/warp_fixup.sh') . ' 2>&1', $o, $rc);
$fixed = file_get_contents($tmp);
warpAssert($rc === 0, 'warp_fixup.sh отрабатывает без ошибок');
warpAssert((bool) preg_match('~^Address = 192\.0\.2\.2/32\s*$~m', $fixed), 'v4-адрес уцелел, v6 вырезан из списка');
warpAssert((bool) preg_match('~^AllowedIPs = 0\.0\.0\.0/0\s*$~m', $fixed), 'v4-маршрут уцелел, ::/0 вырезан');
warpAssert(!preg_match('~^DNS~m', $fixed), 'строка DNS удалена');
warpAssert((bool) preg_match('~^PersistentKeepalive = 25$~m', $fixed), 'keepalive добавлен');
// Повторный прогон ничего не должен менять.
$before = $fixed;
exec('WGCF_CONF=' . escapeshellarg($tmp) . ' sh ' . escapeshellarg(__DIR__ . '/../scripts/warp_fixup.sh') . ' 2>&1');
warpAssert(file_get_contents($tmp) === $before, 'warp_fixup.sh идемпотентен');

// getWarpProfile() обязан разобрать этот же файл.
$box = new class ($tmp) extends Bot {
    private $f;
    public function __construct($f)
    {
        $this->f = $f;
        $this->warpprofile = null;
    }
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        return file_get_contents($this->f);
    }
};
$prof = $box->getWarpProfile();
warpAssert(is_array($prof), 'профиль разобран');
warpAssert(($prof['server'] ?? '') === 'engage.cloudflareclient.com', 'endpoint-хост');
warpAssert(($prof['port'] ?? 0) === 2408, 'endpoint-порт');
warpAssert(($prof['ip'] ?? '') === '192.0.2.2', 'адрес интерфейса без маски');
warpAssert(($prof['mtu'] ?? 0) === 1280, 'mtu');
@unlink($tmp);

// Откат аккаунта, отказы SSH и гонки проверяются выполнением команд
// в warp_lifecycle_test.php.

// ── 5c. Персональный WARP-аккаунт на каждого клиента ───────────────────────
// Общий серверный ключ в клиентских конфигах означал бы, что сессии выбивают
// друг друга: у пира в WireGuard ровно один endpoint, и handshake с нового
// источника переписывает предыдущий.
$wdir = sys_get_temp_dir() . '/warpcli_' . getmypid();
@mkdir($wdir . '/clients', 0755, true);
$wbox = new class ($wdir) extends Bot {
    public $cmds = [];
    private $root;
    public function __construct($root)
    {
        $this->root       = $root;
    }
    public function warpClientDir($email)
    {
        return $this->root . '/clients/' . substr(sha1($email), 0, 8);
    }
    public function getPacConf(): array
    {
        return ['warp' => 'AAAA-BBBB-CCCC'];
    }
    // Эмулируем контейнер wp: команда register/generate «создаёт» профиль.
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->cmds[] = $cmd;
        if (strpos($cmd, 'wgcf register') !== false
            && preg_match('~mkdir -p \x27([^\x27]+)\x27~', $cmd, $m)) {
            @mkdir($m[1], 0755, true);
            file_put_contents($m[1] . '/wgcf-profile.conf',
                "[Interface]\nPrivateKey = " . base64_encode(str_repeat("c",32)) . "\nAddress = 172.16.0.7/32\nMTU = 1280\n"
                . "[Peer]\nPublicKey = " . base64_encode(str_repeat("p",32)) . "\nAllowedIPs = 0.0.0.0/0\nEndpoint = engage.cloudflareclient.com:2408\n");
        }
        return '';
    }
};
$p1 = $wbox->warpClientProfile('alice@example.com');
warpAssert(is_array($p1) && ($p1['private-key'] ?? '') === base64_encode(str_repeat('c',32)), 'клиенту заводится персональный профиль');
$cmd = implode("\n", $wbox->cmds);
warpAssert(strpos($cmd, '--config wgcf-account.toml') !== false, 'wgcf работает в отдельном каталоге клиента (--config)');
warpAssert(strpos($cmd, '--profile wgcf-profile.conf') !== false, 'профиль пишется туда же (--profile)');
warpAssert(strpos($cmd, 'sh /warp_fixup.sh') !== false, 'к клиентскому профилю применяются те же фиксапы');
warpAssert(strpos($cmd, 'chmod 600') !== false, 'ключи клиента лежат с правами 0600');
warpAssert(strpos($cmd, 'license_key = "AAAA-BBBB-CCCC"') !== false, 'лицензионный ключ применяется и к клиентскому аккаунту');
warpAssert(strpos($cmd, '--name') !== false, 'устройство подписывается без передачи имени клиента');

// Второй вызов не должен снова ходить в API.
$n = count($wbox->cmds);
$wbox->warpClientProfile('alice@example.com');
warpAssert(count($wbox->cmds) === $n, 'повторный вызов берёт готовый профиль с тома');

// Разные клиенты — разные каталоги и, значит, разные ключи.
warpAssert(
    $wbox->warpClientDir('alice@example.com') !== $wbox->warpClientDir('bob@example.com'),
    'у разных клиентов разные каталоги аккаунтов'
);
$bot2 = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
warpAssert(
    !preg_match('~[^a-zA-Z0-9_./\-]~', $bot2->warpClientDir("a b;rm -rf /\n\$(id)")),
    'имя каталога санитайзится — email уходит в shell-команду'
);
warpAssert(
    $bot2->warpClientDir('x@y') === $bot2->warpClientDir('x@y'),
    'путь детерминирован'
);
warpAssert(
    $bot2->warpClientDir('a_b') !== $bot2->warpClientDir('a-b'),
    'разные email не схлопываются в один каталог после санитайза'
);

// Пустой идентификатор не должен приводить к общему каталогу на всех.
warpAssert($bot2->warpClientProfile('') === false, 'без идентификатора персональный профиль не выдаётся');

// Профиль генерируется ЛЕНИВО: только когда шаблон реально просит ключ.
warpAssert(
    strpos($botSrc, "str_contains(\$json, '~warp_private_key~')") !== false,
    'регистрация только при наличии warp-тега в шаблоне'
);
// Удаление привязано к источнику клиента, без shell-команд.
warpAssert(str_contains($botSrc, 'deleteWarpClient(ManagedProtocol::xraySource($client))'), 'delxr() использует идентичность клиента');
warpAssert($wbox->deleteWarpClient('alice@example.com') && !is_dir($wbox->warpClientDir('alice@example.com'))
    && count($wbox->cmds) === $n, 'локальный профиль удалён с общего тома');

foreach (glob($wdir . '/clients/*/*') ?: [] as $f) {
    @unlink($f);
}
foreach (glob($wdir . '/clients/*') ?: [] as $d) {
    @rmdir($d);
}
@rmdir($wdir . '/clients');
@rmdir($wdir);

// ── 6. Проба живости ───────────────────────────────────────────────────────
warpAssert(strpos($probe, 'answer=$(trace socks5h https://www.cloudflare.com/cdn-cgi/trace)') !== false
    && strpos($probe, '-x "$1://127.0.0.1:$SOCKS_PORT"') !== false, 'проба ходит через сам SOCKS (socks5h — резолв в туннеле)');
// Поведение пробы проверяется исполнением с подставным curl.
$probeRun = static function (string $domain, string $ip, string $pac = '{}') use ($probe): array {
    $dir = sys_get_temp_dir() . '/vpnbot-probe-' . bin2hex(random_bytes(5)); mkdir("$dir/bin", 0700, true);
    file_put_contents("$dir/pac.json", $pac);
    file_put_contents("$dir/bin/curl", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> $dir/calls\ncase \"\$*\" in *1.1.1.1*) printf '%b' '$ip';; *) printf '%b' '$domain';; esac\n");
    chmod("$dir/bin/curl", 0700);
    file_put_contents("$dir/probe.sh", str_replace('/config/pac.json', "$dir/pac.json", $probe));
    exec('PATH=' . escapeshellarg("$dir/bin:" . getenv('PATH')) . ' sh ' . escapeshellarg("$dir/probe.sh") . ' 2>/dev/null', $out, $code);
    $calls = is_file("$dir/calls") ? count(file("$dir/calls")) : 0;
    exec('rm -rf ' . escapeshellarg($dir));
    return [$code === 0, $calls];
};
warpAssert($probeRun('h=x\\nwarp=on\\n', '') === [true, 1], 'проба: ответ warp=on — здоров, второй попытки нет');
warpAssert($probeRun('warp=onward\\n', '') === [false, 1], 'проба: частичное совпадение не подтверждает туннель');
warpAssert($probeRun('warp=plus\\n', '') === [true, 1], 'проба: warp=plus — здоров');
warpAssert($probeRun('warp=off\\n', 'warp=on\\n') === [false, 1], 'проба: получен ответ «не WARP» — отказ, вторая попытка его не перекрывает');
warpAssert($probeRun('', 'warp=on\\n') === [true, 2], 'проба: ответа нет (сбой DNS) — вторая попытка по адресу спасает рабочий туннель');
warpAssert($probeRun('', '') === [false, 2] && $probeRun('', 'warp=off\\n') === [false, 2], 'проба: обе попытки без WARP — отказ');
// jq есть в образе wg, но не во всех средах запуска тестов.
if (trim((string) shell_exec('command -v jq 2>/dev/null')) !== '') {
    warpAssert($probeRun('', '', '{"warpoff":1}') === [true, 0], 'проба: выключенный кнопкой WARP здоров, сеть не трогается');
}
warpAssert(strpos($probe, "'.warpoff // empty'") !== false && strpos($probe, "'.warpoff // empty'") < strpos($probe, 'trace()'), 'проба: выключатель читается до обращения в сеть');
warpAssert($probeRun('', '', '{broken') === [false, 2], 'проба: повреждённый pac.json не считается выключателем');
warpAssert(strpos($probe, 'curl -m 6 ') !== false && strpos(file_get_contents(__DIR__ . '/../docker-compose.yml'), 'test: ["CMD", "sh", "/warp_probe.sh"]') !== false, 'две попытки по 6 с укладываются в таймаут healthcheck');
warpAssert(strpos($startWp, 'wait_tick') !== false && strpos($startWp, '/run/warp-kick') !== false && strpos($startWp, "\n    sleep 60\n") === false,
    'пауза сторожа прерывается ботом');
warpAssert(strpos($startWp, "\nrm -f /run/warp-kick\n") === false, 'сигнал бота, пришедший во время запуска контейнера, не теряется');
warpAssert(strpos($startWp, "\nrm -f /run/warp-mode\n") !== false && strpos($startWp, "\nrm -f /run/warp-mode\n") < strpos($startWp, 'proxy_firewall() {'),
    'отметка режима прошлого запуска убирается до любых действий');
warpAssert(strpos($startWp, "jq -r '.warp // empty' /config/pac.json 2>/dev/null || true") !== false, 'повреждённый pac.json не роняет контейнер на старте');
warpAssert(strpos($probe, "warp=(on|plus)") !== false, 'проба требует именно warp=on|plus, а не просто ответ');
warpAssert(str_contains($probe, 'sh /warp_fixup.sh ready'), 'резервная проверка учитывает свежесть рукопожатия и маршруты');
warpAssert(strpos($botSrc, "socks5h://wp:1080") !== false, 'статус в боте тоже читается через socks5h');
warpAssert(!preg_match('~curl -m 1 -x socks5://wp:1080~', $botSrc), 'у проверки статуса больше не однесекундный таймаут');

// ── 7. Egress-ACL прокси ───────────────────────────────────────────────────
// Аудит 2026-08-19: вход в microsocks обязан быть открыт для xray (иначе у
// клиента отваливается ВЕСЬ WARP-маршрут — гейт бота держит для этого точечное
// правило), поэтому ограничение обязано стоять на ВЫХОДЕ: CONNECT в docker-сеть
// проекта через прокси запрещён.
warpAssert(strpos($startWp, 'WARP_SOCKS_OUT') !== false, 'у прокси есть цепочка ограничения исходящих');
warpAssert(strpos($startWp, '-d "$net" -j REJECT') !== false || strpos($startWp, '-d "$net" -j DROP') !== false,
    'исходящие в перечисленные сети отвергаются');
warpAssert(strpos($startWp, 'WARP_SOCKS_DENY_OUT:-10.10.0.0/16') !== false,
    'по умолчанию закрыта вся docker-сеть проекта');
$estPos = strpos($startWp, 'ESTABLISHED,RELATED -j ACCEPT');
$rejPos = strpos($startWp, '-A WARP_SOCKS_OUT -d "$net" -j REJECT');
warpAssert($estPos !== false && $rejPos !== false && $estPos < $rejPos,
    'ответы на установленные сессии (ssh бота, ответы прокси) пропускаются РАНЬШЕ запрета');
warpAssert(strpos($startWp, 'WARP_SOCKS_OUT -o lo -j ACCEPT') !== false,
    'петля (healthcheck, warp_probe, docker-DNS) не задета');
warpAssert(preg_match('~if iptables -A WARP_SOCKS_OUT -m conntrack.*\n.*-m state~', $startWp) === 1,
    'без conntrack/state правило DENY не ставится вовсе — иначе оборвались бы ответные пакеты');

if ($failed) {
    echo "$failed test(s) failed\n";
    exit(1);
}
echo "warp: all checks passed\n";
