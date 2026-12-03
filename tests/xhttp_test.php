<?php

// XHTTP (транспорт Xray, discussions/4113 + infra/conf/transport_method.go).
// Проверяем инварианты, нарушение которых xray/клиенты ловят не предупреждением,
// а отказом собрать конфиг или молчаливой рассинхронизацией ссылки и json:
//
//  1. xray собирает xhttpSettings так: если задан "extra", он парсится КАК
//     ЦЕЛЫЙ SplitHTTPConfig и ЗАМЕНЯЕТ внешний объект — наружу переносятся
//     только host/path/mode. Любое поле, забытое снаружи extra, теряется.
//  2. Build() падает с "maxConnections cannot be specified together with
//     maxConcurrency", когда у обоих To > 0. У нас maxConcurrency = "16-32",
//     значит maxConnections обязан оставаться нулём.
//  3. mode должен быть одним из auto/packet-up/stream-up/stream-one.
//     Клиент получает stream-up только при активном grpc_pass в /ws рабочего
//     nginx.conf (официально stream-up за nginx требует grpc_pass), иначе
//     packet-up — он проходит и через proxy_pass.
//  4. Ссылка vless://…&extra=… и json-конфиг (t=s) обязаны нести один и тот
//     же extra: это одно и то же ядро, импортированное двумя способами.

require_once __DIR__ . '/../app/bot.php';

$failed = 0;

function xhAssert(bool $cond, string $msg): void
{
    global $failed;
    if (!$cond) {
        $failed++;
        echo "FAIL: $msg\n";
    }
}

// Диапазон xray пишется как "N" или "LO-HI"; отдаём [from, to].
function xhRange($v): array
{
    if (is_int($v)) {
        return [$v, $v];
    }
    xhAssert((bool) preg_match('~^\d+(-\d+)?$~', (string) $v), "range syntax: $v");
    $p = explode('-', (string) $v);
    return [(int) $p[0], (int) ($p[1] ?? $p[0])];
}

// Конструктор Bot тянет токен/окружение — он тут не нужен, xhttpClientExtra()
// чистая.
$bot   = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
$extra = $bot->xhttpClientExtra();

// --- 2: конфликт maxConnections/maxConcurrency -------------------------------
$xmux = $extra['xmux'];
[, $concTo] = xhRange($xmux['maxConcurrency']);
[, $connTo] = xhRange($xmux['maxConnections']);
xhAssert(!($concTo > 0 && $connTo > 0), 'maxConnections cannot be set together with maxConcurrency');
xhAssert($concTo > 0, 'maxConcurrency must be set (иначе xmux вырождается в 1 запрос на коннект)');

foreach (['cMaxReuseTimes', 'hMaxRequestTimes', 'hMaxReusableSecs'] as $k) {
    xhRange($xmux[$k]);
}
xhAssert(is_int($xmux['hKeepAlivePeriod']), 'hKeepAlivePeriod — число секунд, не диапазон');

// --- xPaddingBytes нельзя отключить: Build() отвергает from/to <= 0 ----------
[$padFrom, $padTo] = xhRange($extra['xPaddingBytes']);
xhAssert($padFrom > 0 && $padTo > 0, 'xPaddingBytes cannot be disabled');

// --- scMaxEachPostBytes > 0, иначе packet-up не сможет отправить пост --------
[$postFrom] = xhRange($extra['scMaxEachPostBytes']);
xhAssert($postFrom > 0, 'scMaxEachPostBytes must be > 0');

// --- 1: всё, кроме host/path/mode, лежит внутри extra ------------------------
// Перебираем поля, которые xray переносит наружу, и убеждаемся, что их нет в
// extra (иначе они всё равно были бы перетёрты внешними значениями).
foreach (['host', 'path', 'mode'] as $k) {
    xhAssert(!array_key_exists($k, $extra), "$k не должен дублироваться внутри extra");
}

// --- 4: ссылка и json несут один и тот же extra ------------------------------
// Пересобираем закодированную форму ровно так, как это делает генератор ссылки,
// и разбираем обратно.
$encoded = rawurlencode(json_encode($extra, JSON_UNESCAPED_SLASHES));
$decoded = json_decode(rawurldecode($encoded), true);
xhAssert($decoded === $extra, 'extra ссылки декодируется в тот же массив, что и extra json-конфига');
xhAssert(strpos($encoded, '&') === false && strpos($encoded, '#') === false,
    'закодированный extra не должен содержать & и # — иначе он разорвёт ссылку');

// --- 3: mode из допустимого набора ------------------------------------------
// Значения берём из самого bot.php, чтобы тест ловил правку в конфиге, а не
// повторял её.
$src = file_get_contents(__DIR__ . '/../app/bot.php');
preg_match_all('~"mode"\s*=>\s*"([a-z-]+)"~', $src, $m);
xhAssert($m[1] !== [], 'в bot.php должны быть заданы xhttp-режимы');
foreach (array_unique($m[1]) as $mode) {
    xhAssert(in_array($mode, ['auto', 'packet-up', 'stream-up', 'stream-one'], true),
        "unsupported mode: $mode");
}
// Серверный режим — auto (принимает любой), клиентский выбирает xhttpClientMode().
xhAssert(in_array('auto', $m[1], true), 'сервер должен слушать mode=auto');
xhAssert(substr_count($src, '"&mode=" . $this->xhttpClientMode()') === 1
    && substr_count($src, '"mode"  => $this->xhttpClientMode()') === 1
    && substr_count($src, "'mode'                     => \$this->xhttpClientMode()") === 1,
    'ссылка vless://, профиль Xray и профиль Mihomo берут режим из xhttpClientMode()');

$tmp = sys_get_temp_dir() . '/vpnbot-xhttp-' . bin2hex(random_bytes(6));
mkdir($tmp, 0700);
try {
    $bot->xrayConf = "$tmp/xray.json";
    $template = file_get_contents(__DIR__ . '/../config/nginx_default.conf');
    $net = fn($n) => ['inbounds' => [['port' => 443, 'streamSettings' => ['network' => $n]]]];
    $mode = function (?string $conf) use ($bot, $tmp) {
        @unlink("$tmp/nginx.conf");
        if ($conf !== null) file_put_contents("$tmp/nginx.conf", $conf);
        return $bot->xhttpClientMode();
    };
    $xhttp = Bot::xrayNginxRoutes($template, $net('xhttp'));
    $ws = Bot::xrayNginxRoutes($template, $net('ws'));
    xhAssert($mode(null) === 'packet-up', 'нет nginx.conf — packet-up');
    xhAssert($mode($template) === 'packet-up', 'шаблон (proxy_pass) — packet-up');
    xhAssert($mode($xhttp) === 'stream-up', 'XHTTP на grpc_pass — stream-up');
    xhAssert($mode($ws) === 'packet-up', 'вернулись на WebSocket — packet-up');
    // grpc_pass включён только в закомментированной копии (#-domain) — она
    // не действует, пока её не раскомментирует cloakNginx().
    xhAssert($mode(str_replace('    #         # grpc_pass', '    #         grpc_pass', $ws)) === 'packet-up', 'закомментированный блок не в счёт');
    // Свой обработчик без метки — режим не трогаем.
    xhAssert($mode("location /ws {\n    grpc_pass grpc://custom:443;\n}\n") === 'packet-up', 'чужой grpc_pass без метки — packet-up');
    // Отключённый транспорт (return 404) держит обработчик WebSocket.
    xhAssert($mode(Bot::xrayNginxRoutes($xhttp, [])) === 'packet-up', 'без своего inbound — packet-up');
} finally {
    @unlink("$tmp/nginx.conf");
    rmdir($tmp);
}

// --- sing-box: x_padding_bytes обязателен ------------------------------------
// Форки sing-box с XHTTP проверяют СЫРОЕ поле, а не нормализованное, и без него
// отвечают "x_padding_bytes cannot be disabled" — конфиг не грузится вообще.
preg_match('~"type" => "xhttp".+?\];~s', $src, $sb);
xhAssert(!empty($sb[0]), 'блок sing-box xhttp не найден');
xhAssert(strpos($sb[0], 'x_padding_bytes') !== false,
    'sing-box xhttp: x_padding_bytes обязателен');
xhAssert(strpos($sb[0], '"max_connections"   => "0"') !== false,
    'sing-box xhttp: max_connections должен остаться нулевым при заданном max_concurrency');

// --- padding: диапазон сервера и клиентов обязан совпадать -------------------
// hub.go валидирует ДЛИНУ падинга каждого входящего запроса по своему же
// xPaddingBytes (IsPaddingValid). Клиент вне серверного диапазона получает 400
// на каждый POST, т.е. транспорт не работает вовсе — а разъехаться легко, потому
// что значение живёт в четырёх местах (сервер, xray-extra, sing-box, mihomo).
preg_match_all('~(?:xPaddingBytes|x_padding_bytes|x-padding-bytes)[\'"]\s*=>\s*[\'"](\d+(?:-\d+)?)[\'"]~', $src, $pads);
xhAssert(count($pads[1]) >= 4, 'падинг должен быть задан и на сервере, и во всех трёх клиентских диалектах');
xhAssert(count(array_unique($pads[1])) === 1,
    'xPaddingBytes должен быть один и тот же везде, иначе сервер отвечает 400: ' . implode(', ', array_unique($pads[1])));

// --- реальный IP клиента за nginx -------------------------------------------
// trustedXForwardedFor — список ИМЁН заголовков (headers_test.go в xray), а не
// адресов; xray берёт при этом ПЕРВЫЙ элемент X-Forwarded-For.
$sockopt = $bot->nginxFrontedSockopt();
xhAssert(!empty($sockopt['trustedXForwardedFor']) && is_array($sockopt['trustedXForwardedFor']),
    'sockopt.trustedXForwardedFor должен быть непустым списком');
$nginx = file_get_contents(__DIR__ . '/../config/nginx_default.conf');
// Локацию /ws делят websocket и xhttp, поэтому заголовки нужны обоим — и в
// активной копии, и в закомментированной (её раскомментирует updateNginx для
// домена с letsencrypt).
preg_match_all('~location /ws \{(.+?)\n\s*(?:#\s*)?\}~s', $nginx, $ws);
xhAssert(count($ws[1]) === 2, 'в nginx должны быть обе локации /ws — активная и доменная, найдено: ' . count($ws[1]));
foreach ($ws[1] as $body) {
    foreach ($sockopt['trustedXForwardedFor'] as $hdr) {
        // proxy_set_header — для WebSocket, grpc_set_header — для XHTTP.
        foreach (['proxy', 'grpc'] as $module) {
            xhAssert((bool) preg_match('~^\s*#?\s*' . $module . '_set_header ' . preg_quote($hdr, '~') . '\s+\$remote_addr;~mi', $body),
                "nginx обязан сам ставить доверенный заголовок $hdr в локации /ws ({$module}_set_header)");
        }
    }
}
// Первый элемент XFF = реальный клиент только при $remote_addr. С
// $proxy_add_x_forwarded_for первым остался бы заголовок самого клиента, и IP
// в журнале/ip_limit подделывался бы одним curl'ом.
// DoH-локации идут в AdGuard, не в xray: там $vpnbot_doh_peer (тоже из
// $remote_addr, без клиентского заголовка), их проверяет full_dns_route_test.
$toXray = preg_replace('~^([ \t]*(?:\#[ \t]*)?)location /dns-query[0-9a-zA-Z]* \{.*?^\1\}~ms', '', $nginx);
preg_match_all('~^\s*#?\s*(?:proxy|grpc)_set_header X-Forwarded-For\s+(\S+);~mi', $toXray, $xff);
xhAssert($xff[1] !== [], 'nginx должен ставить X-Forwarded-For для xray');
xhAssert(array_unique($xff[1]) === ['$remote_addr'],
    'X-Forwarded-For к xray должен быть $remote_addr, а не $proxy_add_x_forwarded_for: ' . implode(', ', array_unique($xff[1])));

// ensureTrustedXff дотягивает sockopt на уже существующие конфиги, но не
// перетирает то, что админ задал руками.
foreach (['ws', 'xhttp', 'grpc'] as $net) {
    $cfg = ['inbounds' => [['streamSettings' => ['network' => $net]]]];
    $bot->ensureTrustedXff($cfg);
    xhAssert(!empty($cfg['inbounds'][0]['streamSettings']['sockopt']['trustedXForwardedFor']),
        "ensureTrustedXff должен сработать для network=$net");
}
$cfg = ['inbounds' => [['streamSettings' => ['network' => 'tcp', 'sockopt' => ['acceptProxyProtocol' => true]]]]];
$bot->ensureTrustedXff($cfg);
xhAssert(empty($cfg['inbounds'][0]['streamSettings']['sockopt']['trustedXForwardedFor']),
    'Reality (tcp + PROXY-протокол) трогать нельзя — там источник и так настоящий');
$cfg = ['inbounds' => [['streamSettings' => ['network' => 'ws', 'sockopt' => ['trustedXForwardedFor' => ['X-Own']]]]]];
$bot->ensureTrustedXff($cfg);
xhAssert($cfg['inbounds'][0]['streamSettings']['sockopt']['trustedXForwardedFor'] === ['X-Own'],
    'заданный вручную trustedXForwardedFor перетирать нельзя');

echo $failed ? "xhttp_test FAILED ($failed)\n" : "xhttp_test OK\n";
exit($failed ? 1 : 0);
