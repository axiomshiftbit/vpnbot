<?php

// elzw()/dlzw() удалены (аудит 2026-08-18): ~60 строк LZW, которые не звал
// никто во всём проекте, и к тому же неверные. В декодере классический для LZW
// баг KwKwK: $keys[$cc] читался до того, как определялся код $code, поэтому на
// последовательностях вида «abababab» (их кодировщик выше порождал штатно) он
// падал на Undefined array key. Плюс $keys[$cc][0] брал первый БАЙТ, а не
// первый символ, что для строк из mb_str_split() неверно.

function getSize($url)
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_HEADER         => 1,
        CURLOPT_NOBODY         => 1,
        CURLOPT_RETURNTRANSFER => 1,
        CURLOPT_TIMEOUT        => 10,
    ]);
    $r = curl_exec($ch);
    if (!preg_match('~content-length.+?(\d+)~ius', (string) $r, $m)) {
        return 0;
    }
    return (int) $m[1];
}

function update($text)
{
    global $bot;
    $bot->update($bot->input['chat'], $bot->input['message_id'], $text);
}

/**
 * Одна запись для браузерного PAC и списка Shadowsocks Android.
 * В ACL IP/подсети записываются буквально, домены — как регулярные выражения.
 */
function pacAddRule($bot, array &$rules, string $entry, ?string $exclude = null): ?string
{
    $c = $bot->classifyRouteEntry($entry);
    if (!$bot->routeEntryUsable($c)) return null;
    $value = (string) $c['value'];
    switch ($c['kind']) {
        case 'suffix':
        case 'domain':
        case 'full':
            $host = $bot->hostCanon($value);
            if ($exclude !== null && preg_match($exclude, $host)) return null;
            $full = $c['kind'] === 'full';
            $rules[$full ? 'full' : 'suffix'][':' . $host] = true;
            return ($full ? '^' : '(^|\.)') . preg_quote($host) . '\.?$';
        case 'keyword':
            $value = mb_strtolower($value);
            $rules['keywords'][] = $value;
            return preg_quote($value);
        case 'regexp':
            $rules['patterns'][] = $value;
            return $value;
        case 'ip':
            [$address, $bits] = array_pad(explode('/', $value, 2), 2, null);
            $packed = inet_pton($address);
            $prefix = '';
            foreach (unpack('C*', $packed) as $byte) $prefix .= sprintf('%08b', $byte);
            // Раздельные пространства для /0 и одинаковых префиксов IPv4 и IPv6.
            $rules['ip'][strlen($prefix) . ':' . substr($prefix, 0, (int) ($bits ?? strlen($prefix)))] = true;
            return $value;
        default:
            return null; // Ссылки на базы Xray в PAC не исполняются.
    }
}

function pacScript(array $rules, bool $reverse): string
{
    // Данные подставляются один раз как JSON. Сохраняем пробелы и обратные
    // слеши в regexp, защищаем литеральные ~address~ и ~port~ от подстановки.
    $data = json_encode($rules, JSON_THROW_ON_ERROR | JSON_HEX_TAG | JSON_HEX_QUOT | JSON_HEX_APOS | JSON_HEX_AMP);
    $script = <<<'PAC'
var rules = %RULES%;
function ipBits(host) {
    function bits(n, size) { return ('0000000000000000' + n.toString(2)).slice(-size); }
    if (host.indexOf('.') !== -1) {
        var pos = host.lastIndexOf(':') + 1, octets = host.slice(pos).split('.'), v4 = '';
        if (octets.length !== 4) return '';
        for (var i = 0; i < 4; i++) {
            if (!/^(0|[1-9][0-9]{0,2})$/.test(octets[i]) || Number(octets[i]) > 255) return '';
            v4 += bits(Number(octets[i]), 8);
        }
        if (!pos) return v4;
        host = host.slice(0, pos) + parseInt(v4.slice(0,16), 2).toString(16) + ':' + parseInt(v4.slice(16), 2).toString(16);
    }
    var halves = host.split('::'), left = halves[0] ? halves[0].split(':') : [];
    var right = halves[1] ? halves[1].split(':') : [], missing = 8 - left.length - right.length;
    if (halves.length > 2 || (halves.length === 1 ? missing !== 0 : missing < 1)) return '';
    while (missing-- > 0) left.push('0');
    var words = left.concat(right), result = '';
    for (var j = 0; j < words.length; j++) {
        if (!/^[0-9a-f]{1,4}$/.test(words[j])) return '';
        result += bits(parseInt(words[j], 16), 16);
    }
    return result;
}
function matches(host) {
    host = host.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    if (!host || host.length > 253) return false;
    if (host.indexOf(':') !== -1 || /^[0-9.]+$/.test(host)) {
        var binary = ipBits(host);
        if (binary) {
            if (rules.ip) for (var n = binary.length; n >= 0; n--) {
                if (rules.ip[binary.length + ':' + binary.slice(0, n)]) return true;
            }
            return false;
        }
    }
    if (rules.full && rules.full[':' + host]) return true;
    if (rules.suffix) {
        var name = host;
        while (name) {
            if (rules.suffix[':' + name]) return true;
            var dot = name.indexOf('.');
            if (dot < 0) break;
            name = name.slice(dot + 1);
        }
    }
    var k;
    for (k = 0; rules.keywords && k < rules.keywords.length; k++) {
        if (host.indexOf(rules.keywords[k]) !== -1) return true;
    }
    for (k = 0; rules.patterns && k < rules.patterns.length; k++) {
        var p = rules.patterns[k];
        try {
            var re = p.slice(0, 4) === '(?i)' ? new RegExp(p.slice(4), 'i') : new RegExp(p);
            if (re.test(host)) return true;
        } catch (unsupported) {}
    }
    return false;
}
function FindProxyForURL(url, host) {
    return matches(host) ? %YES% : %NO%;
}
PAC;
    return strtr($script, [
        '%RULES%' => str_replace('~', '\u007e', $data),
        '%YES%' => $reverse ? '"DIRECT"' : '"SOCKS5 ~address~:~port~; DIRECT"',
        '%NO%' => $reverse ? '"SOCKS5 ~address~:~port~"' : '"DIRECT"',
    ]);
}

function start()
{
    global $bot, $text;
    $conf = $bot->getPacConf();
    $result = publishPacFiles(__DIR__ . '/zapretlists', $conf, generatePacFiles($conf));
    if ($result) endScript($text);
}

// Генерация может идти долго. Блокируем pac.json только на время проверки снимка
// и замены готового комплекта. Имена временных файлов с ".." запрещены в HTTP.
function publishPacFiles(string $dir, array $conf, array $outputs): bool
{
    global $bot;
    $names = ['mpac', 'pac', 'rpac', 'rmpac'];
    $tmp = "$dir/..pac-" . bin2hex(random_bytes(12));
    try {
        foreach ($names as $name) {
            if (isset($outputs[$name]) && file_put_contents("$tmp.$name", $outputs[$name]) !== strlen($outputs[$name])) {
                throw new RuntimeException('PAC write failed');
            }
        }
        $result = $bot->withLock('pac', function () use ($bot, $dir, $tmp, $names, $conf, $outputs) {
            $current = $bot->getPacConf();
            foreach (['includelist', 'reverselist', 'subzoneslist'] as $field) {
                if (($current[$field] ?? []) !== ($conf[$field] ?? [])) return false;
            }
            clearstatcache();
            $saved = $changed = [];
            try {
                foreach ($names as $name) {
                    $path = "$dir/$name";
                    if (is_link($path)) throw new RuntimeException('Unexpected PAC link');
                    if (!file_exists($path)) continue;
                    if (!is_file($path) || !link($path, "$tmp.old.$name")) throw new RuntimeException('PAC backup failed');
                    $saved[$name] = true;
                }
                foreach ($names as $name) {
                    $path = "$dir/$name";
                    if (isset($outputs[$name])) {
                        if (!rename("$tmp.$name", $path)) throw new RuntimeException('PAC publish failed');
                    } elseif (isset($saved[$name])) {
                        if (!unlink($path)) throw new RuntimeException('PAC removal failed');
                    } else continue;
                    $changed[] = $name;
                }
            } catch (Throwable $e) {
                foreach ($changed as $name) {
                    $path = "$dir/$name";
                    if (isset($saved[$name])) {
                        if (!rename("$tmp.old.$name", $path)) unset($saved[$name]); // сохранить резерв при сбое отката
                    } else unlink($path);
                }
                throw $e;
            } finally {
                foreach ($saved as $name => $_) if (is_file("$tmp.old.$name")) unlink("$tmp.old.$name");
            }
            return true;
        });
        if ($result === null) throw new RuntimeException('PAC lock failed');
        return $result;
    } finally {
        foreach ($names as $name) if (is_file("$tmp.$name")) unlink("$tmp.$name");
    }
}

function generatePacFiles(array $conf): array
{
    global $bot, $load, $text;
    $outputs = [];

    // $tail присваивается только внутри цикла ПРЯМОГО PAC. Если includelist
    // пуст, а reverselist нет, выполнение уходит в ветку «Empty domains», и
    // ниже, в reverse-ветке, чтение $tail давало «Undefined variable».
    $tail = '';

    $zones = array_keys(array_filter($conf['subzoneslist'] ?? []));
    $exclude = $zones ? excludePattern($zones) : null;

    // check && exclude
    if (!empty($conf['includelist'])) {
        $domains = array_filter($conf['includelist'], fn($x) => $x == true);
    }
    if (empty($domains)) {
        $text = "Empty domains. Delete pac files";
    } else {
        $domains = array_keys($domains);

        $size = count($domains);
        $curr = $j = 0;
        $time = microtime(true);
        $acl = '';
        $rules = [];
        foreach ($domains as $v) {
            $curr ++;
            $percent = (int) ceil($curr * 100 / $size);
            $rotate = $curr != $size ? $load[$j % count($load)] : '';
            $tail = <<<text
                    Create pac for shadowsocks-android $percent% $rotate
                    text;
            if (microtime(true) - $time > 0.1) {
                update($text . $tail);
                $time = microtime(true);
                $j++;
            }
            $pattern = pacAddRule($bot, $rules, $v, $exclude);
            if ($pattern !== null) $acl .= $pattern . "\n";
        }
        $outputs['mpac'] = $acl;
        $outputs['pac'] = pacScript($rules, false);
        $text .= $tail ? "$tail\n" : '';
        $text .= "Create pac 100%\n";
    }
    unset($domains);
    if (!empty($conf['reverselist'])) {
        $domains = array_filter($conf['reverselist'], fn($x) => $x == true);
    }
    if (!empty($domains)) {
        $rules = [];
        foreach (array_keys($domains) as $v) pacAddRule($bot, $rules, $v);
        $outputs['rpac'] = pacScript($rules, true);
        $text .= 'Create reverse pac 100%';
    }

    return $outputs;
}

function endScript($text)
{
    global $bot;
    if (empty($_SERVER['argv'][5])) {
        update($text);
        sleep(2);
        $bot->menu('pac');
    }
    die();
}

function download($index)
{
    global $source;
    $data = @file_get_contents($source[$index]['source']);
    // Не затираем локальный список (nxdomain.txt/dump.csv) пустотой, если
    // источник недоступен.
    if ($data === false || $data === '') {
        return;
    }
    file_put_contents($source[$index]['dest'], $data);
}

// При подключении генератора из тестов не запускаем CLI и не читаем настройки бота.
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) return;

ini_set('memory_limit', '256M');
require __DIR__ . '/timezone.php';
require_once __DIR__ . '/exclude_pattern.php';
// require __DIR__ . '/debug.php';
require __DIR__ . '/bot.php';
require __DIR__ . '/config.php';
require __DIR__ . '/i18n.php';
$source = [
    [
        'source' => 'https://raw.githubusercontent.com/zapret-info/z-i/master/nxdomain.txt',
        'dest'   => __DIR__ . '/zapretlists/nxdomain.txt',
    ],
    [
        'source' => 'https://raw.githubusercontent.com/zapret-info/z-i/master/dump.csv',
        'dest'   => __DIR__ . '/zapretlists/dump.csv',
    ],
];

$res = __DIR__ . '/zapretlists/result';

$text = '';
$load = [
    '/',
    '-',
    '\\',
];
switch ($_SERVER['argv'][1]) {
    case 'start':
        $bot                       = new Bot($c['key'], $i);
        $bot->input['chat']        = $_SERVER['argv'][2];
        $bot->input['message_id']  = $_SERVER['argv'][3];
        $bot->input['callback_id'] = $_SERVER['argv'][4];
        $bot->input['from']        = $_SERVER['argv'][2];
        if (!empty($_SERVER['argv'][6])) {
            require __DIR__ . '/panel/PanelTransport.php';
            $bot->transport = new PanelTransport(new PanelStore($_SERVER['argv'][6]), $_SERVER['argv'][2]);
        }
        start();
        break;
    case 'download':
        download($_SERVER['argv'][2]);
        break;
}
