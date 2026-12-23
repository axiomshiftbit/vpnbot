<?php

require_once __DIR__ . '/Lang.php';

/**
 * Ссылка узла выхода → выход Xray.
 *
 * Узел — другой сервер с vpnbot; его «Профиль для узла» выдаёт обычную ссылку
 * пользователя (Bot::linkXray). Принимаются ровно её форматы: VLESS с REALITY,
 * TLS + TCP, WebSocket, XHTTP или gRPC (с VLESS Encryption или без) и Trojan с TLS +
 * gRPC. Соединение без проверки сервера (security=none, allowInsecure) не
 * принимается: узел получает весь трафик выбранных доменов пользователей.
 *
 * JSON выхода собирается здесь по белому списку полей; из ссылки в него не
 * копируется ничего «как есть», кроме проверенных значений.
 */
final class ExitNodeLink
{
    public const MAX_LENGTH = 6000;
    private const FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'];
    private const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'];

    /**
     * Mihomo 1.19.31+ без этой отметки убирает X25519MLKEM768 из ClientHello
     * REALITY, и ядро с обязательным ML-KEM показывает ему маску. В YAML отметка
     * есть всегда; другие клиенты незнакомый параметр ссылки пропускают.
     */
    public static function withMihomoMlkem(string $link): string
    {
        return preg_match('~^vless://[^#]*[?&]security=reality(?:[&#]|$)~D', $link)
            ? substr_replace($link, '&support-x25519mlkem768=true', strcspn($link, '#'), 0) : $link;
    }

    /** Preserve packet bytes when percent encoding would exceed the import limit. */
    public static function withMasks(string $link, array $masks): string
    {
        $encode = static fn(array $value) => rawurlencode(json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $field = $encode($masks);
        if (strlen($link) + 4 + strlen($field) > self::MAX_LENGTH) {
            foreach ($masks['udp'][0]['settings']['noise'] ?? [] as $i => $item) {
                if (!in_array($item['type'] ?? '', ['str', 'hex'], true)) continue;
                $packet = $item['type'] === 'hex' ? hex2bin($item['packet']) : $item['packet'];
                $compact = ['type'=>'base64', 'packet'=>base64_encode($packet)] + $item;
                if (strlen($encode($compact)) < strlen($encode($item))) {
                    $masks['udp'][0]['settings']['noise'][$i] = $compact;
                }
            }
            $field = $encode($masks);
        }
        return substr_replace($link, '&fm='.$field, strrpos($link, '#'), 0);
    }

    /**
     * @return array{protocol:string,address:string,port:int,remark:string,outbound:array}
     * @throws InvalidArgumentException с понятной причиной
     */
    public static function parse(string $link): array
    {
        $link = trim($link);
        if ($link === '' || strlen($link) > self::MAX_LENGTH || preg_match('~[\x00-\x20\x7f]~', $link)) {
            throw new InvalidArgumentException(Lang::t('ссылка пустая, слишком длинная или с пробелами', 'the link is empty, too long or contains spaces'));
        }
        if (!preg_match('~^(vless|trojan)://([^@/?#]+)@(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})/?\?([^#]*)(?:#(.*))?$~D', $link, $m)) {
            throw new InvalidArgumentException(Lang::t('нужна ссылка vless:// или trojan:// из «Профиля для узла»', 'a vless:// or trojan:// link from Node profile is needed'));
        }
        [, $scheme, $credential, $host, $port, $query] = $m;
        $remark = isset($m[6]) ? rawurldecode($m[6]) : '';
        $credential = rawurldecode($credential);
        $host = trim($host, '[]');
        $port = (int) $port;
        if ($port < 1 || $port > 65535) throw new InvalidArgumentException(Lang::t('неверный порт', 'invalid port'));
        if (!filter_var($host, FILTER_VALIDATE_IP) && !self::hostname($host)) throw new InvalidArgumentException(Lang::t('неверный адрес узла', 'invalid node address'));
        $q = self::query($query);
        $security = $q['security'] ?? '';
        $type = $q['type'] ?? 'tcp';
        if ($type === 'raw') $type = 'tcp';
        if ($type === 'tcp' && ($q['headerType'] ?? 'none') !== 'none') {
            throw new InvalidArgumentException(Lang::t('неподдерживаемый заголовок TCP', 'unsupported TCP header'));
        }
        foreach (['allowInsecure', 'insecure', 'allow_insecure'] as $unsafe) {
            if (isset($q[$unsafe]) && $q[$unsafe] !== '0' && $q[$unsafe] !== 'false') throw new InvalidArgumentException(Lang::t('ссылка без проверки сертификата не принимается', 'a link without certificate verification is not accepted'));
        }
        if (!in_array($security, ['reality', 'tls'], true)) throw new InvalidArgumentException(Lang::t('нужна защита REALITY или TLS', 'REALITY or TLS protection is required'));
        $fp = $q['fp'] ?? 'chrome';
        if (!in_array($fp, self::FINGERPRINTS, true)) throw new InvalidArgumentException(Lang::t('неизвестный отпечаток fp', 'unknown fp fingerprint'));
        $sni = $q['sni'] ?? '';
        // Без sni клиенты Xray, Mihomo и sing-box берут для TLS имя из адреса
        // узла. У REALITY имя — сайт маски, его нужно указать явно.
        if ($sni === '' && $security === 'tls' && self::hostname($host)) $sni = $host;
        if (!self::hostname($sni)) throw new InvalidArgumentException(Lang::t('неверный sni', 'invalid sni'));

        $stream = ['network' => $type, 'security' => $security];
        if ($security === 'reality') {
            if ($type !== 'tcp') throw new InvalidArgumentException(Lang::t('REALITY поддерживается только с type=tcp', 'REALITY is supported only with type=tcp'));
            $pbk = $q['pbk'] ?? '';
            $sid = $q['sid'] ?? '';
            if (!preg_match('~^[A-Za-z0-9_-]{43}$~D', $pbk)) throw new InvalidArgumentException(Lang::t('неверный ключ REALITY pbk', 'invalid REALITY key pbk'));
            if (!preg_match('~^[0-9a-f]{0,16}$~D', $sid) || strlen($sid) % 2) throw new InvalidArgumentException(Lang::t('неверный shortId sid', 'invalid shortId sid'));
            $reality = ['serverName' => $sni, 'fingerprint' => $fp, 'publicKey' => $pbk, 'shortId' => $sid];
            if (isset($q['spx'])) {
                // Как у ноды (scripts/node_xray.py): до 256 печатных символов ASCII.
                if (!preg_match('~^/[\x20-\x7e]{0,255}$~D', $q['spx'])) throw new InvalidArgumentException(Lang::t('неверный spiderX spx', 'invalid spiderX spx'));
                $reality['spiderX'] = $q['spx'];
            }
            if (isset($q['pqv'])) {
                if (!preg_match('~^[A-Za-z0-9_-]{100,3000}$~D', $q['pqv'])) throw new InvalidArgumentException(Lang::t('неверный ключ ML-DSA pqv', 'invalid ML-DSA key pqv'));
                $reality['mldsa65Verify'] = $q['pqv'];
            }
            $stream['realitySettings'] = $reality;
        } else {
            $tls = ['serverName' => $sni, 'fingerprint' => $fp];
            if (isset($q['alpn']) && $q['alpn'] !== '') {
                $alpn = explode(',', $q['alpn']);
                if (count($alpn) > 3 || array_diff($alpn, ['h2', 'http/1.1', 'h3'])) throw new InvalidArgumentException(Lang::t('неверный alpn', 'invalid alpn'));
                $tls['alpn'] = $alpn;
            }
            $stream['tlsSettings'] = $tls;
            switch ($type) {
                case 'tcp':
                    break;
                case 'ws':
                    // ?ed=N в path — Early Data WebSocket, его Xray разбирает сам.
                    $stream['wsSettings'] = ['path' => self::path($q['path'] ?? '/', true)] + self::hostField($q);
                    break;
                case 'xhttp':
                    $xhttp = ['path' => self::path($q['path'] ?? '/'), 'mode' => $q['mode'] ?? 'auto'] + self::hostField($q);
                    if (!in_array($xhttp['mode'], self::XHTTP_MODES, true)) throw new InvalidArgumentException(Lang::t('неверный режим XHTTP', 'invalid XHTTP mode'));
                    if (isset($q['extra']) && $q['extra'] !== '') {
                        // Объект JSON, в том числе пустой: {} после декодирования в
                        // массив неотличим от списка, поэтому тип проверяем до этого.
                        $object = strlen($q['extra']) <= 4000 ? json_decode($q['extra']) : null;
                        if (!$object instanceof stdClass) throw new InvalidArgumentException(Lang::t('неверный extra XHTTP', 'invalid XHTTP extra'));
                        $extra = json_decode($q['extra'], true);
                        // downloadSettings — отдельное соединение со своими streamSettings
                        // (в том числе security none или allowInsecure): обход запрета на
                        // связь без проверки сервера. Go сравнивает имена полей без
                        // учёта регистра Unicode: например, ſ тоже совпадает с s.
                        foreach (array_keys($extra) as $key) {
                            if (preg_match('~^(?:downloadsettings|extra)$~iuD', (string) $key)) {
                                throw new InvalidArgumentException(Lang::t('extra XHTTP с отдельным соединением не принимается', 'XHTTP extra with a separate connection is not accepted'));
                            }
                        }
                        if ($extra !== []) $xhttp['extra'] = $extra;
                    }
                    $stream['xhttpSettings'] = $xhttp;
                    break;
                case 'grpc':
                    $service = $q['serviceName'] ?? '';
                    if (!preg_match('~^[A-Za-z0-9._/-]{1,200}$~D', $service)) throw new InvalidArgumentException(Lang::t('неверный serviceName', 'invalid serviceName'));
                    $stream['grpcSettings'] = ['serviceName' => $service, 'multiMode' => ($q['mode'] ?? 'gun') === 'multi'];
                    // :authority HTTP/2, если он отличается от имени TLS (так выдаёт 3x-ui).
                    if (isset($q['authority']) && $q['authority'] !== '') {
                        if (!self::hostname($q['authority'])) throw new InvalidArgumentException(Lang::t('неверный authority', 'invalid authority'));
                        $stream['grpcSettings']['authority'] = $q['authority'];
                    }
                    break;
                default:
                    throw new InvalidArgumentException(Lang::t('транспорт ', 'transport ') . $type . Lang::t(' не поддерживается', ' is not supported'));
            }
        }

        if ($scheme === 'vless') {
            if (!preg_match('~^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$~D', strtolower($credential))) {
                throw new InvalidArgumentException(Lang::t('неверный UUID пользователя', 'invalid user UUID'));
            }
            $encryption = $q['encryption'] ?? 'none';
            if ($encryption !== 'none' && !self::vlessEncryption($encryption)) {
                throw new InvalidArgumentException(Lang::t('неверный VLESS Encryption', 'invalid VLESS Encryption'));
            }
            $flow = $q['flow'] ?? '';
            if (!in_array($flow, ['', 'xtls-rprx-vision'], true)) throw new InvalidArgumentException(Lang::t('неизвестный flow', 'unknown flow'));
            if ($flow !== '' && $type !== 'tcp' && $encryption === 'none') throw new InvalidArgumentException(Lang::t('для Vision требуется TCP или VLESS Encryption', 'Vision requires TCP or VLESS Encryption'));
            $user = ['id' => strtolower($credential), 'encryption' => $encryption];
            if ($flow !== '') $user['flow'] = $flow;
            $outbound = ['protocol' => 'vless', 'settings' => ['vnext' => [['address' => $host, 'port' => $port, 'users' => [$user]]]]];
        } else {
            if ($security !== 'tls' || $type !== 'grpc') throw new InvalidArgumentException(Lang::t('Trojan поддерживается только с TLS и gRPC', 'Trojan is supported only with TLS and gRPC'));
            if (!self::trojanPassword($credential)) throw new InvalidArgumentException(Lang::t('неверный пароль Trojan', 'invalid Trojan password'));
            $outbound = ['protocol' => 'trojan', 'settings' => ['servers' => [['address' => $host, 'port' => $port, 'password' => $credential]]]];
        }
        // fm — FinalMask клиента в формате обмена ссылками XTLS (JSON). Раньше
        // разбор молча его отбрасывал и менял заданный автором профиль (аудит
        // 07.12.2026, D07). Принимаем то же, что умеет бот: fragment и noise.
        if (isset($q['fm'])) {
            require_once __DIR__ . '/ManagedNodeProfile.php';
            $fm = json_decode($q['fm'], true, 16);
            try {
                if (!is_array($fm) || !$fm || array_is_list($fm)) throw new InvalidArgumentException('fm');
                $stream['finalmask'] = ManagedNodeProfile::masks($fm);
            } catch (InvalidArgumentException | TypeError) {
                throw new InvalidArgumentException(Lang::t('fm: поддерживаются только tcp fragment и udp noise с допустимыми значениями', 'fm: only tcp fragment and udp noise with valid values are supported'));
            }
        }
        $outbound['streamSettings'] = $stream;
        return ['protocol' => $scheme, 'address' => $host, 'port' => $port,
            'remark' => mb_substr(preg_replace('~[\x00-\x1f\x7f]~u', '', $remark) ?? '', 0, 64), 'outbound' => $outbound];
    }

    // Клиентская строка VLESS Encryption так, как её разбирает Xray
    // (infra/conf/vless.go): после режима и RTT идут короткие (< 20) блоки
    // padding «вероятность-min-max» (у первого min не меньше 35 — проверено на
    // ядрах 26.7.28…26.10), затем ключи X25519 (32 байта) или ML-KEM-768
    // (1184 байта) в base64url без дополнения. Прежнее выражение отвергало
    // padding и пропускало ключ любой длины (аудит 07.12.2026, E02). Предел
    // общей длины padding проверяет ядро при применении.
    private static function vlessEncryption(string $value): bool
    {
        $parts = explode('.', $value);
        if (count($parts) < 4 || $parts[0] !== 'mlkem768x25519plus' || !in_array($parts[1], ['native', 'xorpub', 'random'], true)
            || !in_array($parts[2], ['0rtt', '1rtt'], true)) return false;
        $keys = $paddings = 0;
        foreach (array_slice($parts, 3) as $part) {
            if (strlen($part) < 20) {
                if ($keys || !preg_match('~^([0-9]{1,5})-([0-9]{1,5})-([0-9]{1,5})$~D', $part, $m) || ($paddings === 0 && (int) $m[2] < 35)) return false;
                $paddings++;
                continue;
            }
            $raw = preg_match('~^[A-Za-z0-9_-]+$~D', $part) ? base64_decode(strtr($part, '-_', '+/'), true) : false;
            if ($raw === false || !in_array(strlen($raw), [32, 1184], true) || rtrim(strtr(base64_encode($raw), '+/', '-_'), '=') !== $part) return false;
            $keys++;
        }
        return $keys > 0;
    }

    // Разбор query без parse_str: тот превращает «a.b» в «a_b» и молча
    // принимает массивы вида x[]=…; повтор параметра — отказ, а не «последний».
    private static function query(string $query): array
    {
        $result = [];
        foreach ($query === '' ? [] : explode('&', $query) as $pair) {
            if ($pair === '') continue;
            [$key, $value] = array_pad(explode('=', $pair, 2), 2, '');
            $key = rawurldecode($key);
            if (!preg_match('~^[A-Za-z][A-Za-z0-9_-]{0,31}$~D', $key)) throw new InvalidArgumentException(Lang::t('неверный параметр ссылки', 'invalid link parameter'));
            if (array_key_exists($key, $result)) throw new InvalidArgumentException(Lang::t('параметр ', 'parameter ') . $key . Lang::t(' повторяется', ' is repeated'));
            $value = rawurldecode(str_replace('+', '%20', $value));
            if (!mb_check_encoding($value, 'UTF-8') || preg_match('~[\x00-\x1f\x7f]~', $value)) throw new InvalidArgumentException(Lang::t('неверное значение ', 'invalid value ') . $key);
            $result[$key] = $value;
        }
        return $result;
    }

    private static function hostname(string $host): bool
    {
        return strlen($host) <= 253 && (bool) preg_match('~^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$~D', $host);
    }

    private static function path(string $path, bool $earlyData = false): string
    {
        $pattern = $earlyData ? '#^/[A-Za-z0-9._~/-]{0,200}(?:\?ed=[0-9]{1,5})?$#D' : '#^/[A-Za-z0-9._~/-]{0,200}$#D';
        if (!preg_match($pattern, $path)) throw new InvalidArgumentException(Lang::t('неверный path', 'invalid path'));
        return $path;
    }

    /**
     * Пароль Trojan, который бот разрешает задать вручную (Bot::setXrPwd), и
     * длинные пароли прежних версий: от 8 символов UTF-8 без управляющих.
     * Ядро хэширует пароль как есть, поэтому пробелы и не-ASCII допустимы.
     */
    public static function trojanPassword(string $password): bool
    {
        return strlen($password) <= 1024 && mb_check_encoding($password, 'UTF-8') && mb_strlen($password) >= 8
            && !preg_match('~[\x00-\x1f\x7f]~', $password);
    }

    private static function hostField(array $q): array
    {
        if (!isset($q['host']) || $q['host'] === '') return [];
        if (!self::hostname($q['host'])) throw new InvalidArgumentException(Lang::t('неверный host', 'invalid host'));
        return ['host' => $q['host']];
    }
}
