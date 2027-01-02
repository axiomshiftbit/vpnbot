<?php

require __DIR__ . '/timezone.php';
require __DIR__ . '/config.php';
if ($c['debug']) {
    require __DIR__ . '/debug.php';
}
require __DIR__ . '/calc.php';
require __DIR__ . '/bot.php';
require __DIR__ . '/i18n.php';
if (file_exists(__DIR__ . '/override.php')) {
    include __DIR__ . '/override.php';
}
require __DIR__ . '/panel/Panel.php';

$bot  = new Bot($c['key'], $i);
$hash = $bot->getHashBot();

// Веб-панель существует ТОЛЬКО на своём слушателе unit (PANEL_PORT), который
// проброшен на 127.0.0.1 хоста и доступен через ssh -L. На публичном 443 её
// маршрутов нет вовсе — поэтому в nginx для неё ничего не заводится, а
// /panel<hash> снаружи отвечает так же, как любой несуществующий путь.
if (Panel::isPanelListener()) {
    // Проверка источника стоит на ВЕСЬ слушатель, а не только на /panel<hash>.
    // Слушатель висит на *:8090 внутри контейнера, то есть виден всей
    // 10.10.0.0/24, которую freedom-outbound xray разрешает явно, — и всё, что
    // не панель, обслуживал бы этот же index.php: подписки /pac<hash>,
    // t=changelog (а он дёргает `git fetch`), /webapp<hash>/*, вебхук /tlgrm.
    // На публичном 443 те же маршруты стоят за nginx, а тут — голый unit.
    // Панельные ссылки (panelizeUrl ведёт web_app-кнопки на этот же origin)
    // открывает админ с хоста, то есть с loopback/шлюза, и под запрет не
    // попадает.
    if (!Panel::clientAllowed()) {
        Panel::denyClient();
        exit;
    }
    if (!Panel::hostAllowed()) {
        Panel::denyHost();
        exit;
    }
    $panel = new Panel($bot, $c);
    if ($panel->matches($_SERVER['REQUEST_URI'])) {
        $panel->route($_SERVER['REQUEST_URI']);
        exit;
    }
}
// Named nginx error location preserves the original DoH method and path.
$dohPath = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($dohPath === "/dns-query$hash" || str_starts_with($dohPath, "/dns-query$hash/")) {
    $bot->serveFullDnsBackup(substr($dohPath, strlen("/dns-query$hash/")));
    exit;
}

$requestPath = explode('?', $_SERVER['REQUEST_URI'], 2)[0];
$method = $_SERVER['REQUEST_METHOD'];
// Через публичный редактор доступны только три формата клиентских шаблонов.
$templateTypes = ['v2ray', 'sing', 'clash'];

// Проверка initData вынесена в Bot::webappAuth(): подпись + окно жизни
// auth_date + сверка user.id со списком админов. Подробности — там же.
$webOwner = str_starts_with($requestPath, "/webapp$hash/") && !empty($_GET['hash']) ? AdminAccess::owner(AdminAccess::read(__DIR__ . '/config.php')) : null;
$webapp = $webOwner !== null && $bot->webappAuth($_GET, $c['key'], [$webOwner]);

switch (true) {
    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash")
        && !Bot::subscriptionHttps($_SERVER):
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        http_response_code(404);
        exit;

    // Пропуск в веб-панель AdGuard: подзапрос nginx (auth_request) перед
    // каждым запросом к /adguard<hash>/. 204 — пускать, 401 — в мини-приложение.
    case parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === "/adguard$hash-gate":
        http_response_code($bot->adguardGateCheck(is_string($_COOKIE['adg'] ?? null) ? $_COOKIE['adg'] : '', 'cookie') ? 204 : 401);
        exit;

    // Одноразовая ссылка администратора для стороннего браузера (кнопка в
    // меню AdGuard при включённом «сторонний браузер»).
    case $requestPath === "/webapp$hash/adg" && $method === 'GET':
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        $token = is_string($_GET['t'] ?? null) ? $_GET['t'] : '';
        $cookie = $bot->adguardExchangeLink($token);
        if ($cookie === null || !$bot->adguardSetGateCookie($hash, $cookie)) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=utf-8');
            echo "The link is invalid, expired or already used. Request a new one in the bot.\n";
            exit;
        }
        header("Location: /adguard$hash/", true, 302);
        exit;

    // tlgrm
    case str_starts_with($requestPath, '/tlgrm'):
        if ($requestPath !== '/tlgrm' || $method !== 'POST' || !is_string($c['key'] ?? null) || $c['key'] === ''
            || !is_string($_GET['k'] ?? null) || !hash_equals($c['key'], $_GET['k'])) {
            http_response_code(403);
            exit;
        }
        $bot->input();
        break;

    // save template
    case $requestPath === "/webapp$hash/save" && $method === 'POST' && $webapp:
        header('Content-Type: application/json');
        if (!in_array($_POST['type'] ?? null, $templateTypes, true)) {
            echo json_encode(['status' => false, 'message' => 'bad type']);
            break;
        }
        echo json_encode($bot->saveTemplate($_POST['name'] ?? '', $_POST['type'], $_POST['json'] ?? ''));
        break;

    // load template — содержимое редактора отдаём ТОЛЬКО по подписанному
    // initData. Параметры кладём в POST-тело, а не в query: HMAC считается по
    // всем $_GET, и лишний параметр в строке запроса сломал бы проверку.
    case $requestPath === "/webapp$hash/load" && $method === 'POST' && $webapp:
        header('Content-Type: application/json');
        $ty = $_POST['ty'] ?? null;
        $te = $_POST['te'] ?? '';
        if (!in_array($ty, $templateTypes, true) || !is_string($te)) {
            echo json_encode(['status' => false]);
            break;
        }
        $t  = $te !== ''
            ? Bot::templateForExport($bot->getPacConf(), $ty, $te)
            : json_decode((string) @file_get_contents("/config/$ty.json"));
        echo json_encode([
            'status' => (bool) $t,
            'json'   => $t ?: new stdClass(),
        ]);
        break;

    // adguard cookie
    case $requestPath === "/webapp$hash/check" && $method === 'GET' && $webapp:
        // Сюда попадает только администратор: initData подписан Telegram и
        // сверен со списком админов ($webapp). httponly, samesite и secure
        // ставит adguardSetGateCookie (secure — только на HTTPS: без
        // сертификата cookie с ним не сохранится, и вход в панель сломается).
        // Пропуск — подписанный ключом бота токен со сроком, а не публичный
        // hash из ссылок подписки (его мог выставить себе любой подписчик).
        $cookie = $bot->adguardTokenUntil('cookie', (int) $_GET['auth_date'] + Bot::ADGUARD_GATE_TTL, $webOwner);
        if (!$bot->adguardSetGateCookie($hash, $cookie)) {
            http_response_code(403);
            break;
        }
        echo "/adguard$hash/";
        break;

    // Неподписанный запрос, неверный путь или метод не должны попадать в default (500).
    case str_starts_with($requestPath, "/webapp$hash/"):
        http_response_code(403);
        header('Content-Type: application/json');
        echo json_encode(['status' => false]);
        break;

    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash/happ-geo/"):
        $bot->happGeoHttp(substr((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), strlen("/pac$hash/happ-geo/")));
        exit;

    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash/sr/"):
        $bot->shadowHttp(substr((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), strlen("/pac$hash/sr/")));
        exit;

    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash/device/"):
        $bot->deviceHttp(substr((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), strlen("/pac$hash/device/")));
        exit;

    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash/node/"):
        if (preg_match('~^' . preg_quote("/pac$hash/node/", '~') . '([a-f0-9]{8})/([a-f0-9]{64})/(sub|json)$~D',
            (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), $m)) $bot->managedNodeSubscription($m[1], $m[2], $m[3]);
        else { $bot->subSecurityHeaders(); $bot->subRateLimit('', 'miss'); http_response_code(404); }
        break;
    case str_starts_with((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), "/pac$hash/protocol/"):
        if (preg_match('~^' . preg_quote("/pac$hash/protocol/", '~') . '(anytls|mieru|tuic|shadowtls|masque)/([a-f0-9]{64})/(singbox|mihomo|uri|native|native-uri)$~D',
            (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), $m)) {
            $bot->protocolMachine($m[1], $m[2], $m[3]);
        } else {
            $bot->subSecurityHeaders();
            $bot->subRateLimit('', 'miss');
            http_response_code(404);
        }
        exit;

    case parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === "/pac$hash/sub":
        $bot->sub();
        exit;

    // subs & pac
    case preg_match('~^' . preg_quote("/pac$hash") . '~', $_SERVER['REQUEST_URI']):
        // allowed_classes=false: payload — массив GET-параметров, объекты не
        // нужны; запрет их инстанцирования закрывает PHP object injection.
        // is_array: подделанный токен может нести скаляр («s:3:"abc";»), а
        // array_merge со скаляром — фатальный TypeError в PHP 8 вместо 404.
        // ?? '' — третьего сегмента пути может не быть вовсе: так открывают
        // редактор шаблонов (/pac<hash>?t=te), changelog и обычный pac, и на
        // каждом таком запросе шло «Undefined array key 2» плюс
        // base64_decode(null) (deprecated в PHP 8.1).
        $path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
        $seg = str_starts_with($path, "/pac$hash/") ? substr($path, strlen("/pac$hash/")) : '';
        // Read both legacy base64 (including '/' inside relay names) and new
        // URL-safe tokens. Percent escapes belong to the path, not the payload.
        $seg = strtr(rawurldecode($seg), '-_', '+/');
        if (is_array($t = @unserialize((string) base64_decode($seg, true), ['allowed_classes' => false])) && $t) { // fix sing-box import
            // Запоминаем состав токена до слияния: subscription() отличает по нему
            // выборку rule-set'а ядром (параметры из токена) от deep-link'а
            // импорта (те же имена параметров, но из query-string).
            $bot->subToken = $t;
            $_GET = array_merge($_GET, $t);
        }
        $type    = $_GET['t'] ?? 'pac';
        // Значения подставляются в тело PAC-файла, а PAC — это JS, который
        // браузер исполняет в роли автоконфига прокси. Отражать туда
        // произвольную строку из query незачем: адрес — хостнейм или IP, порт —
        // число в допустимом диапазоне, иначе берём дефолт.
        $address = trim((string) ($_GET['a'] ?? ''));
        if ($address === '' || (!$bot->isHostname($address) && filter_var($address, FILTER_VALIDATE_IP) === false)) {
            $address = '127.0.0.1';
        }
        $port = (int) ($_GET['p'] ?? 0);
        $port = ($port >= 1 && $port <= 65535) ? (string) $port : '1080';
        switch ($type) {
            case 's':
            case 'si':
            case 'cl':
            case 'clj':
            case 'cla':
            case 'hj':
                $bot->subscription();
                exit;

            case 'vl':
                $bot->subVless();
                exit;

            case 'te':
                $ty = $_GET['ty'] ?? null;
                $te = $_GET['te'] ?? '';
                if (!in_array($ty, $templateTypes, true) || !is_string($te)) {
                    http_response_code(404);
                    break;
                }
                // Содержимое шаблона (xray.json — uuid/password/subtoken всех
                // клиентов, pac.json — reality privateKey и adpswd) в страницу
                // НЕ встраиваем: этот GET ничем не аутентифицирован, а $hash в
                // URI есть у любого владельца подписки. Telegram передаёт
                // initData во фрагменте, серверу он не виден, поэтому редактор
                // забирает JSON отдельным подписанным POST /webapp$hash/load —
                // тем же способом, что уже используется для save.
                header('Content-Type: text/html; charset=utf-8');
                $bot->subSecurityHeaders();
                // frame-ancestors не задаём: Telegram Web открывает редактор во фрейме.
                $nonce = base64_encode(random_bytes(18));
                header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'self' 'unsafe-inline'; "
                    . "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'");
                $name = $te ?: 'origin';
                // Имена уходят в JS-литералы: кавычка в ?te= давала XSS.
                $jsName = json_encode($name, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG);
                $jsType = json_encode($ty, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG);
                $jsTe   = json_encode($te, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG);
                // telegram-web-app.js — своя копия: окно Telegram ходит в сеть мимо прокси мессенджера,
                // и там, где telegram.org закрыт, страница оставалась пустой.
                // @media: на телефоне поиск закрывал переключатель Tree/Code, его строка — ниже.
                echo <<<HTML
                        <!DOCTYPE HTML>
                        <html lang="en" style="height:100%">
                        <head>
                            <!-- when using the mode "code", it's important to specify charset utf-8 -->
                            <meta charset="utf-8">
                            <meta name="viewport" content="width=device-width, initial-scale=1.0">

                            <link href="/webapp$hash/jsoneditor.min.css" rel="stylesheet" type="text/css">
                            <script nonce="$nonce" src="/webapp$hash/jsoneditor.min.js"></script>
                            <script nonce="$nonce" src="/webapp$hash/jquery-4.1.0.min.js"></script>
                            <script nonce="$nonce" src="/webapp$hash/telegram-web-app.js"></script>
                            <style>
                                .jsoneditor-dragarea { touch-action: none; }
                                @media (max-width: 480px) {
                                    .jsoneditor-search { top: 36px; }
                                    .jsoneditor-treepath { margin-right: 195px; }
                                    .jsoneditor-results { color: #808080; }
                                }
                            </style>
                        </head>
                        <body style="height:100%">
                            <div id="jsoneditor" style="height:100%"></div>

                            <script nonce="$nonce">
                                jQuery(function($) {
                                    var tg = window.Telegram.WebApp;
                                    // create the editor
                                    const container = document.getElementById("jsoneditor")
                                    // Проверку JSON редактор делает и сам, а worker редактора Ace
                                    // запускается из blob: — его не пускает CSP этой страницы.
                                    JSONEditor.ace.config.setDefaultValue('session', 'useWorker', false);
                                    let mode = null;
                                    try { mode = localStorage.getItem('vpnbot_editor_mode'); } catch (e) {}
                                    // null — надпись кнопки задал ответ сервера: после правки её надо вернуть.
                                    let valid = true;
                                    const options = {
                                        modes: ['tree', 'code'],
                                        mode: mode === 'code' ? 'code' : 'tree',
                                        onModeChange: m => { try { localStorage.setItem('vpnbot_editor_mode', m); } catch (e) {} },
                                        // Перейти из code в tree с ошибкой в тексте нельзя: редактор остаётся в code.
                                        onError: () => tg.showAlert('{$bot->i18n('invalid json')}'),
                                        onChange: () => {
                                            let ok = true;
                                            try { JSON.parse(editor.getText()); } catch (e) { ok = false; }
                                            if (ok === valid) return;
                                            valid = ok;
                                            tg.MainButton.setParams({ text: ok ? '{$bot->i18n('save')}' : '{$bot->i18n('invalid json')}', is_active: ok });
                                        }
                                    }
                                    const editor = new JSONEditor(container, options)
                                    editor.set({})
                                    // JSONEditor двигает узлы только мышью: касание ручки переводим в события мыши.
                                    let drag = null;
                                    const onTouch = e => {
                                        const start = e.type === 'touchstart';
                                        if (start ? drag !== null || !e.target.closest('.jsoneditor-dragarea') : drag === null) return;
                                        const t = [...e.changedTouches].find(t => start || t.identifier === drag);
                                        if (!t) return;
                                        e.preventDefault();
                                        const move = e.type === 'touchmove';
                                        drag = start || move ? t.identifier : null;
                                        (start ? e.target : window).dispatchEvent(new MouseEvent(start ? 'mousedown' : move ? 'mousemove' : 'mouseup',
                                            { bubbles: true, cancelable: true, view: window, clientX: t.clientX, clientY: t.clientY }));
                                    };
                                    for (const type of ['touchstart', 'touchmove', 'touchend', 'touchcancel']) {
                                        container.addEventListener(type, onTouch, { passive: false });
                                    }
                                    // Иначе Telegram примет движение вниз за жест закрытия окна.
                                    tg.disableVerticalSwipes();
                                    // Данные приходят отдельным запросом, подписанным initData.
                                    $.ajax({
                                        url: '/webapp$hash/load?' + tg.initData,
                                        method: 'POST',
                                        data: {
                                            ty: {$jsType},
                                            te: {$jsTe}
                                        },
                                        dataType: 'json'
                                    }).done(function (r) {
                                        if (r && r.status == true) {
                                            editor.set(r.json);
                                        } else {
                                            tg.MainButton.setText('{$bot->i18n('error')}')
                                        }
                                    }).fail(function (r) {
                                        tg.MainButton.setText('{$bot->i18n('error')}')
                                    });
                                    tg.MainButton.show().setText('{$bot->i18n('save')}').onClick(function (e) {
                                        var self = this;
                                        $.ajax({
                                            url: '/webapp$hash/save?' + tg.initData,
                                            method: 'POST',
                                            data: {
                                                name: {$jsName},
                                                type: {$jsType},
                                                json: editor.getText()
                                            },
                                            dataType: 'json'
                                        }).always(() => { valid = null; }).done(function (r) {
                                            if (r.status == true) {
                                                tg.MainButton.setText('{$bot->i18n('success')}')
                                                if (r.message) {
                                                    tg.showAlert(r.message.slice(0, 256), () => tg.close());
                                                    return;
                                                }
                                                setTimeout(() => {
                                                    tg.close();
                                                }, 500);
                                            } else {
                                                // На кнопку Telegram помещается 64 символа, в окно — 256: длиннее — исключение.
                                                tg.MainButton.setText('{$bot->i18n('error')}');
                                                tg.showAlert(r.message.slice(0, 256));
                                            }
                                        }).fail(function (r) {
                                            tg.MainButton.setText('{$bot->i18n('error')}')
                                        });
                                    });
                                });
                            </script>
                        </body>
                        </html>
                        HTML;
                exit;

            case 'changelog':
                // Changelog показываем из СВОЕГО репозитория, а не из upstream.
                // version-файл берём через git (fetch/show из /.git): так
                // работает и публичная, и частная копия репозитория. Показываем версию из удалённой ветки
                // (то, что приедет при обновлении); если git недоступен —
                // откатываемся на локально установленный /version.
                header('Content-Type: text/plain; charset=utf-8');
                header('X-Content-Type-Options: nosniff');
                // С ключом из кнопки администратора — история изменений своего
                // репозитория; без ключа (ссылку знает любой владелец
                // подписки) — только прежний общий список версий.
                $admin = is_string($_GET['k'] ?? null) && hash_equals($bot->changelogKey(), $_GET['k']);
                // `git fetch` — сетевая операция, а эндпоинт доступен любому
                // владельцу ссылки подписки и ничем не ограничен: в цикле это
                // сколько угодно параллельных fetch'ей. Отдаём из кэша не чаще
                // раза в минуту (инъекции нет, escapeshellarg на месте).
                // Имя выводим из ключа бота, а не берём предсказуемое: файл
                // лежит в общем /tmp, и заранее созданный кем-то другим
                // changelog.cache заставил бы @file_put_contents молча
                // провалиться, а нас — отдавать чужое содержимое.
                $cache = sys_get_temp_dir() . '/changelog_' . hash('sha256', $c['key'] . ($admin ? '|admin' : '')) . '.cache';
                if (is_file($cache) && time() - filemtime($cache) < 60) {
                    echo (string) file_get_contents($cache);
                    exit;
                }
                // Кэш проверяется ДО работы и пишется ПОСЛЕ, без блокировки:
                // N параллельных запросов давали N параллельных `git fetch`
                // (сетевая операция) плюс `git show` — по три форка на запрос,
                // то есть исчерпание шести воркеров unit и остановку выдачи
                // подписок вместе с вебхуком бота. Эндпоинт при этом не требует
                // ни sid, ни subtoken: достаточно знать hash из любой ссылки.
                //
                // Ведро лимитера — своё: у changelog нет sid, а общий счётчик
                // подписок он бы вычерпывал.
                $bot->subRateLimit('', 'changelog');
                // Работает ОДИН процесс, остальные отдают что есть. LOCK_NB:
                // ждать под локом означало бы ровно ту же очередь из воркеров.
                $h = @fopen($cache . '.lock', 'c');
                if ($h === false || !flock($h, LOCK_EX | LOCK_NB)) {
                    echo is_file($cache) ? (string) file_get_contents($cache) : (string) @file_get_contents('/version');
                    exit;
                }
                if ($admin) {
                    $log = $bot->changelogBuild();
                } else {
                    $b = exec('git -C / rev-parse --abbrev-ref HEAD');
                    exec('git -C / fetch -q 2>/dev/null');
                    $log = shell_exec('git -C / show ' . escapeshellarg("origin/$b:version") . ' 2>/dev/null');
                }
                if (empty(trim((string) $log))) {
                    $log = @file_get_contents('/version');
                }
                @file_put_contents($cache, (string) $log);
                flock($h, LOCK_UN);
                fclose($h);
                echo $log;
                exit;

            default:
                // $type приходит из query и подставляется в путь. Без проверки
                // ?t=../config.php отдавал app/config.php с токеном бота, а $hash
                // в URI известен любому владельцу подписки. Разрешаем только имя
                // файла: словарные символы, точка и дефис, и никаких «..».
                if (preg_match('~^[\w.-]+$~', (string) $type) && !str_contains((string) $type, '..')
                    && is_file($file = __DIR__ . "/zapretlists/$type")) {
                    $pac = file_get_contents($file);
                    // Та же обвязка, что у остальных подписочных ответов:
                    // nosniff, no-store, noindex. Эта ветка её не проходила.
                    $bot->subSecurityHeaders();
                    header('Content-Type: text/plain');
                    echo str_replace([
                        '~address~',
                        '~port~',
                    ], [
                        $address,
                        $port,
                    ], $pac);
                    exit;
                }
                // Отбитый traversal и просто несуществующий список отдавали
                // пустой 200 — «файл есть, но пустой» вместо «нет такого».
                http_response_code(404);
                break;
        }
        break;

    // Панель обслуживается только своим слушателем (ветка выше). Отдельная
    // ветка нужна, чтобы с публичного 443 путь выглядел обычным «нет такой
    // страницы», а не 500 из default — по 500 факт существования панели
    // угадывался бы.
    case preg_match('~^/panel~', $_SERVER['REQUEST_URI']):
        http_response_code(404);
        break;

    default:
        // Было header('500', true, 500): PHP ждёт «Header: value», получал «500»
        // и слал его как мусорный заголовок — Unit на каждый ответ писал
        // «colon not found in header '500'». Статус выставляем напрямую.
        http_response_code(500);
}
