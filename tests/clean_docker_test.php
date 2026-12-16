<?php

// Отбор образов для cleanDocker().
//
// Автоматическая очистка ограничена полными ссылками выпуска этой установки.

require_once __DIR__ . '/../app/bot.php';

$failed = 0;

function t(bool $cond, string $msg): void
{
    global $failed;
    if (!$cond) {
        echo "FAIL: $msg\n";
        $failed++;
    }
}

// Только полные имена управляемых пакетов.
$ours = [
    'ghcr.io/axiomshiftbit/vpnbot-php:latest',   // текущий боевой (aca3ea2)
    'ghcr.io/axiomshiftbit/vpnbot-xr:dev',
    'ghcr.io/axiomshiftbit/vpnbot-wg:2.30',
];
foreach ($ours as $name) {
    t(Bot::isVpnbotImage($name), "должен опознаваться как наш: $name");
}

// Чужие образы трогать нельзя: cleanDocker удаляет всё, что опознал и что не
// занято контейнером. Особенно важен «myvpnbot» — без якоря (^|/) он бы попал.
$others = [
    'mercurykd/vpnbot:latest',             // апстрим, до миграции
    'mercurykd/vpnbot-ng:latest',
    'vpnbot-php:latest',                   // локальная сборка без реестра
    'vpnbot',
    'registry.example.com:5000/team/vpnbot-ss:1.0',
    'example.invalid/team/vpnbot-reporting:stable',
    'example.invalid/vpnbot/analytics:stable',
    'ghcr.io/axiomshiftbit/vpnbot-reporting:stable',
    'ghcr.io/axiomshiftbit/vpnbot-php/foo:stable',
    'someone/myvpnbot:latest',
    'myvpnbot',
    'notvpnbot-php',
    'alpine:3.23',
    'nginx/unit:1.29.0-php8.1',
    'ghcr.io/axiomshiftbit/other:latest',
    'ghcr.io/vpnbotcompany-tools/thing',   // vpnbot… но не наш: не после «/» целиком
];
foreach ($others as $name) {
    t(!Bot::isVpnbotImage($name), "НЕ должен опознаваться как наш: $name");
}

// Мусорный вход не должен ронять отбор: Docker API умеет отдавать записи без
// RepoTags и контейнеры без Image, а раньше сюда прилетал и голый null.
foreach ([null, '', false, 0, [], new stdClass()] as $bad) {
    t(!Bot::isVpnbotImage($bad), 'мусорный вход отвергается: ' . var_export($bad, true));
}

// ── Брокер Docker API ───────────────────────────────────────────────────────
// docker.sock больше не монтируется в php и service: ":ro" не ограничивал ни
// одной операции API (этот же dockerApi() делал через него DELETE и POST),
// значит проходил бы и POST /containers/create с Binds:["/:/host"] — root на
// хосте из любого дефекта в php-контейнере. Сокет держит отдельный сервис
// dockerproxy, а сюда открыт allowlist ровно под cleanDocker().
$compose = (string) file_get_contents(__DIR__ . '/../docker-compose.yml');
$conf    = (string) file_get_contents(__DIR__ . '/../config/dockerproxy.conf');
$src     = (string) file_get_contents(__DIR__ . '/../app/bot.php');

t(substr_count($compose, '/var/run/docker.sock:/var/run/docker.sock') === 1,
    'сокет смонтирован ровно в один контейнер (брокер), не в php и не в service');
t((bool) preg_match('~^    dockerproxy:$~m', $compose), 'сервис dockerproxy объявлен');
t(strpos($compose, 'ipv4_address: 10.10.0.8') !== false,
    'у брокера фиксированный адрес: на него завязан allow-список в его конфиге');
t(strpos($src, "public const DOCKER_PROXY = 'http://dockerproxy:2375'") !== false,
    'dockerApi() ходит в брокер по HTTP');

// Allowlist: ровно те пять эндпоинтов, что зовёт cleanDocker(), и ровно теми
// методами, которые были нужны до ограничения очистки. Для двух прежних
// глобальных операций проверяем полный запрет, для остальных — точный метод.
function checkProxyAllowlist(string $conf, string $src): void
{
    foreach (['/images/prune', '/build/prune'] as $blocked) {
        t(!str_contains($conf, $blocked) && !str_contains($src, $blocked), "Глобальная очистка $blocked недоступна");
    }
    t(Bot::DOCKER_PROXY === 'http://dockerproxy:2375' && str_contains($src, 'CURLOPT_URL => self::DOCKER_PROXY . $url'),
        'dockerApi() использует адрес брокера для запроса по HTTP');
    $allow = [
        'location = /images/json'                 => 'GET',
        'location = /containers/json'             => 'GET',
        'location ~ "^/images/sha256:[a-f0-9]{64}$"' => 'DELETE',
    ];
    foreach ($allow as $loc => $method) {
        $re = '~' . preg_quote($loc, '~') . '\s*\{\s*limit_except ' . $method . ' \{ deny all; \}~';
        t((bool) preg_match($re, $conf), "брокер: $loc разрешён только методом $method");
    }
    t(substr_count($conf, 'location ') === count($allow) + 1,
        'в конфиге брокера нет локаций сверх allowlist (плюс catch-all)');
    t((bool) preg_match('~location / \{\s*deny all;~', $conf),
        'всё остальное Docker API закрыто catch-all');
    t(strpos($conf, 'allow 10.10.0.7;') !== false && strpos($conf, 'allow 10.10.0.15;') !== false,
        'до брокера допущены только php и service');
    // Конфиг nginx локально не проверить (бинаря нет), но незакрытая скобка —
    // самая вероятная опечатка, а ценой ей будет неподнявшийся контейнер.
    t(substr_count($conf, '{') === substr_count($conf, '}'), 'скобки в конфиге брокера сбалансированы');

    // cleanDocker() не должен звать ничего сверх allowlist: новый вызов мимо
    // списка молча вернул бы 403 и «очистка» перестала бы чистить.
    preg_match_all('~dockerApi\(\s*"([^"$]*)~', $src, $m1);
    preg_match_all("~dockerApi\(\s*'([^']*)~", $src, $m2);
    $called = array_unique(array_merge($m1[1], $m2[1]));
    foreach ($called as $path) {
        $ok = in_array($path, ['/images/json', '/containers/json?all=1'], true)
            || str_starts_with($path, '/images/');
        t($ok, "вызов dockerApi('$path') должен быть в allowlist брокера");
    }
}
checkProxyAllowlist($conf, $src);

// Реальная очистка с Docker API на границе: активный/предыдущий/подготовленный
// комплект должен пережить отключение всех использующих его контейнеров.
class CleanDockerFixture extends Bot
{
    public array $inventory = [];
    public array $containers = [];
    public array $calls = [];
    public bool $unavailable = false;
    public function dockerApi($url, $method = 'GET', $data = [])
    {
        $this->calls[] = [$url, $method];
        if ($method !== 'GET' || $this->unavailable) { return null; }
        return $url === '/images/json' ? $this->inventory : $this->containers;
    }
}
$dir = sys_get_temp_dir() . '/vpnbot-clean-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$b = (new ReflectionClass(CleanDockerFixture::class))->newInstanceWithoutConstructor();
$id = static fn(string $name) => 'sha256:' . hash('sha256', $name);
$b->update = $dir . '/json';
$names = ['ng','php','wg','ad','telemt','xr','oc','np','ss','dnstt','ovpn','ipsec','tt','hysteria','protocol','mieru','masque','turn','call'];
// В самых ранних поддерживаемых выпусках было 17 образов.
$absent = ['turn', 'call'];
try {
    foreach (['image-bundle.json','image-bundle.previous.json','image-bundle.pending.json'] as $index => $file) {
        $digest = 'sha256:' . str_repeat((string) ($index + 1), 64);
        $images = [];
        // Переход с 20 образов на 19 при подготовленном обновлении.
        $packages = match ($file) {
            'image-bundle.json' => [...$names, 'snolc'],
            'image-bundle.previous.json' => array_diff($names, $absent),
            default => $names,
        };
        foreach ($packages as $name) {
            $ref = 'ghcr.io/axiomshiftbit/vpnbot-' . $name . '@' . $digest;
            $images[$name] = $ref;
            $b->inventory[] = ['Id' => $id($name . $index), 'RepoTags' => null, 'RepoDigests' => [$ref]];
        }
        file_put_contents($dir . '/' . $file, json_encode(['schema' => 1, 'images' => $images]));
    }
    $retired = 'ghcr.io/axiomshiftbit/vpnbot-wg@sha256:' . str_repeat('4',64);
    $b->inventory[] = ['Id' => $id('obsolete'), 'RepoTags' => ['ghcr.io/axiomshiftbit/vpnbot-wg:old'], 'RepoDigests' => [$retired]];
    $b->inventory[] = ['Id' => $id('other'), 'RepoTags' => ['thirdparty/vpnbot/analytics:stable']];
    $b->inventory[] = ['Id' => $id('mixed'), 'RepoTags' => ['thirdparty/team:stable'], 'RepoDigests' => [$retired]];
    $b->inventory[] = ['Id' => $id('used'), 'RepoDigests' => [$retired]];
    $b->inventory[] = ['Id' => $id('tagOnly'), 'RepoTags' => ['ghcr.io/axiomshiftbit/vpnbot-wg:local']];
    $b->inventory[] = ['Id' => 'running', 'RepoTags' => ['vpnbot-php:local']];
    $b->inventory[] = ['Id' => 'foreign', 'RepoTags' => ['alpine:3.24']];
    $b->containers = [['ImageID' => 'running'], ['ImageID' => $id('used')]];
    $held = fopen($dir . '/image-bundle.lock', 'c');
    flock($held, LOCK_EX);
    $b->cleanDocker();
    t($b->calls === [], 'очистка не пересекается с загрузкой нового манифеста');
    flock($held, LOCK_UN);
    fclose($held);
    $b->cleanDocker();
    $deleted = array_values(array_filter($b->calls, static fn($x) => $x[1] === 'DELETE'));
    $previous = array_map(static fn($name) => ['/images/' . $id($name . '1'), 'DELETE'], array_values(array_diff($names, $absent)));
    sort($deleted); $expected = array_merge([['/images/' . $id('obsolete'), 'DELETE']], $previous); sort($expected);
    t($deleted === $expected, 'сохраняются 39 digest активного и подготовленного комплектов, используемый и чужой образы; удаляются устаревший и 17 образов предыдущего комплекта');
    t(!array_filter($b->calls, static fn($call) => $call[1] === 'POST'), 'глобальный prune не удаляет digest выключенных протоколов');
    $tooMany = json_encode(['schema' => 1, 'images' => array_fill_keys(array_merge($names, ['extra']), 'ghcr.io/axiomshiftbit/vpnbot-x@sha256:' . str_repeat('9', 64))]);
    $foreign = json_encode(['schema' => 1, 'images' => $images + ['snolc' => 'ghcr.io/other/vpnbot-snolc@' . $digest]]);
    foreach (['{', '{"schema":1,"images":[]}', '{"schema":2,"images":{}}', $tooMany, $foreign] as $broken) {
        file_put_contents($dir . '/image-bundle.pending.json', $broken);
        $b->calls = [];
        $b->cleanDocker();
        t($b->calls === [], 'повреждённый манифест блокирует удаление');
    }
    foreach (glob($dir . '/*') as $file) { unlink($file); }
    $b->calls = [];
    $b->unavailable = true;
    $b->cleanDocker();
    t(!array_filter($b->calls, static fn($x) => $x[1] !== 'GET'), 'нет очистки при недоступной инвентаризации Docker');
    $b->unavailable = false;
    $b->calls = [];
    $b->cleanDocker();
    t(!array_filter($b->calls, static fn($call) => $call[1] !== 'GET'), 'без манифеста удаление запрещено');
} finally {
    foreach (glob($dir . '/*') as $file) { unlink($file); }
    rmdir($dir);
}

echo $failed ? "\n$failed FAILED\n" : "OK\n";
exit($failed ? 1 : 0);
