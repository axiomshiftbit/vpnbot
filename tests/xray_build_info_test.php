<?php

// Выполняем реальную shell-пробу на бинарных fixtures, включая смену ядра.
require_once __DIR__ . '/../app/bot.php';

class BuildInfoTestBot extends Bot
{
    public string $binary;
    public string $binDir;
    public function __construct() {}
    public function ssh($cmd, $service = 'wg', $wait = true, $log = '/dev/null')
    {
        $this->sshFailed = false;
        $cmd = 'PATH=' . escapeshellarg($this->binDir . ':' . getenv('PATH')) . '; '
            . str_replace('/usr/local/bin/xray', escapeshellarg($this->binary), $cmd);
        $process = proc_open(['/bin/sh', '-c', $cmd], [0 => ['file', '/dev/null', 'r'],
            1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        if (proc_close($process) !== 0) { throw new RuntimeException('Проба завершилась с ошибкой'); }
        return $output;
    }
}

$root = sys_get_temp_dir() . '/vpnbot-build-info-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$bot = new BuildInfoTestBot();
$bot->binary = $root . '/binary with spaces';
$bot->binDir = $root;
file_put_contents($root . '/xray', "#!/bin/sh\nprintf '%s\n' 'Xray 26.9.9 (fixture)'\n");
chmod($root . '/xray', 0700);
try {
    // NUL, непечатные байты, длинная строка и похожий, но неверный путь модуля.
    // Версия читается у самого бинаря (запущенного или по симлинку, аудит
    // 07.12.2026, K03): fixture — исполняемый скрипт, данные идут после exit.
    $prefix = "#!/bin/sh\nprintf '%s\\n' 'Xray 26.9.9 (fixture)'\nexit 0\n" . str_repeat("\0\xffbinary\x01", 131072)
        . "\ngithubXcom/xtls/reality\tv9.9.9\n";
    $versions = ['v0.0.0-20260322125925-9234c772ba8f', 'v0.0.0-20260908062103-8cdf7bf9c7f0'];
    foreach ($versions as $version) {
        file_put_contents($bot->binary, $prefix . "dep\tgithub.com/xtls/reality\t$version\th1:fixture\n"
            . "dep\tgithub.com/xtls/reality\tv0.0.0-20000101000000-fixture\n");
        chmod($bot->binary, 0700);
        $probe = $bot->xrayCoreProbe(true);
        if ($probe['reality'] !== $version || $probe['version'] !== 'Xray 26.9.9 (fixture)') {
            throw new RuntimeException('Неверная версия REALITY после замены бинарника: '
                . json_encode(['version' => $probe['version'], 'reality' => $probe['reality']]));
        }
    }
    // Форк с 26.10.5: версия зависимости апстримная, но модуль заменён копией
    // из дерева форка. Замена другого модуля признаком не считается.
    $strict = 'v0.0.0-20260908062103-8cdf7bf9c7f0';
    $cases = [
        "=>\t./third_party/reality\t(devel)\n" => true,
        "=>\t./third_party/realityx\t(devel)\n" => false,
        "=>\t./third_party/other\t(devel)\n" => false,
        '' => false,
    ];
    foreach ($cases as $replacement => $local) {
        file_put_contents($bot->binary, $prefix . "dep\tgithub.com/xtls/reality\t$strict\n" . $replacement
            . "dep\tgithub.com/other/module\tv1.0.0\th1:fixture\n");
        chmod($bot->binary, 0700);
        $probe = $bot->xrayCoreProbe(true);
        if ($probe['reality'] !== $strict || $probe['reality_local'] !== $local) {
            throw new RuntimeException('Неверно распознана замена модуля REALITY: '
                . json_encode([$replacement, $probe['reality'], $probe['reality_local']]));
        }
    }
    file_put_contents($bot->binary, $prefix);
    chmod($bot->binary, 0700);
    if ($bot->xrayCoreProbe(true)['reality'] !== '') {
        throw new RuntimeException('Старое значение REALITY осталось после смены бинарника');
    }
    unlink($bot->binary);
    if ($bot->xrayCoreProbe(true)['reality'] !== '') {
        throw new RuntimeException('Несуществующий бинарник получил версию REALITY');
    }
    echo "xray_build_info_test OK (binary input, first match, replacement, in-tree REALITY, missing dependency/file)\n";
} finally {
    foreach (glob($root . '/*') as $file) { unlink($file); }
    rmdir($root);
}
