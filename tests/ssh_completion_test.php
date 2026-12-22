<?php
// ssh() узнаёт о конце команды по закрытию её вывода. Если последняя команда
// направила в файл и stdout, и stderr, оболочка заменяет себя ею, вывод
// закрывается сразу, и бот продолжает работу до её завершения с кодом 0.
// Каждый такой вызов должен заканчиваться другой командой, например «exit $?».

function argumentText(array $tokens, int $open): array
{
    $depth = 0;
    $args = [''];
    for ($i = $open; $i < count($tokens); $i++) {
        [$id, $text] = is_array($tokens[$i]) ? [$tokens[$i][0], $tokens[$i][1]] : [null, $tokens[$i]];
        if ($id === T_CONSTANT_ENCAPSED_STRING) $text = substr($text, 1, -1);
        elseif ($text === '"' || $id === T_WHITESPACE) continue;
        elseif (in_array($id, [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true)) $depth++;
        elseif ($id === null && in_array($text, ['(', '[', '{'], true)) { if ($depth++ === 0) continue; }
        elseif ($id === null && in_array($text, [')', ']', '}'], true)) { if (--$depth === 0) break; }
        elseif ($id === null && $text === ',' && $depth === 1) { $args[] = ''; continue; }
        elseif ($id === null && $text === '.') continue;
        $args[count($args) - 1] .= $text;
    }
    return $args;
}

function returnsEarly(string $command): bool
{
    $last = preg_split('~;|&&|\|\||\n~', rtrim($command, "; \n"));
    return preg_match('~(?<![0-9<])1?>>?\s*[^\s&]+\s+2>(&1|>?\s*[^\s&]+)\s*$|&>>?\s*\S+\s*$~', (string) end($last)) === 1;
}

$failed = 0;
$check = static function (bool $ok, string $label) use (&$failed): void {
    echo $ok ? "OK $label\n" : "FAIL $label\n";
    $failed += $ok ? 0 : 1;
};

$check(returnsEarly('a; b >>/logs/x 2>&1'), 'весь вывод в файл — ранний возврат');
$check(returnsEarly('nginx -t && nginx -s reload >/dev/null 2>/dev/null'), 'оба потока в /dev/null — ранний возврат');
$check(!returnsEarly('a >>/logs/x 2>&1; exit $?'), 'завершающая exit $? держит вывод открытым');
$check(!returnsEarly('a >>/logs/x 2>&1 && printf READY'), 'после команды есть ответ');
$check(!returnsEarly('daemon >>/logs/x 2>&1 &'), 'фоновый запуск не ждём намеренно');
$check(!returnsEarly('cat /x 2>/dev/null'), 'stdout открыт');

$calls = 0;
foreach (glob(__DIR__ . '/../app/*.php') as $file) {
    $tokens = token_get_all(file_get_contents($file));
    foreach ($tokens as $i => $token) {
        if (!is_array($token) || $token[0] !== T_STRING || !in_array($token[1], ['ssh', 'sshInputCommand'], true)
            || ($tokens[$i - 1][0] ?? null) !== T_OBJECT_OPERATOR || ($tokens[$i + 1] ?? '') !== '(') continue;
        $calls++;
        $args = argumentText($tokens, $i + 1);
        if ($token[1] === 'ssh' && ($args[2] ?? 'true') !== 'true') continue;
        if (returnsEarly($args[0])) $check(false, basename($file) . ":{$token[2]} не дождётся конца команды: " . substr($args[0], -80));
    }
}
$check($calls > 100, "проверено вызовов: $calls");
exit($failed ? 1 : 0);
