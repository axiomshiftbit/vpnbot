<?php

/**
 * Управление адресом панели, владельцем, входом через SSH и очисткой ленты.
 *
 *   docker compose exec php php panel.php url
 *   docker compose exec php php panel.php passwd [новый-пароль]
 *   docker compose exec php php panel.php admin <telegram-id>
 *   docker compose exec php php panel.php owner-confirm <challenge>
 *   docker compose exec php php panel.php reset [telegram-id]
 *
 */

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require __DIR__ . '/timezone.php';
require __DIR__ . '/bot.php';
require __DIR__ . '/config.php';
require __DIR__ . '/i18n.php';
require __DIR__ . '/panel/Panel.php';

$bot   = new Bot($c['key'], $i);
$panel = new Panel($bot, $c);
$cmd   = $argv[1] ?? 'url';
$port  = Panel::port();

// Пароль пишется в pac.json, и Panel::pacConf() бросает исключение, когда файл
// недоступен или повреждён (записать поверх него конфиг из одного panelpswd
// значило бы потерять клиентов и ключи reality). В CLI это выглядело фаталом со
// стектрейсом — говорим по-человечески.
set_exception_handler(function (Throwable $e) {
    fwrite(STDERR, 'panel: ' . $e->getMessage() . "\n");
    exit(1);
});

switch ($cmd) {
    case 'url':
        echo Lang::t("Панель: http://127.0.0.1:$port{$panel->prefix()}/\n", "Panel: http://127.0.0.1:$port{$panel->prefix()}/\n");
        echo Lang::t("Порт наружу не открыт — пробросьте его по ssh:\n", "The port is not open to the outside; forward it over ssh:\n");
        echo Lang::t("  ssh -L $port:127.0.0.1:$port <сервер>\n", "  ssh -L $port:127.0.0.1:$port <server>\n");
        echo Lang::t("Начните вход в браузере и подтвердите запрос в личном чате с ботом.\n",
            "Start sign-in in the browser and confirm the request in a private chat with the bot.\n");
        echo Lang::t("Если Telegram недоступен, владелец может получить одноразовый код по SSH командой php panel.php owner-confirm <challenge>.\n",
            "If Telegram is unavailable, the owner can obtain a one-time code over SSH using php panel.php owner-confirm <challenge>.\n");
        if (empty($c['admin'])) {
            echo Lang::t("\nВНИМАНИЕ: в config.php пуст \$c['admin'] — бот никому не принадлежит.\n", "\nWARNING: \$c['admin'] is empty in config.php; the bot belongs to nobody.\n");
            echo Lang::t("Задайте владельца: php panel.php admin <telegram-id>\n", "Set the owner: php panel.php admin <telegram-id>\n");
        }
        break;

    case 'passwd':
        $new = $argv[2] ?? null;
        if (null === $new) {
            echo Lang::t('Новый пароль: ', 'New password: ');
            // Эхо в терминале гасим: пароль не должен остаться на экране и в
            // истории команд (аргументом его тоже видно в ps, но это выбор).
            @shell_exec('stty -echo 2>/dev/null');
            $new = trim((string) fgets(STDIN));
            @shell_exec('stty echo 2>/dev/null');
            echo "\n";
        }
        if (strlen($new) < 8) {
            fwrite(STDERR, Lang::t("Пароль короче 8 символов — отказ.\n", "The password is shorter than 8 characters; refused.\n"));
            exit(1);
        }
        $panel->setPassword($new);
        echo Lang::t("Пароль обновлён, все открытые сессии панели сброшены.\n", "Password updated, all open panel sessions are reset.\n");
        break;

    case 'owner-confirm':
        $roster = AdminAccess::read(__DIR__ . '/config.php');
        $owner = AdminAccess::owner($roster);
        $code = $owner === null ? null : (new PanelLogin(Panel::dataDir()))->confirm(
            (string) ($argv[2] ?? ''), $owner, AdminAccess::version($roster, $owner)
        );
        if ($code === null) throw new RuntimeException('No pending owner sign-in request');
        echo $code, "\n";
        break;

    case 'admin':
        $id = $argv[2] ?? '';
        if (AdminAccess::id($id) === null) {
            fwrite(STDERR, Lang::t("Нужен числовой telegram-id: php panel.php admin <id>\n", "A numeric telegram-id is needed: php panel.php admin <id>\n"));
            exit(1);
        }
        $file = __DIR__ . '/config.php';
        AdminAccess::localAdd($file, $id);
        $c = AdminAccess::read($file);
        echo Lang::t("Администраторы бота (первый — владелец): ", "Bot administrators (the first is the owner): ") . implode(', ', $c['admin']) . "\n";
        break;

    case 'reset':
        $roster = AdminAccess::read(__DIR__ . '/config.php');
        $actor = AdminAccess::id($argv[2] ?? AdminAccess::owner($roster));
        $version = AdminAccess::version($roster, $actor);
        if ($actor === null || $version === '') throw new RuntimeException('Unknown panel administrator');
        Panel::actorStore($panel->store(), $actor, $version)->reset();
        echo Lang::t("Лента панели очищена.\n", "The panel feed is cleared.\n");
        break;

    default:
        fwrite(STDERR, Lang::t("Команды: url | passwd [пароль] | admin <id> | owner-confirm <challenge> | reset\n", "Commands: url | passwd [password] | admin <id> | owner-confirm <challenge> | reset\n"));
        exit(1);
}
