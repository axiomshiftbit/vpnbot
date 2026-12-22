<?php

/**
 * Встроенная страница подписки. Только ссылки на защищённые адреса этого же
 * сервера: ключей и готовых профилей здесь нет. Внешних файлов страница не
 * загружает, импорт и выбор системы работают без JavaScript, скрипт нужен
 * лишь кнопке копирования.
 */
final class SubscriptionPage
{
    // Приложения по системам; остальные импорты — в «Другие приложения».
    private const APPS = [
        'android' => ['Android', ['happ', 'v', 'h', 'pb', 'si', 'k', 'c']],
        'ios'     => ['iPhone · iPad', ['happ', 'st', 'sr', 'h', 'si', 'k']],
        'windows' => ['Windows', ['happ', 'h', 'pb', 'k', 'c']],
        'macos'   => ['macOS', ['happ', 'st', 'h', 'pb', 'si', 'k', 'c']],
        'linux'   => ['Linux', ['happ', 'h', 'pb', 'k', 'c']],
    ];

    // Язык браузера важнее языка бота: страницу открывает клиент, а не владелец.
    public static function language(string $header, string $default): string
    {
        return preg_match('~^\s*(ru|en)(?=[-,;\s]|$)~i', $header, $m) ? strtolower($m[1]) : $default;
    }

    private static function platform(string $agent): string
    {
        return match (true) {
            stripos($agent, 'Android') !== false => 'android',
            preg_match('~iPhone|iPad|iPod~i', $agent) === 1 => 'ios',
            stripos($agent, 'Windows') !== false => 'windows',
            stripos($agent, 'Macintosh') !== false => 'macos',
            preg_match('~Linux|X11~i', $agent) === 1 => 'linux',
            default => 'android',
        };
    }

    /**
     * $page: name, language, agent, status (строки), links [код => [название,
     * адрес]], manual [название => адрес], notes (готовый HTML для защищённой
     * подписки), qr (PNG или '').
     */
    public static function render(array $page, string $nonce): string
    {
        $e = static fn($v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $t = static fn(string $ru, string $en): string => $page['language'] === 'en' ? $en : $ru;
        $button = static fn(string $code): string => '<a class="app" href="' . $e($page['links'][$code][1]) . '">' . $e($page['links'][$code][0]) . '</a>';
        $html = '<h1>' . $e($page['name']) . '</h1><p class="status">' . implode('<br>', array_map($e, $page['status'])) . '</p>';
        if ($page['notes']) $html .= '<section><h2>' . $t('Подключение', 'Connection') . '</h2><p>' . implode('</p><p>', $page['notes']) . '</p></section>';
        if ($page['links']) {
            $current = self::platform($page['agent']);
            $tabs = $lists = '';
            foreach (self::APPS as $key => [$label, $codes]) {
                $tabs .= '<input type="radio" name="os" id="' . $key . '"' . ($key === $current ? ' checked' : '') . '><label for="' . $key . '">' . $label . '</label>';
                $lists .= '<div class="apps ' . $key . '">' . implode('', array_map($button, array_values(array_filter($codes, static fn($code) => isset($page['links'][$code]))))) . '</div>';
            }
            $html .= '<section><h2>' . $t('Добавить в приложение', 'Add to an app') . '</h2><p>'
                . $t('Установите приложение, затем нажмите его название.', 'Install the app, then tap its name.') . '</p><div class="tabs">' . $tabs . $lists . '</div>'
                . '<details><summary>' . $t('Все приложения', 'All apps') . '</summary><div class="all">' . implode('', array_map($button, array_keys($page['links']))) . '</div></details></section>';
        }
        if ($page['manual']) {
            $html .= '<section><details><summary>' . $t('Адреса для ручной настройки', 'Addresses for manual setup') . '</summary>';
            foreach ($page['manual'] as $label => $url) {
                $html .= '<div class="manual"><b>' . $e($label) . '</b><code>' . $e($url) . '</code><button type="button" hidden data-done="' . $t('Скопировано', 'Copied') . '">' . $t('Копировать', 'Copy') . '</button></div>';
            }
            $html .= '</details></section>';
        }
        if ($page['qr'] !== '') {
            $html .= '<section><details><summary>' . $t('Открыть на телефоне', 'Open on a phone') . '</summary><p>'
                . $t('Наведите камеру телефона — откроется эта же страница.', 'Point the phone camera at the code to open this page.')
                . '</p><img alt="QR" width="240" height="240" src="data:image/png;base64,' . base64_encode($page['qr']) . '"></details></section>';
        }
        $html .= '<p class="warn">' . $t('Не пересылайте эту страницу: ссылка на неё открывает доступ к вашему подключению.', 'Do not share this page: its link gives access to your connection.') . '</p>';
        $show = implode(',', array_map(static fn($key) => "#$key:checked~.$key", array_keys(self::APPS)));
        return '<!doctype html><html lang="' . $page['language'] . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<meta name="color-scheme" content="light dark"><title>' . $e($page['name']) . '</title><style nonce="' . $nonce . '">' . self::STYLE . $show . '{display:grid}</style></head><body><main>'
            . $html . '</main><script nonce="' . $nonce . '">' . self::SCRIPT . '</script></body></html>';
    }

    private const STYLE = <<<'CSS'
        :root{--bg:#f3f5f8;--card:#fff;--text:#1b2330;--dim:#5b6675;--line:#d5dbe3;--accent:#1f5fd0;--on:#fff}
        @media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b212a;--text:#e8ecf2;--dim:#a3adba;--line:#343d4a;--accent:#7eaaff;--on:#0d1420}}
        *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif}
        main{max-width:640px;margin:0 auto;padding:24px 16px 40px}h1{font-size:26px;line-height:1.25;margin:0 0 4px;overflow-wrap:anywhere}h2{font-size:18px;margin:0 0 4px}
        p{margin:0 0 12px}.status,.warn{color:var(--dim)}.warn{font-size:14px;margin-top:20px}
        section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-top:16px;overflow-wrap:anywhere}
        a{color:var(--accent)}.tabs{display:flex;flex-wrap:wrap;gap:8px}.tabs input{position:absolute;opacity:0}
        .tabs label{border:1px solid var(--line);border-radius:999px;padding:8px 14px;cursor:pointer}.tabs input:checked+label{background:var(--accent);border-color:var(--accent);color:var(--on)}
        .tabs input:focus-visible+label,.app:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
        .apps{display:none}.apps,.all{width:100%;gap:8px;margin-top:8px;grid-template-columns:repeat(auto-fill,minmax(170px,1fr))}.all{display:grid}
        .app{display:block;border:1px solid var(--line);border-radius:10px;padding:12px;text-align:center;text-decoration:none;font-weight:600}
        summary{cursor:pointer;padding:8px 0}details p{margin-top:8px}.manual{margin-top:12px}code{display:block;font:13px/1.45 ui-monospace,monospace;overflow-wrap:anywhere;user-select:all;margin:4px 0 8px}
        button{font:inherit;color:var(--accent);background:none;border:1px solid var(--line);border-radius:8px;padding:8px 14px;cursor:pointer}img{display:block;max-width:100%;height:auto;background:#fff;image-rendering:pixelated;border-radius:8px}

        CSS;

    private const SCRIPT = <<<'JS'
        document.querySelectorAll('.manual button').forEach(function(b){if(!navigator.clipboard)return;b.hidden=false;var text=b.textContent;
        b.addEventListener('click',function(){navigator.clipboard.writeText(b.previousElementSibling.textContent).then(function(){b.textContent=b.dataset.done;setTimeout(function(){b.textContent=text},1500)},function(){})})});
        JS;
}
