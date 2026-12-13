<?php

/**
 * Доступность внешних сервисов с самого сервера (не через клиента VPN) и страна
 * сервера по данным Cloudflare. Адреса зашиты в код: администратор не задаёт
 * URL, поэтому запрос во внутреннюю сеть невозможен. Сертификат проверяется
 * всегда: перехват или подмена DNS дают «ошибку TLS», а не ложный «доступен».
 */
trait BotServiceChecks
{
    // Имя => [URL, коды «доступен», идти по переадресации, нужен текст ответа].
    // YouTube проверяется дважды: сайт и сервер видео — в РФ замедляют второй.
    // OpenAI отдаёт 401 без ключа и 403 unsupported_country в закрытых странах.
    // Netflix: 80018499 — собственный фильм, есть во всех странах сервиса;
    // 403/404 — адрес сервера заблокирован или Netflix здесь не работает.
    public const SERVICE_CHECKS = [
        'Google'        => ['https://www.google.com/', [200], false, true],
        'Claude'        => ['https://claude.ai/login', [200], false, true],
        'YouTube'       => ['https://www.youtube.com/generate_204', [200, 204], false, false],
        'YouTube video' => ['https://redirector.googlevideo.com/report_mapping?di=no', [200, 204, 302, 404], false, false],
        'Gemini'        => ['https://gemini.google.com/app', [200], true, true],
        'OpenAI API'    => ['https://api.openai.com/v1/models', [401], false, true],
        'ChatGPT'       => ['https://chatgpt.com/', [200, 403], false, false],
        'Netflix'       => ['https://www.netflix.com/title/80018499', [200], true, false],
        'Telegram API'  => ['https://api.telegram.org/', [200, 302], false, false],
    ];
    public const SERVICE_TRACE = 'https://www.cloudflare.com/cdn-cgi/trace';
    private const SERVICE_BODY_MAX = 1048576;
    public int $serviceCheckTimeout = 10;

    public function serviceChecks(): void
    {
        if (!$this->admin) return;
        $buttons = [
            [['text' => '🔄 ' . $this->t('Проверить снова', 'Check again'), 'callback_data' => '/checks']],
            [['text' => $this->i18n('back'), 'callback_data' => '/menu config']],
        ];
        $title = $this->t('Настройки → Доступность сервисов', 'Settings → Service availability');
        $lock = @fopen(dirname($this->protocolModulesFile) . '/service-checks.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if ($lock) fclose($lock);
            $this->update($this->input['chat'], $this->input['message_id'], $title . "\n\n⏳ " . $this->t('Проверка уже идёт, подождите несколько секунд.', 'A check is already running; wait a few seconds.'), $buttons);
            return;
        }
        try {
            $this->update($this->input['chat'], $this->input['message_id'], $title . "\n\n⏳ " . $this->t('Проверяю, до 10 секунд…', 'Checking, up to 10 seconds…'));
            // generate_204 проверяет соединение, но не содержит регион сайта.
            $results = $this->serviceCheckProbe(self::SERVICE_CHECKS + [
                'YouTube region' => ['https://www.youtube.com/', [200], false, true],
                'trace' => [self::SERVICE_TRACE, [200], false, true],
            ]);
            $this->update($this->input['chat'], $this->input['message_id'], $this->serviceChecksText($results), $buttons);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function serviceChecksText(array $results): string
    {
        $trace = self::serviceTrace($results['trace'] ?? []);
        $country = $trace['loc'] ?? '';
        $text = [$this->t('Настройки → Доступность сервисов', 'Settings → Service availability')];
        $text[] = $country !== ''
            ? $this->t('Страна сервера по данным Cloudflare: ', 'Server country according to Cloudflare: ') . $this->countryFlag($country) . ' <b>' . $country . '</b>'
                . (preg_match('~\A[A-Z]{3}\z~', $trace['colo'] ?? '') ? $this->t(', узел ', ', node ') . $trace['colo'] : '')
                . (filter_var($trace['ip'] ?? '', FILTER_VALIDATE_IP) ? "\n" . $this->t('Внешний адрес: ', 'Public address: ') . '<code>' . $trace['ip'] . '</code>' : '')
            : (empty($results['trace']['code']) ? $this->t('Страна сервера: Cloudflare не ответил', 'Server country: Cloudflare did not answer')
                : $this->t('Cloudflare не подтвердил страну', 'Cloudflare did not confirm the country'))
                . ' (' . self::esc($this->serviceCheckState('trace', $results['trace'] ?? [])[1]) . ')';
        $lines = [];
        foreach (array_keys(self::SERVICE_CHECKS) as $name) {
            $r = $results[$name] ?? [];
            [$state, $note] = $this->serviceCheckState($name, $r);
            $icon = ['ok' => '🟢', 'limited' => '🟠', 'down' => '🔴'][$state];
            $time = !empty($r['code']) ? ' · ' . (int) ($r['ms'] ?? 0) . $this->t(' мс', ' ms') : '';
            $ipv6 = str_contains((string) ($r['ip'] ?? ''), ':') ? ' · IPv6' : '';
            $region = '';
            if ($name === 'Google' || $name === 'YouTube') {
                $page = $name === 'Google' ? $r : ($results['YouTube region'] ?? []);
                $cc = $state === 'ok' ? self::serviceWebRegion($name, $page) : '';
                // Разные семейства адресов могут выходить через разные страны.
                if (!empty($page['ip']) && !empty($r['ip']) && str_contains($page['ip'], ':') !== str_contains($r['ip'], ':')) $cc = '';
                $region = $this->t(' · регион сайта ', ' · web region ') . ($cc === ''
                    ? $this->t('не определён', 'unknown') : $this->countryFlag($cc) . ' <b>' . $cc . '</b>');
            }
            $lines[] = "$icon <b>" . self::esc($this->serviceCheckLabel($name)) . '</b> — ' . self::esc($note) . $time . $ipv6 . $region;
        }
        $text[] = implode("\n", $lines);
        $text[] = '<i>' . $this->t('Запросы идут напрямую с сервера. Google и YouTube сами выбирают регион для запроса без входа в аккаунт. Он может отличаться от страны по Cloudflare. Проверка сайта не гарантирует доступ к функциям аккаунта.',
            'Requests go directly from the server. Google and YouTube choose a region for the signed-out request. It may differ from the Cloudflare country. A website check does not guarantee access to account features.')
            . "\n" . $this->t('🟢 доступен · 🟠 есть ограничения · 🔴 нет соединения', '🟢 reachable · 🟠 limited · 🔴 no connection') . '</i>';
        return implode("\n\n", $text);
    }

    /** @return array{0: 'ok'|'limited'|'down', 1: string} */
    public function serviceCheckState(string $name, array $r): array
    {
        $code = (int) ($r['code'] ?? 0);
        $errno = (int) ($r['errno'] ?? 0);
        if ($code === 0) return ['down', $this->serviceCheckError($errno)];
        // Заголовок пришёл, а передача оборвалась (тайм-аут, сброс): соединение
        // есть, но ответ не завершён — это не «доступен».
        if ($errno !== 0) return ['limited', $this->t('ответ оборван: ', 'the answer was cut off: ') . $this->serviceCheckError($errno) . " ($code)"];
        $body = (string) ($r['body'] ?? '');
        if ($name === 'Claude' && in_array($code, [301, 302, 303, 307, 308], true)
            && ($r['redirect'] ?? '') === 'https://claude.com/app-unavailable-in-region') {
            return ['limited', $this->t('недоступен в стране сервера', 'not available in the server country')];
        }
        if ($name === 'Claude' && in_array($code, [200, 403], true) && preg_match('~/cdn-cgi/challenge-platform/|cf-chl-~i', $body)) {
            return ['limited', $this->t('требуется проверка в браузере', 'browser check required') . " ($code)"];
        }
        if ($name === 'Google' && $code === 200 && str_contains($body, 'id="captcha-form"')) {
            return ['limited', $this->t('требуется CAPTCHA', 'CAPTCHA required')];
        }
        if ($name === 'trace' && $code === 200 && !self::serviceTrace($r)) {
            return ['limited', $this->t('в ответе нет страны', 'no country in the response')];
        }
        if ($name === 'Gemini' && $code === 200 && preg_match('~(?:is not |isn[\'’]t |is un)available in your (?:country|region)~iu', $body)) {
            return ['limited', $this->t('недоступен в стране сервера', 'not available in the server country')];
        }
        if ($name === 'OpenAI API' && $code === 403 && str_contains($body, 'unsupported_country')) {
            return ['limited', $this->t('недоступен в стране сервера', 'not available in the server country')];
        }
        // trace — только 200: иначе пояснение к отсутствующей стране звучало бы как «доступен (503)».
        if (in_array($code, self::SERVICE_CHECKS[$name][1] ?? [200], true)) {
            if ($name === 'YouTube video' && (int) ($r['ttfb'] ?? 0) > 1500) return ['limited', $this->t('отвечает медленно — похоже на замедление', 'slow to answer, looks throttled')];
            // chatgpt.com отдаёт запросу с сервера страницу проверки Cloudflare (403):
            // сайт достижим, но работу приложения это не подтверждает.
            if ($name === 'ChatGPT' && $code === 403) return ['ok', $this->t('сайт отвечает (403 — страница проверки Cloudflare, работу приложения это не подтверждает)', 'the site answers (403 is the Cloudflare check page; it does not confirm the app works)')];
            return ['ok', $this->t('доступен', 'reachable') . " ($code)"];
        }
        return ['limited', match (true) {
            $code === 429 => $this->t('слишком много запросов с адреса сервера (429)', 'too many requests from the server address (429)'),
            $code >= 500 => $this->t('ошибка на стороне сервиса', 'error on the service side') . " ($code)",
            in_array($code, [403, 451], true) => $this->t('отказ: ограничение по стране или адрес сервера заблокирован', 'refused: country restriction or the server address is blocked') . " ($code)",
            $name === 'Netflix' && $code === 404 => $this->t('Netflix не работает в стране сервера', 'Netflix is not available in the server country') . ' (404)',
            default => $this->t('неожиданный ответ', 'unexpected answer') . " ($code)",
        }];
    }

    private function serviceCheckLabel(string $name): string
    {
        return $name === 'YouTube video' ? $this->t('YouTube, сервер видео', 'YouTube video server') : $name;
    }

    private function serviceCheckError(int $errno): string
    {
        return match ($errno) {
            6 => $this->t('имя не разрешилось (DNS)', 'the name did not resolve (DNS)'),
            7 => $this->t('соединение не установлено', 'could not connect'),
            23 => $this->t('превышен предел размера ответа', 'response size limit exceeded'),
            28 => $this->t('нет ответа (тайм-аут)', 'no answer (timeout)'),
            35, 60, 51, 58, 59, 83, 90, 91 => $this->t('ошибка TLS — возможен перехват или блокировка', 'TLS error: interception or blocking is possible'),
            52, 55, 56 => $this->t('соединение сброшено — похоже на блокировку', 'the connection was reset, looks like blocking'),
            1, 47 => $this->t('переадресация на запрещённый адрес', 'redirect to a disallowed address'),
            default => $this->t('нет соединения', 'no connection') . ($errno ? " (curl $errno)" : ''),
        };
    }

    public static function serviceTrace(array $r): array
    {
        if (($r['code'] ?? 0) !== 200 || !empty($r['errno'])) return [];
        $out = [];
        foreach (preg_split('~\R~', (string) ($r['body'] ?? '')) as $line) {
            if (!preg_match('~\A([a-z]{1,16})=([A-Za-z0-9._:/+\-]{1,64})\z~', $line, $m)) continue;
            if (isset($out[$m[1]]) && $out[$m[1]] !== $m[2]) return [];
            $out[$m[1]] = $m[2];
        }
        return self::serviceCountryCode($out['loc'] ?? '') ? $out : [];
    }

    private static function serviceCountryCode(string $cc): bool
    {
        return preg_match('~\A[A-Z]{2}\z~', $cc) && !in_array($cc, ['XX', 'ZZ'], true);
    }

    private static function serviceWebRegion(string $name, array $page): string
    {
        if (($page['code'] ?? 0) !== 200 || !empty($page['errno'])) return '';
        // Только поля региона анонимной веб-страницы. Язык, произвольный gl
        // и страна из trace не говорят, какой регион выбрал конкретный сайт.
        $keys = $name === 'Google' ? 'B4pZbd|MgUcDb' : 'INNERTUBE_CONTEXT_GL';
        $body = (string) ($page['body'] ?? '');
        $code = '';
        $offset = 0;
        while (preg_match('~"(?:' . $keys . ')"\s*:\s*(?:"([A-Z]{2})")?~', $body, $m, PREG_OFFSET_CAPTURE, $offset)) {
            $next = $m[1][0] ?? '';
            if (!self::serviceCountryCode($next) || ($code !== '' && $next !== $code)) return '';
            $code = $next;
            $offset = $m[0][1] + strlen($m[0][0]);
        }
        return $code;
    }

    /**
     * Все запросы параллельно, общий срок — serviceCheckTimeout секунд. Только
     * HTTPS (и в переадресациях), не более трёх переходов, прокси из окружения
     * не используется: проверяется выход самого сервера. Текст ответа читается
     * для проверки страны или ограничений. Для YouTube тот же предел, что
     * и в проверке выходных нод, для прочих сервисов сохраняем до 1 МиБ.
     */
    protected function serviceCheckProbe(array $targets): array
    {
        $multi = curl_multi_init();
        $handles = $bodies = [];
        foreach ($targets as $name => [$url, , $follow, $wantBody]) {
            $bodies[$name] = '';
            $limit = $name === 'YouTube region' ? 3000000 : self::SERVICE_BODY_MAX;
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*',
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_FOLLOWLOCATION => $follow, CURLOPT_MAXREDIRS => 3,
                CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_CONNECTTIMEOUT => min(5, $this->serviceCheckTimeout), CURLOPT_TIMEOUT => $this->serviceCheckTimeout,
                CURLOPT_USERAGENT => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36',
                CURLOPT_HTTPHEADER => ['Accept-Language: en-US,en;q=0.8'],
                CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$bodies, $name, $wantBody, $limit): int {
                    if (!$wantBody) return strlen($chunk);
                    $left = $limit - strlen($bodies[$name]);
                    if (strlen($chunk) > $left && in_array($name, ['Google', 'YouTube region', 'Claude', 'trace'], true)) return 0;
                    if ($left > 0) $bodies[$name] .= substr($chunk, 0, $left);
                    return strlen($chunk);
                },
            ]);
            curl_multi_add_handle($multi, $ch);
            $handles[$name] = $ch;
        }
        do {
            $status = curl_multi_exec($multi, $running);
            if ($running) curl_multi_select($multi, 1.0);
        } while ($running && $status === CURLM_OK);
        $names = [];
        foreach ($handles as $name => $ch) $names[spl_object_id($ch)] = $name;
        $errors = [];
        while ($info = curl_multi_info_read($multi)) $errors[$names[spl_object_id($info['handle'])]] = $info['result'];
        $results = [];
        foreach ($handles as $name => $ch) {
            $info = curl_getinfo($ch);
            $results[$name] = [
                'code' => (int) ($info['http_code'] ?? 0), 'errno' => (int) ($errors[$name] ?? curl_errno($ch)),
                'ms' => (int) round(($info['total_time'] ?? 0) * 1000), 'ttfb' => (int) round(($info['starttransfer_time'] ?? 0) * 1000),
                'ip' => (string) ($info['primary_ip'] ?? ''), 'body' => $bodies[$name],
            ];
            if ($name === 'Claude') {
                // Не переходим по Location и не сохраняем параметры и фрагмент.
                $results[$name]['redirect'] = rtrim(preg_split('/[?#]/', (string) ($info['redirect_url'] ?? ''), 2)[0], '/');
            }
            curl_multi_remove_handle($multi, $ch);
        }
        curl_multi_close($multi);
        return $results;
    }
}
