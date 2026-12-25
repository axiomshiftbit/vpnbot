<?php

/** A support request does not authorise any change. The owner approves an immutable list in private Telegram. */
trait BotOperatorRequests
{
    private function operatorRequestPrompt(): void
    {
        $text = $this->t(
            "Первая строка: note для обращения к владельцу или pause/resume и ID клиентов одного протокола через пробел. На второй строке укажите причину без паролей и ссылок.",
            "First line: note to contact the owner, or pause/resume followed by client IDs for one protocol. On the second line give the reason without passwords or links."
        );
        $reply = $this->send($this->input['chat'], $text, reply:$this->t('Запрос и причина', 'Request and reason'));
        $this->stashReply($reply, ['callback'=>'operatorRequestInput', 'args'=>[], 'start_message'=>$this->input['message_id']]);
    }

    private function operatorSubmitRequest(string $text): void
    {
        [$first, $reason] = array_pad(explode("\n", trim($text), 2), 2, '');
        $parts = preg_split('/\s+/', trim($first));
        $action = array_shift($parts);
        $targets = array_values(array_unique($parts));
        if (!in_array($action, ['note','pause','resume'], true) || !preg_match('/\A[^\p{C}]{2,400}\z/uD', $reason)
            || (($action === 'note') !== ($targets === [])) || count($targets) > 20) throw new DomainException('Invalid request');
        $this->operatorLocked(function (array $cfg) use ($action, $reason, $targets) {
            $owner = AdminAccess::owner($cfg);
            $actor = (string) $this->input['from'];
            $request = ['actor'=>$actor, 'version'=>$this->adminVersion, 'channel'=>$this->operatorChannel(), 'owner'=>$owner,
                'owner_version'=>AdminAccess::version($cfg, $owner), 'action'=>$action, 'targets'=>$targets, 'reason'=>$reason, 'expires'=>time()+600];
            $this->operatorRequestSnapshot($cfg, $request);
            $ticket = bin2hex(random_bytes(12));
            $this->pacConfUpdate(static function (&$pac) use ($ticket, $request) {
                $open = array_filter($pac['operator_requests'] ?? [], static fn($r) => ($r['expires'] ?? 0) > time());
                if (count($open) >= 128 || in_array($request['actor'], array_column($open, 'actor'), true)) {
                    throw new DomainException('Request already pending');
                }
                $open[$ticket] = $request;
                $pac['operator_requests'] = $open;
            });
            if (!$this->operatorDirect($owner, $this->t('Оператор передал запрос на рассмотрение.', 'An operator has requested a review.'),
                [$this->operatorButton($this->t('Рассмотреть', 'Review'), "/operatorRequest review $ticket")])) {
                $this->pacConfUpdate(static function (&$pac) use ($ticket) { unset($pac['operator_requests'][$ticket]); });
                throw new DomainException('Owner unavailable');
            }
            $this->operatorAudit('request', $action, 'submitted');
            $this->operatorNotice($this->t('Запрос передан владельцу на 10 минут.', 'The owner can review your request for 10 minutes.'));
        });
    }

    /** Scope is checked even for a proposal; a different protocol requires its own atomic request. */
    private function operatorRequestSnapshot(array $cfg, array $request, array &$names = []): array
    {
        $rows = [];
        $kind = null;
        foreach ($request['targets'] as $key) {
            if (!preg_match(AdminAccess::CLIENT, $key)) throw new DomainException('Invalid resource');
            [$type, $id] = explode('.', $key, 2);
            if ($type === 'device' || ($kind !== null && $kind !== $type)) throw new DomainException('Mixed resource types');
            $kind = $type;
            $pac = $this->getPacConf();
            $group = AdminAccess::clientGroup($pac, $request['actor'], $key);
            if (!AdminAccess::allows($cfg, $request['actor'], 'view', $key, $group)) throw new DomainException('Outside assignment');
            if ($kind === 'xr') {
                $clients ??= $this->uniqueGroupXrayClients($this->getXray()['inbounds'][0]['settings']['clients'] ?? []);
                $user = $clients[$id][1] ?? null;
            } else {
                $users ??= $this->accessStore($kind)->read()['users'];
                $user = $users[$id] ?? null;
            }
            if (!$user || isset($user['xray_source']) || isset($user['device_slot'])) throw new DomainException('Unavailable account');
            $rows[$id] = hash('sha256', serialize($user));
            $names[$key] = (string) ($user['name'] ?? $user['email'] ?? '');
        }
        return $rows;
    }

    public function operatorOwnerRequest(string $mode, string $token): void
    {
        if (!$this->isOwner()) return;
        try {
            $review = null;
            if ($mode === 'apply') {
                $review = $this->takeAdminReview('operator_request_owner', $token);
                if (!$review) throw new DomainException('Expired review');
                $ticket = $review['ticket'];
            } else $ticket = $token;
            $owner = (string) $this->input['from'];
            $request = $this->getPacConf()['operator_requests'][$ticket] ?? [];
            if (($request['owner'] ?? '') !== $owner || ($request['expires'] ?? 0) <= time()) throw new DomainException('Expired request');
            $file = __DIR__ . '/config.php';
            AdminAccess::authorised($file, $owner, $request['owner_version'], function () use ($file, $ticket, $request, $review) {
                AdminAccess::authorised($file, $request['actor'], $request['version'], function ($cfg) use ($ticket, $request, $review) {
                    if (AdminAccess::role($cfg, $request['actor']) !== 'operator') throw new DomainException('Operator changed');
                    $this->operatorResourcesLocked(function () use ($cfg, $ticket, $request, $review) {
                        $names = [];
                        $rows = $this->operatorRequestSnapshot($cfg, $request, $names);
                        if (!$review) {
                            $confirm = $this->rememberAdminReview('operator_request_owner', ['ticket'=>$ticket, 'rows'=>$rows]);
                            $text = $this->t('Запрос оператора ', 'Request by operator ') . self::esc($request['actor'])
                                . ' · ' . self::esc($request['action']) . "\n" . self::esc($request['reason']);
                            foreach ($request['targets'] as $target) $text .= "\n" . self::esc($names[$target]) . ' · <code>' . self::esc($target) . '</code>';
                            $label = $request['action'] === 'note' ? $this->t('Принять к рассмотрению', 'Acknowledge') : $this->t('Применить к этому списку', 'Apply to this list');
                            $this->operatorNotice($text, [$this->operatorButton($label, "/operatorRequest apply $confirm")]);
                            return;
                        }
                        if ($review['rows'] !== $rows) throw new DomainException('Subjects changed');
                        $this->pacConfUpdate(static function (&$pac) use ($ticket, $request) {
                            if (($pac['operator_requests'][$ticket] ?? null) !== $request || $request['expires'] <= time()) throw new DomainException('Request expired');
                            unset($pac['operator_requests'][$ticket]);
                        });
                        if ($rows) $this->operatorApplyOwnerBatch($request, $rows);
                        foreach ($request['targets'] ?: ['note'] as $target) $this->operatorAudit('request', $target, $request['action']);
                        $this->operatorNotice($this->t('Запрос обработан.', 'Request processed.'));
                        $this->operatorDirect($request['actor'], $this->t('Владелец принял ваш запрос: ', 'The owner has accepted your request: ')
                            . self::esc($request['action']) . "\n" . self::esc($request['reason']));
                    });
                });
            });
        } catch (Throwable $error) {
            $this->operatorNotice($this->t('Запрос недоступен, данные изменились или применение не подтверждено. Проверьте состояние клиентов.', 'Request unavailable, data changed or application unconfirmed. Check the accounts.'));
        }
    }

    private function operatorApplyOwnerBatch(array $request, array $rows): void
    {
        [$kind] = explode('.', $request['targets'][0], 2);
        $enable = $request['action'] === 'resume';
        if ($kind === 'xr') {
            $xray = $this->getXray();
            $clients = $this->uniqueGroupXrayClients($xray['inbounds'][0]['settings']['clients'] ?? []);
            foreach ($rows as $id => $fingerprint) {
                if (!isset($clients[$id]) || $fingerprint !== hash('sha256', serialize($clients[$id][1]))) throw new DomainException('Stale client');
                $index = $clients[$id][0];
                $this->operatorSwitchXray($xray['inbounds'][0]['settings']['clients'][$index], $enable, (string) $id, $index);
            }
            if ($this->restartXray($xray) === false) throw new RuntimeException('Xray reload unconfirmed');
            return;
        }
        $this->accessStore($kind)->change(static function (&$state) use ($rows, $enable) {
            foreach ($rows as $id => $fingerprint) {
                if (!isset($state['users'][$id]) || $fingerprint !== hash('sha256', serialize($state['users'][$id]))) throw new DomainException('Stale client');
                $state['users'][$id]['enabled'] = $enable;
            }
        });
    }
}
