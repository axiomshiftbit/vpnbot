<?php

/** Восстанавливаем назначение и исходный срок. Подписи URL по-прежнему создаются только при выдаче. */
trait BotShadowrocketBackup
{
    private function shadowBackupIdentities(array $xray): array
    {
        $inbound = self::xrayClientsField($xray)['inbounds'][0] ?? [];
        $clients = $inbound['settings']['clients'] ?? [];
        if (!is_array($clients)) throw new InvalidArgumentException('Shadowrocket');
        $identities = [];
        $counts = [];
        foreach ($clients as $index=>$client) {
            if (!is_array($client) || !is_int($index) || !is_string($client['id'] ?? '')) throw new InvalidArgumentException('Shadowrocket');
            foreach (['off','subtoken','password','off_pwd'] as $field) {
                $value = $client[$field] ?? '';
                if (!is_string($value) && $value!==false && $value!==0) throw new InvalidArgumentException('Shadowrocket');
            }
            $id = !empty($client['off']) ? $client['off'] : ($client['id'] ?? '');
            if (is_string($id)) $counts[$id] = ($counts[$id] ?? 0) + 1;
        }
        foreach ($this->uniqueGroupXrayClients($clients) as $source=>[, $client]) {
            $id = !empty($client['off']) ? $client['off'] : ($client['id'] ?? '');
            if (!is_string($id) || $id==='' || $counts[$id]!==1 || !empty($client['device_slot']) || !empty($client['exit_relay'])) continue;
            // Имя и позиция меняются. У выключенного пользователя исходный UUID находится в off.
            $identities[$source] = hash('sha256',json_encode([$inbound['protocol'] ?? 'vless',
                ManagedProtocol::xrayCredential($client),$client['subtoken'] ?? ''],JSON_THROW_ON_ERROR));
        }
        return $identities;
    }

    private function shadowBackupKey(): string
    {
        if (!is_string($this->key) || $this->key==='') throw new RuntimeException('Shadowrocket');
        return hash_hkdf('sha256',$this->key,32,'vpnbot shadowrocket links backup v1');
    }

    protected function shadowBackupKeyId(): string
    {
        return substr(hash('sha256',$this->shadowBackupKey()),0,16);
    }

    private static function shadowBackupDigest(array $files): string
    {
        ksort($files,SORT_STRING);
        return hash('sha256',json_encode(array_map(static fn($raw)=>hash('sha256',$raw),$files),JSON_THROW_ON_ERROR),true);
    }

    private function shadowBackupLinks(array $grants, array $files, array $xray): ?array
    {
        $identities = $this->shadowBackupIdentities($xray);
        $links = [];
        foreach ($grants as $grant) {
            $identity = $identities[$grant['source']] ?? null;
            if ($identity!==null) $links[] = $grant + ['client'=>$identity];
        }
        if (!$links) return null;
        $key = $this->shadowBackupKey();
        $nonce = random_bytes(12);
        $cipher = openssl_encrypt(json_encode($links,JSON_THROW_ON_ERROR),'aes-256-gcm',$key,OPENSSL_RAW_DATA,
            $nonce,$tag,self::shadowBackupDigest($files));
        if ($cipher===false) throw new RuntimeException('Shadowrocket');
        return ['version'=>1,'key_id'=>$this->shadowBackupKeyId(),'data'=>base64_encode($nonce.$tag.$cipher)];
    }

    // null означает, что у этого бота другой ключ. Остальные разделы остаются переносимыми.
    private function shadowReadLinks(array $json, ?array $applied = null): ?array
    {
        $box = $json['shadowrocket_links'];
        if (!isset($json['shadowrocket']) || empty($json['xray']) || !is_array($box) || count($box)!==3
            || ($box['version'] ?? null)!==1 || !is_string($box['key_id'] ?? null) || !preg_match('/^[a-f0-9]{16}$/D',$box['key_id'])
            || !is_string($box['data'] ?? null) || ($raw=base64_decode($box['data'],true))===false
            || strlen($raw)<=28 || base64_encode($raw)!==$box['data']) throw new InvalidArgumentException('Shadowrocket');
        if (!hash_equals($this->shadowBackupKeyId(),$box['key_id'])) return null;
        $key = $this->shadowBackupKey();
        $plain = openssl_decrypt(substr($raw,28),'aes-256-gcm',$key,OPENSSL_RAW_DATA,
            substr($raw,0,12),substr($raw,12,16),self::shadowBackupDigest($json['shadowrocket']));
        if ($plain===false) throw new InvalidArgumentException('Shadowrocket');
        $links = json_decode($plain,true,8,JSON_THROW_ON_ERROR);
        if (!is_array($links) || !$links || !array_is_list($links)) throw new InvalidArgumentException('Shadowrocket');
        $identities = $this->shadowBackupIdentities($applied ?? $json['xray']);
        $grants = $ids = [];
        foreach ($links as $link) {
            $source = $link['source'] ?? null;
            $id = $link['id'] ?? null;
            $profile = $link['profile'] ?? null;
            if (!is_string($source) || !is_string($id) || !is_string($profile) || !is_string($link['client'] ?? null)
                || !preg_match('/^[a-f0-9]{32}$/D',$source) || !preg_match('/^[a-f0-9]{32}$/D',$id)
                || isset($grants[$source]) || isset($ids[$id]) || ($identities[$source] ?? null)!==$link['client']
                || !str_ends_with($profile,'.conf') || !isset($json['shadowrocket'][$profile])
                || !is_int($link['expires'] ?? null) || $link['expires']<0) throw new InvalidArgumentException('Shadowrocket');
            $ids[$id] = true;
            unset($link['client']);
            $grants[$source] = $link;
        }
        return $grants;
    }

    private function shadowRestoreBackup(array $json, array &$out): void
    {
        if (!isset($json['shadowrocket'])) return;
        $links = isset($json['shadowrocket_links']) ? $this->shadowReadLinks($json,$this->getXray() ?? []) : [];
        $restored = $this->shadowStore()->restore($json['shadowrocket'],$json['shadowrocket_online'] ?? null,
            $json['shadowrocket_draft'] ?? null,$links ?? []);
        $out[] = $this->t('Shadowrocket · рабочих файлов — ', 'Shadowrocket · live files — ') . count($json['shadowrocket']);
        if ($links===null) $out[] = $this->t('⚠️ Ключ бота изменился. Выдайте ссылки заново.',
            '⚠️ Bot key changed. Issue new links.');
        elseif ($links) {
            $out[] = $this->t('Восстановлено ссылок — ', 'Links restored — ') . $restored;
            if ($restored<count($links)) $out[] = $this->t('Срок истёк — ', 'Expired — ') . (count($links)-$restored);
        }
        if (!isset($json['shadowrocket_links']) && $json['shadowrocket']) $out[] = $this->t(
            'В копии нет персональных ссылок Shadowrocket.', 'No personal Shadowrocket links in this backup.');
        if (isset($json['shadowrocket_draft'])) $out[] = $this->t(
            'Черновик восстановлен отдельно, без публикации. Файлов — ',
            'Draft restored without publishing. Files — ') . count($json['shadowrocket_draft']);
        if (!empty($json['shadowrocket_online']['sources'])) $out[] = $this->t(
            'Shadowrocket · проверьте и включите источники в разделе «Онлайн».',
            'Shadowrocket · review and enable sources under Online.');
    }
}
