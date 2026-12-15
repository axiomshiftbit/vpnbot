#!/usr/bin/env python3
"""Веб-панель (app/panel) на живой установке: доступ, вход, CSRF, конвейер бота.

Панель слушает 127.0.0.1:8090 хоста стенда. Набор проверяет то, что модульные
тесты увидеть не могут: настоящий unit с двумя слушателями, источник запроса
после docker-proxy, лимит тела запроса, параллельные воркеры, opcache.
Состояние стенда (состав администраторов, pac.json, лента) возвращается.
"""
import concurrent.futures as cf
import http.client, json, os, pathlib, re, secrets, subprocess, sys, time
from urllib.parse import urlencode

os.umask(0o077)
R = pathlib.Path('/opt/vpnbot-hosted-ci/stand'); O = R / 'results/panel'; O.mkdir(mode=0o700, exist_ok=True)
PHP = 'php-audit'
results = []
isolated_paths = {}
challenges = set()
backup_suffix = '.ci-' + secrets.token_hex(12)


def run(*a, timeout=60): return subprocess.run(list(map(str, a)), capture_output=True, text=True, timeout=timeout)


def check(n, v):
    results.append({'name': n, 'passed': bool(v)}); (O / 'results.json').write_text(json.dumps(results, indent=2))
    print(('PASS ' if v else 'FAIL ') + n, flush=True)


def php(code): r = run('docker', 'exec', PHP, 'php', '-r', code); r.check_returncode(); return r.stdout


def isolate_path(path, existed):
    if path in isolated_paths:
        return
    backup = path + backup_suffix if existed else ''
    if backup:
        run('docker', 'exec', PHP, 'mv', '--', path, backup).check_returncode()
    isolated_paths[path] = backup


def isolate_actor(actor):
    # actorStore() creates an empty store. Remember whether a real feed existed before that call.
    path, existed = json.loads(php('require "/app/panel/Panel.php"; $root=new PanelStore(Panel::dataDir());'
        '$existing=glob($root->dir()."/actors/*", GLOB_ONLYDIR) ?: []; $r=AdminAccess::read("/app/config.php");'
        f'$id="{int(actor)}"; $dir=Panel::actorStore($root,$id,AdminAccess::version($r,$id))->dir();'
        'echo json_encode([$dir,in_array($dir,$existing,true)]);'))
    isolate_path(path, existed)


def restore_panel_fixtures():
    failed = False
    if challenges:
        failed = run('docker', 'exec', PHP, 'rm', '-f', '--',
                     *(panel_dir+'/challenges/'+c for c in challenges)).returncode != 0
    for path, backup in reversed(list(isolated_paths.items())):
        result = run('docker', 'exec', PHP, 'sh', '-ec',
                     'if [ -n "$2" ]; then test -e "$2"; fi; rm -rf -- "$1"; '
                     'if [ -n "$2" ]; then mv -- "$2" "$1"; fi', 'restore-fixture', path, backup)
        if result.returncode != 0:
            failed = True
    if failed:
        raise RuntimeError('Could not restore the test panel storage')


def req(method, path, body=None, headers=None, host='127.0.0.1:8090', timeout=120):
    c = http.client.HTTPConnection('127.0.0.1', 8090, timeout=timeout)
    h = {'Host': host}; h.update(headers or {})
    try:
        c.request(method, path, body=body, headers=h); r = c.getresponse(); data = r.read()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.headers.get_all('Set-Cookie') or [], data
    finally:
        c.close()


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}


def submit_login(fields):
    status, _, cookies, body = post('', 'login', fields)
    return status, next((c for c in cookies if c.startswith('panel=')), ''), body


def login(actor=None):
    status, _, _, body = post('', 'login/start', {})
    if status != 200:
        return status, '', body
    proof = json.loads(body)
    challenge = proof['challenge']
    assert re.fullmatch(r'[a-f0-9]{24}', challenge)
    challenges.add(challenge)
    actor = int(original_admins[0] if actor is None else actor)
    isolate_actor(actor)
    # Only the test process impersonates Telegram confirmation for its synthetic roster.
    code = php('require "/app/panel/Panel.php"; $r=AdminAccess::read("/app/config.php");'
               f'$actor="{actor}"; echo (new PanelLogin(Panel::dataDir()))->confirm('
               f'"{challenge}",$actor,AdminAccess::version($r,$actor));').strip()
    return submit_login({'challenge': challenge, 'browser': proof['browser'], 'code': code})


def post(cookie, action, fields, timeout=300):
    return req('POST', f'{P}/{action}', urlencode(fields).encode(), dict(FORM, **{'X-Panel': '1', 'Cookie': cookie}), timeout=timeout)


def feed(cookie):
    s, _, _, d = req('GET', P + '/state?since=0', headers={'Cookie': cookie})
    return s, (json.loads(d) if s == 200 else {})


def last_bot(cookie):
    ms = [m for m in feed(cookie)[1].get('messages', []) if not m.get('own') and not m.get('deleted')]
    return ms[-1] if ms else {}


def open_menu(cookie, section=None):
    post(cookie, 'reset', {}); post(cookie, 'text', {'text': '/menu', 'reply_to': 0})
    m = last_bot(cookie)
    if section:
        post(cookie, 'click', {'message_id': m.get('id', 0), 'data': '/menu ' + section}); m = last_bot(cookie)
    return m


def admins(): return json.loads(php('require "/app/config.php"; echo json_encode($c["admin"]);'))


def set_admins(php_list):
    php('$f="/app/config.php"; require $f; $c["admin"]=' + php_list + '; file_put_contents($f, "<?php\\n\\n\\$c = " . var_export($c, true) . ";\\n");')
    time.sleep(3)  # opcache.revalidate_freq=2: unit должен перечитать config.php


def pac(key): return json.loads(php(f'echo json_encode(json_decode(file_get_contents("/config/pac.json"),true)[{json.dumps(key)}] ?? null);'))


def multipart(fields, files):
    b, body = 'audit' + secrets.token_hex(6), b''
    for k, v in fields.items():
        body += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    for k, (name, data) in files.items():
        body += f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + data + b'\r\n'
    return body + f'--{b}--\r\n'.encode(), {'Content-Type': f'multipart/form-data; boundary={b}'}


def upload(cookie, name, data, field='file'):
    body, h = multipart({'reply_to': 0, 'caption': ''}, {field: (name, data)})
    try:
        s, _, _, d = req('POST', P + '/upload', body, dict(h, **{'X-Panel': '1', 'Cookie': cookie}))
        return s, d
    except (BrokenPipeError, ConnectionResetError):
        return None, b''


PASSWORD = 'audit-' + secrets.token_hex(12)
r = run('docker', 'exec', '-w', '/app', PHP, 'php', 'panel.php', 'passwd', PASSWORD); r.check_returncode()
P = re.search(r'http://127\.0\.0\.1:8090(/panel[0-9a-f]+)/', run('docker', 'exec', '-w', '/app', PHP, 'php', 'panel.php', 'url').stdout).group(1)
original_admins = admins(); original_browser = pac('adgbrowser')
panel_dir = php('require "/app/panel/Panel.php"; echo Panel::dataDir();').strip()
try:
    for name in ('login_attempts.json', 'revoked.json'):
        path = panel_dir + '/' + name
        isolate_path(path, run('docker', 'exec', PHP, 'test', '-e', path).returncode == 0)
    # ── источник запроса и имя в Host ─────────────────────────────────────────
    s, h, _, body = req('GET', P + '/')
    check('host-loopback-login-page', s == 200 and b'id="loginform"' in body and b'if ("0" === "1")' in body)
    check('page-security-headers', "frame-ancestors 'none'" in h.get('content-security-policy', '')
          and h.get('x-frame-options') == 'DENY' and h.get('cache-control') == 'no-store')
    s, h, _, _ = req('GET', P); check('no-slash-redirect', s == 302 and h.get('location') == P + '/')
    for host in ('evil.example', 'localhost.evil.example', 'evil.example:8090'):
        check('dns-rebinding-host-' + host.split(':')[0] + '-denied', req('GET', P + '/', host=host)[0] == 403)
    check('host-localhost-allowed', req('GET', P + '/', host='localhost:8090')[0] == 200)
    for name in ('xray-audit', 'wireguard-audit', 'service-audit'):
        for path in (P + '/', '/pac' + P[6:] + '?t=changelog'):
            r = run('docker', 'exec', name, 'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '5', 'http://10.10.0.7:8090' + path)
            check(f'neighbour-{name}-{"panel" if path.startswith("/panel") else "listener"}-denied', r.stdout == '403')
    public = lambda path: run('curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '8', '--resolve', 'vpnbot.test:443:127.0.0.1', 'https://vpnbot.test' + path).stdout
    check('public-443-panel-looks-like-unknown-path', public(P + '/') == public('/nonexistent-' + secrets.token_hex(4)) and public(P + '/') != '200')
    # Адреса PHP бота не принимают multipart/form-data (PHP2Shell); прочие запросы к ним проходят как раньше.
    # По имени домена PHP доступен через /pac<хэш> и /webapp<хэш> (→ @php), /tlgrm — только в блоке по IP.
    h = pac('hashbot')
    changelog = '/pac' + h + '?t=changelog'
    domain = lambda path, *extra: run('curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '8', '--resolve', 'vpnbot.test:443:127.0.0.1',
                                      *extra, 'https://vpnbot.test' + path).stdout
    by_ip = lambda path, *extra: run('docker', 'exec', PHP, 'curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '8',
                                     *extra, 'https://10.10.0.2:10443' + path).stdout
    check('public-443-multipart-rejected-pac', domain(changelog) == '200' and domain(changelog, '-F', 'a=b') == '415')
    check('public-443-multipart-rejected-webapp', domain(f'/webapp{h}/save', '-d', 'a=b') not in ('', '000', '415')
          and domain(f'/webapp{h}/save', '-F', 'a=b') == '415')
    check('ip-443-multipart-rejected-tlgrm', by_ip('/tlgrm', '-H', 'Content-Type: application/json', '-d', '{}') not in ('', '000', '415')
          and by_ip('/tlgrm', '-F', 'a=b') == '415')
    check('ip-443-multipart-rejected-pac', by_ip(changelog, '-F', 'a=b') == '415' and by_ip(changelog) == '200')

    # ── CSRF, методы, доступ без входа ────────────────────────────────────────
    check('post-without-x-panel-rejected', req('POST', P + '/login', urlencode({'password': PASSWORD}).encode(), FORM)[0] == 400)
    for a in ('logout', 'reset', 'click', 'text', 'upload', 'tsave', 'dismiss'):
        s, h, _, _ = req('GET', f'{P}/{a}'); check(f'get-{a}-not-allowed', s == 405 and h.get('allow') == 'POST')
    for a in ('state', 'diag', 'file?id=x', 'editor?ty=xray', 'a/jsoneditor.min.js'):
        check(f'unauthenticated-{a.split("?")[0]}-401', req('GET', f'{P}/{a}')[0] == 401)

    # ── перебор пароля ────────────────────────────────────────────────────────
    with cf.ThreadPoolExecutor(12) as ex:
        codes = list(ex.map(lambda _: submit_login({'password': 'wrong-' + secrets.token_hex(8)})[0], range(12)))
    check('parallel-guessing-limited-to-5', codes.count(403) <= 5 and codes.count(429) >= 7)
    check('personal-login-during-lockout-429', login()[0] == 429)
    php('@unlink("/config/panel/login_attempts.json");')

    # ── вход и кука ───────────────────────────────────────────────────────────
    s, ck, d = login()
    check('login', s == 200 and json.loads(d).get('ok'))
    low = ck.lower()
    check('cookie-flags', 'httponly' in low and 'samesite=strict' in low and f'path={P.lower()}/' in low)
    C = ck.split(';')[0]
    check('page-after-login', b'if ("1" === "1")' in req('GET', P + '/', headers={'Cookie': C})[3])
    v = C.split('=', 1)[1].split('.')
    for label, index, replacement in [('expiry', 0, str(int(v[0]) + 3600)), ('signature', -1, '0' * 64),
                                       ('admin', 1, '999'), ('nonce', 2, '0' * 32)]:
        forged = v.copy(); forged[index] = replacement
        check(f'forged-cookie-{label}-401', req('GET', P + '/state', headers={'Cookie': 'panel=' + '.'.join(forged)})[0] == 401)
    check('valid-cookie-foreign-host-403', req('GET', P + '/state', headers={'Cookie': C}, host='evil.example')[0] == 403)

    # ── обход путей ───────────────────────────────────────────────────────────
    for i, path in enumerate(('/file?id=../../app/config.php', '/file?id=..%2F..%2Fapp%2Fconfig.php', '/file?id[]=x',
                              '/a/../config.php', '/a/..%2F..%2Fconfig.php', '/a/x.php', '/editor?ty=../x', '/editor?ty[]=x')):
        s, _, _, body = req('GET', P + path, headers={'Cookie': C})
        check(f'traversal-{i}-refused', s in (403, 404) and b'<?php' not in body and b"'key'" not in body)
    s, h, _, _ = req('GET', P + '/a/jsoneditor.min.js', headers={'Cookie': C})
    check('editor-assets-served', s == 200 and h.get('content-type') == 'application/javascript')
    d = json.loads(req('GET', P + '/diag', headers={'Cookie': C})[3])
    check('diag-session-12h', 43000 < d['ttl'] <= 43200 and d['admin_count'] == len(original_admins))

    # ── конвейер бота ─────────────────────────────────────────────────────────
    menu = open_menu(C)
    check('menu-through-the-bot', len(menu.get('buttons', [])) > 5)
    sections = [b['cb'] for row in menu.get('buttons', []) for b in row if b.get('cb', '').startswith('/menu ')]
    bad = []
    for cb in sections:
        post(C, 'click', {'message_id': menu['id'], 'data': cb})
        s, st = feed(C)
        cur = next((m for m in st.get('messages', []) if m['id'] == menu['id']), {})
        if s != 200 or cur.get('deleted') or not cur.get('buttons') or ((st.get('toast') or {}).get('text', '').startswith('error')):
            bad.append(cb)
    check('every-main-menu-section-opens', sections and not bad)
    (O / 'menu-sections.json').write_text(json.dumps({'sections': sections, 'failed': bad}, indent=2))
    html = next((m['html'] for m in feed(C)[1]['messages'] if m['id'] == menu['id']), '')
    check('rendered-html-has-no-active-content', not re.search(r'<(script|img|iframe|svg)|\son\w+=|javascript:', html, re.I))

    # Два одновременных клика: бот обязан выполнить их по очереди, как в Telegram.
    lost = 0
    for _ in range(4):
        before = pac('adgbrowser')
        with cf.ThreadPoolExecutor(2) as ex:
            list(ex.map(lambda _: post(C, 'click', {'message_id': menu['id'], 'data': '/adguardChBr'}), range(2)))
        lost += bool(before) != bool(pac('adgbrowser'))
    check('parallel-clicks-serialized-no-lost-update', lost == 0)

    # ── загрузки ──────────────────────────────────────────────────────────────
    store_dir = php('require "/app/panel/Panel.php";$r=AdminAccess::read("/app/config.php");$id=AdminAccess::owner($r);'
                    'echo Panel::actorStore(new PanelStore(Panel::dataDir()),$id,AdminAccess::version($r,$id))->filesDir();').strip()
    before_files = run('docker', 'exec', PHP, 'ls', store_dir)
    s, d = upload(C, '<img src=x onerror=alert(1)>.txt', b'hello')
    own = [m for m in feed(C)[1]['messages'] if m.get('own') and '📎' in (m.get('text') or '')]
    check('upload-name-escaped', s == 200 and own and '<img' not in own[-1]['html'])
    check('upload-9MiB-accepted', upload(C, 'nine.bin', b'0' * (9 * 1048576))[0] == 200)
    check('upload-over-limit-refused', upload(C, 'big.bin', b'0' * (25 * 1048576))[0] != 200)
    check('upload-array-field-400', upload(C, 'a.txt', b'x', 'file[]')[0] == 400)
    listing = run('docker', 'exec', PHP, 'ls', store_dir)
    check('uploads-removed-after-processing', listing.returncode == before_files.returncode == 0
          and set(listing.stdout.split()) == set(before_files.stdout.split()))
    # Загрузка доступна только во время обработки. Проверяем имя именно в этот момент.
    stored = php('require "/app/panel/Panel.php";$s=new PanelStore(Panel::dataDir());'
                 '$s->withUpload("hello","../<img onclick=1>.txt",function($id) use ($s){'
                 'if(file_get_contents($s->filePath($id))==="hello")echo $id;});').strip()
    check('stored-names-sanitized', bool(re.fullmatch(r'[0-9a-f]{16}_[\w.-]+',stored)) and '..' not in stored)
    for action, body in [('click', 'message_id=1&data[]=x'), ('text', 'text[]=x'), ('dismiss', 'message_id[]=1'),
                         ('tsave', 'name[]=x&type=xray&json=%7B%7D'), ('tload', 'ty[]=x')]:
        s = req('POST', f'{P}/{action}', body.encode(), dict(FORM, **{'X-Panel': '1', 'Cookie': C}))[0]
        check(f'array-in-{action}-no-500', s != 500)

    # ── редактор шаблонов ─────────────────────────────────────────────────────
    j = json.loads(post(C, 'tload', {'ty': 'xray'})[3])
    # Конфигурация сервера не является шаблоном клиента.
    check('template-server-config-refused', j == {'status': False})
    for ty, section in [('sing', 'route'), ('v2ray', 'routing'), ('clash', 'proxy-groups')]:
        j = json.loads(post(C, 'tload', {'ty': ty})[3])
        check('template-load-' + ty, j.get('status') and section in j.get('json', {}))
    check('template-save-type-traversal-refused', json.loads(post(C, 'tsave', {'name': 'origin', 'type': '../app/x', 'json': '{}'})[3]).get('status') is False)
    s, _, _, body = req('GET', P + '/editor?ty=sing&te=%3C%2Fscript%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E', headers={'Cookie': C})
    check('editor-name-cannot-close-script', s == 200 and b'</script><script>alert(1)' not in body)

    security = run(sys.executable, pathlib.Path(__file__).resolve().parent / 'panel_security/run.py', timeout=180)
    check('unit-tls-legacy-cookie-and-editor-regressions', security.returncode == 0)

    # ── пароль из панели ──────────────────────────────────────────────────────
    m = open_menu(C, 'config')
    s, _, ck, _ = post(C, 'click', {'message_id': m['id'], 'data': '/panelGenPswd'})
    fresh = next((x.split(';')[0] for x in ck if x.startswith('panel=')), '')
    check('generated-password-old-cookie-revoked', req('GET', P + '/state', headers={'Cookie': C})[0] == 401)
    check('generated-password-keeps-own-session', bool(fresh) and feed(fresh)[0] == 200)
    texts = [x.get('text') or '' for x in feed(fresh)[1].get('messages', [])] if fresh else []
    gen = next((g.group(1) for t in texts for g in [re.search(r'<code>([0-9a-f]{32})</code>', t)] if g), None)
    check('generated-password-shown-in-feed', bool(gen))
    check('generated-password-alone-denied', bool(gen) and submit_login({'password': gen})[0] == 403)
    check('display-copy-key-not-stored-beside', run('docker', 'exec', PHP, 'test', '-e', '/config/panel/password-display.key').returncode != 0)
    C = fresh or C
    run('docker', 'exec', '-w', '/app', PHP, 'php', 'panel.php', 'passwd', PASSWORD).check_returncode()
    check('cli-password-change-ends-sessions', req('GET', P + '/state', headers={'Cookie': C})[0] == 401)
    s, ck, _ = login(); C = ck.split(';')[0]

    # ── несколько администраторов ─────────────────────────────────────────────
    owner = int(original_admins[0])
    set_admins(f'[{owner}, 222222]')
    check('claimed-owner-with-shared-password-denied', submit_login({'password': PASSWORD, 'admin': owner})[0] == 403)
    s, ck2, _ = login(222222); C2 = ck2.split(';')[0]
    check('multi-admin-second-admin-login', s == 200)
    page = req('GET', P + '/')[3]
    check('login-page-hides-roster', b'222222' not in page and b'const ADMINS' not in page)
    check('operator-session-scope', json.loads(req('GET', P + '/session', headers={'Cookie': C2})[3])['upload_limit'] == 0)
    check('operator-global-diagnostics-denied', req('GET', P + '/diag', headers={'Cookie': C2})[0] == 403)
    check('operator-editor-denied', req('GET', P + '/editor', headers={'Cookie': C2})[0] == 403)
    marker = 'personal-feed-' + secrets.token_hex(6)
    post(C, 'text', {'text': marker})
    check('owner-feed-hidden-from-operator', marker not in json.dumps(feed(C2)[1]))
    m = open_menu(C2)
    check('second-admin-no-add-admin-button', '/addadmin' not in json.dumps(m))
    post(C2, 'click', {'message_id': m['id'], 'data': '/addadmin'})
    check('second-admin-add-admin-refused', admins() == [owner, 222222] and '/deladmin ' not in json.dumps(last_bot(C2)))
    post(C2, 'click', {'message_id': m['id'], 'data': f'/deladmin {owner}'})
    check('second-admin-cannot-remove-owner', admins() == [owner, 222222])
    s, ck1, _ = login(owner); C1 = ck1.split(';')[0]
    m = open_menu(C1, 'config')
    post(C1, 'click', {'message_id': m['id'], 'data': '/deladmin 222222'})
    check('panel-as-owner-cannot-change-admins', admins() == [owner, 222222])
    v = C2.split('=', 1)[1].split('.')
    v[1] = str(owner)
    check('admin-id-swap-in-cookie-401', req('GET', P + '/state', headers={'Cookie': 'panel=' + '.'.join(v)})[0] == 401)
    set_admins(f"['{owner}', '222222']")  # так их хранили старые версии addAdmin()
    page = req('GET', P + '/')[3]
    check('legacy-string-ids-hidden-on-login-page', b'222222' not in page)
    check('legacy-string-ids-login', login(222222)[0] == 200)
    set_admins(json.dumps(original_admins))
    s, ck, _ = login(); C = ck.split(';')[0]
    s, _, ck, _ = post(C, 'logout', {})
    check('logout-clears-cookie', s == 200 and any(x.startswith('panel=') and 'max-age=0' in x.lower() for x in ck))
    check('logout-revokes-copied-cookie', req('GET', P + '/state', headers={'Cookie': C})[0] == 401)
    check('revoked-list-private', run('docker', 'exec', PHP, 'stat', '-c', '%a', '/config/panel/revoked.json').stdout.strip() == '600')
finally:
    try:
        if admins() != original_admins: set_admins(json.dumps(original_admins))
        if bool(pac('adgbrowser')) != bool(original_browser):
            php('$f="/config/pac.json";$c=json_decode(file_get_contents($f),true);$c["adgbrowser"]=' + ('1' if original_browser else '0') + ';file_put_contents($f,json_encode($c,JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES));')
    finally:
        restore_panel_fixtures()
print(json.dumps({'passed': sum(x['passed'] for x in results), 'total': len(results)}))
raise SystemExit(0 if all(x['passed'] for x in results) else 1)
