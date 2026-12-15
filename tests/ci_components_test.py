#!/usr/bin/env python3
"""Проверка известных уязвимостей и свежести закреплённых версий."""
import io
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import ci_check_components as components  # noqa: E402
import ci_retry  # noqa: E402


def cve(ident, level, status='Analyzed'):
    return {'cve': {'id': ident, 'vulnStatus': status, 'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': level}}]}}}


def advisory(ident, level, vulnerable, patched, cve_id=None):
    return {'ghsa_id': ident, 'cve_id': cve_id, 'severity': level,
            'vulnerabilities': [{'vulnerable_version_range': vulnerable, 'patched_versions': patched}]}


def nginx_entry(title, severity, cve_id, safe, vulnerable):
    return (f'<li><p>{title}<br>Severity: {severity}<br><a href="x">Advisory</a><br><a href="y">{cve_id}</a><br>'
            f'Not vulnerable: {safe}<br>Vulnerable: {vulnerable}<br><a href="p">The patch</a></p></li>')


# Страница nginx.org без объявлений, затрагивающих закреплённую версию.
QUIET_NGINX = '<ul>' + ''.join(nginx_entry(f'Old issue {n}', 'medium', f'CVE-2009-{1000 + n}', '0.8.15+', '0.1.0-0.8.14')
                               for n in range(12)) + '</ul>'


class Api:
    """Подмена сети: ответы по подстроке адреса; неизвестный адрес — ошибка теста."""

    def __init__(self, nvd=None, advisories=None, releases=None, broken=(), gitlab=None, go=None, tags=None,
                 nginx=None, git_head=None, alpine=None):
        self.nvd, self.advisories, self.releases, self.broken, self.calls = nvd or {}, advisories or {}, releases or {}, broken, []
        self.gitlab, self.tags = gitlab, tags or {}
        self.go = go if go is not None else [{'version': 'go' + components.pins()['Go'], 'stable': True}]
        self.nginx = nginx if nginx is not None else QUIET_NGINX
        self.git_head = git_head or components.pins()['DNSTT']
        pinned = 'v' + '.'.join(map(str, components.numbers(components.pins()['Alpine'])[:2]))
        self.alpine = alpine if alpine is not None else {
            'latest_stable': pinned, 'release_branches': [{'rel_branch': pinned, 'repos': [{'name': 'community', 'eol_date': '2999-01-01'}]}]}
        self.texts = []

    def text(self, url):
        self.texts.append(url)
        if any(part in url for part in self.broken):
            raise urllib.error.URLError('down')
        if url == components.NGINX_ADVISORIES:
            return self.nginx
        if url.endswith('/HEAD'):
            return 'ref: refs/heads/master\n'
        if url.endswith('/info/refs'):
            return f'{"1" * 40}\trefs/heads/any-domain\n{self.git_head}\trefs/heads/master\n{"2" * 40}\trefs/tags/v0.1\n'
        raise AssertionError('unexpected text request: ' + url)

    def __call__(self, url, token=None):
        self.calls.append((url, token))
        if any(part in url for part in self.broken):
            raise urllib.error.URLError('down')
        if 'services.nvd.nist.gov' in url:
            for product, rows in self.nvd.items():
                if product.replace(':', '%3A') in url:
                    return {'startIndex': 0, 'totalResults': len(rows), 'vulnerabilities': rows}
            return {'startIndex': 0, 'totalResults': 0, 'vulnerabilities': []}
        if url.startswith('https://go.dev/dl/'):
            return self.go
        if url == 'https://alpinelinux.org/releases.json':
            return self.alpine
        if 'gitlab.com' in url:
            assert 'openconnect%2Focserv' in url, url
            if self.gitlab is None:
                return [{'tag_name': components.pins()['ocserv'], 'description': '- [SECURITY] fixed long ago'}]
            return self.gitlab
        repo = url.split('/repos/')[1].split('/security-advisories')[0].split('/releases')[0].split('/tags')[0]
        if '/tags' in url:
            return [{'name': tag} for tag in self.tags.get(repo, [])]
        if '/security-advisories' in url:
            page = int(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get('page', ['1'])[0])
            return self.advisories.get(repo, [])[100 * (page - 1):100 * page]
        if '/releases' in url:
            # Описание выпуска — необязательный третий элемент; размер страницы — из запроса.
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            page, size = int(query.get('page', ['1'])[0]), int(query.get('per_page', ['30'])[0])
            return [{'tag_name': entry[0], 'prerelease': entry[1], 'draft': False, 'body': entry[2] if len(entry) > 2 else None}
                    for entry in self.releases.get(repo, [])[size * (page - 1):size * page]]
        raise AssertionError('unexpected request: ' + url)


class ComponentsTest(unittest.TestCase):
    def run_check(self, api):
        with patch.object(components, 'http_json', api), patch.object(components, 'http_text', api.text), \
                patch.object(ci_retry.time, 'sleep'), patch('sys.stdout', io.StringIO()):
            return components.check(token='t0ken')

    def test_every_pinned_version_is_found_in_the_repository(self):
        found = components.pins()
        self.assertEqual(set(found), {item['name'] for item in components.COMPONENTS})
        self.assertTrue(all(components.numbers(v) for v in found.values()))
        self.assertEqual(found['strongSwan'], '6.2.0')

    def test_version_numbers(self):
        self.assertEqual(components.numbers('v26.10.5-1858'), (26, 10, 5, 1858))
        self.assertEqual(components.numbers('app/v2.13.0'), (2, 13, 0))
        self.assertLess(components.numbers('1.30.5'), components.numbers('1.30.10'))
        self.assertEqual(components.numbers('latest'), ())

    def test_advisory_ranges(self):
        cases = [('2.9.1', '< 2.9.2', '2.9.2', True), ('2.9.2', '< 2.9.2', '2.9.2', False), ('v2.13.0', '>= 2.0.0, < 2.9.2', '2.9.2', False),
                 ('2.5.0', '>= 2.0.0, < 2.9.2', '2.9.2', True), ('1.9.0', '>= 2.0.0, < 2.9.2', '2.9.2', False), ('2.9.2', '<= 2.9.2', '2.9.3', True),
                 ('2.9.2', '= 2.9.2', '', True), ('3.0.0', '= 2.9.2', '', False),
                 # Free-form ranges seen in repository advisories (pppd, jQuery, Caddy).
                 ('2.5.5', '2.5.0 to 2.5.3', '', False), ('2.5.3', '2.4.9 to 2.5.3', '2.5.4', True),
                 ('3.7.1', '>=1.0.3 <3.5.0', '3.5.0', False), ('3.4.1', '>=1.2 <3.5.0', '3.5.0', True),
                 ('v2.11.9', 'v2.4.0 and later', 'v2.11.3', False), ('v2.11.2', 'v2.4.0 and later', 'v2.11.3', True), ('v2.3.0', 'v2.4.0 and later', 'v2.11.3', False),
                 ('v2.11.9', '(confirmed on main @ e0f8d9b)', 'v2.11.0', False),
                 # Free-form patched versions and an open range already fixed.
                 ('v2.11.9', '< v2.11.5', 'v.2.11.5', False), ('v2.11.4', '< v2.11.5', 'v.2.11.5', True),
                 ('v26.11.9', '>= v26.1.13', '>= v26.7.11', False), ('v26.5.0', '>= v26.1.13', '>= v26.7.11', True),
                 ('3.15.2', '>= 3.0.0, < 3.15.2 || >= 4.0.0, < 4.3.2', '4.3.2, 3.15.2', False),
                 ('3.15.1', '>= 3.0.0, < 3.15.2 || >= 4.0.0, < 4.3.2', '4.3.2, 3.15.2', True)]
        for version, vulnerable, patched, expected in cases:
            with self.subTest(version=version, vulnerable=vulnerable, patched=patched):
                self.assertIs(components.affected(version, vulnerable, patched), expected)
        for vulnerable in ('', 'все версии'):
            with self.subTest(vulnerable=vulnerable), self.assertRaises(ValueError):
                components.affected('1.2.0', vulnerable, '1.2.0')
        # Unreadable text without a strictly older fix still stops the gate.
        for patched in ('', 'v2.12.0', 'v2.11.9', 'v2.10.0, v3.0.0'):
            with self.subTest(patched=patched), self.assertRaises(ValueError):
                components.affected('v2.11.9', '(confirmed on main @ e0f8d9b)', patched)

    def test_clean_state_passes_and_asks_every_source(self):
        api = Api()
        rows, blocked = self.run_check(api)
        self.assertEqual(blocked, [])
        self.assertEqual(len(rows), len(components.COMPONENTS))
        with_cpe = sum(1 for item in components.COMPONENTS if item.get('cpe'))
        with_repo = sum(bool(item.get(key)) for item in components.COMPONENTS for key in ('repo', 'upstream'))
        self.assertEqual(sum('nvd.nist.gov' in url for url, _ in api.calls), with_cpe)
        self.assertEqual(sum('/security-advisories' in url for url, _ in api.calls), with_repo)
        # Без источника уязвимостей — только компиляторы, snolc, Alpine и инструменты сборки.
        self.assertEqual({row['name'] for row in rows if not row['sources']},
                         {item['name'] for item in components.COMPONENTS if any(item.get(k) for k in components.FRESHNESS_ONLY)})
        self.assertEqual(api.texts.count(components.NGINX_ADVISORIES), 1)
        self.assertTrue(all(row.get('freshness') and not row['unchecked'] for row in rows if not row['sources']))
        self.assertEqual(sum('gitlab.com' in url for url, _ in api.calls), 1)

    def test_high_nvd_finding_blocks_and_lower_is_reported(self):
        api = Api(nvd={'f5:nginx': [cve('CVE-1', 'HIGH'), cve('CVE-2', 'MEDIUM'), cve('CVE-3', 'CRITICAL'), cve('CVE-4', 'HIGH', 'Rejected')]})
        rows, blocked = self.run_check(api)
        self.assertEqual([(b[0], b[2], b[3]) for b in blocked], [('nginx', 'CVE-1', 'HIGH'), ('nginx', 'CVE-3', 'CRITICAL')])
        nginx = next(row for row in rows if row['name'] == 'nginx')
        self.assertEqual([f[0] for f in nginx['findings']], ['CVE-1', 'CVE-2', 'CVE-3'])
        text = components.report(rows, blocked)
        self.assertIn('BLOCK CVE-1 HIGH (NVD)', text)
        self.assertIn('note  CVE-2 MEDIUM (NVD)', text)
        self.assertIn('Component gate: 2 blocking findings', text)

    def test_nvd_is_queried_for_the_exact_pinned_version(self):
        api = Api()
        self.run_check(api)
        for name, product in [('nginx', 'f5:nginx'), ('AdGuard Home', 'adguard:adguardhome')]:
            url = next(url for url, _ in api.calls if product.replace(':', '%3A') in url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
            version = components.pins()[name].removeprefix('v')
            self.assertEqual(query['cpeName'], [f'cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*'])
            self.assertEqual(query['isVulnerable'], [''])
            self.assertNotIn('virtualMatchString', query)

    def test_nvd_reads_later_findings_and_rejects_an_incomplete_page(self):
        first = {'startIndex': 0, 'totalResults': 2, 'vulnerabilities': [cve('CVE-1', 'MEDIUM')]}
        last = {'startIndex': 1, 'totalResults': 2, 'vulnerabilities': [cve('CVE-2', 'CRITICAL')]}
        with patch.object(components, 'fetch', side_effect=[first, last]) as fetch, patch.object(ci_retry.time, 'sleep'):
            self.assertEqual(components.nvd_findings('f5:nginx', '1.23.1'), [('CVE-1', 'MEDIUM'), ('CVE-2', 'CRITICAL')])
            self.assertIn('startIndex=1', fetch.call_args.args[0])
        with patch.object(components, 'fetch', return_value={**first, 'vulnerabilities': []}), patch.object(ci_retry.time, 'sleep'):
            with self.assertRaises(ValueError):
                components.nvd_findings('f5:nginx', '1.23.1')

    def test_duplicate_nvd_pages_and_incomplete_release_notes_fail(self):
        first = {'startIndex': 0, 'totalResults': 2, 'vulnerabilities': [cve('CVE-1', 'MEDIUM')]}
        with patch.object(components, 'fetch', side_effect=[first, dict(first, startIndex=1)]), patch.object(ci_retry.time, 'sleep'):
            with self.assertRaises(ValueError):
                components.nvd_findings('f5:nginx', '1.23.1')
        for item in ({}, None, {'tag_name': 'v2.0.0'}, {'tag_name': 'v2.0.0', 'body': []}):
            with self.subTest(item=item), patch.object(components, 'fetch', return_value=[item]), self.assertRaises(ValueError):
                components.release_notes_findings('example/demo', 'v1.0.0', '', None)
        for body in (None, ''):
            with patch.object(components, 'fetch', return_value=[{'tag_name': 'v2.0.0', 'body': body}]):
                self.assertEqual(components.release_notes_findings('example/demo', 'v1.0.0', '', None), [])

    def test_nvd_does_not_silently_scan_a_different_version(self):
        with patch.object(components, 'fetch') as fetch, self.assertRaises(ValueError):
            components.nvd_findings('f5:nginx', '1.23.1-rc.2')
        fetch.assert_not_called()

    def test_repository_advisory_blocks_only_an_affected_version_with_a_fix(self):
        pinned = components.pins()['Hysteria'].lstrip('v')
        newer = '.'.join(str(n) for n in (*components.numbers(pinned)[:2], components.numbers(pinned)[2] + 1))
        api = Api(advisories={'apernet/hysteria': [
            advisory('GHSA-old', 'high', '< 2.9.2', '2.9.2'),
            advisory('GHSA-now', 'critical', '< ' + newer, newer, 'CVE-NOW'),
            advisory('GHSA-low', 'low', '< ' + newer, newer),
            advisory('GHSA-nofix', 'high', '<= ' + pinned, ''),
        ]})
        rows, blocked = self.run_check(api)
        self.assertEqual([(b[0], b[2], b[3]) for b in blocked], [('Hysteria', 'CVE-NOW', 'CRITICAL')])
        hysteria = next(row for row in rows if row['name'] == 'Hysteria')
        self.assertEqual(sorted(f[0] for f in hysteria['findings']), ['CVE-NOW', 'GHSA-low', 'GHSA-nofix'])
        self.assertIn('note  GHSA-nofix HIGH (GitHub)', components.report(rows, blocked))

    def test_every_xray_build_in_the_images_is_checked_against_xray_advisories(self):
        # Slot cores stay old on purpose, but a fixed advisory against them must block like the current core.
        current = components.numbers(components.pins()['Xray'])
        fixed = '.'.join(map(str, current[:3]))
        api = Api(advisories={'XTLS/Xray-core': [advisory('GHSA-slot', 'critical', '< ' + fixed, fixed, 'CVE-SLOT')]},
                  releases={'XTLS/Xray-core': [('v99.0.0', False)]})
        rows, blocked = self.run_check(api)
        names = {b[0] for b in blocked if b[2] == 'CVE-SLOT'}
        self.assertEqual(names, {'Xray (slot 2)', 'Xray (slot 3)'})
        newer = {row['name'] for row in rows if row['newer']}
        self.assertTrue({'Xray', 'Xray (MASQUE)'} <= newer and not {'Xray (slot 2)', 'Xray (slot 3)'} & newer)
        masque = next(row for row in rows if row['name'] == 'Xray (MASQUE)')
        self.assertEqual(masque['sources'], ['GitHub'])

    def test_advisory_beyond_first_page_and_upstream_build_of_fork(self):
        fork = components.pins()['Xray (fork)']
        base = re.fullmatch(r'(v?\d+\.\d+\.\d+)-\d+', fork).group(1)
        old = advisory('GHSA-old', 'low', '< 0.1.0', '0.1.0')
        current = advisory('GHSA-upstream', 'high', '= ' + base, '99.0.0')
        own = advisory('GHSA-fork', 'critical', '= ' + fork, '99.0.0')
        api = Api(advisories={'XTLS/Xray-core': [old] * 100 + [current],
                              'Jolymmiles/Xray-core': [own]})
        _, blocked = self.run_check(api)
        self.assertEqual({row[2] for row in blocked if row[0] == 'Xray (fork)'}, {'GHSA-upstream', 'GHSA-fork'})

    def test_newer_release_is_reported_but_does_not_block(self):
        api = Api(releases={'apernet/hysteria': [('app/v9.0.0', False), ('app/v9.9.9-rc1', True), ('v99.0.0', False)],
                            'SagerNet/sing-box': [('v99.0.0-alpha.1', True), (components.pins()['sing-box'], False)]})
        rows, blocked = self.run_check(api)
        self.assertEqual(blocked, [])
        self.assertEqual({row['name']: row['newer'] for row in rows if row['newer']}, {'Hysteria': 'app/v9.0.0'})
        self.assertIn('вышла версия app/v9.0.0', components.report(rows, blocked))

    def test_release_notes_with_a_security_fix_newer_than_the_pin_block(self):
        # AdGuard Home v1.0.2: GHSA лежал в репозитории golibs, без CVE и вне баз Trivy.
        pinned = components.pins()['AdGuard Home']
        notes = '### Security\n\n- Fixed potential panics.\n\n  This is [GHSA-8xv2-p3c9-j63f].\n\n[GHSA-8xv2-p3c9-j63f]: https://github.com/x'
        cases = [
            ([(pinned, False, '### Security\n- CVE-2001-0001 fixed before the pin')], [], None),
            ([('v99.0.0', False, '### Fixed\n- Improved TLS security defaults'), (pinned, False, '')], [], 'v99.0.0'),
            ([('v99.0.0', False, notes), (pinned, False, '')], ['GHSA-8xv2-p3c9-j63f'], 'v99.0.0'),
            ([('v99.1.0-b.1', True, '## Security\n- CVE-2099-0002'), ('v99.0.0', False, '#### Reliability and security\n- hardened'),
              (pinned, False, '')], ['security fix in v99.0.0'], 'v99.0.0'),
            ([('v99.0.0', False, '### Vulnerabilities\n* [CVE-2099-0001](https://x/cve-2099-0001.html)'), (pinned, False, '')],
             ['CVE-2099-0001'], 'v99.0.0'),
        ]
        for releases, expected, latest in cases:
            with self.subTest(expected=expected):
                rows, blocked = self.run_check(Api(releases={'AdguardTeam/AdGuardHome': releases}))
                self.assertEqual([b[2] for b in blocked], expected)
                self.assertTrue(all(b[0] == 'AdGuard Home' and b[1] == pinned for b in blocked))
                row = next(row for row in rows if row['name'] == 'AdGuard Home')
                self.assertEqual(row['newer'], latest)
        text = components.report(*self.run_check(Api(releases={'AdguardTeam/AdGuardHome': cases[2][0]})))
        self.assertIn('BLOCK GHSA-8xv2-p3c9-j63f HIGH (GitHub releases)', text)
        self.assertIn('вышла версия v99.0.0', text)

    def test_release_notes_are_read_until_the_pinned_release(self):
        pinned = components.pins()['AdGuard Home']
        releases = [(f'v99.0.{n}', False, 'no notes') for n in range(100, 0, -1)]
        releases += [('v98.0.0', False, 'Fixes CVE-2098-0001.'), (pinned, False, ''), ('v0.1.0', False, 'CVE-2000-0001')]
        api = Api(releases={'AdguardTeam/AdGuardHome': releases})
        _, blocked = self.run_check(api)
        self.assertEqual([b[2] for b in blocked], ['CVE-2098-0001'])
        pages = [url for url, _ in api.calls if 'AdguardTeam/AdGuardHome/releases' in url and '&page=' in url]
        # Весь список, небольшими страницами: тяжёлая страница по 100 упиралась в 504.
        queries = [urllib.parse.parse_qs(urllib.parse.urlsplit(url).query) for url in pages]
        self.assertEqual([(q['per_page'], q['page']) for q in queries], [(['30'], [str(n)]) for n in range(1, 5)])

    def test_release_notes_are_read_past_a_backport_to_the_pin_and_skip_candidates(self):
        # Бэкпорт старой ветки создан позже: он на первой странице, а более новые
        # выпуски, вышедшие раньше бэкпорта, — на второй.
        pinned = components.pins()['AdGuard Home']
        page_one = [(f'v99.0.{n}', False, 'no notes') for n in range(99, 0, -1)] + [('v0.107.99', False, 'CVE-2000-0002')]
        page_two = [('v99.0.0-rc1', False, '### Security\n- CVE-2099-0009'), ('v98.0.0', False, '### Security\n- CVE-2098-0002'),
                    (pinned, False, ''), ('v0.1.0', False, 'CVE-2000-0001')]
        _, blocked = self.run_check(Api(releases={'AdguardTeam/AdGuardHome': page_one + page_two}))
        self.assertEqual([b[2] for b in blocked], ['CVE-2098-0002'])

    def test_release_notes_of_freshness_only_tools_block_but_stale_slots_do_not(self):
        xray = components.pins()['Xray']
        api = Api(releases={'cbeuw/Cloak': [('v99.0.0', False, '## Security\n- GHSA-23cf-6789-ghjm')],
                            'XTLS/Xray-core': [(xray, False, '## Security\n- CVE-2099-0003 fixed')]})
        rows, blocked = self.run_check(api)
        # Ядра в слотах 2 и 3 старше текущего Xray: его выпуск для них «новее», но слоты держатся сознательно.
        self.assertEqual([(b[0], b[2]) for b in blocked], [('Cloak', 'GHSA-23cf-6789-ghjm')])
        self.assertIn('BLOCK GHSA-23cf-6789-ghjm HIGH (GitHub releases)', components.report(rows, blocked))
        # Аудит 09.12 № 16: непрочитанные описания выпусков — неполная проверка
        # безопасности: явная блокирующая находка (снимается только исключением).
        rows, blocked = self.run_check(Api(broken=('cbeuw/Cloak/releases',)))
        self.assertEqual([(b[0], b[2]) for b in blocked], [('Cloak', 'release-notes-unavailable')])
        self.assertTrue(next(row for row in rows if row['name'] == 'Cloak')['unchecked'])
        self.assertIn('BLOCK release-notes-unavailable HIGH (GitHub releases)', components.report(rows, blocked))

    def test_toolchains_and_snolc_report_freshness_without_blocking(self):
        found = components.pins()
        self.assertEqual(found['snolc'], '0.0.4')
        self.assertEqual(found['Rust (snolc)'], '1.100.1')
        api = Api(go=[{'version': 'go1.99.0rc1', 'stable': False}, {'version': 'go1.98.4', 'stable': True}],
                  releases={'rust-lang/rust': [('1.200.0', False)], 'owenewans/snolc': [('v0.0.5', False), ('v0.1.0-rc1', True)]})
        rows, blocked = self.run_check(api)
        self.assertEqual(blocked, [])
        newer = {row['name']: row['newer'] for row in rows if row['newer']}
        self.assertEqual(newer['Go'], 'go1.98.4')
        self.assertEqual(newer['Rust (snolc)'], '1.200.0')
        self.assertEqual(newer['snolc'], 'v0.0.5')
        # Уязвимости этих компонентов ищет Trivy в бинарниках: сюда не ходим.
        self.assertFalse(any('owenewans/snolc/security-advisories' in url or 'rust-lang/rust/security' in url for url, _ in api.calls))

    def test_unreachable_freshness_source_is_reported_but_not_fatal(self):
        api = Api(broken=('go.dev', 'rust-lang/rust/releases', 'owenewans/snolc/releases'))
        rows, blocked = self.run_check(api)
        # Свежесть Go — только сведения; описания выпусков Rust и snolc не прочитаны — блок.
        self.assertEqual(sorted({b[0] for b in blocked}), sorted(['Rust (snolc)', 'Rust (TrustTunnel)', 'Rust (TeleMT)', 'Rust (shadowsocks)', 'snolc']))
        self.assertEqual({b[2] for b in blocked}, {'release-notes-unavailable'})
        text = components.report(rows, blocked)
        for name in ('Go', 'Rust (snolc)', 'snolc'):
            self.assertIn(f"{name} {components.pins()[name]}: источник свежести недоступен", text)

    def snolc_check(self, *, day='2026-12-18', status=404, page=1, version='0.0.4',
                    nvd=None, github=None, osv=({}, {}), archives_ok=True):
        item = next(i for i in components.COMPONENTS if i['name'] == 'snolc')
        api = 'https://api.github.com/repos/owenewans/snolc/releases'
        def fetch(url, token=None):
            if url.startswith(api + '?'):
                raise urllib.error.HTTPError(f'{api}?per_page={components.RELEASE_PAGE}&page={page}', status, '', {}, None)
            if url.startswith('https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=snolc&'):
                return nvd if nvd is not None else dict(totalResults=0, startIndex=0, vulnerabilities=[])
            if url.startswith('https://api.github.com/advisories?affects=snolc&'):
                return github if github is not None else []
            raise AssertionError('unexpected endpoint')
        with patch.object(components, 'COMPONENTS', [item]), patch.object(components, 'pins', return_value={'snolc': version}), \
                patch.object(components.time, 'strftime', return_value=day), patch.object(components, 'fetch', fetch), \
                patch.object(ci_retry, 'DELAYS', ()), patch.object(components, 'osv_commit', side_effect=osv) as query, \
                patch('sys.stdout', io.StringIO()):
            rows, blocked = components.check(root=ROOT if archives_ok else ROOT / 'tests')
            return rows, blocked, query.call_count

    def test_snolc_404_uses_only_exact_pins_and_reports_missing_release_feed(self):
        rows, blocked, queries = self.snolc_check()
        self.assertFalse(blocked)
        self.assertEqual(queries, 2)
        self.assertTrue(rows[0]['unchecked'])
        self.assertIn('NVD, GHSA, OSV', components.report(rows, blocked))
        for options in (dict(day='2026-12-19'), dict(version='0.0.5'), dict(status=403),
                        dict(status=503), dict(page=2), dict(archives_ok=False)):
            with self.subTest(options=options):
                _, blocked, queries = self.snolc_check(**options)
                self.assertEqual(blocked[0][2], 'release-notes-unavailable')
                self.assertEqual(queries, 0)

    def test_snolc_rejects_modified_archive_or_patch(self):
        for path in components.SNOLC_ARCHIVES:
            with self.subTest(path=path), patch.dict(components.SNOLC_ARCHIVES, {path: '0' * 64}):
                _, blocked, queries = self.snolc_check()
                self.assertEqual(blocked[0][2], 'release-notes-unavailable')
                self.assertEqual(queries, 0)

    def test_snolc_fallback_rejects_matches_partial_data_and_network_failure(self):
        for options in (dict(nvd={}), dict(nvd=dict(totalResults=1, startIndex=0, vulnerabilities=[])),
                        dict(nvd=dict(totalResults=0, startIndex=0, vulnerabilities=[{}])),
                        dict(github=[{}]), dict(github={}), dict(osv=({'vulns': [{}]}, {})),
                        dict(osv=({}, {'next_page_token': 'more'})), dict(osv=({}, {'error': 'bad response'})),
                        dict(osv=({}, urllib.error.URLError('down')))):
            with self.subTest(options=options):
                _, blocked, _ = self.snolc_check(**options)
                self.assertEqual(blocked[0][2], 'release-notes-unavailable')

    def test_snolc_security_release_still_blocks(self):
        release = ('v0.0.5', False, '## Security\n- CVE-2099-0042')
        _, blocked = self.run_check(Api(releases={'owenewans/snolc': [release]}))
        self.assertEqual([(b[0], b[2]) for b in blocked], [('snolc', 'CVE-2099-0042')])


    def test_release_notes_beyond_the_page_of_the_pin_are_read(self):
        # № 17: закреплённая версия на первой странице, более новая с исправлением — на второй.
        pinned = components.pins()['AdGuard Home']
        page_one = [(f'v0.106.{n}', False, 'old') for n in range(98, 0, -1)] + [(pinned, False, ''), ('v0.1.0', False, 'x')]
        page_two = [('v98.0.0', False, '### Security\n- CVE-2098-0003')]
        _, blocked = self.run_check(Api(releases={'AdguardTeam/AdGuardHome': page_one + page_two}))
        self.assertEqual([b[2] for b in blocked], ['CVE-2098-0003'])

    def test_ocserv_security_release_newer_than_the_pin_blocks(self):
        pinned = components.pins()['ocserv']
        major, minor, patch_level = components.numbers(pinned)[:3]
        older, newer, newest = f'{major}.{minor - 1}.9', f'{major}.{minor}.{patch_level + 1}', f'{major}.{minor + 1}.0'
        release = lambda tag, notes, **extra: {'tag_name': tag, 'description': notes, **extra}
        cases = [
            ([release(older, '- [SECURITY] old fix'), release(pinned, '- [SECURITY] already included')], [], None),
            ([release(pinned, ''), release(newer, '- Added an option\n- Fixed a crash on reload')], [], newer),
            ([release(pinned, ''), release(newer, '- [SECURITY] Fixed heap overflow (#1)')], ['security fix in ' + newer], newer),
            ([release(pinned, ''), release(newer, 'fixes CVE-2027-12345 and CVE-2027-0001'), release(newest, None)], ['CVE-2027-0001', 'CVE-2027-12345'], newest),
            ([release(pinned, ''), release(newer, '- [SECURITY] not out yet', upcoming_release=True)], [], None),
        ]
        for releases, expected, latest in cases:
            with self.subTest(expected=expected, latest=latest):
                rows, blocked = self.run_check(Api(gitlab=releases))
                self.assertEqual([b[2] for b in blocked], expected)
                row = next(row for row in rows if row['name'] == 'ocserv')
                self.assertEqual((row['newer'], row['sources']), (latest, ['GitLab']))
        text = components.report(*self.run_check(Api(gitlab=cases[2][0])))
        self.assertIn('BLOCK security fix in ' + newer + ' HIGH (GitLab)', text)
        self.assertIn('ocserv ' + pinned + ': проверено по GitLab', text)

    def test_ocserv_pin_missing_from_the_release_list_is_not_a_clean_bill(self):
        for answer in ([], [{'tag_name': '0.0.1', 'description': ''}], {'message': '404'}, [{'description': 'no tag'}]):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                self.run_check(Api(gitlab=answer))

    def test_unreachable_source_fails_closed_after_retries(self):
        for broken in ('nvd.nist.gov', '/security-advisories', 'api.github.com/repos/XTLS/Xray-core/releases', 'gitlab.com'):
            api = Api(broken=(broken,))
            with self.subTest(broken=broken), self.assertRaises(OSError):
                self.run_check(api)
            self.assertEqual(sum(broken in url for url, _ in api.calls), 4)

    def test_malformed_answer_is_not_a_clean_bill(self):
        with patch.object(components, 'http_json', lambda url, token=None: {'message': 'rate limit'}), \
                patch.object(components, 'http_text', Api().text), patch.object(ci_retry.time, 'sleep'), \
                self.assertRaises(ValueError):
            components.check(token=None)

    def test_command_line_exit_codes_and_no_secret_in_output(self):
        def run(api):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(components, 'http_json', api), patch.object(components, 'http_text', api.text), \
                    patch.object(ci_retry.time, 'sleep'), patch('sys.stdout', out), patch('sys.stderr', err), \
                    patch.dict(os.environ, {'GH_TOKEN': 's3cret-token', 'NVD_API_KEY': 'nvd-s3cret'}, clear=False):
                try:
                    code = components.main()
                except (OSError, ValueError, KeyError) as error:
                    print('Component gate failed:', type(error).__name__, file=err)
                    code = 2
            return code, out.getvalue() + err.getvalue()
        self.assertEqual(run(Api())[0], 0)
        code, text = run(Api(nvd={'f5:nginx': [cve('CVE-1', 'HIGH')]}))
        self.assertEqual(code, 1)
        code, text = run(Api(broken=('nvd.nist.gov',)))
        self.assertEqual(code, 2)
        self.assertNotIn('s3cret', text)

    def test_tokens_go_to_their_own_service_only(self):
        api = Api()
        with patch.dict(os.environ, {'NVD_API_KEY': 'nvd-key'}, clear=False):
            self.run_check(api)
        expected = lambda url: 'nvd-key' if 'nvd.nist.gov' in url else None if any(h in url for h in ('gitlab.com', 'go.dev', 'alpinelinux.org')) else 't0ken'
        self.assertTrue(all(token == expected(url) for url, token in api.calls))

    def test_every_pinned_version_is_checked_or_exempt(self):
        # Страж: новый пин без проверки свежести уходил бы в сборку незамеченным.
        names = {line.split('=', 1)[0] for line in (ROOT / '.env').read_text().splitlines()
                 if re.match(r'^[A-Z0-9_]*(VERSION[A-Z0-9_]*|_REF)=\S', line)} | {'IMAGE'}
        for dockerfile in (ROOT / 'dockerfile').glob('*.dockerfile'):
            names |= set(re.findall(r'^ARG ([A-Z0-9_]*(?:VERSION[A-Z0-9_]*|_REF))=[^"\s]\S*$', dockerfile.read_text(), re.M))
        covered = {item['pin'].split(':')[-1] for item in components.COMPONENTS}
        self.assertEqual(names - covered - set(components.UNCHECKED), set(), 'пин без проверки: дописать в COMPONENTS или UNCHECKED')
        self.assertEqual(set(components.UNCHECKED) - names, set(), 'исключение для несуществующего пина')

    def test_nginx_advisory_blocks_when_fixed_in_the_pinned_branch(self):
        pinned = components.pins()['nginx']
        major, minor, level = components.numbers(pinned)[:3]
        fixed, mainline = f'{major}.{minor}.{level + 1}', f'{major}.{minor + 1}.0'
        page = QUIET_NGINX.replace('</ul>', ''.join([
            nginx_entry('Overflow', 'medium', 'CVE-2099-0001', f'{mainline}+, {fixed}+', f'{major}.{minor}.0-{pinned}'),
            nginx_entry('Old branch only', 'medium', 'CVE-2099-0002', f'{pinned}+', f'{major}.{minor}.0-{major}.{minor}.{max(level - 1, 0)}'),
            nginx_entry('Unfixed', 'low', 'CVE-2099-0003', 'none', 'all'),
            nginx_entry('Windows only', 'major', 'CVE-2099-0004', f'{fixed}+', f'nginx/Windows 0.7.52-{pinned}'),
            '<li><p>Major one<br>Severity: <b>major</b><br><a href="y">CVE-2099-0005</a><br>'
            f'Not vulnerable: {fixed}+<br>Vulnerable: 0.1.0-{pinned}</p></li>',
            # Одна версия без диапазона (так nginx.org пишет, например, «1.25.0-1.25.5, 1.26.0»).
            nginx_entry('Single release', 'low', 'CVE-2099-0006', f'{mainline}+, {fixed}+', f'0.1.0-0.1.1, {pinned}'),
        ]) + '</ul>')
        rows, blocked = self.run_check(Api(nginx=page, releases={'nginx/nginx': [('release-' + mainline, False), ('release-' + fixed, False)]}))
        self.assertEqual([(b[2], b[3], b[5]) for b in blocked], [('CVE-2099-0001', 'MEDIUM', 'nginx.org'), ('CVE-2099-0005', 'HIGH', 'nginx.org'),
                                                                 ('CVE-2099-0006', 'LOW', 'nginx.org')])
        nginx = next(row for row in rows if row['name'] == 'nginx')
        self.assertEqual(sorted(f[0] for f in nginx['findings']), ['CVE-2099-0001', 'CVE-2099-0003', 'CVE-2099-0005', 'CVE-2099-0006'])
        # Свежесть — в своей стабильной ветке: mainline не предлагается.
        self.assertEqual(nginx['newer'], 'release-' + fixed)
        text = components.report(rows, blocked)
        self.assertIn('BLOCK CVE-2099-0001 MEDIUM (nginx.org)', text)
        self.assertIn('note  CVE-2099-0003 LOW (nginx.org)', text)

    def test_nginx_entries_without_severity_still_block(self):
        # Формат nginx.org с 25.11.2026: без строки «Severity:».
        pinned = components.pins()['nginx']
        major, minor, level = components.numbers(pinned)[:3]
        fixed = f'{major}.{minor}.{level + 1}'
        quiet = QUIET_NGINX.replace('Severity: medium<br>', '')
        page = quiet.replace('</ul>', f'<li><p>Excessive CPU usage<br><a href="x">Advisory</a><br><a href="y">CVE-2099-0007</a><br>'
                                      f'Not vulnerable: {fixed}+<br>Vulnerable: 0.1.0-{pinned}</p></li></ul>')
        rows, blocked = self.run_check(Api(nginx=page, releases={'nginx/nginx': [('release-' + fixed, False)]}))
        self.assertEqual([(b[2], b[3], b[5]) for b in blocked], [('CVE-2099-0007', 'HIGH', 'nginx.org')])
        rows, blocked = self.run_check(Api(nginx=quiet))
        self.assertEqual(blocked, [])

    def test_nginx_page_that_cannot_be_read_is_not_a_clean_bill(self):
        for page in ('<html>maintenance</html>', QUIET_NGINX.replace('Vulnerable:', 'Affected:'),
                     QUIET_NGINX.replace('0.1.0-0.8.14', '0.1.0 to 0.8.14')):
            with self.subTest(page=page[:20]), self.assertRaises(ValueError):
                self.run_check(Api(nginx=page))

    def test_build_tools_git_refs_and_alpine_report_freshness(self):
        found = components.pins()
        self.assertEqual(found['Trivy'], '0.77.0')
        head = 'f' * 40
        api = Api(git_head=head, tags={'amnezia-vpn/amneziawg-go': ['v9.9.20990101', 'v9.9.20990202-rc1']},
                  releases={'aquasecurity/trivy': [('v9.0.0', False)], 'TrustTunnel/TrustTunnel': [('v9.0.0-beta.1', True), (found['TrustTunnel'], False)],
                            'klzgrad/forwardproxy': [('caddy2-naive-20991231', False), (found['forwardproxy (Naive)'], False)]},
                  alpine={'latest_stable': 'v9.1', 'release_branches': [
                      {'rel_branch': 'v' + '.'.join(map(str, components.numbers(found['Alpine'])[:2])), 'repos': [{'name': 'community', 'eol_date': '2000-01-01'}]}]})
        rows, blocked = self.run_check(api)
        self.assertEqual(blocked, [])
        newer = {row['name']: row['newer'] for row in rows if row['newer']}
        self.assertEqual(newer, {'Trivy': 'v9.0.0', 'DNSTT': head[:12], 'Alpine': 'v9.1', 'AmneziaWG': 'v9.9.20990101'})
        text = components.report(rows, blocked)
        self.assertIn('внимание: поддержка community', text)
        self.assertIn('DNSTT ' + found['DNSTT'] + ': свежесть по git', text)

    def test_odd_alpine_answer_is_only_unchecked_freshness(self):
        # Источник свежести: непривычный ответ не роняет проверку и не блокирует допуск.
        for answer in ({'latest_stable': 'v9.1', 'release_branches': ['v9.1']},
                       {'latest_stable': 'v9.1', 'release_branches': [{'rel_branch': 'v' + '.'.join(map(str, components.numbers(components.pins()['Alpine'])[:2])),
                                                                       'repos': [{'name': 'community', 'eol_date': 'soon'}]}]}):
            with self.subTest(answer=answer):
                api = Api(alpine=answer)
                rows, blocked = self.run_check(api)
                alpine = next(row for row in rows if row['name'] == 'Alpine')
                self.assertEqual((blocked, alpine['unchecked'], alpine['notes']), ([], True, []))
                self.assertEqual(sum('alpinelinux.org' in url for url, _ in api.calls), 1)



class TruncatedResponseRetryTest(unittest.TestCase):
    def test_body_cut_off_mid_read_is_retried(self):
        import http.client
        calls = []

        def http_json(url, token=None):
            calls.append(url)
            if len(calls) == 1:
                raise http.client.IncompleteRead(b'x' * 10, 100)
            return [{'tag_name': 'v1'}]

        with patch.object(components, 'http_json', http_json), patch.object(ci_retry.time, 'sleep'), \
                patch('sys.stdout', io.StringIO()):
            self.assertEqual([{'tag_name': 'v1'}], components.fetch('https://api.github.com/repos/x/releases'))
        self.assertEqual(2, len(calls))


class TokenRecipientTest(unittest.TestCase):
    def test_keys_reach_only_their_exact_hosts_over_https(self):
        sent = []

        class Response:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, *a): return b'{}'

        def urlopen(request, timeout):
            sent.append((request.full_url, dict(request.header_items())))
            return Response()

        cases = [('https://services.nvd.nist.gov/rest', 'Apikey'), ('https://api.github.com/repos/x', 'Authorization'),
                 ('https://evil.example/?services.nvd.nist.gov', None), ('https://nvd.nist.gov.evil.example/', None),
                 ('https://api.github.com.evil.example/', None), ('http://api.github.com/repos/x', None),
                 ('https://gitlab.com/api/v4/projects/x', None)]
        with patch.object(components.urllib.request, 'urlopen', urlopen), patch.object(components.json, 'load', lambda r: {}):
            for url, header in cases:
                sent.clear()
                components.http_json(url, 'SYNTHETIC-TOKEN')
                headers = sent[0][1]
                with self.subTest(url=url):
                    leaked = [k for k, v in headers.items() if 'SYNTHETIC-TOKEN' in v]
                    self.assertEqual([header] if header else [], leaked)

if __name__ == '__main__':
    unittest.main()
