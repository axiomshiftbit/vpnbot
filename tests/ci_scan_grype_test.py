#!/usr/bin/env python3
"""Вторая база уязвимостей, Grype: что она получает, что добавляет к отчёту Trivy и кто решает при отказе."""
import contextlib
import copy
import datetime
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import ci_scan_gate as gate  # noqa: E402
import ci_scan_grype as grype  # noqa: E402

NOW = datetime.datetime(2027, 1, 10, 12, tzinfo=datetime.timezone.utc)


def ago(hours):
    return (NOW - datetime.timedelta(hours=hours)).isoformat().replace('+00:00', 'Z')


def package(name, version, purl, **extra):
    return dict(Name=name, Version=version, Identifier={'PURL': purl}, **extra)


def report():
    return {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.25.1'}}, 'Results': [
        {'Class': 'os-pkgs', 'Type': 'alpine', 'Target': 'x', 'Packages': [
            package('libcrypto3', '3.5.4-r0', 'pkg:apk/alpine/libcrypto3@3.5.4-r0?arch=x86_64&distro=3.25.1', SrcName='openssl')]},
        {'Class': 'lang-pkgs', 'Type': 'gobinary', 'Target': 'usr/bin/tool', 'Packages': [
            {'Name': 'example.test/tool', 'Relationship': 'root', 'Identifier': {'PURL': 'pkg:golang/example.test/tool'}},
            package('stdlib', 'v1.27.4', 'pkg:golang/stdlib@v1.27.4')]},
        {'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Target': 'Node.js', 'Packages': [
            package('@adguard/translate', '1.0.2', 'pkg:npm/%40adguard/translate@1.0.2')]}]}


def match(ident, severity='High', state='fixed', versions=('1.27.5',), related=(), name='stdlib', version='v1.27.4'):
    return {'vulnerability': {'id': ident, 'severity': severity, 'fix': {'state': state, 'versions': list(versions)}},
            'relatedVulnerabilities': [{'id': i} for i in related], 'artifact': {'name': name, 'version': version}}


def scan(*matches, built=10, providers=10):
    return {'matches': list(matches), 'descriptor': {'db': {
        'status': {'valid': True, 'built': ago(built)},
        'providers': {name: {'captured': ago(providers)} for name in grype.PROVIDERS}}}}


def seen():
    """Ответ Grype: область npm-имени отдельно, PURL с его собственными уточнениями."""
    return {'components': [
        {'type': 'library', 'name': 'libcrypto3', 'version': '3.5.4-r0', 'purl': 'pkg:apk/alpine/libcrypto3@3.5.4-r0?distro=alpine-3.25.1&upstream=openssl'},
        {'type': 'library', 'name': 'stdlib', 'version': 'v1.27.4', 'purl': 'pkg:golang/stdlib@v1.27.4'},
        {'type': 'library', 'group': '@adguard', 'name': 'translate', 'version': '1.0.2', 'purl': 'pkg:npm/%40adguard/translate@1.0.2'},
        {'type': 'operating-system', 'name': 'alpine', 'version': '3.25.1'}]}


class ScanGrypeTest(unittest.TestCase):
    def admitted(self, data):
        with tempfile.NamedTemporaryFile('w', suffix='.json') as stream, contextlib.redirect_stdout(io.StringIO()) as out, \
                patch.dict('os.environ', {'IMAGE_NAME': 'ng'}):
            json.dump(data, stream)
            stream.flush()
            return gate.main(stream.name), out.getvalue()

    def test_trivy_database_is_used_alone_up_to_96_hours(self):
        for hours, expected in ((0, False), (96, False), (96.01, True), (500, True)):
            with self.subTest(hours=hours):
                self.assertIs(grype.trivy_stale({'Version': 2, 'UpdatedAt': ago(hours)}, NOW), expected)
        self.assertIs(grype.trivy_stale({'Version': 2, 'UpdatedAt': '2026-12-31T07:08:14.143578721Z'}, NOW), True)
        for broken in ({'Version': 3, 'UpdatedAt': ago(1)}, {'Version': 2, 'UpdatedAt': ago(-1)}):
            with self.assertRaises(AssertionError):
                grype.trivy_stale(broken, NOW)

    def test_inventory_keeps_what_grype_needs_to_match(self):
        items = {c['name']: c for c in grype.bom(report())['components']}
        self.assertEqual(items['libcrypto3']['purl'], 'pkg:apk/alpine/libcrypto3@3.5.4-r0?distro=alpine-3.25.1&upstream=openssl')
        self.assertEqual(items['stdlib']['cpe'], 'cpe:2.3:a:golang:go:1.27.4:-:*:*:*:*:*:*')
        self.assertEqual((items['alpine']['type'], items['alpine']['version']), ('operating-system', '3.25.1'))
        self.assertIn('@adguard/translate', items)
        self.assertNotIn('example.test/tool', items)

    def test_grype_finding_blocks_under_its_cve_number(self):
        data = grype.merge(report(), scan(match('GO-2026-7038', related=['GHSA-2222-3333-4444', 'CVE-2026-97050'])), seen(), NOW)
        code, text = self.admitted(data)
        self.assertEqual(code, 1)
        self.assertIn('BLOCK CVE-2026-97050 stdlib v1.27.4 1.27.5', text)
        # Исправление без номера версии — тоже исправление.
        self.assertEqual(self.admitted(grype.merge(report(), scan(match('CVE-2026-1', versions=())), seen(), NOW))[0], 1)

    def test_trivy_findings_stay_in_force(self):
        data = report()
        data['Results'][0]['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-2026-2', 'Severity': 'HIGH', 'FixedVersion': '3.5.5-r0', 'PkgName': 'libcrypto3', 'InstalledVersion': '3.5.4-r0'}]
        code, text = self.admitted(grype.merge(data, scan(), seen(), NOW))
        self.assertEqual(code, 1)
        self.assertIn('BLOCK CVE-2026-2 libcrypto3', text)

    def test_unfixed_and_lower_findings_do_not_block(self):
        found = scan(match('CVE-2026-3', 'Critical', 'not-fixed', ()), match('CVE-2026-4', 'Medium'), match('CVE-2026-5', 'Negligible'))
        code, text = self.admitted(grype.merge(report(), found, seen(), NOW))
        self.assertEqual(code, 0)
        self.assertIn('note unfixed CVE-2026-3 stdlib v1.27.4', text)
        self.assertIn('1 high/critical without a fix; 1 fixable medium', text)

    def test_nothing_is_admitted_on_old_or_incomplete_grype_data(self):
        invalid = scan()
        invalid['descriptor']['db']['status']['valid'] = False
        no_source = scan()
        del no_source['descriptor']['db']['providers']['alpine']
        for name, answer in (('база', scan(built=97)), ('источник', scan(providers=97)), ('негодная', invalid), ('нет источника', no_source)):
            with self.subTest(name), self.assertRaises((AssertionError, KeyError)):
                grype.merge(report(), answer, seen(), NOW)
        for index in range(3):
            partial = copy.deepcopy(seen())
            del partial['components'][index]
            with self.subTest(index=index), self.assertRaisesRegex(AssertionError, 'Grype package scan incomplete: 1'):
                grype.merge(report(), scan(), partial, NOW)

    def scan_image(self, trivy_age, grype_answer, trivy_finding=False):
        """ci_scan_image.sh целиком; вместо загрузки сканеров — их подставные копии с заданным ответом."""
        now = datetime.datetime.now(datetime.timezone.utc)
        built = lambda hours: (now - datetime.timedelta(hours=hours)).isoformat()
        data = report()
        if trivy_finding:
            data['Results'][0]['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-2026-2', 'Severity': 'HIGH', 'FixedVersion': '3.5.5-r0', 'PkgName': 'libcrypto3', 'InstalledVersion': '3.5.4-r0'}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'))
            for name in ('bin', 'dockerfile', 'answers', 'tmp'):
                (root / name).mkdir()
            (root / 'answers/result.json').write_text(json.dumps(data))
            (root / 'answers/metadata.json').write_text(json.dumps({'Version': 2, 'UpdatedAt': built(trivy_age)}))
            if grype_answer is not None:
                found, hours = grype_answer
                answer = scan(*found)
                answer['descriptor']['db']['status']['built'] = built(hours)
                for source in answer['descriptor']['db']['providers'].values():
                    source['captured'] = built(hours)
                (root / 'answers/grype.json').write_text(json.dumps(answer))
                (root / 'answers/seen.json').write_text(json.dumps(seen()))
            tools = {
                'bin/sha256sum': 'cat >/dev/null',
                'bin/trivy': """case "$*" in
                    *--download-db-only*) mkdir -p "$TRIVY_CACHE_DIR/db"; cp "$ANSWERS/metadata.json" "$TRIVY_CACHE_DIR/db/" ;;
                    *) while [ "$1" != --output ]; do shift; done; cp "$ANSWERS/result.json" "$2" ;; esac""",
                'bin/grype': """[ "$1" != db ] || exit 0
                    for a; do case $a in json=*) cp "$ANSWERS/grype.json" "${a#*=}" || exit 1;; cyclonedx-json=*) cp "$ANSWERS/seen.json" "${a#*=}" || exit 1;; esac; done""",
                'dockerfile/download-file.sh': """case $1 in */grype/*) n=grype;; *) n=trivy;; esac; tar -czf "$2" -C "$ANSWERS/../bin" $n"""}
            for name, body in tools.items():
                (root / name).write_text('#!/bin/sh\n' + body + '\n')
                (root / name).chmod(0o755)
            run = subprocess.run(['bash', str(root / 'scripts/ci_scan_image.sh'), 'registry.test/ng@sha256:0'], capture_output=True, text=True, timeout=60,
                                 env={'PATH': f"{root / 'bin'}:{os.environ['PATH']}", 'ANSWERS': str(root / 'answers'), 'TMPDIR': str(root / 'tmp'),
                                      'HOME': str(root), 'IMAGE_NAME': 'ng', 'CI_RETRY_DELAYS': '0'})
        return run.returncode, run.stdout + run.stderr

    def test_who_decides_when_one_of_the_databases_fails(self):
        high = [match('CVE-2026-97050')]
        for trivy_age, answer, expected, message in (
                (1, ([], 1), 0, 'Grype: база от'),
                (1, (high, 1), 1, 'BLOCK CVE-2026-97050'),
                (1, None, 0, '::warning::Grype не сработал: решает только Trivy'),
                (1, (high, 97), 0, '::warning::Grype не сработал: решает только Trivy'),
                (97, ([], 1), 0, '::warning::База Trivy старше 96 часов'),
                (97, (high, 1), 1, 'BLOCK CVE-2026-97050'),
                (97, None, 1, '::error::База Trivy старше 96 часов, а Grype не сработал'),
                (97, ([], 97), 1, '::error::База Trivy старше 96 часов, а Grype не сработал')):
            with self.subTest(trivy=trivy_age, grype=answer and answer[1], found=bool(answer and answer[0])):
                code, text = self.scan_image(trivy_age, answer)
                self.assertEqual(code, expected, text)
                self.assertIn(message, text)
        # Находка Trivy блокирует всегда: без Grype, рядом с ним и при старой базе.
        for trivy_age, answer in ((1, None), (1, ([], 1)), (97, ([], 1))):
            with self.subTest(trivy=trivy_age, trivy_finding=True):
                code, text = self.scan_image(trivy_age, answer, trivy_finding=True)
                self.assertEqual(code, 1, text)
                self.assertIn('BLOCK CVE-2026-2 libcrypto3', text)

    def test_both_scans_are_followed_by_grype_and_the_gate(self):
        script = (ROOT / 'scripts/ci_scan_image.sh').read_text()
        self.assertEqual(script.count('    with_grype\n    python3 "$(dirname "$0")/ci_scan_gate.py"'), 2)
        self.assertEqual(script.count('/ci_scan_gate.py'), 2)


if __name__ == '__main__':
    unittest.main()
