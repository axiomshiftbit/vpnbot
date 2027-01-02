#!/usr/bin/env python3
"""Вторая база уязвимостей, Grype: её находки добавляются к отчёту Trivy.

Trivy составляет опись пакетов, ищет секреты и свои уязвимости. Grype получает эту
опись, а не образ: сам он не видит, например, npm-пакеты внутри AdGuard Home. Образ
допускает тот же ci_scan_gate.py по прежним правилам. Базы старше 96 часов не в
счёт; что делать, если устарела одна из них, решает ci_scan_image.sh.
"""
import datetime
import json
from pathlib import Path
import sys
from urllib.parse import quote

MAX_AGE = datetime.timedelta(hours=96)
# Источники Grype для пакетов наших образов: сама база может быть собрана заново
# из давно не обновлявшегося источника.
PROVIDERS = ('alpine', 'github', 'govulndb', 'nvd')


def stale(built, now=None):
    age = (now or datetime.datetime.now(datetime.timezone.utc)) - datetime.datetime.fromisoformat(built.replace('Z', '+00:00'))
    assert age >= datetime.timedelta(0), 'vulnerability DB is from the future'
    return age > MAX_AGE


def trivy_stale(metadata, now=None):
    assert metadata['Version'] == 2, 'unknown vulnerability DB schema'
    return stale(metadata['UpdatedAt'], now)


def packages(report):
    """Пакеты описи с версией: у главного модуля Go её нет, его сверяет ci_check_components.py."""
    for result in report.get('Results') or []:
        for package in result.get('Packages') or []:
            if package.get('Version'):
                yield result, package


def bom(report):
    components = {}
    system = (report.get('Metadata') or {}).get('OS') or {}
    for result, package in packages(report):
        purl, name, version = package['Identifier']['PURL'], package['Name'], package['Version']
        component = dict(type='library', name=name, version=version)
        if result.get('Class') == 'os-pkgs':
            # Alpine ведёт уязвимости по исходному пакету: libcrypto3 — это openssl.
            purl = purl.split('?')[0] + '?distro=' + quote(f"{system['Family']}-{system['Name']}") + '&upstream=' + quote(package['SrcName'], safe='')
        elif name == 'stdlib':
            component['cpe'] = f"cpe:2.3:a:golang:go:{version.removeprefix('v')}:-:*:*:*:*:*:*"
        components[purl] = dict(component, purl=purl, **{'bom-ref': purl})
    if system:
        components['os'] = {'type': 'operating-system', 'name': system['Family'], 'version': system['Name'], 'bom-ref': 'os'}
    return dict(bomFormat='CycloneDX', specVersion='1.5', version=1, components=list(components.values()))


def identities(components):
    """Тип, имя и версия: Grype записывает PURL и область npm-имени по-своему."""
    return {(c['purl'].split('/')[0], (c['group'] + '/' if c.get('group') else '') + c['name'], c.get('version'))
            for c in components if c.get('type') == 'library' and c.get('purl')}


def advisory(match):
    """Trivy называет находку по CVE, Grype — и по GHSA или GO. Исключения сверяют один номер."""
    names = [match['vulnerability']['id']] + [r['id'] for r in match.get('relatedVulnerabilities') or []]
    return next((n for prefix in ('CVE-', 'GHSA-') for n in names if n.startswith(prefix)), names[0])


def merge(report, grype, seen, now=None):
    db = grype['descriptor']['db']
    assert db['status']['valid'] is True and not stale(db['status']['built'], now), 'stale vulnerability DB'
    for name in PROVIDERS:
        assert not stale(db['providers'][name]['captured'], now), 'stale vulnerability DB source: ' + name
    # Пакет, которого Grype не понял, молча остался бы без проверки.
    missing = identities(bom(report)['components']) - identities(seen.get('components') or [])
    assert not missing, 'Grype package scan incomplete: ' + str(len(missing))
    found = []
    for match in grype['matches']:
        vulnerability, artifact, fix = match['vulnerability'], match['artifact'], match['vulnerability']['fix']
        fixed = (', '.join(fix.get('versions') or []) or 'fixed') if fix['state'] == 'fixed' else ''
        found.append(dict(VulnerabilityID=advisory(match), PkgName=artifact['name'], InstalledVersion=artifact['version'],
                          FixedVersion=fixed, Severity=vulnerability['severity'].upper()))
    report['Results'].append(dict(Class='grype', Target='grype', Vulnerabilities=found))
    return report


def load(path):
    return json.loads(Path(path).read_text())


def main(action, path, *others):
    if action == 'trivy-db':
        print('stale' if trivy_stale(load(path)) else 'fresh')
    elif action == 'bom':
        Path(others[0]).write_text(json.dumps(bom(load(path))))
    elif action == 'merge':
        grype, seen = map(load, others)
        Path(path).write_text(json.dumps(merge(load(path), grype, seen)))
        print('Grype: база от', grype['descriptor']['db']['status']['built'])
    else:
        raise SystemExit('ci_scan_grype.py trivy-db|bom|merge')


if __name__ == '__main__':
    main(*sys.argv[1:])
