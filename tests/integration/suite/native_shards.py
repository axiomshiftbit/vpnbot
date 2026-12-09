"""Как делится native-проверка между машинами GitHub. Единственный источник плана.

На home-build (одна VM) идёт одна часть 'all': полный стенд, все блоки подряд и
все самостоятельные наборы внутри него, как раньше. На серверах GitHub каждая
часть идёт на своей одноразовой машине одновременно с остальными:

* части стенда (STAND) — своя чистая установка бота и свой набор блоков run.py;
  блоки идут в порядке исходного файла, общие этапы (развёртывание кандидата,
  проверка образов, поиск падений в журналах, возврат исходного состояния) —
  в каждой части;
* самостоятельные части (ISOLATED) — наборы isolated_cases.py без стенда.

Проходы по протоколам (PASSES) можно разрезать: часть выполняет перечисленные
наборы прохода, а часть с REST — все остальные, включая новые. Блок прохода
может идти в нескольких частях, каждая со своими наборами; остальные блоки,
каждый набор прохода и каждый самостоятельный набор выполняются ровно в одной
части; merge() сверяет это по отчётам частей, а тесты — по этому файлу.
"""
import importlib.util
from pathlib import Path

# Блоки run.py в порядке файла.
BLOCKS = ('unit', 'cleanup', 'modules', 'fixtures', 'native-before-restore', 'backup',
          'native-after-restore', 'optional', 'telegram', 'rollback')
# Блок требует, чтобы в той же части перед ним прошёл другой (общее состояние стенда).
DEPENDS = {'native-after-restore': 'backup'}
# Блоку нужны наборы прохода, прошедшие перед ним в той же части: проверка
# бэкапа (backup-protocols-native/stand-entry.py) берёт профиль IKEv2 из
# results/ikev2 и CA OpenConnect у клиента, их оставляют эти наборы.
NEEDS = {'backup': ('native-before-restore', ('ikev2', 'openconnect'))}
# Проходы по протоколам: наборы published-main и дополнительные проверки стенда.
PASSES = ('native-before-restore', 'native-after-restore')
EXTRAS = ('warp-udp', 'nginx-transports', 'warp-modules', 'backup-new-state')
REST = 'REST'

STAND = {
    'stand-modules': {'blocks': ('unit', 'cleanup', 'modules', 'fixtures', 'optional', 'telegram', 'rollback')},
    'stand-before': {'blocks': ('native-before-restore',), 'passes': {'native-before-restore': REST}},
    'stand-restore': {'blocks': ('native-before-restore', 'backup', 'native-after-restore'),
                      'passes': {'native-before-restore': ('ikev2', 'openconnect'), 'native-after-restore': REST}},
}
ISOLATED = {
    'isolated-backup-upgrade': ('backup-node-cold', 'naive-upgrade', 'mieru-idle', 'ocserv-upgrade'),
    'isolated-telemt-snolc': ('telemt-native', 'snolc-native'),
    'isolated-masque-hysteria': ('masque-native', 'hysteria-native'),
    'isolated-managed-node': ('managed-node',),
}
ALL = 'all'


def published_cases(checkout):
    """Наборы published-main из их реестра (тот же список, что запускает стенд)."""
    path = Path(checkout) / 'tests/integration/fixtures/tests/published-main/registry.py'
    spec = importlib.util.spec_from_file_location('native_case_registry_plan', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return tuple(module.CASES)


def pass_items(cases):
    return tuple(cases) + EXTRAS


def blocks(part):
    if part == ALL:
        return BLOCKS
    return tuple(b for b in BLOCKS if b in STAND[part]['blocks'])


def passes(part, cases):
    """{проход: наборы} для части стенда в порядке прохода."""
    items = pass_items(cases)
    if part == ALL:
        return {label: items for label in PASSES}
    result = {}
    for label, chosen in STAND[part].get('passes', {}).items():
        if chosen == REST:
            taken = {i for other in STAND.values() for i in (other.get('passes', {}).get(label) or ())
                     if other.get('passes', {}).get(label) != REST}
            result[label] = tuple(i for i in items if i not in taken)
        else:
            result[label] = tuple(i for i in items if i in chosen)
    return result


def parts():
    return (*STAND, *ISOLATED)


def matrix(home):
    """Матрица задания native: одна полная часть на home-build, иначе все части."""
    if home:
        return [{'part': ALL}]
    return [{'part': name} for name in parts()]


def validate(cases):
    """Ошибки плана; пустой список — план полон и непротиворечив."""
    errors = []
    names = list(STAND) + list(ISOLATED)
    if len(set(names)) != len(names) or ALL in names:
        errors.append('part names repeat')
    seen = [b for spec in STAND.values() for b in spec['blocks']]
    if set(seen) != set(BLOCKS) or any(seen.count(b) != 1 for b in BLOCKS if b not in PASSES):
        errors.append('every block must belong to a stand part, a non-pass block to exactly one')
    for name, spec in STAND.items():
        if set(spec) - {'blocks', 'passes'} or not spec['blocks']:
            errors.append(name + ': malformed part')
        for block, required in DEPENDS.items():
            if block in spec['blocks'] and required not in spec['blocks']:
                errors.append(name + ': ' + block + ' needs ' + required + ' in the same part')
        if {label for label in PASSES if label in spec['blocks']} != set(spec.get('passes', {})):
            errors.append(name + ': pass blocks and pass items disagree')
        for block, (label, required) in NEEDS.items():
            if block in spec['blocks'] and not set(required) <= set(passes(name, cases).get(label, ())):
                errors.append(name + ': ' + block + ' needs ' + label + ' items ' + ', '.join(required) + ' in the same part')
    items = pass_items(cases)
    for label in PASSES:
        chosen = [spec['passes'][label] for spec in STAND.values() if label in spec.get('passes', {})]
        if chosen.count(REST) != 1:
            errors.append(label + ': exactly one part takes the rest')
        explicit = [i for c in chosen if c != REST for i in c]
        if len(set(explicit)) != len(explicit) or not set(explicit) <= set(items):
            errors.append(label + ': explicit items repeat or are unknown')
        covered = [i for name in STAND if label in STAND[name].get('passes', {}) for i in passes(name, cases)[label]]
        if sorted(covered) != sorted(items) or any(not passes(n, cases)[label] for n in STAND
                                                     if label in STAND[n].get('passes', {})):
            errors.append(label + ': items must be covered exactly once, no empty share')
    return errors
