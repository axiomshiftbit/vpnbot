#!/usr/bin/env python3
"""Хостовые службы до/после запуска Compose; без серверных адресов в исходниках."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys


def run(args, timeout=180):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=timeout)


def same(a, b):
    return a.is_file() and b.is_file() and hashlib.sha256(a.read_bytes()).digest() == hashlib.sha256(b.read_bytes()).digest()


def setting(root=None):
    # Explicit root-process opt-out for disposable CI stands, which intentionally
    # attach test peers and must not install persistent services on their runner.
    key = 'VPNBOT_HOST_SERVICES'
    if key in os.environ or root is None:
        return os.environ.get(key, 'on')
    # Отключить защиту может только владелец запуска. Не читаем ссылки,
    # устройства и каналы и не принимаем небезопасный файл с настройкой.
    try:
        fd = os.open(Path(root) / 'override.env', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 'on'
    with os.fdopen(fd, errors='replace') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError('Для override.env нужен обычный файл')
        text = stream.read()
    if key not in text:
        return 'on'
    value = 'on'
    for line in text.splitlines():
        # Не принимать за настройку строку внутри многострочного значения.
        try:
            shlex.split(line, comments=True)
        except ValueError:
            raise RuntimeError('Проверьте кавычки в override.env перед изменением VPNBOT_HOST_SERVICES') from None
        if not re.match(r'\s*(?:export\s+)?VPNBOT_HOST_SERVICES\b', line):
            continue
        match = re.fullmatch(r"""\s*(?:export\s+)?VPNBOT_HOST_SERVICES\s*=\s*(['"]?)(on|off)\1(?:\s+#.*)?\s*""", line)
        if not match:
            raise RuntimeError('VPNBOT_HOST_SERVICES допускает только on или off')
        value = match[2]
    if value == 'off' and (info.st_uid != os.getuid() or info.st_mode & 0o022 or info.st_nlink != 1):
        raise RuntimeError('Для отключения защиты проверьте владельца и права записи override.env')
    return value


def supported(root=None):
    value = setting(root)
    if value not in ('on', 'off'):
        raise RuntimeError('VPNBOT_HOST_SERVICES допускает только on или off')
    if value == 'off':
        return False
    if os.geteuid() != 0 or not Path('/run/systemd/system').is_dir():
        raise RuntimeError('Для запуска с защитой контейнеров требуются root и systemd. На сервере без systemd '
                           'добавьте строку VPNBOT_HOST_SERVICES=off в override.env каталога бота и повторите запуск: '
                           'защита контейнеров и окно ACME тогда не устанавливаются')
    return True


def prepare(root):
    if not supported(root):
        print('[INFO] Автоустановка хостовых служб явно отключена')
        return
    if not all(shutil.which(x) for x in ('nft', 'ip', 'nsenter', 'systemctl')):
        raise RuntimeError('Для защиты контейнеров нужны nftables, iproute2, util-linux и systemd')
    result = run([sys.executable, root / 'scripts/nft_host_setup.py'])
    if result.returncode:
        raise RuntimeError('Не удалось согласовать адреса основного firewall; проверьте /etc/nftables.conf и сеть сервера')
    # Предупреждения согласования — постоянный текст без адресов — администратору.
    for line in (result.stdout or '').splitlines():
        if line.startswith('[WARNING] '):
            print(line)
    if run([sys.executable, root / 'scripts/nft_node_sets.py']).returncode:
        raise RuntimeError('Не удалось создать пустые IPv6-наборы; существующие адреса и правила сохранены')
    guard = root / 'scripts/container_origin_guard.py'
    config = Path('/etc/vpnbot-origin/config.json')
    # Без unit-файла службы (ручная очистка, перенос) защиту ставим заново:
    # иначе запуск отсутствующей службы обрывал установку.
    unit = Path('/etc/systemd/system/vpnbot-origin.service')
    boot = unit.with_name('vpnbot-origin-boot.service')
    if (not config.exists() or not unit.exists() or not boot.exists()
            or not same(guard, Path('/usr/local/sbin/vpnbot-origin'))
            or run(['systemctl', 'is-enabled', '--quiet', boot.name]).returncode
            or run(['systemctl', 'is-enabled', '--quiet', unit.name]).returncode
            or 'docker.service' not in (run(['systemctl', 'show', '-p', 'Before', '--value', boot.name]).stdout or '').split()):
        result = run([sys.executable, guard, 'install', '--bot-dir', root])
        if result.returncode:
            raise RuntimeError('Установка защиты контейнеров не завершена; запустите scripts/container_origin_guard.py install для диагностики')
    elif run(['systemctl', 'is-active', '--quiet', 'vpnbot-origin.service']).returncode:
        if run(['systemctl', 'start', 'vpnbot-origin.service']).returncode:
            raise RuntimeError('Не запущена защита контейнеров')
    if run([sys.executable, '/usr/local/sbin/vpnbot-origin', 'check', '--bot-dir', root], timeout=60).returncode:
        raise RuntimeError('Не подтверждена защита этой установки VPN-бота')


def sync_origin(root):
    if not supported(root):
        return
    # vpnbot-origin сам ждёт появления интерфейсов. Повторять всю серию
    # здесь не нужно, в том числе при пересоздании одного сервиса.
    result = run([sys.executable, '/usr/local/sbin/vpnbot-origin', 'sync'], timeout=60)
    if result.returncode:
        roles = re.search(r'сетевых интерфейсов: ([a-z0-9, ]+)$', result.stderr or '')
        detail = ': ' + roles[1] if roles else ''
        raise RuntimeError('Не подтверждены интерфейсы контейнеров' + detail + '. Доступ неизвестным портам закрыт')


def finalize(root):
    if not supported(root):
        return
    sync_origin(root)
    exists = run(['nft', 'list', 'set', 'ip', 'filter', 'acme_http_fwd'])
    if exists.returncode:
        if Path('/etc/acme-window/config.json').exists():
            raise RuntimeError('Установлен ACME, но в firewall пропал набор окна')
        print('[WARNING] Окно ACME не установлено: основной firewall не содержит acme_http_fwd')
        return
    # This performs strict live/disk/DNAT checks and preserves existing targets,
    # auto=false, certificate history and operator settings.
    result = run([sys.executable, root / 'scripts/setup_acme.py', 'ensure', '--bot-dir', root,
                  '--wait-lock', '30'], timeout=240)
    if result.returncode:
        raise RuntimeError('Автоустановка окна ACME не завершена; выполните python3 scripts/setup_acme.py check для диагностики')
    print('[OK] Защита контейнеров и окно ACME установлены и проверены')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'sync_origin', 'finalize'))
    parser.add_argument('--bot-dir', type=Path, default=Path.cwd())
    args = parser.parse_args()
    globals()[args.action](args.bot_dir.resolve())


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        print('[ОТКАЗ] ' + (str(e) if isinstance(e, RuntimeError) else 'Ошибка установки хостовых служб'), file=sys.stderr)
        sys.exit(1)
