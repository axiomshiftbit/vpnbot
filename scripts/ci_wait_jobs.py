#!/usr/bin/env python3
"""Порядок заданий на домашней VM: дождаться других заданий этого же прогона.

needs в GitHub Actions не бывает условным. На серверах GitHub у каждого задания
своя машина, и сборки идут одновременно с тестами, а стенд — с проверкой CVE.
На home-build все задания делят одну VM: сборка отказывается работать рядом
с контейнерами тестов, сетевой стенд не должен делить машину с Trivy. Там
задание-порядок вызывает этот скрипт: он ждёт перечисленные задания и
пропускает дальше только при успехе каждого из них.

  ci_wait_jobs.py --prefix 'tests / ' [--prefix ...] [--timeout секунд]

Берётся последняя попытка каждого задания (повтор упавших заданий оставляет
прежние успешные). Неудача прежней попытки окончательна только спустя
RERUN_GRACE: повтор создаёт новые попытки не мгновенно.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

from ci_retry import retrying

POLL = 20
EMPTY_LIMIT = 900
RERUN_GRACE = 180


def read_api(route):
    def request():
        p = subprocess.run(['gh', 'api', route], capture_output=True, timeout=30)
        if p.returncode:
            raise RuntimeError('GitHub API read failed')
        return json.loads(p.stdout)
    return retrying(request, errors=(RuntimeError, subprocess.TimeoutExpired, ValueError))


def run_jobs(repo, run_id):
    jobs, page = [], 1
    while True:
        group = read_api(f'/repos/{repo}/actions/runs/{run_id}/jobs?filter=all&per_page=100&page={page}')
        rows = group.get('jobs')
        if not isinstance(rows, list):
            raise RuntimeError('unexpected job list')
        jobs.extend(rows)
        if len(jobs) >= group.get('total_count', 0) or not rows:
            return jobs
        page += 1


def latest(jobs, prefixes):
    """Последняя попытка каждого задания с одним из префиксов."""
    found = {}
    for job in jobs:
        name = job.get('name') or ''
        if not name.startswith(prefixes):
            continue
        key = (job.get('run_attempt') or 0, job.get('id') or 0)
        if name not in found or key > found[name][0]:
            found[name] = (key, job)
    return {name: job for name, (_, job) in found.items()}


def decide(jobs, attempt, waited):
    """'wait', 'success' или список упавших заданий."""
    if not jobs:
        return 'wait'
    failed = [name for name, job in sorted(jobs.items())
              if job.get('status') == 'completed' and job.get('conclusion') != 'success']
    # Прежняя попытка может быть уже назначена к повтору, но ещё не создана.
    final = [name for name in failed if (jobs[name].get('run_attempt') or 0) >= attempt or waited >= RERUN_GRACE]
    if final:
        return final
    if failed or any(job.get('status') != 'completed' for job in jobs.values()):
        return 'wait'
    return 'success'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--prefix', action='append', required=True)
    parser.add_argument('--timeout', type=int, default=7200)
    args = parser.parse_args()
    prefixes = tuple(args.prefix)
    if not all(re.fullmatch(r'[a-z][a-z0-9 /(-]{1,40}', p) for p in prefixes):
        raise ValueError('unexpected job prefix')
    repo, run_id = os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_RUN_ID']
    attempt = int(os.environ['GITHUB_RUN_ATTEMPT'])
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo) or not run_id.isdigit():
        raise ValueError('unexpected run identity')
    started, confirmed = time.monotonic(), None
    while True:
        waited = time.monotonic() - started
        jobs = latest(run_jobs(repo, run_id), prefixes)
        verdict = decide(jobs, attempt, waited)
        if isinstance(verdict, list):
            print('Required jobs failed: ' + ', '.join(verdict))
            return 1
        if verdict == 'success':
            # Задания матрицы создаются не одновременно: второй взгляд через
            # POLL секунд подтверждает, что новых заданий не появилось.
            if confirmed == set(jobs):
                print('Required jobs passed: ' + ', '.join(sorted(jobs)))
                return 0
            confirmed = set(jobs)
        else:
            confirmed = None
            if not jobs and waited > EMPTY_LIMIT:
                print('No required jobs appeared in this run')
                return 1
        if waited > args.timeout:
            print('Timed out waiting for: ' + ', '.join(sorted(n for n, j in jobs.items() if j.get('status') != 'completed')))
            return 1
        time.sleep(POLL)


if __name__ == '__main__':
    sys.exit(main())
