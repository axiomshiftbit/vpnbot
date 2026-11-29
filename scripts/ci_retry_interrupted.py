"""Retry one interrupted full CI attempt on fresh runners, before publication."""
import json
import os
from pathlib import Path
import re
import subprocess

from ci_retry import retrying


PUBLIC_REPO = 'axiomshiftbit/vpnbot'
RETRYABLE_RESULTS = {'failure', 'timed_out', 'startup_failure'}
TRANSFER_STEPS = {'Set up job', 'Run ./.github/actions/download-artifact', 'Run ./.github/actions/upload-artifact'}
RUNNER_MESSAGES = ('the hosted runner lost communication with the server',
                   'the runner has received a shutdown signal',
                   'the job was not acquired by runner of type hosted')


def eligible(run, repo, branch_sha):
    return (repo == PUBLIC_REPO and (run.get('head_repository') or {}).get('full_name') == repo
            and run.get('path') == '.github/workflows/images.yml'
            and run.get('head_branch') in ('dev', 'master')
            and (run.get('event') in ('push', 'workflow_dispatch')
                 or (run.get('event') == 'schedule' and run['head_branch'] == 'master'))
            and run.get('status') == 'completed' and run.get('conclusion') in RETRYABLE_RESULTS
            and run.get('run_attempt') == 1 and run.get('head_sha') == branch_sha
            and re.fullmatch(r'[a-f0-9]{40}', branch_sha or '') is not None)


def recoverable(jobs, lost_runner):
    failed = []
    for job in jobs:
        result = job.get('conclusion')
        if job.get('status') != 'completed':
            return False
        name = job.get('name', '')
        if name in ('publish', 'release') and result != 'skipped':
            return False
        if result in ('success', 'skipped'):
            continue
        if result not in RETRYABLE_RESULTS or not (
            name in ('bundle', 'native', 'native-clients', 'native-gate') or name.startswith(('tests / ', 'native-isolated (', 'build (', 'security ('))
        ):
            return False
        failed.append(job)
        steps = job.get('steps') or []
        broken = [step['name'] for step in steps if step.get('conclusion') == 'failure']
        if result in ('timed_out', 'startup_failure') and not broken:
            continue
        if broken and all(step in TRANSFER_STEPS for step in broken):
            continue
        marked = any(s['name'] == 'Подтверждено прерывание теста' and s.get('conclusion') == 'success' for s in steps)
        if (marked and len(broken) == 1 and (broken[0] in ('Чистая установка, протоколы, бэкап, восстановление и откат',
                                                       'Подготовить тестовые клиенты для всех стендов')
                                             or broken[0].startswith('Самостоятельные наборы '))):
            continue
        if len(broken) > 1 or not lost_runner(job):
            return False
    return bool(failed)


def read_api(route):
    def request():
        p = subprocess.run(['gh', 'api', route], capture_output=True, timeout=30)
        if p.returncode:
            raise RuntimeError('GitHub API read failed')
        return json.loads(p.stdout)
    return retrying(request, errors=(RuntimeError, subprocess.TimeoutExpired))


def main():
    repo = os.environ['GITHUB_REPOSITORY']
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    original = event['workflow_run']
    if repo != PUBLIC_REPO or event['repository'].get('private') is not False or original.get('head_branch') not in ('dev', 'master'):
        return
    run_id = original['id']
    if type(run_id) is not int or run_id < 1:
        raise ValueError('invalid workflow run ID')
    base = '/repos/' + repo
    run_path = f'{base}/actions/runs/{run_id}'
    ref_path = base + '/git/ref/heads/' + original['head_branch']
    def still_current():
        ref = read_api(ref_path)['object']['sha']
        live = read_api(run_path)
        return (live.get('id') == run_id and live.get('head_branch') == original['head_branch']
                and eligible(original, repo, ref) and eligible(live, repo, ref))
    if not still_current():
        return
    jobs = []
    page = 1
    while True:
        group = read_api(f'{run_path}/attempts/1/jobs?per_page=100&page={page}')
        rows = group['jobs']
        jobs.extend(rows)
        if len(jobs) >= group['total_count']:
            break
        if not rows:
            raise RuntimeError('incomplete job list')
        page += 1

    def lost_runner(job):
        pattern = r'https://api\.github\.com/repos/' + re.escape(repo) + r'/check-runs/([0-9]+)'
        check = re.fullmatch(pattern, job.get('check_run_url') or '')
        if not check:
            return False
        notes = read_api(f'{base}/check-runs/{check[1]}/annotations?per_page=100')
        if len(notes) >= 100:
            return False  # An incomplete annotation list cannot identify the sole cause.
        failures = [n for n in notes if n.get('annotation_level') == 'failure']
        return bool(failures) and all(n.get('path') == '.github' and n.get('message', '').lower().startswith(RUNNER_MESSAGES)
                                      for n in failures)

    if not recoverable(jobs, lost_runner) or not still_current():
        return
    # Mutating request is sent once. A concurrent manual retry can win the race.
    try:
        result = subprocess.run(['gh', 'api', '--method', 'POST', run_path + '/rerun-failed-jobs'], capture_output=True, timeout=45)
        acknowledged = result.returncode == 0
    except subprocess.TimeoutExpired:
        acknowledged = False
    if not acknowledged and still_current():
        raise RuntimeError('GitHub did not start the retry')
    print(f'Requested one retry of interrupted jobs in run {run_id}')


if __name__ == '__main__':
    main()
