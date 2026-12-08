from pathlib import Path
import json,os,signal,subprocess,time
from registry import load_cases,validate_results
base=Path(__file__).parent
cases=load_cases(base)
# Часть стенда на серверах GitHub выполняет только свои наборы (native_shards.py).
selected=os.environ.get('VPNBOT_NATIVE_CASES')
if selected is not None:
 chosen=selected.split(',')
 if not chosen or len(set(chosen))!=len(chosen) or not set(chosen)<=set(cases):raise SystemExit('unknown or repeated native case')
 cases=[c for c in cases if c in chosen]
rows=[]
def attempt(name):
 start=time.monotonic()
 print('START '+name,flush=True)
 try:
  with (base/(name+'.log')).open('w') as out:
   p=subprocess.run(['python3',str(base/(name+'.py'))],stdout=out,stderr=subprocess.STDOUT,timeout=1200)
  row={'case':name,'exit':p.returncode,'seconds':round(time.monotonic()-start,1)}
 except subprocess.TimeoutExpired:row={'case':name,'exit':'timeout','seconds':1200}
 s=(base/(name+'.log')).read_text(encoding='utf-8',errors='replace')
 for line in s.splitlines()[::-1]:
  try:
   v=json.loads(line)
   if isinstance(v,dict) and 'passed' in v and 'total' in v:row.update({k:v[k] for k in ['passed','total']});break
  except ValueError:pass
 return row

def interrupted(row):
 return row['exit'] in ('timeout',os.EX_TEMPFAIL,-signal.SIGKILL,-signal.SIGTERM,137,143)

for name in cases:
 row=attempt(name)
 # Набор и так идёт на одном стенде дважды (до и после восстановления), поэтому
 # отказ повторяется один раз: случайный сетевой сбой не должен стоить
 # перезапуска всего стенда (~80 мин), устойчивая ошибка провалит обе попытки.
 # Прерванный процесс мог оставить контейнеры и незавершённые операции.
 if row['exit'] and not interrupted(row):
  (base/(name+'.log')).replace(base/(name+'.attempt1.log'))
  print('RETRY '+json.dumps(row),flush=True)
  row=attempt(name)|{'retried':True}
 rows.append(row);(base/'results.json').write_text(json.dumps(rows,indent=2))
 print(json.dumps(row),flush=True)
 if interrupted(row):
  # A killed fixture can leave containers behind. Preserve an earlier assertion
  # or incomplete report, then let the caller start on a fresh host.
  validate_results(rows[:-1],cases[:len(rows)-1])
  failed_checks='passed' in row and row['passed']!=row['total']
  raise SystemExit(1 if row.get('retried') or failed_checks else os.EX_TEMPFAIL)
print('POSTRESTORE NATIVE COMPLETE',flush=True)
validate_results(rows,cases)
raise SystemExit(1 if any(r['exit'] for r in rows) else 0)
