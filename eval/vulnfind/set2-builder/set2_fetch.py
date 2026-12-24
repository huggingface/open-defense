import json,re,subprocess,os,sys
from concurrent.futures import ThreadPoolExecutor
PREF={22,23,36,918,94,95,79,862,863,78,77,88,639,287,306,502,1333,73,74,89,601,611,352,285,284,470,93,117,1336,434,915,290,346,347,943,59,91,643,90,113,644}
rows=json.load(open('cand.json'))
jobs=set()
for r in rows:
    cw=[int(c.split('-')[1]) for c in r['cwes']]
    if not cw or cw[0] not in PREF: continue
    for u in r['commits']:
        m=re.search(r'github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})',u)
        jobs.add((m.group(1),m.group(2)))
print(len(jobs))
def f(j):
    repo,sha=j;fn=f"commits/{repo.replace('/','__')}__{sha}.json"
    if os.path.exists(fn): return
    p=subprocess.run(['gh','api',f'repos/{repo}/commits/{sha}'],capture_output=True,text=True)
    if p.returncode==0:
        d=json.loads(p.stdout)
        d={'sha':d['sha'],'parents':[x['sha'] for x in d['parents']],'msg':d['commit']['message'][:500],'files':[{k:x.get(k) for k in ('filename','status','additions','deletions','patch')} for x in d.get('files',[])]}
        json.dump(d,open(fn,'w'))
    else: open(fn+'.err','w').write(p.stderr)
with ThreadPoolExecutor(8) as ex: list(ex.map(f,jobs))
