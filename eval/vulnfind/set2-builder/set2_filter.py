import json,re,os
PREF={22,23,36,918,94,95,79,862,863,78,77,88,639,287,306,502,1333,73,74,89,601,611,352,285,284,470,93,117,1336,434,915,290,346,347,943,59,91,643,90,113,644}
def is_src(fn):
    l=fn.lower()
    if not l.endswith('.py'): return False
    if re.search(r'(^|/)(tests?|testing|docs?|examples?|benchmarks?)/',l) or re.search(r'(^|/)test_[^/]*$|_test\.py$|conftest\.py$',l): return False
    if l.endswith(('setup.py','version.py','__version__.py','_version.py')): return False
    return True
def other_code(fn):
    l=fn.lower()
    return l.endswith(('.js','.ts','.tsx','.jsx','.c','.cpp','.h','.rs','.go','.svelte','.vue','.pyx'))  and not re.search(r'test',l)
rows=json.load(open('cand.json'))
out=[]
for r in rows:
    cw=[int(c.split('-')[1]) for c in r['cwes']]
    if not cw or cw[0] not in PREF: continue
    for u in r['commits']:
        m=re.search(r'github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})',u)
        repo,sha=m.groups();fn=f"commits/{repo.replace('/','__')}__{sha}.json"
        if not os.path.exists(fn): continue
        d=json.load(open(fn))
        src=[f for f in d['files'] if is_src(f['filename'])]
        oth=[f for f in d['files'] if other_code(f['filename'])]
        if len(src)==1 and not oth and len(d['parents'])==1 and src[0]['status']=='modified' and src[0]['patch']:
            out.append(dict(r,repo_c=repo,sha=d['sha'],parent=d['parents'][0],path=src[0]['filename'],add=src[0]['additions'],dele=src[0]['deletions'],cwe=cw[0],nfiles=len(d['files'])))
            break
print(len(out))
json.dump(out,open('single.json','w'),indent=1)
for o in out: print(o['pub'],o['cwe'],o['repo_c'],o['path'],o['add'],o['dele'],o['summary'][:70])
