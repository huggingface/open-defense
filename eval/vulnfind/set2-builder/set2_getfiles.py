import json,subprocess,os,base64,urllib.parse
from concurrent.futures import ThreadPoolExecutor
out=json.load(open('single.json'))
def get(repo,path,ref):
    fn=f"files/{repo.replace('/','__')}__{ref}__{path.replace('/','__')}"
    if os.path.exists(fn): return fn
    p=subprocess.run(['gh','api','-H','Accept: application/vnd.github.raw',f'repos/{repo}/contents/{urllib.parse.quote(path)}?ref={ref}'],capture_output=True)
    if p.returncode==0: open(fn,'wb').write(p.stdout); return fn
    return None
def f(o):
    a=get(o['repo_c'],o['path'],o['parent']); b=get(o['repo_c'],o['path'],o['sha'])
    o['vfile']=a;o['ffile']=b
    o['nlines']=len(open(a,'rb').read().splitlines()) if a else None
    return o
with ThreadPoolExecutor(8) as ex: out=list(ex.map(f,out))
json.dump(out,open('single.json','w'),indent=1)
for o in out: print(o['pub'],o['cwe'],o['repo_c'][:30],o['path'][-40:],o['add'],o['dele'],o['nlines'],o['summary'][:60],sep=' | ')
