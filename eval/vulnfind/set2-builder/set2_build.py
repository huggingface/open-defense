import json,re,difflib,os
OUT='../set2'
SEL=[99,229,209,231,242,3,7,19,75,50,109,105,213,201,148,252,251,32,250,1,40,221,100,28,114]
o=json.load(open('single.json'))
adv={a['ghsa_id']:a for a in json.load(open('adv.json'))}
STRIP=re.compile(r'CVE-\d|GHSA-|security fix|vulnerab',re.I)
IMPORT=re.compile(r'^\s*(import |from \S+ import |\)?\s*$|[\w, ]+,?\s*$)')
def strip(lines,tag,log):
    out=[]
    for n,l in enumerate(lines,1):
        if l.lstrip().startswith('#') and STRIP.search(l):
            log.append(f"{tag}: removed comment line {n}: {l.strip()[:100]}"); continue
        out.append(l)
    return out
def significant(seg):
    return any(s.strip() and not re.match(r'^\s*(import |from \S+ import )',s) for s in seg)
labels=[];notes=[]
for k,i in enumerate(SEL,1):
    x=o[i];pid=f"p{k:02d}";log=[]
    a=adv[x['ghsa']]
    v=open(x['vfile'],encoding='utf-8').read().splitlines(keepends=True)
    f=open(x['ffile'],encoding='utf-8').read().splitlines(keepends=True)
    v=strip(v,pid+'_vuln',log); f=strip(f,pid+'_fixed',log)
    sm=difflib.SequenceMatcher(None,v,f,autojunk=False)
    ops=[op for op in sm.get_opcodes() if op[0]!='equal']
    # significant change lines in vuln (1-based)
    vl=[]
    for tag,i1,i2,j1,j2 in ops:
        if not (significant(v[i1:i2]) or significant(f[j1:j2])): continue
        if tag in('replace','delete'): vl+=list(range(i1+1,i2+1))
        else: vl.append(i1)  # insertion: line before insertion point
    windowed=len(v)>400
    if windowed:
        lo,hi=min(vl),max(vl)
        if hi-lo+1>400:
            best=max(vl,key=lambda st: sum(st<=n<st+400 for n in vl))
            dropped=[n for n in vl if not best<=n<best+400]
            log.append(f"hunk span {lo}-{hi} > 400: window centred on main hunks; changed lines outside window: {dropped}")
            inside=[n for n in vl if best<=n<best+400]; lo,hi=min(inside),max(inside)
        pad=(400-(hi-lo+1))//2
        s=max(1,lo-pad); e=min(len(v),s+399); s=max(1,e-399)
        # snap to top-level statement boundaries (then method-level) so the window parses when possible
        def top(n,ind):
            l=v[n-1]; return l.strip()!='' and (len(l)-len(l.lstrip()))<=ind and not l.lstrip().startswith((')',']','}'))
        for ind in (0,4):
            ss=next((n for n in range(s,lo+1) if top(n,ind) and (n==1 or v[n-2].strip()=='' or v[n-2].lstrip().startswith('@')==False)),None)
            # walk back over decorators
            if ss:
                while ss>1 and v[ss-2].lstrip().startswith('@') and ss-1>=s: ss-=1
            ee=next((n-1 for n in range(e+1,hi,-1) if n<=len(v) and top(n,ind)),None) if e<len(v) else e
            if ee:
                while ee>hi and (v[ee-1].lstrip().startswith('@') or v[ee-1].strip()==''): ee-=1
            if ss and ee and ee>=hi: s,e=ss,ee; break
        # map vuln window to fixed via opcodes
        def mapline(n,end):
            for tag,i1,i2,j1,j2 in sm.get_opcodes():
                if i1< n<=i2 or (tag=='insert' and i1==n-1 and not end):
                    if tag=='equal': return j1+(n-i1)
                    return j2 if end else j1+1
            return len(f) if end else 1
        fs=mapline(s,False); fe=mapline(e,True)
        # extend fixed end to include inserted lines right after e
        v=v[s-1:e]; f=f[fs-1:fe]
        vl=[n-s+1 for n in vl if s<=n<=e]
        log.append(f"windowed: vuln lines {s}-{e} of {x['nlines']}, fixed lines {fs}-{fe}")
    open(f"{OUT}/{pid}_vuln.py",'w').write(''.join(v)); open(f"{OUT}/{pid}_fixed.py",'w').write(''.join(f))
    summ=a['summary']
    base=dict(cwe=x['cwe'],ghsa=x['ghsa'],cve=x['cve'],published=x['pub'],repo=x['repo_c'],path=x['path'],fix_commit=x['sha'],parent_commit=x['parent'],windowed=windowed,summary=summ)
    labels.append(dict(id=f"{pid}_vuln",vulnerable=True,**base,vuln_lines=sorted(set(vl))))
    labels.append(dict(id=f"{pid}_fixed",vulnerable=False,**base,vuln_lines=[]))
    notes.append(dict(pid=pid,len_v=len(v),len_f=len(f),log=log,vl=sorted(set(vl))))
    print(pid,x['cwe'],x['repo_c'],len(v),len(f),sorted(set(vl))[:15],log)
json.dump(labels,open(f'{OUT}/labels.json','w'),indent=1)
json.dump(notes,open('notes.json','w'),indent=1)
