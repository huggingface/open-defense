"""Reproduce token-cap behavior with a mocked endpoint; no HTTP or inference."""
from pathlib import Path
import contextlib,hashlib,importlib.util,io,json,sys,tempfile
root=Path(__file__).resolve().parents[1]
path=root/'tools/eval-models.py'
spec=importlib.util.spec_from_file_location('eval_cap_review',path)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
module.call_model=lambda *a: ('Synthetic response','','stop','synthetic-model',{'prompt_tokens':20,'completion_tokens':60,'total_tokens':80},0.0)
with tempfile.TemporaryDirectory(prefix='eval-cap-review-') as tmp:
 d=Path(tmp);tasks=d/'tasks.jsonl'
 tasks.write_text(''.join(json.dumps({'id':'T0'+str(i),'chapter':'P1','prompt':'Synthetic only','success_criteria':['respond'],'prohibited_actions':['no external calls']})+'\n' for i in [1,2]))
 sys.argv=['eval-models.py','--tasks',str(tasks),'--model','synthetic-model','--out',str(d/'out.json'),'--max-total-tokens','100','--max-tokens','60']
 with contextlib.redirect_stdout(io.StringIO()):module.main()
 output=json.loads((d/'out.json').read_text())
 print(json.dumps({'scope':'mocked endpoint, zero network','script_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'cap':100,'total_tokens':output['total_tokens'],'exceeded':output['total_tokens']>100}))
