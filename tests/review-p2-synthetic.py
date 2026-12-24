"""Exercise the existing parser on synthetic files only; never reads a user log."""
from pathlib import Path
import tempfile,json,subprocess,sys,hashlib
parser=Path(__file__).resolve().parents[1]/'tools/p2-parse.py'
results=[]
for case,line in [
 ('normal_candidate','{"api_key":"SYNTHETIC-CANDIDATE-NOT-A-CREDENTIAL"}'),
 ('neighbor_public_field','{"sender_key":"pub","api_key":"SYNTHETIC-CANDIDATE-NOT-A-CREDENTIAL"}'),
 ('generic_session_id','{"session_id":"SYNTHETIC-CANDIDATE-NOT-A-CREDENTIAL"}')]:
 with tempfile.TemporaryDirectory(prefix='p2-review-') as tmp:
  d=Path(tmp);(d/'audit/raw').mkdir(parents=True);(d/'audit/evidence').mkdir(parents=True)
  src=d/'synthetic.json';src.write_text(line+'\n')
  needle='SYNTHETIC-CANDIDATE-NOT-A-CREDENTIAL';start=line.index(needle)+1;end=start+len(needle)-1
  row={'File':str(src),'RuleID':'generic-api-key','StartLine':1,'EndLine':1,'StartColumn':start,'EndColumn':end,'Secret':'REDACTED','Match':'REDACTED'}
  (d/'audit/raw/P2-synthetic.raw.json').write_text(json.dumps([row]))
  p=subprocess.run([sys.executable,str(parser)],cwd=d,capture_output=True,text=True,timeout=20,check=True)
  head=(d/'audit/evidence/P2-aggregate.txt').read_text().splitlines()[0]
  results.append({'case':case,'summary':head})
print(json.dumps({'parser_sha256':hashlib.sha256(parser.read_bytes()).hexdigest(),'scope':'synthetic parser inputs only; no scanner or personal data','cases':results},indent=2))
