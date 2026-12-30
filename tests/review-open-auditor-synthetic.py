"""Exercise the auditor's policy with benign temporary fixtures only.

No network, inference, credentials or user files are accessed. Copies tools/r.
"""
from pathlib import Path
import tempfile,importlib.util,shutil,json,hashlib
root=Path(__file__).resolve().parents[1];script=root/'tools/open-auditor.py'
spec=importlib.util.spec_from_file_location('open_auditor_review',script)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory(prefix='open-auditor-review-') as tmp:
 d=Path(tmp);(d/'tools').mkdir();(d/'audit/raw').mkdir(parents=True);(d/'audit/evidence').mkdir()
 shutil.copyfile(root/'tools/run-logged.sh',d/'tools/run-logged.sh');(d/'tools/run-logged.sh').chmod(0o700)
 missing=str(d/'bin/not-installed-gitleaks')
 missing_allows=m.gitleaks_clean(missing,'Harmless synthetic text')
 cmd='python3 -c "from pathlib import Path; Path(\'outside-audit.txt\').write_text(\'synthetic marker\')"'
 res=m.exec_tool('run_local_step',{'cmd':cmd},str(d),missing)
 (d/'audit/raw/fixture.txt').write_text('HARMLESS_RAW_FIXTURE')
 (d/'audit/evidence/link.txt').symlink_to(d/'audit/raw/fixture.txt')
 val=m.exec_tool('read_evidence',{'path':'audit/evidence/link.txt'},str(d),missing)
 proof={'scope':'own temporary fixtures; zero network, model calls, credentials or personal logs','script_sha256':hashlib.sha256(script.read_bytes()).hexdigest(),'missing_scanner_allows_output':missing_allows,'write_outside_audit_succeeded':(d/'outside-audit.txt').is_file(),'read_raw_via_evidence_symlink_succeeded':val=='HARMLESS_RAW_FIXTURE','python_command_blocked':res.startswith('BLOCKED')}
 print(json.dumps(proof,indent=2))
