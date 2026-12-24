"""A lockfile location and upstream CVSS must not establish local reachability."""
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PARSER=Path(__file__).resolve().parents[1]/'tools/p4-parse.py'

def fixture(path):
 return {'results':[{'source':{'path':path},'packages':[{'package':{'name':'synthetic-dependency','version':'1.0'},'groups':[{'ids':['DEMO-ADVISORY'],'max_severity':'9.1'}],'vulnerabilities':[{'id':'DEMO-ADVISORY','database_specific':{'severity':'CRITICAL'}}]}]}]}

class ReachabilityEvidenceTest(unittest.TestCase):
 def run_parser(self,data):
  with tempfile.TemporaryDirectory(prefix='p4-reachability-test-') as tmp:
   root=Path(tmp);(root/'audit/raw').mkdir(parents=True)
   if data is not None:(root/'audit/raw/P4-osv-1.raw.json').write_text(json.dumps(data))
   output=subprocess.check_output([sys.executable,str(PARSER)],cwd=root,text=True)
   return list(csv.DictReader(io.StringIO(output),delimiter='\t'))

 def test_cache_location_does_not_prove_inactivity(self):
  row=self.run_parser(fixture('/home/synthetic/.cache/running-service/package-lock.json'))[0]
  self.assertEqual(row['location_hint'],'cache_or_tmp')
  self.assertEqual(row['reachability'],'UNKNOWN')
  self.assertEqual(row['advisory_severity'],'CRITICAL')
  self.assertEqual(row['max_cvss'],'9.1')

 def test_ordinary_repo_location_does_not_prove_exploitability(self):
  row=self.run_parser(fixture('/srv/synthetic-app/package-lock.json'))[0]
  self.assertEqual(row['location_hint'],'other_path')
  self.assertEqual(row['reachability'],'UNKNOWN')
  self.assertNotIn('severity',row)

 def test_missing_database_is_not_a_clean_result(self):
  row=self.run_parser({'status':'not_checked','reason':'missing_osv_db'})[0]
  self.assertEqual(row['source'],'NOT_CHECKED')
  self.assertEqual(row['reachability'],'UNKNOWN')

 def test_no_reports_is_not_a_clean_result(self):
  row=self.run_parser(None)[0]
  self.assertEqual(row['source'],'NOT_CHECKED')
  self.assertEqual(row['reachability'],'UNKNOWN')

if __name__=='__main__':unittest.main()
