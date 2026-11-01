#!/usr/bin/env python3
"""Calibration: the auditor must reject changed/missing quantities and premises."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

here=Path(__file__).resolve().parent
cases=['changed-byte','missing-row','lost-Tape-unknown','lost-Shout-unknown','missing-link','mismatched-linked-artifact']
reports=[]
for case in cases:
    with tempfile.TemporaryDirectory(dir=here) as temp:
        dest=Path(temp)
        for name in ['audit.py','check-shout-codec-size.py','published-run-j.md','linked-pages.json']:
            shutil.copyfile(here/name,dest/name)
        page=(dest/'published-run-j.md').read_text()
        rows=json.loads((dest/'linked-pages.json').read_text())
        if case=='changed-byte': page=page.replace('[905,316]','[905,317]')
        elif case=='missing-row':page='\n'.join(s for s in page.splitlines() if not s.startswith('| RAM |'))+'\n'
        elif case=='lost-Tape-unknown':page=page.replace('F128 outer weighting','F256 outer weighting')
        elif case=='lost-Shout-unknown':page=page.replace('after lookup coefficients','before lookup coefficients')
        elif case=='missing-link':rows[0]['status']='missing'
        elif case=='mismatched-linked-artifact':rows[0]['page']['text']=rows[0]['page']['text'].replace('905316','905317')
        (dest/'published-run-j.md').write_text(page)
        (dest/'linked-pages.json').write_text(json.dumps(rows))
        proc=subprocess.run(['python3',str(dest/'audit.py'),*sys.argv[1:]],capture_output=True,text=True)
        if proc.returncode==0:raise SystemExit('AUDIT_CALIBRATION_FAILED '+case)
        # A missing dependency or arbitrary crash does not calibrate the ruler.
        line=proc.stderr.strip().splitlines()[-1]
        expected={'changed-byte':'published total row','missing-row':'published byte table shape',
          'lost-Tape-unknown':'required unknown invisible: F128 outer weighting',
          'lost-Shout-unknown':'required unknown invisible: after lookup coefficients',
          'missing-link':'published destination missing','mismatched-linked-artifact':'published file/Git mismatch:'}[case]
        if expected not in line:raise SystemExit('UNEXPECTED_CALIBRATION_FAILURE '+case+': '+line)
        reports.append({'case':case,'exit':proc.returncode,'reason':line})
(here/'calibration.json').write_text(json.dumps({'positive':'full audit PASS with evidence edits required','negative':reports},indent=2)+'\n')
print('AUDIT_CALIBRATION_PASS',len(reports),'degraded evidence variants rejected for the expected reason')
