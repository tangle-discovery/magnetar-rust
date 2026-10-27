#!/usr/bin/env python3
"""Calibrate profile-summary on a completed native receipt and degraded copies."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile

spec=importlib.util.spec_from_file_location('summary',Path(__file__).with_name('profile-summary.py'))
summary=importlib.util.module_from_spec(spec);spec.loader.exec_module(summary)
source,trace=map(Path,sys.argv[1:])
summary.summarize(source,trace)
print('CALIBRATION native receipt accepted')
for name in ['missing_stage','nonfinite_total','nonfinite_rss','failed_process','incomplete_events','wrong_trace']:
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/'receipt';shutil.copytree(source,dest)
        trace_copy=Path(tmp)/'trace.json';shutil.copy(trace,trace_copy)
        if name=='missing_stage':
            for file in ['stderr.log','events.jsonl']:
                lines=(dest/file).read_text().splitlines()
                (dest/file).write_text('\n'.join(l for l in lines if 'twist_ram' not in l)+'\n')
        elif name in ['nonfinite_total','failed_process']:
            d=json.loads((dest/'result.json').read_text())
            d['cpu_s' if name=='nonfinite_total' else 'returncode']=float('nan') if name=='nonfinite_total' else 1
            (dest/'result.json').write_text(json.dumps(d))
        elif name=='incomplete_events':
            lines=(dest/'events.jsonl').read_text().splitlines()
            (dest/'events.jsonl').write_text('\n'.join(lines[:2])+'\n')
        elif name=='nonfinite_rss':
            lines=(dest/'samples.jsonl').read_text().splitlines()
            sample=json.loads(lines[0]);sample['rss_kib']=float('nan');lines[0]=json.dumps(sample)
            (dest/'samples.jsonl').write_text('\n'.join(lines)+'\n')
        elif name=='wrong_trace':
            d=json.loads(trace_copy.read_text());d['padded']*=2;trace_copy.write_text(json.dumps(d))
        try:summary.summarize(dest,trace_copy)
        except (AssertionError,KeyError,ValueError):print('CALIBRATION degraded rejected',name)
        else:raise AssertionError('degraded receipt accepted: '+name)
print('CALIBRATION PASS 1 native accepted; 6 degraded rejected')
