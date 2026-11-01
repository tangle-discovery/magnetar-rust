#!/usr/bin/env python3
"""Avoid zeroing/copying runtime schedules; only round8..63 are consumed."""
from pathlib import Path
import runpy,re
HERE=Path(__file__).resolve().parent
runpy.run_path(str(HERE/'generate-shared-schedule.py'))
OUT=HERE/'sparse-schedule';OUT.mkdir(exist_ok=True)
BASE=HERE/'shared-schedule'
s=(BASE/'words.rs').read_text()
s=s.replace('let mut schedule = [[0u32;64];3];','let mut schedule = core::mem::MaybeUninit::<[[u32;64];3]>::uninit();\n    let schedule_ptr = schedule.as_mut_ptr().cast::<u32>();')
s=re.sub(r'schedule\[(\d)\]\[(\d+)\] = (n\d+);',lambda m:f'unsafe {{ schedule_ptr.add({64*int(m[1])+int(m[2])}).write({m[3]}); }}',s)
s=s.replace('let mut output = [[0u32;8];3];','let mut output = core::mem::MaybeUninit::<[[u32;8];3]>::uninit();\n    let output_ptr = output.as_mut_ptr().cast::<u32>();')
s=s.replace('merkle_seed_scheduled(output[i].as_mut_ptr(), schedule[i].as_ptr(), prefix.as_ptr());','merkle_seed_scheduled(output_ptr.add(8*i), schedule_ptr.add(64*i), prefix.as_ptr());')
s=s.replace('    output\n}', '    // Assembly writes all24 output words; reads only initialized schedule slots8..63.\n    unsafe { output.assume_init() }\n}')
(OUT/'words.rs').write_text(s)
for f in ['main.rs','pair.S']:(OUT/f).write_bytes((BASE/f).read_bytes())
print(OUT)
