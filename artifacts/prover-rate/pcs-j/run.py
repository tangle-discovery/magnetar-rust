#!/usr/bin/env python3
"""Run isolated native diagnostics sequentially; never a performance acceptance gate."""
import hashlib, json, os, platform, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(os.environ.get('PCS_J_OUT', ROOT / 'artifacts/prover-rate/pcs-j')).resolve()
OUT.mkdir(parents=True, exist_ok=True)
os.chdir(ROOT)
env = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', RUSTC_WRAPPER='')
env['PCS_J_OUT'] = str(OUT)
def run(name, argv, extra=None):
    start = time.time()
    with (OUT / (name+'.log')).open('w') as f:
        p = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, env=env | (extra or {}))
    record = dict(name=name, argv=argv, env={k: v for k,v in env.items() if k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS','RUSTC_WRAPPER']}, extra=extra, exit=p.returncode, wall_s=time.time()-start)
    with (OUT/'commands.jsonl').open('a') as f: f.write(json.dumps(record)+'\n')
    print(json.dumps(record), flush=True)
    if p.returncode: raise SystemExit(p.returncode)
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
binpath = 'target/release/examples/pcs_diagnostic_j'
run('build-final',['cargo','build','--release','--offline','--locked'])
run('probe-build-final',['cargo','build','--release','--offline','--locked','--example','pcs_diagnostic_j'])
run('selfcheck-final',['bash','scripts/selfcheck.sh'])
run('prepared-rejections',['cargo','test','--release','--offline','--locked','-p','mprove','--lib','prepared_pcs_early_vs_roundtrip_and_rejections','--','--nocapture'])
run('mosaic-e2e',['cargo','test','--release','--offline','--locked','-p','mpcs','--test','mosaic_pcs_e2e'])
files = [binpath, 'target/release/magnetar-prove', 'guests/scale/bin/fibonacci-scale.e14.elf', 'crates/mprove/examples/pcs_diagnostic_j.rs', 'Cargo.lock']
receipt = dict(utc=time.strftime('%FT%TZ',time.gmtime()), hostname=platform.node(), boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), uname=list(platform.uname()), source=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(), baseline='9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed', diff=subprocess.check_output(['git','diff','--stat','9d14b0f'],text=True), cpuinfo=Path('/proc/cpuinfo').read_text().split('\n\n')[0], cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(), memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(), files={p:sha(p) for p in files}, rustc=subprocess.check_output(['/opt/cache/cargo/bin/rustc','-Vv'],text=True), unsafe_baseline=True)
(OUT/'identity.json').write_text(json.dumps(receipt,indent=2)+'\n')
for n in [18,20]:
    for mode in ['material','stream']:
        run(f'matrix-{n}-{mode}',[binpath,'matrix',str(n),mode])
        if n == 20:
            (OUT/f'final-matrix-20-{mode}.log').write_bytes((OUT/f'matrix-{n}-{mode}.log').read_bytes())
for l,cap in [(22,25),(24,25),(24,20)]:
    run(f'batch-{l}-{cap}',[binpath,'batch',str(l),str(cap)])
run('batch-final-rejections',[binpath,'batch','22','25'])
(OUT/'seed.bin').write_bytes(bytes(32))
run('true-e14', ['python3','benches/prover-profile/measure.py','--out',str(OUT/'true-e14'),'--','target/release/magnetar-prove','--program','guests/scale/bin/fibonacci-scale.e14.elf','--input',str(OUT/'seed.bin'),'--cycles','16384','--proof',str(OUT/'proof-e14.bin'),'--public',str(OUT/'public-e14.json')],dict(MAGNETAR_TIMING='1',MAGNETAR_RSS='1',MAGNETAR_MOSAIC_DEBUG='1'))
run('preprocess-e14',['target/release/magnetar-preprocess','--program','guests/scale/bin/fibonacci-scale.e14.elf','--vk',str(OUT/'vk-e14.bin')])
run('verify-e14',['target/release/magnetar-verify','--vk',str(OUT/'vk-e14.bin'),'--cycles','16384','--proof',str(OUT/'proof-e14.bin'),'--public',str(OUT/'public-e14.json')])
run('repeat-e14', ['python3','benches/prover-profile/measure.py','--out',str(OUT/'repeat-e14'),'--','target/release/magnetar-prove','--program','guests/scale/bin/fibonacci-scale.e14.elf','--input',str(OUT/'seed.bin'),'--cycles','16384','--proof',str(OUT/'repeat-proof-e14.bin'),'--public',str(OUT/'repeat-public-e14.json')],dict(MAGNETAR_TIMING='1',MAGNETAR_RSS='1',MAGNETAR_MOSAIC_DEBUG='1'))
(OUT/'output-e14.bin').write_bytes(bytes.fromhex(json.loads((OUT/'public-e14.json').read_text())['output']))
run('tape-e14',[binpath,'tape','guests/scale/bin/fibonacci-scale.e14.elf','16384',str(OUT/'output-e14.bin')])
for lt in [14,20]:
    run(f'geometry-a6-t{lt}',[binpath,'geometry','6',str(lt),'3'])
run('analysis',['python3','artifacts/prover-rate/pcs-j/analyze.py'])
print('PCS_DIAGNOSTICS_COMPLETE unsafe-baseline; redesign gains UNKNOWN',flush=True)
