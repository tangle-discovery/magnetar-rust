#!/usr/bin/env python3
"""Full candidate gate without replacing the frozen production guest."""
import argparse,hashlib,json,os,pathlib,subprocess,time
ROOT=pathlib.Path(__file__).resolve().parents[3]
HERE=pathlib.Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    ap=argparse.ArgumentParser();ap.add_argument('arm',choices=['clean','dirty','mixed']);a=ap.parse_args()
    folder=HERE/a.arm;program=folder/'build/guest.elf';raw=folder/'build/guest.raw.elf';rows=[]
    env=os.environ.copy();env['PATH']='/opt/cache/cargo/bin:'+env['PATH'];env['RUSTC_WRAPPER']='';env['RAYON_NUM_THREADS']='8'
    def run(label,cmd,expected=0,extra=None,timeout=600):
        e=env.copy();e.update(extra or {});start=time.monotonic()
        p=subprocess.run([str(x) for x in cmd],cwd=ROOT,env=e,text=True,capture_output=True,timeout=timeout)
        row={'label':label,'command':[str(x) for x in cmd],'returncode':p.returncode,'expected_exit':expected,'stdout':p.stdout,'stderr':p.stderr,'elapsed_s':time.monotonic()-start};rows.append(row)
        (folder/'checkpoint.json').write_text(json.dumps({'status':'in-progress','rows':rows},indent=2)+'\n')
        if p.returncode!=expected:raise RuntimeError(label+' failed: '+p.stderr[-2000:])
        print(label+' exit='+str(p.returncode),flush=True)
    run('locked-offline',['cargo','build','--release','--offline','--locked'])
    run('source-rebuild',['bash','benches/merkle-e/build.sh',folder/'rebuild'],extra={'MERKLE_SOURCE':str(folder/'main.rs')})
    if (folder/'rebuild/guest.elf').read_bytes()!=program.read_bytes():raise RuntimeError('source rebuild identity differs')
    for label,corpus in [('matched8',HERE.parent/'baseline/run/seeds.json'),('holdout37',HERE.parent/'wide-word/holdout37-seeds.json')]:
        run(label,['python3','benches/merkle-e/measure.py','--elf',program,'--raw',raw,'--out',folder/label,'--seeds',corpus,'--source',folder/'main.rs','--source',folder/'graph.rs','--qemu'])
    run('production-fips',['python3','scripts/reference-fips.py','--out',folder/'production-fips.json'])
    # A source-local view of the same production SHA/Keccak plus this candidate.
    view=folder/'fips-view';(view/'guests').mkdir(parents=True,exist_ok=True)
    for n in ['sha256','keccak-f1600','sha256-merkle-path']:
        dest=view/'guests'/f'{n}.elf';dest.unlink(missing_ok=True);dest.symlink_to(program if n=='sha256-merkle-path' else ROOT/'guests'/f'{n}.elf')
    for n in ['docs','target']:
        dest=view/n
        if not dest.exists():dest.symlink_to(ROOT/n)
    run('candidate-fips',['python3','scripts/reference-fips.py','--repo',view,'--out',folder/'candidate-fips.json'])
    native=folder/'native';native.mkdir(exist_ok=True)
    seed=bytes.fromhex(json.loads((HERE.parent/'baseline/run/seeds.json').read_text())['fresh-bits-3']);(native/'input.bin').write_bytes(seed)
    bin=ROOT/'target/release'
    run('preprocess',[bin/'magnetar-preprocess','--program',program,'--vk',native/'vk.bin'])
    run('prove32768',[bin/'magnetar-prove','--program',program,'--input',native/'input.bin','--cycles','32768','--proof',native/'proof.bin','--public',native/'public.json'])
    run('native-controls',['python3','benches/merkle-e/native_controls.py','--dir',native,'--cycles','32768'])
    for n in ['strict-proof.bin','strict-public.json']:(native/n).unlink(missing_ok=True)
    run('strict4096',[bin/'magnetar-prove','--program',program,'--input',native/'input.bin','--cycles','4096','--proof',native/'strict-proof.bin','--public',native/'strict-public.json'],expected=1)
    if (native/'strict-proof.bin').exists() or (native/'strict-public.json').exists() or 'guest did not halt within requested --cycles 4096' not in rows[-1]['stderr']:raise RuntimeError('strict failure ruler differs')
    run('merkle-selfcheck',['bash','scripts/selfcheck.sh'],expected=1,extra={'GUEST_ELF':str(program),'GUEST_ELF2':str(ROOT/'guests/sha256.elf')})
    report={'status':'checked-partial-over4096','commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_sha256':{str(p.relative_to(ROOT)):sha(p) for p in [folder/'main.rs',folder/'graph.rs',HERE/'generate.py',HERE/'check_candidate.py']},'elf_sha256':sha(program),'input_sha256':hashlib.sha256(seed).hexdigest(),'production_elves':{n:sha(ROOT/'guests'/f'{n}.elf') for n in ['sha256-merkle-path','sha256','keccak-f1600']},'host':os.uname().nodename,'cpu_model':next(x for x in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),'cpu_max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'rows':rows}
    (folder/'checkpoint.json').write_text(json.dumps(report,indent=2)+'\n');print('CANDIDATE_CONTROLS_PASS strict4096=False production_frozen=True')
if __name__=='__main__':main()
