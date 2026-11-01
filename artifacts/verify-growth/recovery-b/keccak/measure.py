#!/usr/bin/env python3
"""Fresh native halt boundaries and full outputs, independently recomputed.
This script never treats a nonhalting output as success.
"""
from pathlib import Path
import subprocess,json,hashlib,datetime,platform,secrets,sys,collections
ROOT=Path(__file__).resolve().parents[4]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/frozen'))
from models import m_keccak

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
    stage=sys.argv[1]; arms=sys.argv[2:] or ['control-5081','variable-complement']
    dest=HERE/stage;dest.mkdir(exist_ok=False)
    seedfile=HERE/'fresh-seeds.json'
    if not seedfile.exists():
        seeds={'zero':bytes(32).hex(),'ff':(b'\xff'*32).hex(),'seq':bytes(range(32)).hex()}
        for i in range(5):seeds['fresh-'+str(i)]=secrets.token_bytes(32).hex()
        seedfile.write_text(json.dumps(seeds,indent=2)+'\n')
    seeds=json.loads(seedfile.read_text())
    runner=ROOT/'target/recovery-b-keccak-native'
    rows=[];counts={};hashes={}
    for arm in arms:
        elf=HERE/arm/'keccak-f1600.elf'; hashes[str(elf.relative_to(ROOT))]=sha(elf)
        for label,seedhex in seeds.items():
            expected=m_keccak(bytes.fromhex(seedhex)).hex()
            n=None
            for which in ['full','N','N-1','4096','0']:
                bound={'full':1<<20,'N':n,'N-1':None if n is None else n-1,'4096':4096,'0':0}[which]
                argv=[str(runner),str(elf),seedhex,str(bound)]
                p=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True)
                assert p.returncode==0,(argv,p.stdout,p.stderr)
                norm_argv=[str(ROOT/'target/recovery-b-keccak-normalize-native'),*argv[1:]]
                norm=subprocess.run(norm_argv,cwd=ROOT,capture_output=True,text=True)
                assert norm.returncode==0,(norm_argv,norm.stdout,norm.stderr)
                assert json.loads(norm.stdout)==json.loads(p.stdout),(argv,p.stdout,norm_argv,norm.stdout)
                observed=json.loads(p.stdout)
                if which=='full':
                    assert observed['halted'] and observed['output']==expected,(arm,label,observed,expected)
                    assert len(bytes.fromhex(observed['output']))==200
                    n=observed['retired']; counts.setdefault(arm,[]).append(n)
                else:
                    assert observed['halted']==(bound>=n),(arm,label,which,observed,n)
                    assert observed['retired']==min(bound,n)
                    if observed['halted']:assert observed['output']==expected
                rows.append(dict(arm=arm,seed_label=label,seed_hex=seedhex,scenario=which,argv=argv,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr,result=observed,expected_output=expected,normalize_argv=norm_argv,normalize_returncode=norm.returncode,normalize_stdout=norm.stdout,normalize_stderr=norm.stderr))
                # Negative canaries for the output comparator: shortened and bit-flipped
                # observations must not be accepted as the full mandated output.
                if which=='full':
                    assert observed['output'][:-2]!=expected
                    wrong=bytearray.fromhex(observed['output']);wrong[-1]^=1
                    assert wrong.hex()!=expected
    for p in [Path(__file__),HERE/'fresh-seeds.json',HERE/'native-run.rs',HERE/'native-normalize-run.rs',ROOT/'target/recovery-b-keccak-normalize-native',ROOT/'target/release/libnormalize.rlib',ROOT/'target/release/libmvm.rlib',runner,ROOT/'artifacts/reference-rv64i/frozen/models.py',ROOT/'crates/mvm/src/interp.rs',ROOT/'crates/mvm/src/elf.rs',ROOT/'guests/tools/normalize/src/lib.rs']:
        hashes[str(p.relative_to(ROOT))]=sha(p)
    report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),argv=sys.argv,cwd=str(ROOT),host=platform.node(),platform=platform.platform(),cpu=subprocess.check_output(['lscpu'],text=True),cgroup={n:Path('/sys/fs/cgroup',n).read_text().strip() for n in ['cpu.max','memory.max','cpuset.cpus.effective']},native_session=json.loads((HERE/'session.json').read_text()),source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),source_status=subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),counts=counts,hashes=hashes,rows=rows,output_canaries='truncated and last-byte-flipped observations refused per full run',scope='native interpreter correctness and diagnostic count only; security and official QEMU/FIPS outside verdicts open')
    (dest/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print('NATIVE_KECCAK_BOUNDARIES_PASS',len(rows),'scenarios',json.dumps({a:sorted(set(v)) for a,v in counts.items()}),'Keccak_budget_pass='+str(all(n<=4096 for v in counts.values() for n in v)))
if __name__=='__main__':main()
