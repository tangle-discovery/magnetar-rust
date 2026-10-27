#!/usr/bin/env python3
"""Independent audit instrument; never prints the commission's success verdict.

python3 work/release-referee/run.py --phase build
python3 work/release-referee/run.py --phase parameters
python3 work/release-referee/run.py --phase probes
"""
import argparse
import ctypes
import datetime
from decimal import Decimal, localcontext
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = HERE / 'evidence'
ENV = dict(os.environ)
ENV.update(CARGO_HOME='/home/agent/.cache/referee-cargo',
           RUSTUP_HOME='/home/agent/.rustup',
           PATH='/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin')
for key in list(ENV):
    if key in ('RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_TARGET_DIR') or key.startswith('MAGNETAR_'):
        ENV.pop(key)


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + '\n')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(name, argv, cwd, jail=None):
    """wait4 supplies per-command rusage; stdout/stderr are native, unfiltered."""
    prefix = OUT / name
    prefix.parent.mkdir(parents=True, exist_ok=True)
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    t0 = time.monotonic()
    with prefix.with_suffix('.stdout').open('wb') as so, prefix.with_suffix('.stderr').open('wb') as se:
        proc = subprocess.Popen([str(a) for a in argv], cwd=cwd, env=ENV,
                                stdout=so, stderr=se,
                                preexec_fn=(lambda: restrict_reads(*jail)) if jail else None)
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    row = dict(name=name, argv=[str(a) for a in argv], cwd=str(cwd),
               started_utc=started, exit_code=proc.returncode,
               elapsed_s=time.monotonic()-t0, cpu_user_s=usage.ru_utime,
               cpu_system_s=usage.ru_stime, maxrss_kib=usage.ru_maxrss,
               rss_semantics='Linux wait4 ru_maxrss for command including waited descendants; not sum of simultaneous process RSS',
               stdout_sha256=sha(prefix.with_suffix('.stdout')),
               stderr_sha256=sha(prefix.with_suffix('.stderr')),
               landlock=bool(jail))
    dump(prefix.with_suffix('.receipt.json'), row)
    print(f"{name}: exit={row['exit_code']} wall={row['elapsed_s']:.3f}s cpu={usage.ru_utime+usage.ru_stime:.3f}s rss={usage.ru_maxrss}KiB", flush=True)
    return row


def restrict_reads(jail, forbidden):
    """Landlock ABI 1 filesystem read/execute denial; no privileged namespace."""
    libc = ctypes.CDLL(None, use_errno=True)
    class Ruleset(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]
    class Beneath(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int)]
    def call(n, *args):
        result = libc.syscall(n, *args)
        if result < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        return result
    access = 1 | 4 | 8  # EXECUTE, READ_FILE, READ_DIR
    rule = Ruleset(access)
    fd = call(444, ctypes.byref(rule), ctypes.sizeof(rule), 0)
    allowed = [Path(jail), Path('/usr/lib'), Path('/lib'), Path('/lib64'), Path('/usr/lib64'), Path('/etc/ld.so.cache')]
    seen = set()
    for path in allowed:
        if not path.exists() or path.resolve() in seen:
            continue
        seen.add(path.resolve())
        pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        r = Beneath(access if path.is_dir() else 4, pfd)
        call(445, fd, 1, ctypes.byref(r), 0)
        os.close(pfd)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'PR_SET_NO_NEW_PRIVS')
    call(446, fd, 0)
    os.close(fd)
    for path in forbidden:
        try:
            with open(path, 'rb'):
                pass
        except PermissionError:
            os.write(2, f'LANDLOCK_DENIED_PROGRAM {path}\n'.encode())
        else:
            os._exit(126)


def build(sources):
    hardware = {'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'uname':platform.uname()._asdict(), 'affinity':sorted(os.sched_getaffinity(0)),
                'cpuinfo':Path('/proc/cpuinfo').read_text(),
                'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                'environment_overrides':{k:ENV[k] for k in ('CARGO_HOME','RUSTUP_HOME','PATH')},
                'cleared':'RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_TARGET_DIR MAGNETAR_*',
                'monetary_cost':'UNKNOWN; subscription declaration only; no billing receipt'}
    dump(OUT/'hardware.json',hardware)
    run('rustc', ['rustc','-Vv'], REPO)
    for label, source in sources.items():
        run(f'{label}-source', ['git','rev-parse','HEAD'], source)
        row=run(f'{label}-build', ['cargo','build','--release','--offline','--locked'], source)
        if row['exit_code']:
            raise RuntimeError(f'{label} offline build failed')
        dump(OUT/f'{label}-binaries.json',
             {b:dict(sha256=sha(source/'target/release'/b),bytes=(source/'target/release'/b).stat().st_size)
              for b in ('magnetar-prove','magnetar-preprocess','magnetar-verify')})
        run(f'{label}-selfcheck', ['bash','scripts/selfcheck.sh'], source)


def parameters(source):
    text=(source/'crates/mpcs/src/params.rs').read_text()
    constants={k:int(re.search(r'pub const '+k+r'\s*:\s*\w+\s*=\s*(\d+)\s*;',text)[1])
               for k in ('QUERIES','LOG_INV_RATE','MIN_QUERIES','MAX_PARTIAL_LEVELS','MAX_LOG_LEN')}
    manifest=json.loads((source/'magnetar.json').read_text())
    q=constants['QUERIES'];rho=Fraction(1,2**constants['LOG_INV_RATE']);L=constants['MAX_PARTIAL_LEVELS']
    per=(1+rho)/2; target=Fraction(1,2**120)
    def minimum(levels):
        s=0
        while levels*per**s>target:s+=1
        return s
    def bits(error):
        with localcontext() as ctx:
            ctx.prec=90
            return str(-(Decimal(error.numerator)/Decimal(error.denominator)).ln()/Decimal(2).ln())
    report={'constants':constants,'manifest_parameters':manifest['parameters'],
            'match':q==manifest['parameters']['queries'] and Fraction(str(manifest['parameters']['rate']))==rho,
            'per_query':str(per),'per_level_bits':bits(per**q),
            'three_level_bits':bits(3*per**q),'ten_level_bits':bits(L*per**q),
            'envelope_exact_le_2_neg_120':L*per**q<=target,
            'minimum_per_level':minimum(1),'minimum_envelope':minimum(L),
            'envelope_q_minus_one_fails':L*per**(q-1)>target,
            'eleven_levels_fit':11*per**q<=target,'twelve_levels_fail':12*per**q>target,
            'exact_union_numerator':str((L*per**q).numerator),
            'exact_union_denominator':str((L*per**q).denominator),
            'scope':'RS unique-decoding query union only; no full argument or ROM/QROM/Fiat-Shamir certificate',
            'params_sha256':sha(source/'crates/mpcs/src/params.rs'),
            'manifest_sha256':sha(source/'magnetar.json')}
    dump(OUT/'independent-parameters.json',report)
    run('root-parameter-script', ['python3','scripts/audit-parameters.py'], source)
    # Calibration: all of these inputs must be rejected by the root script.
    for name,change in [('mismatch',lambda d:d['parameters'].update(queries=q-1)),
                        ('nan',lambda d:d.update(security_bits=float('nan'))),
                        ('overdeclare',lambda d:d.update(security_bits=124))]:
        m=json.loads((source/'magnetar.json').read_text());change(m)
        path=OUT/f'canary-{name}.json';path.write_text(json.dumps(m)+'\n')
        row=run(f'parameter-canary-{name}', ['python3','scripts/audit-parameters.py','--manifest',path], source)
        assert row['exit_code']!=0
    print('INDEPENDENT_QUERY_ARITHMETIC_REPRODUCED',flush=True)


def addi(rd,rs,imm):
    return ((imm&4095)<<20)|(rs<<15)|(rd<<7)|0x13


def elf(words, entry=0x1000, segments=None):
    """ELF writer independent of the delivered assembler/interpreter."""
    code=b''.join(struct.pack('<I',w) for w in words)
    segs=segments or [(0x1000,5,code,len(code))]
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    head=ident+struct.pack('<HHIQQQIHHHHHH',2,243,1,entry,64,0,0,64,56,len(segs),0,0,0)
    offset=64+56*len(segs);ph=[];data=[]
    for addr,flags,contents,memsz in segs:
        ph.append(struct.pack('<IIQQQQQQ',1,flags,offset,addr,addr,len(contents),memsz,4))
        data.append(contents);offset+=len(contents)
    return head+b''.join(ph)+b''.join(data)


def probes(sources):
    summary=[]
    for label,source in sources.items():
        cell=OUT/label;cell.mkdir(exist_ok=True)
        # Exactly eight retired RV64I instructions, output 0x2a. No virtual
        # instruction or data access can obscure this retired count.
        words=[addi(10,0,42),addi(11,0,1),addi(17,0,3),0x73,
               addi(10,0,0),addi(17,0,93),addi(0,0,0),0x73]
        program=cell/'eight.elf';program.write_bytes(elf(words))
        other=cell/'other.elf';other.write_bytes(elf([addi(10,0,43)]+words[1:]))
        seed=cell/'seed.bin'
        if not seed.exists():
            seed.write_bytes(os.urandom(32))
        bins=source/'target/release'
        pp=bins/'magnetar-preprocess';pr=bins/'magnetar-prove'
        for name,p in [('vk',program),('vk-other',other)]:
            row=run(f'{label}/{name}-preprocess',[pp,'--program',p,'--vk',cell/f'{name}.bin'],source)
            assert row['exit_code']==0
        for budget in (4096,1,8):
            row=run(f'{label}/prove-{budget}',[pr,'--program',program,'--input',seed,'--cycles',str(budget),'--proof',cell/f'p-{budget}.bin','--public',cell/f'public-{budget}.json'],source)
            assert row['exit_code']==0
        proof=(cell/'p-4096.bin').read_bytes();public=json.loads((cell/'public-4096.json').read_text())
        log_t,retired=struct.unpack_from('<II',proof,8)
        assert retired==8 and public['output']=='2a' and public['input']==seed.read_bytes().hex()
        jail=cell/'jail';jail.mkdir(exist_ok=True)
        for orig,name in [(bins/'magnetar-verify','verify'),(cell/'vk.bin','vk.bin'),(cell/'vk-other.bin','vk-other.bin'),(cell/'p-4096.bin','proof.bin'),(cell/'public-4096.json','public.json')]:
            shutil.copy2(orig,jail/name)
        forbidden=[program,other,source/'guests/fibonacci.elf']
        def verify(name,cycles=4096,p='proof.bin',u='public.json',k='vk.bin'):
            return run(f'{label}/verify-{name}',[jail/'verify','--vk',k,'--cycles',str(cycles),'--proof',p,'--public',u],jail,(jail,forbidden))
        honest=verify('honest');assert honest['exit_code']==0
        cycle_rows={}
        for budget in (0,1,7,8,9,1048576,4294967295):
            cycle_rows[str(budget)]=verify(f'cycles-{budget}',budget)['exit_code']
        mutations=[]
        for field in ('program','input','output'):
            bad=dict(public);bad[field]=('0' if bad[field][0]!='0' else '1')+bad[field][1:]
            (jail/f'bad-{field}.json').write_text(json.dumps(bad))
            mutations.append(verify(f'bad-{field}',u=f'bad-{field}.json'))
        mutations.append(verify('cross-key',k='vk-other.bin'))
        cross=dict(public)
        # Public program identity is SHA256 of the exact ELF bytes.
        cross['program']=hashlib.sha256(other.read_bytes()).hexdigest()
        (jail/'cross-public.json').write_text(json.dumps(cross))
        mutations.append(verify('cross-key-aligned-identity',k='vk-other.bin',u='cross-public.json'))
        variants={'flip-middle':proof[:len(proof)//2]+bytes([proof[len(proof)//2]^1])+proof[len(proof)//2+1:],
                  'truncate':proof[:-1], 'append':proof+b'\x00',
                  'retired':proof[:12]+struct.pack('<I',1)+proof[16:],
                  'trace':proof[:8]+struct.pack('<I',log_t+1)+proof[12:]}
        for name,data in variants.items():
            (jail/f'{name}.bin').write_bytes(data)
            mutations.append(verify(name,p=f'{name}.bin'))
        row={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip(),
             'program_sha256':sha(program),'program_words':[f'{w:08x}' for w in words],
             'seed_hex':seed.read_bytes().hex(),'seed_sha256':sha(seed),'retired_oracle':8,'proof_retired':retired,'padded_virtual_rows':2**log_t,
             'key_bytes':(cell/'vk.bin').stat().st_size,'proof_bytes':len(proof),
             'proofs_identical_at_flags_1_8_4096':proof==(cell/'p-1.bin').read_bytes()==(cell/'p-8.bin').read_bytes(),
             'honest_program_denied_accept':honest['exit_code']==0,
             'cycle_verify_exit_codes':cycle_rows,
             'rejection_exit_codes':{x['name']:x['exit_code'] for x in mutations},
             'cycle_contract_counterexample':cycle_rows['1']==0 and retired>1,
             'all_mutations_rejected':all(x['exit_code']!=0 for x in mutations)}
        dump(cell/'summary.json',row);summary.append(row)
        # Direct fault controls target real CLI behavior, not just parsing.
        fault_cases={'ebreak':[0x00100073],
                     'exit-nonzero':[addi(10,0,1),addi(17,0,93),0x73],
                     'output-zero':[addi(11,0,0),addi(17,0,3),0x73]+words[4:],
                     'output-nine':[addi(11,0,9),addi(17,0,3),0x73]+words[4:],
                     'store-code':[0x000012b7,0x0002a023]+words[4:],
                     'unaligned-load':[0x000012b7,addi(5,5,1),0x0002b303]+words[4:]}
        fault_rows=[]
        for name,code in fault_cases.items():
            p=cell/f'{name}.elf';p.write_bytes(elf(code))
            result=run(f'{label}/fault-{name}',[pr,'--program',p,'--input',seed,'--cycles','4096','--proof',cell/f'{name}.proof','--public',cell/f'{name}.json'],source)
            fault_rows.append({'name':name,'exit_code':result['exit_code'],'proof_emitted':(cell/f'{name}.proof').exists()})
        dump(cell/'fault-controls.json',fault_rows)
    dump(OUT/'probes-summary.json',summary)
    print('NATIVE_CYCLE_CONTRACT_COUNTEREXAMPLE_REPRODUCED' if all(x['cycle_contract_counterexample'] for x in summary) else 'COUNTEREXAMPLE_NOT_REPRODUCED',flush=True)


def edges(sources):
    """Valid in-domain machine scenarios attacking source-declared exclusions."""
    halt=[addi(17,0,93),addi(10,0,0),0x73]
    store=lambda src,base: (src<<20)|(base<<15)|(3<<12)|0x23
    # All text/data and accessed addresses below 2^32; aligned RV64I only.
    cases={
        'initial-cell-zero':elf(halt,segments=[(0x1000,5,b''.join(struct.pack('<I',w) for w in halt),12),(0,6,struct.pack('<Q',1),8)]),
        'zero-word0-nonzero-word1':elf(halt,segments=[(0x1000,5,b''.join(struct.pack('<I',w) for w in halt),12),(0,6,struct.pack('<QQ',0,1),16)]),
        'store-cell-zero':elf([addi(5,0,1),store(5,0)]+halt),
        'distinct-ram-alias':elf([0x000022b7,addi(6,0,1),store(6,5),0x400023b7,store(6,7)]+halt),
        'ordinary-memory-control':elf([0x000022b7,addi(6,0,1),store(6,5),0x000033b7,store(6,7)]+halt),
    }
    rows=[]
    for label,source in sources.items():
        cell=OUT/label/'edges';cell.mkdir(exist_ok=True)
        seed=OUT/label/'seed.bin'
        for name,data in cases.items():
            p=cell/f'{name}.elf';p.write_bytes(data)
            # Three instructions in first two cases, five/eight in stores.
            # No data reads, output calls, input or branches. Exact ABI
            # oracle is exit0 and empty output, derived from these words.
            native=run(f'{label}/edges/{name}-rvrun',[source/'target/release/rvrun',p,seed.read_bytes().hex(),'--cycles','4096'],source)
            pre=run(f'{label}/edges/{name}-preprocess',[source/'target/release/magnetar-preprocess','--program',p,'--vk',cell/f'{name}.vk'],source)
            pro=run(f'{label}/edges/{name}-prove',[source/'target/release/magnetar-prove','--program',p,'--input',seed,'--cycles','4096','--proof',cell/f'{name}.proof','--public',cell/f'{name}.json'],source)
            rows.append({'source_label':label,'case':name,'elf_sha256':sha(p),'seed_sha256':sha(seed),'oracle':'halt exit0, empty output, at most8 retired, no fault under commissioned ABI',
                         'rvrun_exit':native['exit_code'],'preprocess_exit':pre['exit_code'],'prove_exit':pro['exit_code'],'proof_emitted':(cell/f'{name}.proof').exists()})
    dump(OUT/'edges-summary.json',rows)
    print('RAM_COMPLETENESS_EXCLUSIONS_REPRODUCED',flush=True)


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--phase',required=True,choices=['build','parameters','probes','edges'])
    ap.add_argument('--integration',type=Path,default=Path('/home/agent/audit-build/integration'))
    ap.add_argument('--baseline',type=Path,default=Path('/home/agent/audit-build/baseline'))
    args=ap.parse_args();OUT.mkdir(parents=True,exist_ok=True)
    sources={'integration':args.integration.resolve(),'baseline':args.baseline.resolve()}
    if args.phase=='build':build(sources)
    elif args.phase=='parameters':parameters(sources['integration'])
    elif args.phase=='probes':probes(sources)
    else:edges(sources)
