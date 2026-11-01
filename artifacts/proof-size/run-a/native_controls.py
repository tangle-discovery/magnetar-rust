#!/usr/bin/env python3
"""Local honest CLI measurement and defensive modified-proof controls."""
import hashlib, json, os, pathlib, platform, struct, subprocess, sys, time

root = pathlib.Path(__file__).resolve().parents[3]
label = sys.argv[1]
out = root / 'artifacts/proof-size/run-a' / label
out.mkdir(parents=True, exist_ok=True)
bins = root / 'target/release'
guest = root / 'guests/fibonacci.elf'
seed = out / 'seed.bin'
seed.write_bytes(bytes(range(32)))
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
rows_log=[]
def run(name, args, expect=0):
    start = time.monotonic()
    p = subprocess.run([str(bins/name), *map(str, args)], capture_output=True)
    (out/(f'{len(rows_log):02d}-'+name+'.stdout')).write_bytes(p.stdout)
    (out/(f'{len(rows_log):02d}-'+name+'.stderr')).write_bytes(p.stderr)
    rows_log.append(name)
    assert (p.returncode == 0) == (expect == 0), (name, p.returncode, p.stderr[-1500:])
    return {'argv':[str(bins/name), *map(str,args)], 'exit':p.returncode, 'wall_s':time.monotonic()-start}
vk, proof, public = (out/x for x in ['vk.bin','proof.bin','public.json'])
rows = [run('magnetar-preprocess',['--program',guest,'--vk',vk]),
        run('magnetar-prove',['--program',guest,'--input',seed,'--cycles',4096,'--proof',proof,'--public',public]),
        run('magnetar-verify',['--vk',vk,'--cycles',4096,'--proof',proof,'--public',public])]
b = proof.read_bytes(); pos = 16; sections = []
for name in ['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']:
    n, = struct.unpack_from('<I',b,pos); pos+=4
    sections.append({'name':name,'offset':pos,'bytes':n}); pos+=n
assert pos == len(b), (pos,len(b))
assert sections[0]['bytes'] == 4
assert struct.unpack_from('<I',b,sections[0]['offset'])[0] == 4096
shout = next(x for x in sections if x['name'] == 'Shout'); s = b[shout['offset']:shout['offset']+shout['bytes']]
count, = struct.unpack_from('<I',s); p=4; scs=[]
for i in range(count):
    size, = struct.unpack_from('<I',s,p); p+=4; end=p+size
    rounds, = struct.unpack_from('<I',s,p); p+=4; coeffs=[]
    for _ in range(rounds):
        n, = struct.unpack_from('<I',s,p); p+=4; coeffs.append(n); p+=32*n
    finals, = struct.unpack_from('<I',s,p); p+=4+32*finals
    assert p == end
    formula = 8 + 4*rounds + 32*(sum(coeffs)+finals)
    assert formula == size
    scs.append({'index':i,'bytes':size,'rounds':rounds,'coeffs':coeffs,'finals':finals})
assert p==len(s)
assert sum(x['bytes'] for x in sections)+16+4*len(sections) == len(b)
for name, data in [('shout-high-limb-flip', bytearray(b)),('truncated',bytearray(b[:-1]))]:
    if name=='shout-high-limb-flip':
        # First SC coefficient, high limb: section count/length/round-count/coeff-count.
        data[shout['offset']+16+16] ^= 1
    mutated=out/(name+'.bin'); mutated.write_bytes(data)
    rows.append(run('magnetar-verify',['--vk',vk,'--cycles',4096,'--proof',mutated,'--public',public],expect=1))
receipt={'label':label,'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
         'source_files_sha256':{n:sha(root/n) for n in ['crates/mprove/src/c3.rs','crates/mprove/src/wire.rs','crates/mprove/src/memstages.rs','crates/mprove/src/memstages_stages.rs','magnetar.json']}, 'worktree_dirty':bool(subprocess.check_output(['git','diff','--name-only'],cwd=root,text=True)),
         'hardware':{'machine':platform.machine(),'cpuinfo':next(x.split(':',1)[1].strip() for x in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
                     'cpu_max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text().strip()},
         'sha256':{'guest':sha(guest),'seed':sha(seed),'proof':sha(proof),'vk':sha(vk),**{x:sha(bins/x) for x in ['magnetar-prove','magnetar-verify','magnetar-preprocess']}},
         'requested_cycles':4096, 'retired':struct.unpack_from('<I',b,12)[0], 'header_log_t':struct.unpack_from('<I',b,8)[0], 'manifest_security_bits':json.loads((root/'magnetar.json').read_text())['security_bits'], 'proof_bytes':len(b),'vk_bytes':vk.stat().st_size,'sections':sections,'shout_scs':scs,
         'shout_formula':'4 + sum(4 + 8 + 4*rounds + 32*(sum(coeffs)+finals))', 'commands':rows}
(out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps({'requested_cycles':4096, 'retired':struct.unpack_from('<I',b,12)[0], 'header_log_t':struct.unpack_from('<I',b,8)[0], 'manifest_security_bits':json.loads((root/'magnetar.json').read_text())['security_bits'], 'proof_bytes':len(b),'shout_bytes':len(s),'controls':'HONEST_ACCEPT_MODIFIED_REJECT','label':label}))
