```python
#!/usr/bin/env python3
"""Add a proved ABI envelope; retain every original PT_LOAD byte/address."""
import hashlib,json,pathlib,struct,sys,os,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[2]
def envelope(src,dst):
    original=src.read_bytes();h=list(struct.unpack_from('<16sHHIQQQIHHHHHH',original));assert h[4]==0x10000
    segments=[struct.unpack_from('<IIQQQQQQ',original,h[5]+i*h[9]) for i in range(h[10])]
    assert all(t==1 for t,*_ in segments)
    for t,f,off,va,pa,fs,ms,al in segments: assert va+ms<0x70000 and va>=0x10000
    data=bytearray(original)
    def append(b,alignment=8):
        while len(data)%alignment:data.append(0)
        off=len(data);data.extend(b);return off
    bridge_va=(max(seg[3]+seg[6] for seg in segments)+4095)&~4095
    state_va=bridge_va+4096
    prefix=ROOT/'references/rv64/work'/('bridge-'+src.stem)
    linker=prefix.with_suffix('.ld');linker.write_text(f'OUTPUT_ARCH(riscv)\nENTRY(_start)\nSECTIONS {{ . = {bridge_va}; .text : {{ *(.text) }} }}\n')
    bindir=ROOT/'references/rv64/upstream/sysroot/usr/bin'
    env=os.environ.copy();env['LD_LIBRARY_PATH']=str(ROOT/'references/rv64/upstream/sysroot/usr/lib/x86_64-linux-gnu')
    commands=[
        [str(bindir/'riscv64-linux-gnu-as'),'-march=rv64i_zicsr','--defsym',f'MAGNETAR_STATE={state_va}','-o',str(prefix.with_suffix('.o')),str(ROOT/'references/rv64/jolt_bridge.S')],
        [str(bindir/'riscv64-linux-gnu-ld'),'-T',str(linker),'-o',str(prefix.with_suffix('.elf')),str(prefix.with_suffix('.o'))],
        [str(bindir/'riscv64-linux-gnu-objcopy'),'-O','binary','--only-section=.text',str(prefix.with_suffix('.elf')),str(prefix.with_suffix('.bin'))]]
    for argv in commands:subprocess.run(argv,env=env,check=True)
    bridge=prefix.with_suffix('.bin').read_bytes();off=append(bridge,4096)
    segments.append((1,5,off,bridge_va,bridge_va,len(bridge),len(bridge),4096))
    segments.append((1,6,0,state_va,state_va,0,4096,4096))
    sections=[(0,0,0,0,0,0,0,0,0,0)]
    for t,f,off,va,pa,fs,ms,al in segments:
        flags=2+(4 if f&1 else 0)+(1 if f&2 else 0)
        if fs:sections.append((0,1,flags,va,off,fs,0,0,4,0))
        if ms>fs:sections.append((0,8,flags&~4,va+fs,0,ms-fs,0,0,8,0))
    # Retain the *entire* original ELF as non-allocated provenance bytes too.
    raw_off=append(original);sections.append((0,1,0,0,raw_off,len(original),0,0,1,0))
    strings_off=append(b'\x00.shstrtab\x00')
    sections.append((1,3,0,0,strings_off,11,0,0,1,0))
    phoff=append(b''.join(struct.pack('<IIQQQQQQ',*x) for x in segments))
    shoff=append(b''.join(struct.pack('<IIQQQQIIQQ',*x) for x in sections))
    h[4]=bridge_va;h[5]=phoff;h[6]=shoff;h[10]=len(segments);h[11]=64;h[12]=len(sections);h[13]=len(sections)-1
    data[:64]=struct.pack('<16sHHIQQQIHHHHHH',*h)
    for seg in segments[:-2]:
        t,f,off,va,pa,fs,ms,al=seg
        assert data[off:off+fs]==original[off:off+fs]
    assert data[raw_off:raw_off+len(original)]==original
    dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(data)
    return {'source':str(src.relative_to(ROOT)),'source_sha256':hashlib.sha256(original).hexdigest(),'envelope':str(dst.relative_to(ROOT)),'envelope_sha256':hashlib.sha256(data).hexdigest(),'original_payload_offset':raw_off,'original_guest_entry':0x10000,'envelope_entry':bridge_va,'state_address':state_va,'bridge_sha256':hashlib.sha256(bridge).hexdigest(),'bridge_build_argv':commands}
if __name__=='__main__':
    manifest=json.loads((ROOT/'magnetar.json').read_text());rows=[]
    for name,path in manifest['guests'].items():rows.append(envelope(ROOT/path,ROOT/'references/rv64/work/envelopes'/f'{name}.elf'))
    (ROOT/'references/rv64/evidence/jolt-envelope-identities.json').write_text(json.dumps(rows,indent=2)+'\n')
    print(f'ENVELOPES {len(rows)} original PT_LOAD bytes/addresses preserved')
```
