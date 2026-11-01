#!/usr/bin/env python3
"""Extract actual full byte tables and conditional round charges, without runs."""
import json
from pathlib import Path
import struct
from replay_finals import decode


def round_degree_sum(raw):
    nr,=struct.unpack_from('<I',raw,0)
    pos,total=4,0
    for _ in range(nr):
        nc,=struct.unpack_from('<I',raw,pos); pos+=4+nc*32
        total+=nc-1
    return total


def core_charge(core):
    records=decode(core)
    return sum(round_degree_sum(rounds) for rounds,_ in records)


def shout_account(raw):
    if raw[:4]==b'SHS1':
        return dict(format='SHS1',total_B=len(raw),round_error_units=core_charge(raw))
    assert raw[:4]==b'SHO1'
    index_n,=struct.unpack_from('<I',raw,4)
    index=raw[8:8+index_n]
    folded_n,=struct.unpack_from('<I',raw,8+index_n)
    folded=raw[12+index_n:]
    assert len(folded)==folded_n and folded[:4]==b'SHF1'
    core_n,=struct.unpack_from('<I',folded,4)
    core=folded[8:8+core_n]
    rom_n,=struct.unpack_from('<I',folded,8+core_n)
    rom=folded[12+core_n:]
    assert len(rom)==rom_n
    records=decode(core)
    index_units=round_degree_sum(index)
    lookup_units=core_charge(core)
    rom_units=round_degree_sum(rom)
    n=(len(index)-5928)//324
    pc_fetch_count=(sum(len(f) for _,f in records)-16)//3
    assert index_n==5928+324*n
    return dict(format='SHO1',total_B=len(raw),outer_framing_B=12,
        index_B=index_n,index_rounds_B=324*n,index_fixed_framing_B=8,
        index_all185_terminal_B=185*32,folded_B=folded_n,
        folded_framing_B=12,core_B=core_n,keyed_rom_consumer_B=rom_n,
        core_terminal_occurrences=sum(len(f) for _,f in records),
        pc_fetch_claims=pc_fetch_count,returned_OHF_claims=5+pc_fetch_count,
        returned_keyed_ROM_claims=1,index_round_error_units=index_units,
        folded_core_round_error_units=lookup_units,rom_round_error_units=rom_units,
        round_error_units=index_units+lookup_units+rom_units,
        extra_index_bridge_charge=f'(1+9*{n})/2^256',
        folded_rom_local_charge='(1+2*8)/2^256; its16 round units replace16 removed bit-index units',
        new_batch_error_units=2,
        field_scope='encoded per-round degree bounds only; existing random-evaluation, batching, collision/extraction, PCS and compiler premises remain conditional')


def main():
    workspace=Path(__file__).resolve().parents[3]
    results={}
    for path in sorted(workspace.glob('native-*/receipt.json')):
        p=json.loads(path.read_text())
        if p.get('status')!='SHOUT_DISPOSABLE_NATIVE_PASS':
            continue
        raw=path.with_name('proof.bin').read_bytes()
        rows=p['sections']; row=rows[9]
        spans={}
        for s in p['anatomy']['mosaic_spans']:
            name=s['name']
            if '.top.row' in name: name=name.split('.top.row')[0]+'.top.rows'
            if '.top.path' in name: name=name.split('.top.path')[0]+'.top.paths'
            spans[name]=spans.get(name,0)+s['bytes']
        assert sum(spans.values())==rows[-1]['bytes']
        results[path.parent.name]=dict(proof_B=len(raw),key_B=p['key_bytes'],public_B=p['public_bytes'],
            source=p['source'],patch_sha256=p['executed_patch_sha256'],
            proof_sha256=p['proof_sha256'],program_sha256=p['program_sha256'],seed_sha256=p['seed_sha256'],
            trace_rows=p['anatomy']['trace_rows'],retired=p['anatomy']['retired_rv64i'],
            partial_levels=p['anatomy']['partial_levels'],query_union_bits=p['anatomy']['conditional_query_union_bits'],
            host_sha256=p['host_sha256'],framing_B=60,sections={s['name']:s['bytes'] for s in rows},
            mosaic=spans,codewords=p['anatomy']['codewords'],
            shout=shout_account(raw[row['offset']:row['offset']+row['bytes']]))
    out=workspace/'repo/target/native-summary.json'
    out.write_text(json.dumps(results,indent=2)+'\n')
    for name,p in results.items():
        print(name,p['proof_B'],p['shout'])


if __name__=='__main__':
    main()
