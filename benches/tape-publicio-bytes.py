#!/usr/bin/env python3
"""Conserve joint-v5 proof bytes without running a prover.

Consume --proof/--vk to measure bytes; --owner-ref only audits retained root
receipts and predicts geometry. A receipt is never substituted for raw bytes.
The frozen Tape construction changes computation, not its nine polynomials.
"""
import argparse
import collections
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# A continued worker may receive the code ref without the artifact directory.
# Load these immutable source dependencies directly; this never runs a prover.
SUPPORT_REF = '4d866292fad1886f7dcf5bcbf526026cb3f28d65'
def _frozen_support(name):
    import types
    path = 'artifacts/proof-size-d/tape-bytes/' + name + '.py'
    raw = subprocess.check_output(['git', '-C', str(REPO), 'show', SUPPORT_REF + ':' + path])
    module = types.ModuleType(name)
    module.__file__ = str(REPO / path)
    sys.modules[name] = module
    exec(compile(raw, module.__file__, 'exec'), module.__dict__)
    return module

account = _frozen_support('account')
model = _frozen_support('model')
_analyze = _frozen_support('analyze')
tape_counts, decode_legacy, summarize_legacy = _analyze.tape_counts, _analyze.decode, _analyze.summarize

SOURCE = '61bb34e166db5547b8b552f0b1f8ac85460f258a'
OWNER = '7a3b293b'
SOURCE_HASHES = {
    'crates/marith/src/layout.rs': 'b136c4af8d1ae52124b1517e41955d2fe9ce8d3b6a1913641b6d95f667ce0a61',
    'crates/mpcs/src/params.rs': '2bb0a1a69703641f0b6ac84be871ea43a07575cca824c73a28418a23dfe442ce',
    'crates/mprove/src/pcs.rs': '48f124ccd125909f0375462443c3cab01701db67981411ceb2f9be4bcc80a160',
    'crates/mprove/src/pcs/total.rs': '781ebb7845911c2f5dd18b82622b950a68a7df55509fd0e6f8e0334767c7e180',
    'crates/mpcs/src/evalarg/total.rs': 'c4f148b2359cb6b012dfbc2c26bdf76f9aad5fd2b288967cb59d0085e56a053f',
    'crates/mprove/src/memstages.rs': '766396a3c09f7f57782058e5233cf68d71540e918fb0745405fd046788843a64',
    'crates/mprove/src/c3.rs': '7c2a81e58e4354698495ed5c8da2e6dc0af76e56c880cf7966fe8f42d94bd8eb',
}
NAMES = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
         'state', 'shift', 'store', 'Shout', 'Mosaic']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_bytes(repo, ref, path):
    return subprocess.run(['git', '-C', str(repo), 'show', f'{ref}:{path}'],
                          check=True, stdout=subprocess.PIPE).stdout


def bind_source(repo, ref):
    actual = {p: sha(git_bytes(repo, ref, p)) for p in SOURCE_HASHES}
    require(actual == SOURCE_HASHES, 'unsupported source: re-audit codec/geometry before use')
    # Confirm the construction patch changes only the prover call seam in
    # memstages; no degree/factor/terminal/verifier/codec substitution.
    old = git_bytes(repo, '6a125d0c', 'crates/mprove/src/memstages.rs').decode()
    new = git_bytes(repo, ref, 'crates/mprove/src/memstages.rs').decode()
    pattern = 'let (scf, cls) = crate::tape_construction::prove_or_legacy(\n            &spec, st.lt,'
    require(new.count(pattern) == 9, 'expected nine construction call sites')
    restored = new.replace(pattern, 'let (scf, cls) = sc_prove(\n            &spec,')
    require(restored == old, 'Tape relation changed beyond construction call sites')
    return dict(source=ref, hashes=actual, nine_call_site_only_patch=True)


def joint_geometry(logs):
    ps = [model.params(n) for n in logs]
    mus = [p['dims'][0][0] for p in ps]
    l = max(5, *mus)
    while sum(1 << m for m in mus) > 1 << l:
        l += 1
    terminal = model.params(l + 1)
    tops = []
    for label, n, p in zip(['G', 'ROM', 'RAM0'], logs, ps):
        mu, nu = p['dims'][0]
        q = min(p['queries'], 1 << (mu + p['log_inv_rate']))
        tops.append(dict(label=label, packed_log=n, dims=p['dims'], queries=q,
                         F128_columns=1 << nu, path_depth=mu+p['log_inv_rate'],
                         row_bytes=q*(1 << nu)*16,
                         path_bytes=q*(mu+p['log_inv_rate'])*32,
                         folded_volume_F256=1 << mu))
    cursor = 0
    for i in sorted(range(len(tops)), key=lambda i: (-mus[i], i)):
        t = tops[i]; require(cursor % (1 << mus[i]) == 0, 'joint dyadic alignment')
        t.update(joint_block_start=cursor, joint_block_end=cursor+(1 << mus[i]),
                 joint_suffix=cursor >> mus[i], joint_suffix_len=l-mus[i])
        cursor += 1 << mus[i]
    reduction = []
    for label, n in zip(['G', 'ROM', 'RAM0'], logs):
        bits = n+7
        reduction.append(dict(label=label, bit_log=bits,
                              batch_point=32*bits, batch_value=32,
                              batch_rounds=96*bits, rs_s=8192,
                              rs_rounds=96*(bits-8), rs_final=32,
                              bytes=32*bits+32+96*bits+8192+96*(bits-8)+32))
    joint = dict(codec_tag=8, folded_root=32,
                 source_rows=sum(t['row_bytes'] for t in tops),
                 source_paths=sum(t['path_bytes'] for t in tops),
                 joint_rounds=96*l, terminal_value=32,
                 terminal=terminal['total_bytes'])
    return dict(classification='SOURCE MODEL until bound to actual proof',
                source_logs=logs, reductions=reduction, source_top_openings=tops,
                joint_fold_log=l, joint_volume_F256=sum(1 << m for m in mus),
                joint_capacity_F256=1 << l,
                joint_padding_F256=(1 << l)-sum(1 << m for m in mus),
                terminal=terminal, evaluation_codec_bytes=joint,
                evaluation_bytes=sum(joint.values()),
                Mosaic_bytes=40+sum(r['bytes'] for r in reduction)+sum(joint.values()),
                evaluation_arguments_total=1)


def modeled_protocol_delta(geometry):
    """Separate wire categories for v4->v5; not a Tape construction saving."""
    ps = [model.params(n) for n in geometry['source_logs']]
    reduct = sum(r['bytes'] for r in geometry['reductions'])
    tc = geometry['terminal']['codec_bytes']
    new = dict(u32=0, codec_tag=16,
               hash=64+tc['folded_roots'],
               F256=reduct+geometry['joint_fold_log']*96+32+
                    tc['sumcheck_F256']+tc['terminal_oracle_F256']+tc['final_w_F256'],
               F128=sum(t['row_bytes'] for t in geometry['source_top_openings'])+tc['opened_rows_F128'],
               merkle_path=sum(t['path_bytes'] for t in geometry['source_top_openings'])+tc['merkle_paths'])
    old = dict(u32=40, codec_tag=0,
               hash=32+sum(p['codec_bytes']['folded_roots'] for p in ps),
               F256=reduct+sum(p['codec_bytes']['sumcheck_F256']+
                   p['codec_bytes']['terminal_oracle_F256']+p['codec_bytes']['final_w_F256'] for p in ps),
               F128=sum(p['codec_bytes']['opened_rows_F128'] for p in ps),
               merkle_path=sum(p['codec_bytes']['merkle_paths'] for p in ps))
    require(sum(new.values()) == geometry['Mosaic_bytes'], 'joint codec model conservation')
    return dict(classification='SOURCE MODEL; protocol transition, distinct from unchanged Tape',
                terminal_v4=old, joint_v5=new,
                codec_deltas={k:new[k]-old[k] for k in new},
                total_delta=sum(new.values())-sum(old.values()),
                schedules_before=[p['dims'] for p in ps],
                schedule_after=dict(source_tops=[p['dims'][0] for p in ps],
                                    joint_rounds=geometry['joint_fold_log'],
                                    shared_terminal=geometry['terminal']['dims']))


def reduction(r, log_bits):
    r.fields(log_bits, 'batch_point'); r.fields(1, 'batch_value')
    r.fields(3*log_bits, 'batch_round_coefficients')
    r.fields(256, 'rs_s'); r.fields(3*(log_bits-8), 'rs_round_coefficients')
    r.fields(1, 'rs_final')


def terminal(r, p):
    dims = p['dims']
    r.take((len(dims)-1)*32, 'folded_roots', 'hash')
    for i, lv in enumerate(p['levels']):
        r.take(lv['row_bytes'], f'level_{i}_rows', 'F128')
    for i, lv in enumerate(p['levels']):
        r.take(lv['path_bytes'], f'level_{i}_paths', 'merkle_path')
    r.fields(dims[0][0]*3, 'sumcheck_coefficients')
    r.fields(1 << dims[-1][0], 'disclosed_terminal_oracle')
    r.fields(1, 'w'); r.done()


def mosaic(r, geometry):
    r.take(32, 'cm_G', 'hash')
    require(r.take(8, 'section_version', 'codec_tag') == b'MPC3T001', 'joint section version')
    for g in geometry['reductions']:
        s = r.sub(g['bytes'], g['label']); reduction(s, g['bit_log']); s.done()
    require(r.take(8, 'joint_version', 'codec_tag') == b'MTPCSv01', 'joint evaluation version')
    r.take(32, 'joint_folded_root', 'hash')
    for g in geometry['source_top_openings']:
        s = r.sub(g['row_bytes']+g['path_bytes'], g['label']+'_top')
        for i in range(g['queries']):
            s.take(g['F128_columns']*16, f'query_{i}_row', 'F128')
            s.take(g['path_depth']*32, f'query_{i}_path', 'merkle_path')
        s.done()
    r.fields(3*geometry['joint_fold_log'], 'joint_round_coefficients')
    r.fields(1, 'joint_terminal_value')
    terminal(r.sub(geometry['terminal']['total_bytes'], 'terminal'), geometry['terminal'])
    r.done()


def decode(proof, vk, output_len):
    require(len(vk) == 155 and vk[:4] == b'MAGV', 'unsupported VK')
    a_rom, cols = struct.unpack_from('<II', vk, 75)
    ram_log = struct.unpack_from('<I', vk, 115)[0]
    leaves = []; r = account.Reader(proof, leaves, 'proof')
    require(r.take(4, 'magic', 'magic') == b'MAGP', 'MAGP magic')
    require(r.u32('version') == 1, 'MAGP version')
    lt = r.u32('log2_T'); retired = r.u32('retired')
    require(1 <= lt <= 24 and retired <= 1 << lt, 'invalid row geometry')
    lq = model.ceil_log(output_len)
    reg = model.registry(lt, lq, a_rom, ram_log, cols)
    geometry = joint_geometry([reg['G_log_bits']-7,
                               max(13, a_rom+model.ceil_log(cols))-7, ram_log-1])
    stages = []; requested = None
    for name in NAMES:
        s = r.blob(name)
        if name == 'requested_cycles': requested = s.u32('budget'); s.done()
        elif name == 'VS': account.vs(s)
        elif name in ('registers', 'RAM', 'scan'): account.twist(s)
        elif name in ('tape', 'Shout'): account.sc_list(s, tape=name == 'tape')
        elif name == 'state': account.state(s, lt)
        elif name in ('shift', 'store'): account.router(s, shift=name == 'shift')
        else: mosaic(s, geometry)
        codec = collections.Counter()
        for leaf in leaves:
            if s.start <= leaf['offset'] < s.end: codec[leaf['kind']] += leaf['bytes']
        require(sum(codec.values()) == s.end-s.start, f'{name} partition')
        metadata = codec['u32']+codec['codec_tag'] if name != 'requested_cycles' else 0
        stages.append(dict(name=name, offset=s.start, bytes=s.end-s.start,
                           inner_codec_metadata_bytes=metadata,
                           payload_bytes=s.end-s.start-metadata,
                           codec_bytes=dict(codec), sha256=sha(proof[s.start:s.end])))
        if name == 'tape':
            raw = tape_counts(proof[s.start:s.end]); predicted = model.tape_shape(lt, lq)
            require(len(raw) == len(predicted['sumchecks']), 'Tape sumcheck count')
            for x, y in zip(raw, predicted['sumchecks']):
                require(all(x[k] == y[k] for k in x), 'Tape source shape differs')
            require(s.end-s.start == predicted['total_bytes'], 'Tape size differs')
    r.done(); cursor = 0; counts = collections.Counter()
    for leaf in leaves:
        require(leaf['offset'] == cursor, f'gap/overlap at {cursor}')
        cursor += leaf['bytes']; counts[leaf['kind']] += leaf['bytes']
    require(cursor == len(proof) == 60+sum(s['bytes'] for s in stages), 'full byte conservation')
    require(stages[-1]['bytes'] == geometry['Mosaic_bytes'], 'Mosaic model differs')
    return dict(classification='MEASURED raw proof byte partition; no security conclusion',
                proof_sha256=sha(proof), proof_bytes=len(proof), vk_sha256=sha(vk),
                requested_cycles=requested, padded_rows=1 << lt, retired_rows=retired,
                halted_rows=(1 << lt)-retired, outer_frame_bytes=60, stages=stages,
                codec_bytes=dict(counts), leaf_ranges=len(leaves), leaves=leaves,
                conservation=True, G=reg, joint=geometry, Tape_shape=predicted)


def owner_receipts(repo, ref):
    def js(path): return json.loads(git_bytes(repo, ref, path))
    pair = js('bench-results/d/tape-pair.json')
    byte_pair = js('bench-results/d/joint-v5-e16/bytes.json')
    require(pair['source'] == SOURCE, 'unexpected owner source')
    require(pair['complete_proof_key_and_public_instance_byte_identical'], 'owner pair mismatch')
    for arm in ['legacy', 'contracted']:
        ident = js(f'bench-results/d/tape-{arm}-e16/identity.json')
        require(ident['source'] == SOURCE and ident['tape_mode'] == arm and
                ident['protocol'] == 'totalpcs-v5', 'owner identity mismatch')
        for filename, expect in [('honest.log', 'ACCEPT'), ('changed-proof.log', 'REJECT'),
                                 ('changed-request.log', 'REJECT')]:
            text = git_bytes(repo, ref, f'bench-results/d/tape-{arm}-e16/{filename}').decode()
            require(expect in text, f'owner {arm} {filename} missing {expect}')
    freeze = js('bench-results/d/tape-freeze/freeze.json')
    require(freeze['source_commit'] == SOURCE, 'freeze source differs')
    compiler = freeze['rustc']
    meta = js('bench-results/d/tape-contracted-e16/native/meta.json')
    trace = js('bench-results/d/tape-contracted-e16/trace.json')
    before, after = byte_pair['before'], byte_pair['after']
    for x in [before, after]:
        require(x['framing_bytes']+sum(s['bytes'] for s in x['sections']) == x['total_bytes'],
                'owner section conservation')
    require(after['total_bytes']-before['total_bytes'] == byte_pair['delta_bytes'], 'owner delta')
    deltas = {x['name']: y['bytes']-x['bytes'] for x, y in zip(before['sections'], after['sections'])}
    require(sum(deltas.values()) == deltas['Mosaic'], 'non-Mosaic joint delta')
    require(len({a['proof_sha256'] for a in pair['arms'].values()}) == 1, 'owner proof hash differs')
    return dict(classification='ROOT RECEIPTS independently read; raw e16 files not implied',
                ref=ref, pair=pair, joint_transition=byte_pair,
                joint_transition_stage_deltas=deltas,
                binding=dict(source=SOURCE, crates_tree=freeze['crates_tree'],
                    prover_sha256=freeze['frozen_binaries']['magnetar-prove'],
                    compiler_version=compiler, compiler_file_sha256='UNKNOWN in retained freeze',
                    ELF=meta['inputs'][0], input=meta['inputs'][1],
                    hostname=meta['hostname'], cpuinfo_first=meta['cpuinfo'].split('\n\n')[0],
                    affinity=meta['affinity'], cgroup=meta['cgroup'], argv=meta['argv'],
                    mode_and_protocol='identity.json: --tape-mode contracted/legacy, --protocol totalpcs-v5',
                    trace=trace),
                native_gate_scope='root logs: two honest, two changed-proof, two changed-budget',
                independently_rerun_native_gates=False)


def controls(proof, vk, output_len, decoded):
    # Structural refusals are separate from cryptographic rejection gates.
    bads = [proof[:-1], proof+b'\x00', b'FAIL'+proof[4:]]
    p = bytearray(proof); p[decoded['stages'][-1]['offset']+32] ^= 1; bads.append(bytes(p))
    p = bytearray(proof); p[16:20] = struct.pack('<I', 3); bads.append(bytes(p))
    for bad in bads:
        try: decode(bad, vk, output_len)
        except (ValueError, struct.error, IndexError): continue
        raise ValueError('degraded proof accepted by byte decoder')
    return len(bads)


def decode_tape_slice(data, log_t, log_output):
    """Exact raw SECTION only; never implies a full proof or verification."""
    expected = model.tape_shape(log_t, log_output)
    require(len(data) == expected['total_bytes'], 'Tape standalone byte count differs')
    counts = tape_counts(data)
    require(len(counts) == len(expected['sumchecks']), 'Tape standalone sumcheck count')
    for actual, want in zip(counts, expected['sumchecks']):
        require(all(actual[k] == want[k] for k in actual), 'Tape standalone source shape differs')
    leaves = []
    reader = account.Reader(data, leaves, 'tape_slice')
    account.sc_list(reader, tape=True)
    reader.done()
    cursor = 0
    codec = collections.Counter()
    for leaf in leaves:
        require(leaf['offset'] == cursor, 'Tape standalone gap/overlap')
        cursor += leaf['bytes']; codec[leaf['kind']] += leaf['bytes']
    require(cursor == len(data) == sum(codec.values()), 'Tape standalone byte conservation')
    return dict(classification='MEASURED actual raw Tape SECTION; no full-proof/security claim',
                bytes=len(data), sha256=sha(data), log_t=log_t, log_output=log_output,
                codec_bytes=dict(codec), source_shape=expected, conservation=True,
                framing='contextual Tape section; no standalone magic/version', leaves=leaves)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=REPO)
    ap.add_argument('--source', default=SOURCE)
    ap.add_argument('--owner-ref', default=OWNER)
    ap.add_argument('--proof', type=Path); ap.add_argument('--vk', type=Path)
    ap.add_argument('--compare-proof', type=Path)
    ap.add_argument('--compare-terminal-v4', action='store_true',
                    help='comparator is the frozen three-evaluation-argument terminal format')
    ap.add_argument('--output-bytes', type=int, default=8)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--leaves-out', type=Path)
    ap.add_argument('--tape-slice', type=Path)
    ap.add_argument('--tape-log-t', type=int, default=16)
    a = ap.parse_args(); require(bool(a.proof) == bool(a.vk), 'supply both --proof and --vk')
    require(a.proof or not a.compare_proof, '--compare-proof requires --proof')
    require(a.compare_proof or not a.compare_terminal_v4, '--compare-terminal-v4 requires comparator')
    require(0 <= a.output_bytes <= 1 << 20, 'output length outside supported envelope')
    reg = model.registry(16, model.ceil_log(a.output_bytes))
    result = dict(source_binding=bind_source(a.repo, a.source),
                  owner=owner_receipts(a.repo, a.owner_ref),
                  e16_MODEL=dict(G=reg, Tape_before=model.tape_shape(16, model.ceil_log(a.output_bytes)),
                                 Tape_after=model.tape_shape(16, model.ceil_log(a.output_bytes)),
                                 construction_literal_payload_delta=0, construction_schedule_delta=0,
                                 joint=joint_geometry([reg['G_log_bits']-7, 7, 6])),
                  established_security_bits=0, target_security_bits=120,
                  dispute='c309bb08b9af',
                  open_gaps=['multi-oracle extraction', 'NI/compiler/extractor applicability',
                             'ECOUT full a1 authentication and 1..8 range', 'required commission regimes'],
                  full_ABI_certified=False, no_prover_or_counter_run=True)
    result['e16_MODEL']['protocol_transition'] = modeled_protocol_delta(result['e16_MODEL']['joint'])
    if a.tape_slice:
        result['raw_tape_section'] = decode_tape_slice(a.tape_slice.read_bytes(),
            a.tape_log_t, model.ceil_log(a.output_bytes))
        result['raw_tape_section'].pop('leaves')
    if a.proof:
        proof = a.proof.read_bytes(); vk = a.vk.read_bytes()
        d = decode(proof, vk, a.output_bytes)
        result['raw_geometry_codec_MODEL'] = modeled_protocol_delta(d['joint'])
        actual_codec = next(s['codec_bytes'] for s in d['stages'] if s['name'] == 'Mosaic')
        require(all(actual_codec.get(k,0) == v for k,v in
                    result['raw_geometry_codec_MODEL']['joint_v5'].items()), 'raw joint codec model differs')
        result['structural_rejection_controls'] = controls(proof, vk, a.output_bytes, d)
        if a.leaves_out:
            a.leaves_out.write_text('offset,bytes,codec,label\n'+''.join(
                f'{x["offset"]},{x["bytes"]},{x["kind"]},{x["label"]}\n' for x in d['leaves']))
        d.pop('leaves'); result['measured'] = d
        root_hash = result['owner']['pair']['arms']['contracted']['proof_sha256']
        result['measured']['matches_owner_e16_hash'] = d['proof_sha256'] == root_hash
        result['measured']['producer_binding'] = (
            result['owner']['binding'] if d['proof_sha256'] == root_hash else
            'Different frozen comparator: parser/geometry checked; original producer receipt must be supplied separately')
        if a.compare_proof:
            other = a.compare_proof.read_bytes()
            if a.compare_terminal_v4:
                c = summarize_legacy(decode_legacy(other, vk, d['G']['G_log_bits'],
                       {str(n):model.params(n) for n in range(6,37)}, True))
                cs = c['sections']; cb = c['codec_bytes']; nb = c['total_bytes']
            else:
                c = decode(other, vk, a.output_bytes); c.pop('leaves')
                cs = c['stages']; cb = c['codec_bytes']; nb = c['proof_bytes']
            require(c['requested_cycles'] == d['requested_cycles'], 'comparator budget differs')
            require(c.get('retired_rv64i', c.get('retired_rows')) == d['retired_rows'],
                    'comparator retired workload differs')
            require(c.get('padded_micro_rows', c.get('padded_rows')) == d['padded_rows'],
                    'comparator padded workload differs')
            require([s['name'] for s in cs] == NAMES, 'comparator sections differ')
            result['compare'] = dict(proof=c, byte_identical=other == proof,
                main_minus_comparator_bytes=len(proof)-nb,
                stage_deltas={x['name']: x['bytes']-y['bytes'] for x,y in zip(d['stages'],cs)},
                codec_deltas={k:d['codec_bytes'].get(k,0)-cb.get(k,0)
                              for k in d['codec_bytes'].keys() | cb.keys()},
                scope='literal encoding delta; joint protocol transition and Tape construction are separate')
            require(sum(result['compare']['codec_deltas'].values()) == len(proof)-nb,
                    'comparison codec conservation')
    else:
        result['measured'] = 'UNKNOWN: supply retained raw owner proof and VK; no whole prove needed'
    a.out.write_text(json.dumps(result, separators=(',', ':'), sort_keys=True)+'\n')
    print('TAPE_JOINT_BYTES_PASS', 'raw_bytes='+str(result.get('measured', {}).get('proof_bytes'))
          if isinstance(result['measured'], dict) else 'raw_bytes=UNKNOWN',
          'e16_Tape_MODEL='+str(result['e16_MODEL']['Tape_before']['total_bytes']),
          'e16_Mosaic_MODEL='+str(result['e16_MODEL']['joint']['Mosaic_bytes']),
          'security=0/120')


if __name__ == '__main__':
    main()
