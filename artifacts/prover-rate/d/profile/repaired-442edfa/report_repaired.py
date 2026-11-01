#!/usr/bin/env python3
"""Recompute repaired-profile wire ranges and report source-bound native data.

Run from repo after route_d and assess_d. Never a security/promotion verdict.
"""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[5]
OUT = Path(__file__).resolve().parent
BASE = OUT.parent


def read(p):
    return json.loads(p.read_text())


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def old_selection_cost(dims):
    # Baseline params.rs selected schedules using S=149 even when the
    # serializer opens every row of a smaller table. Repair caps this cost.
    count = sum(149 * ((1 << (nu + (i != 0))) * 16 + (mu + 3) * 32)
                for i, (mu, nu) in enumerate(dims))
    return count + 96 * dims[0][0] + 32 * (len(dims) - 1) + 32


def module(name, p):
    spec = importlib.util.spec_from_file_location(name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def anatomy(directory):
    raw = (directory/'proof.bin').read_bytes()
    assert raw[:4] == b'MAGP'
    pos, sections = 16, []
    for name in ['request', 'VS', 'registers', 'RAM', 'tape', 'scan',
                 'state', 'shift', 'store', 'Shout', 'Mosaic']:
        size, = struct.unpack_from('<I', raw, pos)
        pos += 4
        assert pos + size <= len(raw)
        sections.append({'name': name, 'offset': pos, 'bytes': size})
        pos += size
    assert pos == len(raw) == sum(s['bytes'] for s in sections) + 60
    return {'total_bytes': len(raw), 'framing_bytes': 60, 'sections': sections,
            'proof_sha256': sha(directory/'proof.bin')}


def opening(raw, start, log_bits, commitment):
    """Independent length walk of pcs.rs codec; return exact Ligerito range."""
    pos = start + (32 if commitment else 0) + 32 * log_bits + 32
    def blob():
        nonlocal pos
        length, = struct.unpack_from('<I', raw, pos)
        pos += 4
        begin = pos
        pos += length
        assert pos <= len(raw)
        return begin, length
    rounds, = struct.unpack_from('<I', raw, pos)
    pos += 4 + 96 * rounds
    assert rounds == log_bits
    blob()  # ring switching
    begin, size = blob()
    return pos, begin, size


def main():
    a = read(OUT/'e20/assessment.json')
    assert a['status'] == 'SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID'
    model = module('terminal_model', ROOT/'scripts/check-terminal-model.py')
    old, new = anatomy(BASE/'e20'), anatomy(OUT/'e20')
    assert all(x['bytes'] == y['bytes'] for x, y in zip(old['sections'][:-1], new['sections'][:-1]))
    assert (BASE/'e20/public.json').read_bytes() == (OUT/'e20/public.json').read_bytes()
    raw = (OUT/'e20/proof.bin').read_bytes()
    text = (OUT/'e20/trace-work.txt').read_text()
    g_log = int(re.search(r'packed_f128=(\d+)', text)[1]).bit_length() - 1
    g_dims = ast.literal_eval(re.search(r'params=LigeritoParams \{ dims: (\[.*?\])', text)[1])
    vk = (OUT/'e20/vk.bin').read_bytes()
    a_rom, cols = struct.unpack_from('<II', vk, 75)
    log_words, = struct.unpack_from('<I', vk, 115)
    rom_log = max(13, a_rom + (cols - 1).bit_length())
    logs = [g_log, rom_log - 7, log_words - 1]
    dims = [min(model.schedules(n), key=lambda d: (model.wire_bytes(d, True), d)) for n in logs]
    assert dims[0] == g_dims
    start = new['sections'][-1]['offset']
    end_g, g_begin, g_size = opening(raw, start, g_log + 7, True)
    rom_size, = struct.unpack_from('<I', raw, end_g)
    end_rom, rom_begin, rom_lig_size = opening(raw, end_g + 4, rom_log, False)
    assert end_rom == end_g + 4 + rom_size
    end_ram, ram_begin, ram_size = opening(raw, end_rom, log_words + 6, False)
    assert end_ram == len(raw)
    old_raw = (BASE/'e20/proof.bin').read_bytes()
    old_end_g, _, old_g_size = opening(old_raw, old['sections'][-1]['offset'], g_log + 7, True)
    old_rom_size, = struct.unpack_from('<I', old_raw, old_end_g)
    old_end_rom, _, old_rom_lig_size = opening(old_raw, old_end_g + 4, rom_log, False)
    assert old_end_rom == old_end_g + 4 + old_rom_size
    old_end_ram, _, old_ram_size = opening(old_raw, old_end_rom, log_words + 6, False)
    assert old_end_ram == len(old_raw)
    rows = []
    for name, n, d, begin, size, before_size in zip(['G', 'ROM', 'RAM0'], logs, dims,
                                     [g_begin, rom_begin, ram_begin], [g_size, rom_lig_size, ram_size],
                                     [old_g_size, old_rom_lig_size, old_ram_size]):
        expected = model.wire_bytes(d, True)
        assert size == expected
        terminal_bytes = 32 << d[-1][0]
        terminal_offset = begin + size - terminal_bytes - 32
        assert begin <= terminal_offset and terminal_offset + terminal_bytes <= len(raw)
        prior = min(model.schedules(n), key=lambda d: (old_selection_cost(d), d))
        assert model.wire_bytes(prior, False) == before_size
        changed = bytearray(raw)
        changed[terminal_offset] ^= 1
        proof = OUT/'e20'/('modified-terminal-' + name + '.bin')
        proof.write_bytes(changed)
        cmd = [str(OUT/'frozen-bin/magnetar-verify'), '--vk', str(OUT/'e20/vk.bin'),
               '--cycles', '1048576', '--proof', str(proof), '--public', str(OUT/'e20/public.json')]
        with (OUT/'e20'/('modified-terminal-' + name + '.log')).open('w') as log:
            p = subprocess.run(cmd, cwd=OUT/'e20/verify-inputs', stdout=log, stderr=subprocess.STDOUT)
        assert p.returncode > 0
        rows.append({'name': name, 'packed_log': n, 'before_dims': prior, 'after_dims': d,
            'before_ligerito_bytes': model.wire_bytes(prior, False), 'after_ligerito_bytes': size,
            'terminal_offset': terminal_offset, 'terminal_bytes': terminal_bytes,
            'terminal_sha256': hashlib.sha256(raw[terminal_offset:terminal_offset+terminal_bytes]).hexdigest(),
            'terminal_rejection': {'argv': cmd, 'exit_code': p.returncode}})
    delta = new['total_bytes'] - old['total_bytes']
    assert delta == sum(r['after_ligerito_bytes'] - r['before_ligerito_bytes'] for r in rows)
    ledger = {'status': 'REPAIRED_WIRE_ACCOUNTING_PASS', 'before': old, 'after': new,
              'delta_bytes': delta, 'openings': rows, 'root_domain': 'magnetar-m3-c3-requested-cycles-tape-f256-terminal-v4',
              'scope': 'exact bytes and native rejection only; full security bits remain 0'}
    (OUT/'terminal-ledger.json').write_text(json.dumps(ledger, indent=2)+'\n')
    report(a, ledger)
    print('REPAIRED_WIRE_ACCOUNTING_PASS')


def report(a, ledger):
    s = a['stage_accounting']
    f = read(OUT/'freeze.json')
    meta = read(OUT/'e20/native/meta.json')
    final = read(OUT/'e20/native/final.json')
    mapping = module('baseline_report', ROOT/'benches/prover-profile/report_d.py').MODEL.copy()
    mapping['pcs'] = ('2^26 F128 slots; dims [(20,6),(16,4),(12,4)]; S149/rho1/8',
                      'Batching, ring switching, Ligerito; disclosed terminal vector (§5.2)')
    lines = ['---', 'kind: evidence', '---', '# Repaired source 2^20 diagnostic', '',
        f'Complete native receipt and separate honest verification PASS. CLI wall {s["wall_s_lifetime"]:.6f} s; kernel CPU {s["cpu_s_wait4"]:.6f} s; lifetime kernel maxRSS {s["rss_kib_lifetime_peak_wait4"]} KiB. Proof {a["proof_bytes"]} B; VK {a["vk_bytes"]} B; process CPU/wall {s["observed_cpu_parallelism_lifetime"]:.3f}. Full established security remains 0 bits. All required gaps remain open.', '',
        f'Frozen source {a["source"]}, crates tree {f["crates_tree"]}; production matches root terminal repair 442edfac066b3a0321770fbd220f60770e9b51fd. Prover SHA256 {a["binary_sha256"]}. Rust 1.90.0 compiler SHA256 {f["compiler"]["sha256"]}; opt-level 3, thin LTO, four codegen units. [Freeze](freeze.json.md), [metadata](e20/native/meta.json.md), [receipt](e20/native/final.json.md), [assessment](e20/assessment.json.md) and [work](e20/trace-work.txt.md).', '',
        f'Host {meta["hostname"]}; AMD EPYC-Genoa, x86_64 KVM, affinity 0–15, 8-CPU quota, 16 GiB memory limit. Eight workers requested for both pools. No selfcheck, build or synthetic control overlapped this full profile. One run; no warmup or median. Baseline hostname and branch Sandbox identity differ; physical-host continuity is unverified. Same CPU name and quota do not qualify a matched-host speedup.', '',
        'The exact baseline Fibonacci-scale ELF and 32-byte seed produced 732652 retired RV64I instructions, 732652 active micro rows and 315924 halted rows in T=1048576 (69.8711% occupancy). Seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2; output 7f511615282440b6. The contracted short Fibonacci ABI and paper application calibration are separate workloads.', '',
        '|Stage|Wall s, arrival|Sampled CPU s|Sampled RSS KiB|CPU/wall|Threads present|Work geometry|Paper algorithm|',
        '|---|---:|---:|---:|---:|---:|---|---|']
    for row in s['stages']:
        work, algorithm = mapping[row['stage']]
        lines.append(f'|{row["stage"]}|{row["wall_s_arrival"]:.6f}|{row["cpu_s_sampled"]:.6f}|{row["rss_kib_sampled_peak"]}|{row["observed_cpu_parallelism"]:.3f}|{row["threads_max_observed"]}|{work}|{algorithm}|')
    inner = sum(r['wall_s_arrival'] for r in s['stages'] if r['stage'] not in ['guest_exec', 'build_vs', 'cli_tail_selfverify_io'])
    biggest = sorted(s['stages'], key=lambda r: -r['wall_s_arrival'])[:4]
    lines += ['', 'Largest intervals: ' + ', '.join(f'{r["stage"]} {r["wall_s_arrival"]:.3f} s' for r in biggest) + '.', '',
        f'The interval after witness/relation construction through Mosaic serialization is {inner:.6f} s. It is an internal marker interval; an exact paper-equivalent proof-generation stopwatch remains UNKNOWN. Paper §6.1 proving time excludes guest execution and trace construction; end-to-end includes them. This CLI timer includes launch/metadata overhead, CLI setup, self-verification and writes. Its nominal rate is {a["cli_nominal_cycles_per_s"]:.3f} trace cycles/s, or {a["retired_instructions_per_s"]:.3f} retired instructions/s.', '',
        'Stage CPU comes from process counters sampled every 20 ms, with 10 ms kernel ticks. Wall windows use top-level marker arrivals; nested Spartan/C3 clocks overlap and printed deltas cannot be added. Pipe and scheduling delays blur boundaries. Stage RSS values are asynchronous sample lower bounds for whole-process resident memory, including retained data; exact continuous stage peaks remain UNKNOWN. Linux proc RSS is approximate and may differ from kernel wait4 maxRSS. Thread presence is separate from simultaneous execution.', '',
        f'Sampled lifetime peak minus kernel peak: {s["sampled_peak_minus_wait4_peak_kib"]} KiB. External sampler CPU: {final["sampler_cpu_s"]:.6f} s, excluded from prover CPU. Stage wall and CPU sums conserve kernel lifetime totals. Work units are source geometry, not measured multiplication totals.', '',
        f'[Terminal ledger](terminal-ledger.json.md): baseline {ledger["before"]["total_bytes"]} B -> repaired {ledger["after"]["total_bytes"]} B, delta {ledger["delta_bytes"]} B, entirely Mosaic. G schedule changes from [(20,6),(15,5)] to [(20,6),(16,4),(12,4)]; its Ligerito bytes are 502624 -> 710016, including 131072 terminal bytes. ROM changes from [(1,6)] to [(0,7)] and 18560 -> 17216 B; RAM0 is 8992 -> 9024 B. ROM and RAM0 each disclose 32 terminal bytes. Baseline schedule selection priced all 149 queries even on fully revealed small tables; repaired selection caps that count to actual rows, shortening ROM. The initial report failed by applying the repaired selector to baseline data; that failed command is preserved. The three terminal ranges have hashes and each modified-terminal proof rejects. This repairs a local binding check; extractor, joint PCS, virtual consumers, composition and NI premises remain open.', '',
        '[Paper cost model](paper-model.md) maps corresponding algorithms. The mounted Setty paper, ePrint 2026/2423 revised 2026-10-15, uses 12 M4 Max performance cores and 128 GiB, warmup then median of three, at 120-bit premises. Table 3 Fibonacci is 7.54M cycles/s at 2^20 and 8.73M at 2^22. Per-stage paper milliseconds and hardware normalization are unavailable. Commission target stays 7.2M cycles/s with all premises. Current 2^22 remains UNKNOWN.', '',
        'Checks PASS: offline locked release build; selfcheck 14/0/0; fresh current-binding; full synthetic fixture and 19 degraded accounting controls; native collector controls; occupied native gate; full receipt reconciliation; separate honest verification; modified proof/output, different program key/request and three modified-terminal rejections. Verifier receives key/proof/public files only, from a directory without a guest; this is working-directory isolation, not an OS read-denial jail.', '',
        'S149/rho1/8 arithmetic remains conditional, established full-system bits 0. Required gaps gate tuning; root retains all shared production seams. rc3opt3, 1.92x and 1000x remain historical pending bound-workload validation. c309bb08b9af remains open. Root independently integrates and measures; no release or promotion claim.', '',
        'Rerun from repo: `python3 benches/prover-profile/assess_d.py --out artifacts/prover-rate/d/profile/repaired-442edfa --no-overlap --host-continuity-unverified`, then `python3 artifacts/prover-rate/d/profile/repaired-442edfa/report_repaired.py`. Expected SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID and REPAIRED_WIRE_ACCOUNTING_PASS. Restore encoded immutable artifacts first if absent.']
    (OUT/'profile-report.md').write_text('\n'.join(lines)+'\n')


if __name__ == '__main__':
    main()
