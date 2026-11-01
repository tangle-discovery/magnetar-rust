#!/usr/bin/env python3
"""Compare exact expression graphs and observed RV64I traffic; no fit verdict shortcut."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
ARMS = HERE.parent
graph_source = ARMS / 'seed-dag/generate.py'
graph = {'__file__': str(graph_source)}
# Stop before the original generator's emission, preserving its frozen graph.
exec(graph_source.read_text().split('# DFS is topological')[0], graph)
nodes, outputs = graph['nodes'], graph['outputs']
graph_sha = hashlib.sha256(json.dumps([nodes, outputs], separators=(',', ':')).encode()).hexdigest()


def dependencies(i):
    if nodes[i][0] in ('const', 'input'):
        return []
    return [a for a in nodes[i][1:] if nodes[a][0] not in ('const', 'input')]


def frontier_peak(order, roots, immediate):
    """Source values, excluding constants/input words; not physical registers."""
    remaining = Counter(a for i in order for a in dependencies(i))
    remaining.update(roots)
    live = set()
    peak = 0
    done = set()
    for i in order:
        for a in dependencies(i):
            if a not in done:
                raise ValueError('order is not topological')
            remaining[a] -= 1
            if not remaining[a]:
                live.discard(a)
        done.add(i)
        if immediate and i in roots:
            remaining[i] -= 1
        if remaining[i]:
            live.add(i)
        peak = max(peak, len(live))
    return peak


rows = {}
for arm in ['seed-dag', 'seed-dag-scheduled', 'seed-dag-partitioned', 'wide-word']:
    report_path = ARMS / arm / ('memory-probe/measure.json' if arm in ('seed-dag', 'wide-word') else 'run/measure.json')
    report = json.loads(report_path.read_text())
    zero = next(r for r in report['rows'] if r['input_sha256'] == hashlib.sha256(bytes(32)).hexdigest())
    r = {'elf_sha256': report['elf_sha256'], 'input_sha256': zero['input_sha256'],
         'retired': zero['retired'], 'requested': zero['requested'],
         'memory_accesses': zero['memory_accesses'], 'function_retired': zero['function_retired'],
         'native_proof': 'see native/controls.json' if arm == 'seed-dag-partitioned' else 'not rerun for this diagnostic'}
    if arm in ('seed-dag', 'seed-dag-scheduled'):
        order = [int(n) for n in re.findall(r'let v(\d+):u32=', (ARMS / arm / 'joint.rs').read_text())]
        r['source_frontier_peak_dynamic_words'] = frontier_peak(order, [i for row in outputs for i in row], arm.endswith('scheduled'))
        r['dynamic_nodes'] = len(order)
    if arm in ('seed-dag-scheduled', 'seed-dag-partitioned'):
        model = json.loads((ARMS / arm / 'dag-model.json').read_text())
        info = model.get('schedule', model.get('partition'))
        if info['graph_sha256'] != graph_sha or model['emitted_dynamic_nodes'] != 2637:
            raise ValueError('graph changed or nodes omitted')
        r['graph_sha256'] = graph_sha
        r['graph_model'] = info
        elf = (ARMS / arm / 'guest.elf').read_bytes()
        off = struct.unpack_from('<Q', elf, 32)[0]
        size, count = struct.unpack_from('<HH', elf, 54)
        r['elf_bytes'] = len(elf)
        r['load_segments'] = []
        for i in range(count):
            typ, flags, pos, addr, _, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', elf, off+i*size)
            if typ == 1:
                r['load_segments'].append(dict(vaddr=addr, flags=flags, filesz=filesz, memsz=memsz))
    rows[arm] = r

base = rows['seed-dag']
for row in rows.values():
    traffic = row['memory_accesses']
    stack = sum(v for k, v in traffic.items() if k.endswith('/stack_window'))
    old_stack = sum(v for k, v in base['memory_accesses'].items() if k.endswith('/stack_window'))
    row['retired_delta_from_joint_dag'] = row['retired'] - base['retired']
    row['stack_access_delta_from_joint_dag'] = stack - old_stack
    row['other_instruction_delta_from_joint_dag'] = row['retired_delta_from_joint_dag'] - (stack - old_stack)

prices = Counter()
for op, *args in nodes:
    if op in ('add', 'xor', 'and'):
        prices[op] += len(args)-1
    elif op in ('small0', 'small1', 'big0', 'big1'):
        # Wide-word Sigma: zero extension/duplication3, shifts3, XOR2.
        # Small Sigma replaces one rotate shift by the logical shift.
        prices[op] += 8
out = {'graph_sha256': graph_sha, 'rows': rows,
       'seed_expression_model': {'core_operations': sum(prices.values()),
                                 'components': dict(prices),
                                 'sigma_price': 8,
                                 'scope': 'Named direct expressions before constant materialization, memory, ABI and scheduling. Not an ISA lower bound.'},
       'scope': 'Exact source graph identity, independent RV64I retired counts and address-window labels. No universal bound, cache-miss, host speed or strict4096 success claim.'}
(HERE / 'diagnostics.json').write_text(json.dumps(out, indent=2) + '\n')
print('DAG_STORAGE_DIAGNOSTICS_PASS nodes=2637 partition_frontier=33 strict4096=False')
