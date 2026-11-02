#!/usr/bin/env python3
"""Compare the delivered token guests with the official Geth EVM tool, byte for byte.

Geth is an independent reference, not a build dependency. Its execution errors
are read from stdout: this version of `evm run` also exits zero on VM errors.

Workloads (--guests all; the default is the commissioned bytecode run only):

  evm-erc20-transfer     the commission's fixed bytecode, calldata
                         BE256(0) || BE256(1) || BE256(amount) and storage
                         {0: from, 1: to}; a revert or exceptional halt restores
                         storage and reads as success 0. The fixed bytecode jumps
                         to 0x1d on insufficient balance while its JUMPDEST is at
                         0x1e, so real Geth reports an invalid-jump exceptional
                         halt there: the same public output as a revert.
  erc20-transfer         no bytecode is commissioned for these three: the
  erc20-transfer-from    commission states the checked rules in prose (a
  erc20-mixed-block      Solidity >= 0.8 checked transfer). This script assembles
                         that prose into EVM bytecode (ASSEMBLY below, the hex is
                         in the receipt) and runs it through Geth, so Geth is the
                         real-EVM oracle for the arithmetic; the commission-text
                         Python model (scripts/workload-reference.py) is the
                         second oracle. The guest must equal both.

  python3 scripts/reference-evm.py --evm ../tools/geth/evm --guests all \
      --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/evm

prints GETH_GUEST_REFERENCE_PASS cases=... when every case agrees and the
degraded-report canaries are rejected.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import platform
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE = '60403560003554818110601d5781900360003555602035540160203555005b60006000fd'
ADDRESS = '0x00000000000000000000000000000000000000aa'
# Every fork through London active from block 0 (REVERT exists since Byzantium; a prestate
# without fork blocks would run the Frontier rules, where REVERT is an invalid opcode).
CHAIN_CONFIG = {'chainId': 1, 'homesteadBlock': 0, 'eip150Block': 0, 'eip155Block': 0, 'eip158Block': 0,
                'byzantiumBlock': 0, 'constantinopleBlock': 0, 'petersburgBlock': 0, 'istanbulBlock': 0,
                'berlinBlock': 0, 'londonBlock': 0}
BOUNDARY_SEEDS = {"zero": "00" * 32, "ones": "ff" * 32, "ascending": bytes(range(32)).hex(),
                  "descending": bytes(reversed(range(32))).hex()}

# ---- a minimal EVM assembler (labels resolve to PUSH2 targets) -------------

OPS = {'STOP': 0x00, 'ADD': 0x01, 'SUB': 0x03, 'LT': 0x10, 'GT': 0x11, 'OR': 0x17, 'CALLDATALOAD': 0x35,
       'POP': 0x50, 'SLOAD': 0x54, 'SSTORE': 0x55, 'JUMP': 0x56, 'JUMPI': 0x57, 'JUMPDEST': 0x5b,
       'REVERT': 0xfd}
for i in range(1, 17):
    OPS[f'DUP{i}'] = 0x7f + i
    OPS[f'SWAP{i}'] = 0x8f + i


def assemble(items):
    """items: 'OP', ('PUSH1', n), ('PUSH2', 'label'), ('LABEL', 'name'). Returns bytecode hex."""
    size = {'PUSH1': 2, 'PUSH2': 3}
    labels, pc = {}, 0
    for it in items:
        if isinstance(it, tuple) and it[0] == 'LABEL':
            labels[it[1]] = pc
        else:
            pc += size[it[0]] if isinstance(it, tuple) else 1
    out = bytearray()
    for it in items:
        if isinstance(it, tuple):
            if it[0] == 'LABEL':
                continue
            if it[0] == 'PUSH1':
                out += bytes([0x60, it[1]])
            else:
                out += bytes([0x61]) + labels[it[1]].to_bytes(2, 'big')
        else:
            out.append(OPS[it])
    return out.hex()


def asm_transfer():
    # storage {0: from, 1: to}; calldata word 2 = amount; revert when from < amount or to + amount wraps
    return [('PUSH1', 0x40), 'CALLDATALOAD',                                      # [amt]
            ('PUSH1', 0), 'SLOAD',                                                # [amt from]
            'DUP2', 'DUP2', 'LT', ('PUSH2', 'fail'), 'JUMPI',                     # from < amt -> fail
            'DUP2', 'SWAP1', 'SUB', ('PUSH1', 0), 'SSTORE',                       # slot0 = from - amt   [amt]
            ('PUSH1', 1), 'SLOAD',                                                # [amt to]
            'DUP1', 'DUP3', 'ADD',                                                # [amt to sum]
            'DUP2', 'DUP2', 'LT', ('PUSH2', 'fail'), 'JUMPI',                     # sum < to (wrapped) -> fail
            ('PUSH1', 1), 'SSTORE', 'STOP',                                       # slot1 = sum
            ('LABEL', 'fail'), 'JUMPDEST', ('PUSH1', 0), ('PUSH1', 0), 'REVERT']


def asm_transfer_from():
    # storage {0: from, 1: to, 2: allowance}; also require allowance >= amount and decrement it
    return [('PUSH1', 0x40), 'CALLDATALOAD',                                      # [amt]
            ('PUSH1', 0), 'SLOAD',                                                # [amt from]
            'DUP2', 'DUP2', 'LT', ('PUSH2', 'fail'), 'JUMPI',                     # from < amt -> fail
            ('PUSH1', 2), 'SLOAD',                                                # [amt from allow]
            'DUP3', 'DUP2', 'LT', ('PUSH2', 'fail'), 'JUMPI',                     # allow < amt -> fail
            'DUP3', 'SWAP1', 'SUB', ('PUSH1', 2), 'SSTORE',                       # slot2 = allow - amt [amt from]
            'DUP2', 'SWAP1', 'SUB', ('PUSH1', 0), 'SSTORE',                       # slot0 = from - amt  [amt]
            ('PUSH1', 1), 'SLOAD', 'DUP1', 'DUP3', 'ADD',                         # [amt to sum]
            'DUP2', 'DUP2', 'LT', ('PUSH2', 'fail'), 'JUMPI',                     # wrapped -> fail
            ('PUSH1', 1), 'SSTORE', 'STOP',
            ('LABEL', 'fail'), 'JUMPDEST', ('PUSH1', 0), ('PUSH1', 0), 'REVERT']


def asm_mixed_block():
    # storage {0..3: balances, 4: status mask}; calldata word i = seed[i]; a failed step changes nothing
    items = []
    for i in range(8):
        a, b = i % 4, (i + 1) % 4
        items += [('PUSH1', 32 * i), 'CALLDATALOAD',                              # [amt]
                  ('PUSH1', a), 'SLOAD',                                          # [amt fa]
                  'DUP2', 'DUP2', 'LT', ('PUSH2', f'skip{i}'), 'JUMPI',           # fa < amt -> skip
                  ('PUSH1', b), 'SLOAD',                                          # [amt fa fb]
                  'DUP3', 'DUP2', 'ADD',                                          # [amt fa fb sum]
                  'DUP2', 'DUP2', 'LT', ('PUSH2', f'skip2_{i}'), 'JUMPI',         # sum < fb (wrapped) -> skip
                  ('PUSH1', b), 'SSTORE', 'POP',                                  # slot b = sum       [amt fa]
                  'DUP2', 'SWAP1', 'SUB', ('PUSH1', a), 'SSTORE',                 # slot a = fa - amt  [amt]
                  ('PUSH1', 4), 'SLOAD', ('PUSH1', 1 << i), 'OR', ('PUSH1', 4), 'SSTORE',  # mask |= 1 << i
                  ('PUSH2', f'next{i}'), 'JUMP',
                  ('LABEL', f'skip2_{i}'), 'JUMPDEST', 'POP', 'POP',              # [amt fa]
                  ('LABEL', f'skip{i}'), 'JUMPDEST', 'POP',                       # [amt]
                  ('LABEL', f'next{i}'), 'JUMPDEST', 'POP']                       # []
    return items + ['STOP']


ASSEMBLY = {'erc20-transfer': asm_transfer, 'erc20-transfer-from': asm_transfer_from,
            'erc20-mixed-block': asm_mixed_block}


def h256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def token_state(seed):
    rot = lambda k: seed[k:] + seed[:k]
    return [int.from_bytes(rot(k), 'little') for k in (0, 8, 16, 24)]  # from, to, amount, allowance


def be32(v):
    return v.to_bytes(32, 'big')


def le32(v):
    return v.to_bytes(32, 'little')


def case_setup(workload, seed):
    """(bytecode hex, calldata bytes, initial storage {slot: int}, output assembler(storage, error) -> hex)."""
    frm, to, amt, alw = token_state(seed)
    if workload == 'evm-erc20-transfer':
        return (CODE, bytes(32) + be32(1) + be32(amt), {0: frm, 1: to},
                lambda st, err: ((0 if err else 1).to_bytes(8, 'little') + le32(st.get(0, 0)) + le32(st.get(1, 0))).hex())
    if workload == 'erc20-transfer':
        return (assemble(asm_transfer()), bytes(32) + be32(1) + be32(amt), {0: frm, 1: to},
                lambda st, err: ((0 if err else 1).to_bytes(8, 'little') + le32(st.get(0, 0)) + le32(st.get(1, 0))).hex())
    if workload == 'erc20-transfer-from':
        return (assemble(asm_transfer_from()), bytes(32) + be32(1) + be32(amt), {0: frm, 1: to, 2: alw},
                lambda st, err: ((0 if err else 1).to_bytes(8, 'little') + le32(st.get(0, 0)) + le32(st.get(1, 0))
                                 + le32(st.get(2, 0))).hex())
    if workload == 'erc20-mixed-block':
        return (assemble(asm_mixed_block()), b''.join(be32(seed[i]) for i in range(8)), {0: frm, 1: to, 2: amt, 3: alw},
                lambda st, err: (st.get(4, 0).to_bytes(8, 'little') + b''.join(le32(st.get(k, 0)) for k in range(4))).hex())
    raise KeyError(workload)


EXPECTED_LEN = {'evm-erc20-transfer': 72, 'erc20-transfer': 72, 'erc20-transfer-from': 104, 'erc20-mixed-block': 136}


def validate(rows):
    if not rows:
        raise ValueError('no executed reference cases')
    for row in rows:
        if row['reference_exit'] != 0 or row['guest_exit'] != 0:
            raise ValueError('reference or guest process failed')
        if len(bytes.fromhex(row['seed_hex'])) != 32:
            raise ValueError('bad seed')
        if len(bytes.fromhex(row['reference_output'])) != EXPECTED_LEN[row['workload']]:
            raise ValueError('missing independent output')
        if row['guest_output'] != row['reference_output'] or row['model_output'] != row['reference_output']:
            raise ValueError('independent execution mismatch')
        if row['reference_error'] and not any(term in row['reference_error'] for term in
                                              ['invalid jump destination', 'execution reverted']):
            raise ValueError('unexpected EVM error')
        if row['workload'] == 'erc20-mixed-block' and row['reference_error']:
            raise ValueError('the mixed block never reverts')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--evm', type=Path, required=True, help="Geth's evm tool")
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--guests', default='evm-erc20-transfer',
                    help="'all' (the four token workloads) or a comma list; default evm-erc20-transfer")
    ap.add_argument('--fresh-seeds', type=Path, help='JSON object of named seeds added to the retained set')
    args = ap.parse_args()
    root = ROOT
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    evm = args.evm.resolve()
    runner = root / 'target/release/rvrun'
    spec = importlib.util.spec_from_file_location('workload_reference', root / 'scripts/workload-reference.py')
    models_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(models_mod)
    MODELS = models_mod.MODELS
    version = subprocess.check_output([str(evm), '--version'], text=True).strip()
    workloads = (list(EXPECTED_LEN) if args.guests == 'all' else args.guests.split(','))

    seeds = []  # (name, bytes); the retained set of run j, then the named fresh seeds
    seeds += [(n, bytes.fromhex(h)) for n, h in BOUNDARY_SEEDS.items()]
    seeds += [(f'word-{i}', i.to_bytes(8, 'little') * 4) for i in [1, 2, 2**63, 2**64 - 1]]
    seeds += [(f'det-{i}', hashlib.sha256(b'magnetar-reference-evm-j:' + i.to_bytes(4, 'little')).digest())
              for i in range(64)]
    if args.fresh_seeds:
        for k, s in json.loads(args.fresh_seeds.read_text()).items():
            seed = bytes.fromhex(s)
            if len(seed) != 32 or any(seed == b for _, b in seeds):
                raise ValueError('bad or repeated fresh seed ' + k)
            seeds.append((k, seed))

    rows = []
    argv_examples = {}  # one command template per workload; the per-row calldata follows from the seed
    for workload in workloads:
        guest = root / f'guests/{workload}.elf'
        for sname, seed in seeds:
            code, calldata, storage, assemble_output = case_setup(workload, seed)
            genesis = {'config': CHAIN_CONFIG, 'gasLimit': '0x989680', 'difficulty': '0x1',
                       'alloc': {ADDRESS[2:]: {'balance': '0x0', 'storage': {
                           '0x' + k.to_bytes(32, 'big').hex(): '0x' + v.to_bytes(32, 'big').hex()
                           for k, v in storage.items()}}}}
            tag = f'{workload}-{sname}'
            prestate = dest / f'{tag}-prestate.json'
            prestate.write_text(json.dumps(genesis, indent=2) + '\n')
            argv = [str(evm), 'run', '--dump', '--prestate', str(prestate), '--receiver', ADDRESS,
                    '--input', calldata.hex(), code]
            ref = subprocess.run(argv, text=True, capture_output=True, timeout=60)
            (dest / f'{tag}-geth.stdout').write_text(ref.stdout)
            (dest / f'{tag}-geth.stderr').write_text(ref.stderr)
            start = ref.stdout.find('{')
            if start < 0:
                raise ValueError('Geth emitted no state dump: ' + ref.stdout + ref.stderr)
            state, consumed = json.JSONDecoder().raw_decode(ref.stdout[start:])
            tail = ref.stdout[start + consumed:]
            error = tail.split('error:', 1)[1].strip() if 'error:' in tail else ''
            account = next((v for k, v in state['accounts'].items() if k.lower() == ADDRESS), None)
            if account is None:
                raise ValueError('reference receiver absent')
            final = {int(k, 16): int(v, 16) for k, v in account.get('storage', {}).items()}
            expected = assemble_output(final, error)
            guest_argv = [str(runner), str(guest), seed.hex(), '--cycles', '1048576']
            got = subprocess.run(guest_argv, text=True, capture_output=True, timeout=60)
            (dest / f'{tag}-guest.stdout').write_text(got.stdout)
            (dest / f'{tag}-guest.stderr').write_text(got.stderr)
            if workload not in argv_examples:
                argv_examples[workload] = {'reference_argv': argv, 'guest_argv': guest_argv, 'code_hex': code,
                                           'calldata_hex': calldata.hex()}
            rows.append({'workload': workload, 'seed': sname, 'seed_hex': seed.hex(),
                         'storage': {str(k): hex(v) for k, v in storage.items()},
                         'reference_exit': ref.returncode, 'guest_exit': got.returncode,
                         'reference_error': error, 'reference_storage': {str(k): hex(v) for k, v in final.items()},
                         'reference_output': expected, 'guest_output': got.stdout.strip(),
                         'model_output': MODELS[workload](seed).hex(), 'guest_elf_sha256': h256(guest)})
    status = 'PASS'
    try:
        validate(rows)
    except ValueError as e:
        status = 'FAIL'
        print('GETH_GUEST_REFERENCE_VALIDATION_ERROR ' + str(e), flush=True)
    for r in rows:
        r['equal'] = (r['reference_exit'] == 0 and r['guest_exit'] == 0
                      and r['guest_output'] == r['reference_output'] == r['model_output'])
    canaries = []
    if status == 'PASS':
        for name in ['changed-output', 'missing-output', 'failed-reference', 'empty-report', 'bad-seed', 'model-disagrees']:
            degraded = json.loads(json.dumps(rows))
            if name == 'changed-output':
                degraded[0]['guest_output'] = 'ff' + degraded[0]['guest_output'][2:]
            elif name == 'missing-output':
                degraded[0]['reference_output'] = ''
            elif name == 'failed-reference':
                degraded[0]['reference_exit'] = 1
            elif name == 'empty-report':
                degraded = []
            elif name == 'bad-seed':
                degraded[0]['seed_hex'] = 'NaN'
            else:
                degraded[0]['model_output'] = 'ff' + degraded[0]['model_output'][2:]
            try:
                validate(degraded)
            except (ValueError, KeyError, TypeError):
                canaries.append({'name': name, 'rejected': True})
            else:
                raise ValueError('invalid report accepted: ' + name)
    report = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
              'host': platform.node(), 'reference': version,
              'reference_archive_url': 'https://gethstore.blob.core.windows.net/builds/geth-alltools-linux-amd64-1.17.10-1df30b18.tar.gz',
              'chain_config': CHAIN_CONFIG, 'commission_code_hex': CODE,
              'assembled_code_hex': {w: assemble(f()) for w, f in ASSEMBLY.items()},
              'workloads': workloads, 'argv_examples': argv_examples,
              'seeds': {n: s.hex() for n, s in seeds}, 'rows': rows, 'calibration': canaries,
              'hashes': {'evm': h256(evm), 'rvrun': h256(runner),
                         'guests': {w: h256(root / f'guests/{w}.elf') for w in workloads},
                         'script': h256(Path(__file__))},
              'scope': 'Guest output agreement with real Geth on the commissioned bytecode (evm-erc20-transfer) and on '
                       'the bytecode assembled here from the commission prose (the other three), beside the Python '
                       'model. No proof soundness, strict 4096 budget, second-zkVM or complete EVM equivalence conclusion.'}
    listing = ''.join(f'{h256(p)}  {p.name}\n' for p in sorted(dest.iterdir()) if p.is_file())
    (dest / 'SHA256SUMS').write_text(listing)
    report['artifacts'] = {'files': listing.count('\n'), 'SHA256SUMS_sha256': hashlib.sha256(listing.encode()).hexdigest()}
    (dest / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    equal = sum(1 for r in rows if r['equal'])
    print(f'GETH_GUEST_REFERENCE_{status} cases={len(rows)} equal={equal} workloads={len(workloads)} '
          f'seeds={len(seeds)} calibration={len(canaries)}')
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
