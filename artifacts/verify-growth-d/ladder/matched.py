#!/usr/bin/env python3
"""Run the ladder on the already-running profile owner's settled exact seed.

The initial c8 RouteA seed evidence stays untouched. This adapter changes only
the output directory and seed; executable source snapshots bind each receipt.
Never creates e20: --reuse20 must identify the other owner's completed proof.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import run as driver

CODE = Path(__file__).resolve().parent
OUT = CODE / 'matched'
SEED_HEX = 'cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, CODE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['prove', 'verify', 'independent', 'summary'], required=True)
    parser.add_argument('--points', type=int, nargs='+', default=[12, 14, 16, 18])
    parser.add_argument('--reuse20', type=Path)
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    for name in ['run.py', 'trace.rs', 'jail.py', 'jail.rs', 'verify-native.py', 'independent.py', 'source-manifest.json']:
        if not (OUT / name).exists():
            shutil.copyfile(CODE / name, OUT / name)
        assert driver.sha(CODE / name) == driver.sha(OUT / name), name
    identity = json.loads((CODE / 'identity.json').read_text())
    identity.update(seed_hex=SEED_HEX, measurement_dataset='matched profile-owner seed',
        e20_owner='prover-rate/d/profile; Sandbox sandbox-785827e1fc42',
        e20_owner_source_commit='2df14394bb5985d1d5a8541a771b995ee8f378c9',
        e20_owner_crates_tree='5d8a9daad3a4860177f9655170b4601b4c5e56e9',
        e20_owner_prover_sha256='a434550be8246611d525006c833a2f9c68155226654faa8b7ff38e8f3e9a8bd5')
    driver.write(OUT / 'identity.json', identity)
    (OUT / 'seed.bin').write_bytes(bytes.fromhex(SEED_HEX))
    if not (OUT / 'jail-native').exists():
        (OUT / 'jail-native').symlink_to(CODE / 'jail-native')
    driver.HERE, driver.SEED = OUT, OUT / 'seed.bin'
    if args.stage == 'prove':
        driver.compile_trace()
        for k in args.points:
            driver.run_rung(k, args.reuse20.resolve() if k == 20 and args.reuse20 else None)
        driver.summary()
    elif args.stage == 'verify':
        native = load('verify_native_matched', 'verify-native.py')
        for k in args.points:
            native.run(k)
    elif args.stage == 'independent':
        load('independent_matched', 'independent.py').main()
    else:
        driver.summary()


if __name__ == '__main__':
    main()
