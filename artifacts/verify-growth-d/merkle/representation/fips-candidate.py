#!/usr/bin/env python3
"""Run the canonical FIPS script on a private Merkle candidate fixture."""
import argparse,tempfile,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[4]
ap=argparse.ArgumentParser();ap.add_argument('--elf',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
a.out=a.out.resolve();a.out.parent.mkdir(parents=True,exist_ok=True)
assert not a.out.exists()
with tempfile.TemporaryDirectory(prefix='fips-candidate-',dir=a.out.parent) as tmp:
 d=Path(tmp);(d/'guests').mkdir()
 for name in ['sha256','keccak-f1600']:(d/'guests'/f'{name}.elf').symlink_to(ROOT/'guests'/f'{name}.elf')
 (d/'guests/sha256-merkle-path.elf').symlink_to(a.elf.resolve())
 for name in ['docs','target']:(d/name).symlink_to(ROOT/name,target_is_directory=True)
 subprocess.run(['python3',str(ROOT/'scripts/reference-fips.py'),'--repo',str(d),'--out',str(a.out)],check=True)
