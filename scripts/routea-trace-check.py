#!/usr/bin/env python3
"""Check trace buckets with the separate local interpreter and Fibonacci model."""
import importlib.util
import json
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location('routea_evidence', Path(__file__).with_name('routea-evidence.py'))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


def main():
    dest = Path(sys.argv[1]).resolve()
    dest.mkdir(parents=True, exist_ok=False)
    exp = driver.Experiment(dest, 'trace')
    exp.data['hashes']['scripts/routea-trace-check.py'] = driver.sha(Path(__file__))
    for name in ['target/release/rvrun', 'guests/tools/normalize/src/bin/rvrun.rs', 'guests/tools/normalize/src/interp.rs']:
        exp.data['hashes'][name] = driver.sha(driver.ROOT / name)
    seed = bytes.fromhex(driver.SEED)
    _, b, c, _ = [int.from_bytes(seed[i:i+8], 'little') for i in range(0, 32, 8)]
    observations = []
    for k, iters in [(12, 623), (20, 146525)]:
        elf = driver.ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
        exp.data['hashes'][str(elf.relative_to(driver.ROOT))] = driver.sha(elf)
        row = exp.command(f'e{k}-rvrun', [driver.ROOT / 'target/release/rvrun', elf, driver.SEED, '--cycles', str(1 << k)])
        text = (dest / row['log']).read_text()
        retired = int(re.search(r'cycles: (\d+)', text)[1])
        output = re.search(r'^([0-9a-f]{16})$', text, re.M)[1]
        x, y = b, c
        for _ in range(iters):
            x, y = y, (x + y) & ((1 << 64) - 1)
        expected = x.to_bytes(8, 'little').hex()
        assert output == expected
        assert 1 << (k - 1) < retired <= 1 << k
        observations.append({'log2_t': k, 'iters': iters, 'retired': retired,
                             'observed_output': output, 'expected_output': expected})
    exp.data.update(observations=observations, verdict='TRACE_BUCKET_AND_FIBONACCI_MODEL_PASS',
                    limitation='Separate local interpreter and integer model, not official QEMU/Spike or an external proof-system reference.')
    exp.finish()


if __name__ == '__main__':
    main()
