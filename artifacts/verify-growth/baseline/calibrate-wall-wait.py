#!/usr/bin/env python3
"""Outside-duration and watchdog calibration for the growth instrument."""
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import statistics
import subprocess
import time

root = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('growth', root / 'scripts/audit-verifier-growth.py')
growth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(growth)
rows = {'timeout_poll_ms': [], 'blocking_watchdog_ms': []}
with (Path(__file__).parent / 'wall-calibration-child.log').open('w') as log:
    for _ in range(7):
        t0 = time.perf_counter_ns()
        subprocess.run(['/bin/sleep', '0.04'], stdout=log, timeout=2, check=True)
        rows['timeout_poll_ms'].append((time.perf_counter_ns() - t0) / 1e6)
        t0 = time.perf_counter_ns()
        code, expired = growth.wait_bounded(['/bin/sleep', '0.04'], root, log, 2)
        rows['blocking_watchdog_ms'].append((time.perf_counter_ns() - t0) / 1e6)
        assert code == 0 and not expired
    code, expired = growth.wait_bounded(['/bin/sleep', '1'], root, log, 0.025)
    assert code < 0 and expired
rows['medians_ms'] = {key: statistics.median(value) for key,value in rows.items()}
rows['watchdog_long_child_terminated'] = expired
rows['python_wait_source_sha256'] = hashlib.sha256(inspect.getsource(subprocess.Popen._wait).encode()).hexdigest()
rows['growth_driver_sha256'] = hashlib.sha256((root / 'scripts/audit-verifier-growth.py').read_bytes()).hexdigest()
rows['scope'] = 'duration measurement calibration, not a protocol security claim'
print(json.dumps(rows, indent=2))
print('WALL_WAIT_CALIBRATION_PASS')
