#!/usr/bin/env python3
"""Finish an already launched e20 measurement; preserve failures as UNKNOWN.

Usage: proof-size-finish20.py REPO MEASUREMENT_DIRECTORY PROVER_PID
This does not claim an improvement or publish an official result.
"""
import hashlib
import json
import os
import pathlib
import statistics
import subprocess
import sys
import time


def main():
    repo = pathlib.Path(sys.argv[1]).resolve()
    out = pathlib.Path(sys.argv[2]).resolve()
    pid = int(sys.argv[3])
    seed = repo/'benches/verify-scale/e20/seed.bin'
    proof, vk, public = [out/name for name in ('proof20.bin', 'vk20.bin', 'public20.json')]
    exited_at = None
    while True:
        log = (out/'prove20.log').read_text()
        if '\nEXIT 0\n' in log and proof.exists() and public.exists():
            break
        if '\nEXIT ' in log:
            raise RuntimeError('prover exited without a complete successful receipt')
        if not pathlib.Path(f'/proc/{pid}').exists():
            # peak_rss.py prints its receipt after reaping the prover.
            # Allow that short interval before classifying a missing receipt.
            exited_at = exited_at or time.monotonic()
            if time.monotonic() - exited_at > 30:
                raise RuntimeError('prover disappeared without a successful receipt')
        time.sleep(5)
    def execute(argv, logname):
        with (out/logname).open('w') as f:
            subprocess.run(list(map(str, argv)), cwd=repo, stdout=f, stderr=subprocess.STDOUT, check=True)
    execute([repo/'target/release/magnetar-proof-anatomy', proof, vk, public,
             repo/'guests/scale/bin/fibonacci-scale.e20.elf', seed], 'native20.json')
    execute([sys.executable, repo/'scripts/proof-anatomy.py', proof,
             out/'native20.json', '--calibrate'], 'anatomy20.json')
    execute([sys.executable, repo/'scripts/proof-size-native-probes.py', repo, proof, vk,
             public, '1048576', repo/'guests/hot-cell-increment.elf', out/'probes20.json'], 'probes20.log')
    # Pair measurements after local compilation has finished. The real proof
    # trace dimensions, rather than the CLI budget alone, identify this axis.
    binary = repo/'target/release/magnetar-verify'
    times = {12: [], 20: []}
    for repeat in range(6):
        for point in (12, 20):
            argv = [binary, '--vk', out/f'vk{point}.bin', '--cycles', str(1 << point),
                    '--proof', out/f'proof{point}.bin', '--public', out/f'public{point}.json']
            start = time.perf_counter_ns()
            subprocess.run(list(map(str, argv)), capture_output=True, check=True)
            elapsed = (time.perf_counter_ns()-start)/1e6
            if repeat:
                times[point].append(elapsed)
    medians = {n: statistics.median(xs) for n, xs in times.items()}
    result = dict(scope='same-host workload-family observation; official gate and security separate',
                  verify_binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  wall_ms=times, median_ms=medians, ratio=medians[20]/medians[12],
                  at_most_8x=medians[20] <= 8*medians[12], actual_trace_ratio=256,
                  host=os.uname().nodename)
    (out/'verify-growth.json').write_text(json.dumps(result, indent=2)+'\n')
    print('E20_COLLECTION_COMPLETE', json.loads((out/'native20.json').read_text())['file_bytes'],
          'verify_ratio', result['ratio'], flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        if len(sys.argv) > 2:
            path = pathlib.Path(sys.argv[2])/'collection20-unknown.json'
            path.write_text(json.dumps({'status':'UNKNOWN', 'reason':str(exc)}, indent=2)+'\n')
        raise
