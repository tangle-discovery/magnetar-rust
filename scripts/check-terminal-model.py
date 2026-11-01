#!/usr/bin/env python3
"""Independent wire-cost enumeration for the terminal-reveal protocol.

Compare to the retained table; this does not certify protocol soundness.
"""
import json
from pathlib import Path


def schedules(n):
    out = []
    def extend(prefix):
        for nu in (3, 4, 5):
            candidate = prefix + [(prefix[-1][0] - nu, nu)]
            if candidate[-1][0] <= 15:
                out.append(candidate)
            else:
                extend(candidate)
    for nu in (6, 7, 8):
        if nu > n:
            continue
        top = [(n - nu, nu)]
        if top[0][0] <= 12:
            out.append(top)
        else:
            extend(top)
    return [s for s in out if len(s) <= (4 if n >= 34 else 3)]


def wire_bytes(dims, terminal):
    count = sum(min(149, 1 << (mu + 3)) *
                ((1 << (nu + (i != 0))) * 16 + (mu + 3) * 32)
                for i, (mu, nu) in enumerate(dims))
    count += 96 * dims[0][0] + 32 * (len(dims) - 1) + 32
    return count + ((32 << dims[-1][0]) if terminal else 0)


def main():
    rows = []
    for n in range(6, 37):
        before = min(schedules(n), key=lambda d: (wire_bytes(d, False), d))
        after = min(schedules(n), key=lambda d: (wire_bytes(d, True), d))
        rows.append(dict(n=n, before_dims=before, before_model_bytes=wire_bytes(before, False),
                         after_dims=after, after_model_bytes=wire_bytes(after, True),
                         terminal_bytes=32 << after[-1][0]))
    expected = Path(__file__).resolve().parents[1] / 'artifacts/root-d/terminal-model.json'
    assert json.loads(json.dumps(rows)) == json.loads(expected.read_text())
    print('TERMINAL_MODEL_MATCH: 31 shapes; conditional byte accounting only')


if __name__ == '__main__':
    main()
