```
[
    {
        "id": "cr-only-merkle-framing",
        "claims": [
            "outside-soundness-review"
        ],
        "evidence": "docs/SOUNDNESS.md row 15 and crates/mpcs/src/params.rs derive the full-proof 120-bit bound with the Merkle-binding step in the declared ROM/QROM framing (union over digest equations <= 2^-244.7; ledger target is knowledge error <= 2^-120 in the QROM, Fiat-Shamir via SHA-256). Under that declared model the row-15 union at the envelope corner is 9*((1+rho)/2)^149 = 2^-120.48 and the deployed worst shape is 2^-120.70, both clearing 2^-120. The strictly weaker CR-only framing ((opened rows)*2^-128) would give ~455*2^-128 = 2^-119.82 for multi-level proofs and clear 2^-120 only for single-partial-level proofs (fibonacci 169*2^-128 = 2^-120.58).  ENVELOPE EXTENSION (s9, 2026-10-21, docs/SOUNDNESS.md): the window is now n<=36 (R<=3 admitted at 34..=36, frozen R<=2 below); the row-15 union at the extended corner is 10*((1+rho)/2)^149 = 200.9*2^-128 = 2^-120.36 (still clearing 2^-120 with 0.36 bits of margin, S=149/rate 1/8 unchanged); the digest-equation union recomputed exactly is 149*(102+69+69) = 35,760 draws = 2^-240.9 (the earlier 2^-244.7 exponent was an arithmetic slip, same conclusion); under the CR-only framing the widened multi-level union at the corner is ~124k opened rows = 2^-111.1 — the declared gap GROWS with the extension; the ROM/QROM framing (the ledger's declared model) carries the claim unchanged. The framing choice is exactly what an outside soundness reviewer weighs, so it is declared here against outside-soundness-review (non-required, anchor proposed); the computed security-bits claim is parameter-level (S=149, rate=1/8 -> 123.68 bits/level by the section 6.1 unique-decoding bound) and unaffected."
    },
    {
        "id": "paper-scale-prover-memory",
        "claims": [
            "rate-table3",
            "proof-verify-table2",
            "rate-opt-table8"
        ],
        "evidence": "scripts/bench-scale2.sh over guests/scale/ (committed; results benches/scale/rc103-scale2/summary.csv, 19 rows, 2026-10-21): every true-trace 2^20/2^21/2^22 prove is OOM-killed under the host's 16 GiB cgroup — prover RSS grows ~2.00x per trace doubling (fibonacci-scale 5.71 GiB at 2^17 -> 11.41 GiB at 2^18; ~44 KiB/cycle vs the paper's ~6 GiB at 2^22 ~= 1.5 KiB/cycle), so the paper's headline scale cannot run to completion on this host and the Table-2/3 anchored claims above are measured only at the largest green points (fibonacci-scale 2^18: 316.0 s, 11.41 GiB, 823,076 B proof; sha256-scale 2^17: 579.9 s, 10.89 GiB, 956,672 B). Related: the shout stage grows 7.18x per sha doubling (8.3 s at 2^16 -> 423.8 s at 2^17, 70% of prove). Fixing the memory diet (stream the packed table and per-stage O(T) materializations) is the standing program; proof bytes themselves are nearly flat in T (+2-7% per doubling), so succinctness is not in question."
    }
]
```
