```json
{
  "native_hostname": "6ab40905d15e",
  "cpu_max": "800000 100000",
  "memory_max": "17179869184",
  "threads": 8,
  "program": "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
  "program_sha256": "186a1deb7794876582f7586e2579e50138f38af2c6a3b4b81de72a9ba7178165",
  "input_sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
  "binary_sha256": {
    "baseline": "c6a7e98e2709200a9acb45ee9cc32af0523ed94aa4953fd67a20226911dc067e",
    "candidate": "ac4d9ace8c5dc2de26be8f47a0e3bee951c6a9121bada9203ee2eb9fc731ebe0"
  },
  "source_sha256": {
    "crates/mspartan/src/consumer.rs": "d859743e5baaa7e5ed7cebc4179d7bbcb933688558d18195d5630a14aa2a682f",
    "crates/mspartan/src/lib.rs": "103e24342c96d937a80332ea4379eebe2c98a9fccd811dd03370cd0f965614fb",
    "crates/mspartan/src/packed_linear.rs": "883c2f8ea1600bac65d837d7f35c270421ab874cf16837f2cf78f09733561c1f",
    "crates/mspartan/src/projection_consumer.rs": "ac804a923fc2ba02f9f761cbca5610efd9085f2cbc876495e71468967be8d0dc",
    "crates/mspartan/src/r1cs.rs": "1d581064248c3060e6f26d383b0a3c6b5e0ae8321666143d5d66656798d92f9c",
    "crates/mspartan/src/simd.rs": "d99689974c29fb0865d1939244c435b8099451acc14db7026dd5ed731272a495",
    "crates/mspartan/src/sparse_outer.rs": "3bef5908eccbe144f46cfa2ca269bf7116ac3fbb34862b9bd2c5864bbf8f4713",
    "crates/mspartan/src/store_consumer.rs": "1c3f002aaae2701742fd28071ff4ca6f55447cebd538ccea0c3db82f9ce9a0c4",
    "crates/mspartan/src/virtual.rs": "a40b567c137fffc9028e6e1847ef93c246ced9ca7a7e2ecd12c2a923de3b334b",
    "crates/mspartan/src/zbits.rs": "0a7f3ee613ddd88c39481b14d7953140e2e2ca07870b602b26d68be09319bf8b"
  },
  "source_parent": "07136278340acc4800671f819bdb966e09431bf9",
  "source_diff_sha256": "065d4b72dbd3cf4a8d759eb343590430a486e88ce68d83e89f7ddc163fafffa2",
  "warmups": [
    {
      "name": "warm-baseline",
      "kind": "baseline",
      "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/warm-baseline",
      "argv": [
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-baseline",
        "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
        "65536",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/warm-baseline"
      ],
      "exit": 0,
      "process_wall_seconds": 5.685885756996868,
      "process_user_seconds": 37.867416,
      "process_system_seconds": 0.20796299999999998,
      "process_peak_rss_kib": 50048,
      "data": {
        "requested_cycles": 65536,
        "retired": 46057,
        "nonhalted_virtual_rows": 46057,
        "padded_rows": 65536,
        "log_t": 16,
        "witness_columns": 4096,
        "a_rom": 6,
        "build_seconds": 0.485496295,
        "prove_vs_seconds": 5.157653514,
        "verify_vs_seconds": 0.008402068,
        "vs_bytes": 10732,
        "claim_count": 28,
        "rejection_controls": 4,
        "established_bits": 0,
        "scope": "VS stage only; other protocols and PCS excluded"
      },
      "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
      "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
    },
    {
      "name": "warm-candidate",
      "kind": "candidate",
      "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/warm-candidate",
      "argv": [
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-candidate",
        "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
        "65536",
        "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/warm-candidate"
      ],
      "exit": 0,
      "process_wall_seconds": 1.823305652000272,
      "process_user_seconds": 8.352091,
      "process_system_seconds": 0.21007699999999999,
      "process_peak_rss_kib": 50040,
      "data": {
        "requested_cycles": 65536,
        "retired": 46057,
        "nonhalted_virtual_rows": 46057,
        "padded_rows": 65536,
        "log_t": 16,
        "witness_columns": 4096,
        "a_rom": 6,
        "build_seconds": 0.5395288,
        "prove_vs_seconds": 1.254732962,
        "verify_vs_seconds": 0.007930075,
        "vs_bytes": 10732,
        "claim_count": 28,
        "rejection_controls": 4,
        "established_bits": 0,
        "scope": "VS stage only; other protocols and PCS excluded"
      },
      "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
      "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
    }
  ],
  "pairs": [
    {
      "baseline": {
        "name": "0-baseline",
        "kind": "baseline",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/0-baseline",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-baseline",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/0-baseline"
        ],
        "exit": 0,
        "process_wall_seconds": 5.786379268000019,
        "process_user_seconds": 38.146179,
        "process_system_seconds": 0.200979,
        "process_peak_rss_kib": 50036,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.502722948,
          "prove_vs_seconds": 5.242133826,
          "verify_vs_seconds": 0.00830383,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      },
      "candidate": {
        "name": "0-candidate",
        "kind": "candidate",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/0-candidate",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-candidate",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/0-candidate"
        ],
        "exit": 0,
        "process_wall_seconds": 1.9201124780011014,
        "process_user_seconds": 8.596922,
        "process_system_seconds": 0.180166,
        "process_peak_rss_kib": 49908,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.508308611,
          "prove_vs_seconds": 1.371118365,
          "verify_vs_seconds": 0.008873531,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      }
    },
    {
      "candidate": {
        "name": "1-candidate",
        "kind": "candidate",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/1-candidate",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-candidate",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/1-candidate"
        ],
        "exit": 0,
        "process_wall_seconds": 1.961815481998201,
        "process_user_seconds": 8.712802,
        "process_system_seconds": 0.16918999999999998,
        "process_peak_rss_kib": 50048,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.553489219,
          "prove_vs_seconds": 1.386360062,
          "verify_vs_seconds": 0.003993911,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      },
      "baseline": {
        "name": "1-baseline",
        "kind": "baseline",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/1-baseline",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-baseline",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/1-baseline"
        ],
        "exit": 0,
        "process_wall_seconds": 5.70757701399998,
        "process_user_seconds": 37.974711,
        "process_system_seconds": 0.22492099999999998,
        "process_peak_rss_kib": 50024,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.451124565,
          "prove_vs_seconds": 5.214830665,
          "verify_vs_seconds": 0.008314056,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      }
    },
    {
      "baseline": {
        "name": "2-baseline",
        "kind": "baseline",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/2-baseline",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-baseline",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/2-baseline"
        ],
        "exit": 0,
        "process_wall_seconds": 5.792566636999254,
        "process_user_seconds": 38.523171,
        "process_system_seconds": 0.222018,
        "process_peak_rss_kib": 50020,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.458951405,
          "prove_vs_seconds": 5.28944505,
          "verify_vs_seconds": 0.008298822,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      },
      "candidate": {
        "name": "2-candidate",
        "kind": "candidate",
        "prefix": "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/2-candidate",
        "argv": [
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/bench-candidate",
          "/home/agent/workspace/repo/guests/scale/bin/fibonacci-scale.e16.elf",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/input.bin",
          "65536",
          "/home/agent/workspace/repo/artifacts/prover-rate/d/virtual/engine-s6/matched-v3/2-candidate"
        ],
        "exit": 0,
        "process_wall_seconds": 2.008252268002252,
        "process_user_seconds": 8.840718,
        "process_system_seconds": 0.19868999999999998,
        "process_peak_rss_kib": 49912,
        "data": {
          "requested_cycles": 65536,
          "retired": 46057,
          "nonhalted_virtual_rows": 46057,
          "padded_rows": 65536,
          "log_t": 16,
          "witness_columns": 4096,
          "a_rom": 6,
          "build_seconds": 0.538725692,
          "prove_vs_seconds": 1.4429460060000001,
          "verify_vs_seconds": 0.007179462,
          "vs_bytes": 10732,
          "claim_count": 28,
          "rejection_controls": 4,
          "established_bits": 0,
          "scope": "VS stage only; other protocols and PCS excluded"
        },
        "vs_sha256": "05f2532e3841038f310b07f5ff6243ac8d43275335a56e2a34761ffb366122f9",
        "claims_sha256": "93b416ca62eb23784198d1bfcbe43a60c0ae63856d92d2a032bb0881ce8ca7b7"
      }
    }
  ],
  "baseline_median_vs_seconds": 5.242133826,
  "candidate_median_vs_seconds": 1.386360062,
  "local_vs_ratio": 3.781221033183513,
  "geometry_canary_rejected": true,
  "scope": "same-host uninstrumented native VS wall only; process CPU/RSS includes build and rejection checks; no full-prover/paper-rate/independent speedup claim; fullbits0"
}
```
