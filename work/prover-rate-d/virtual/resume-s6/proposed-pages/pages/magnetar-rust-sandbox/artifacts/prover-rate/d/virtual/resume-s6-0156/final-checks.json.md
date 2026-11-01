---
kind: evidence
---
# final-checks.json

```json
{
  "source_base": "3ac1dafba90ce798bb7052affa1ee3ffcfe28aac",
  "source_files": {
    "crates/mspartan/src/inner_columns.rs": "53bdb2ec1bd550c9eb187d2d21181b78be9d9a4161f5b6a7830587eb9854c6b6",
    "crates/mspartan/src/virtual.rs": "e9ab7129d7cb723344ef7a3eabd30637e1193a3dcdcf615f619c0a86fd5a5606",
    "crates/mspartan/src/lib.rs": "877ce530420f5698851270f846bab9fbdc3f247fdb4087fc162d893d6c6cf525",
    "crates/mspartan/src/sparse_outer.rs": "3bef5908eccbe144f46cfa2ca269bf7116ac3fbb34862b9bd2c5864bbf8f4713"
  },
  "mspartan_properties": [
    62,
    0,
    0
  ],
  "workspace": {
    "passed": 604,
    "failed": 0,
    "ignored": 2
  },
  "native_identity": {
    "proof.bin": {
      "bytes": 1002400,
      "sha256": "37413ae7c1a86d24b22bf086c28fc8e68459f1096fdc82eca8bf9dafbd603aef",
      "identical_to_before_inner": true
    },
    "vk.bin": {
      "bytes": 155,
      "sha256": "caa9bc144083655b06ac906d16fffb7330673fd1f3e014e2e1f73a61aa9a0c0a",
      "identical_to_before_inner": true
    },
    "public.json": {
      "bytes": 251,
      "sha256": "c425cfff2a0179e7f63eae22e58c3e9b0a6c62ec738308706b8cae9ff94be1a7",
      "identical_to_before_inner": true
    }
  },
  "partial_consumers": {
    "covered": [
      "Pc",
      "RamWa",
      "Rdv",
      "RamWv",
      "StateIn",
      "StateOut"
    ],
    "residual_leaves": 14,
    "changed_values_rejected": 14,
    "changed_explicit_labels_and_points_rejected": 5,
    "program_free": "PASS",
    "full_coverage": "MissingConsumer(1)"
  },
  "established_bits": 0,
  "target_bits": 120,
  "timing_claim": "NONE",
  "fips": "34 PASS, guest output only; not a 4096 halt or proof security claim",
  "utc": "2026-11-01T14:52:46.828588+00:00",
  "source_commit": "84ce12f0eba22756d43dfd255f09579f21a8a392",
  "all_checks_complete": true,
  "required_open_claims": [
    "correctness-keccak-f1600",
    "correctness-sha256-merkle-path",
    "correctness-stream-copy",
    "fiat-shamir-standard-hash",
    "ligerito-evaluation",
    "mosaic-pcs",
    "reference-rv64i",
    "router-shifts",
    "router-subword-stores",
    "security-bits",
    "shout-bytecode",
    "twist-ram",
    "twist-registers",
    "virtual-spartan"
  ],
  "matched_inner": {
    "native_hostname": "8e3693a10edb",
    "cpu_max": "800000 100000",
    "memory_max": "17179869184",
    "threads": 8,
    "program_sha256": "186a1deb7794876582f7586e2579e50138f38af2c6a3b4b81de72a9ba7178165",
    "input_sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
    "binary_sha256": {
      "baseline": "b9bf8ab1854cb61c2e2fb72643c475b7f5963b992bcce6f8021de9b3dd9c4f1d",
      "candidate": "81efea9203887869333322ff3b03211bb2dccda492e1287d8e1e0282e4226c70"
    },
    "baseline_median_vs_seconds": 4.7754906980000005,
    "candidate_median_vs_seconds": 4.58562897,
    "local_vs_ratio": 1.0414036393354347,
    "geometry_canary_rejected": true,
    "interpretation": "No speed gain credited; three VS-stage pairs varied materially; no whole-prover/paper or independent performance result."
  },
  "checks": {
    "mspartan": 62,
    "selfcheck": [
      14,
      0,
      0
    ],
    "current_binding": "PASS",
    "FIPS": [
      34,
      0
    ],
    "native": "honest +4flips +2public +cross-key +2request PASS",
    "residual_values": 14,
    "explicit_label_point_changes": 5,
    "program_free": "6 consumers/14 leaves PASS",
    "retained_full_F256_byte_identity": "835768B historical proof,10732B VS,20192B claims PASS",
    "current_full_F256_byte_identity": "1002400B native proof,10732B VS,20192B claims PASS"
  },
  "root_inner_patch_sha256": "109e3f3f718289cbcf99a9c3f3180d6eea558127c80191583dd88092fffe3061",
  "next_decision": "Root review independently apply STEP3 and inner-only scoped patches, preserve all six consumers; do not promote timing. E20/counts still s8; shared/CPU primitives retain named owners."
}
```
