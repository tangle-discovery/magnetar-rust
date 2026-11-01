---
kind: evidence
---
# artifacts/prover-rate/d/virtual/resume-s6/inner-checkpoint.json

Source `84ce12f0`; sha256 `4f3eb5a5b9d78c55b58311aac739ef32ad394abc5e514a5eac1e61f949cea8bd`. This is checked partial source; root retains integration authority.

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
  "workspace": "IN PROGRESS; do not interpret predecessor gate as final-source receipt",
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
  "fips": "34 PASS, guest output only; not a 4096 halt or proof security claim"
}
```
