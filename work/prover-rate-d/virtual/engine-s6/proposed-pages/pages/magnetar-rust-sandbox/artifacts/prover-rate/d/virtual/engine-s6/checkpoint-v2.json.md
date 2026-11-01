```json
{
  "outcome": "CHECKED_ARCHITECTURE_PARTIAL",
  "source_sha256": {
    "crates/mspartan/src/consumer.rs": "d859743e5baaa7e5ed7cebc4179d7bbcb933688558d18195d5630a14aa2a682f",
    "crates/mspartan/src/lib.rs": "103e24342c96d937a80332ea4379eebe2c98a9fccd811dd03370cd0f965614fb",
    "crates/mspartan/src/packed_linear.rs": "883c2f8ea1600bac65d837d7f35c270421ab874cf16837f2cf78f09733561c1f",
    "crates/mspartan/src/projection_consumer.rs": "ac804a923fc2ba02f9f761cbca5610efd9085f2cbc876495e71468967be8d0dc",
    "crates/mspartan/src/r1cs.rs": "1d581064248c3060e6f26d383b0a3c6b5e0ae8321666143d5d66656798d92f9c",
    "crates/mspartan/src/simd.rs": "d99689974c29fb0865d1939244c435b8099451acc14db7026dd5ed731272a495",
    "crates/mspartan/src/sparse_outer.rs": "f9a8d9f94c21476a0eac79aa11fb5fc35a6e37f5ab87cce34539e0937c5e9f8c",
    "crates/mspartan/src/store_consumer.rs": "1c3f002aaae2701742fd28071ff4ca6f55447cebd538ccea0c3db82f9ce9a0c4",
    "crates/mspartan/src/virtual.rs": "a40b567c137fffc9028e6e1847ef93c246ced9ca7a7e2ecd12c2a923de3b334b",
    "crates/mspartan/src/zbits.rs": "0a7f3ee613ddd88c39481b14d7953140e2e2ca07870b602b26d68be09319bf8b"
  },
  "source_parent": "3e0f34ec0496178c0e060a452ba9029037cdb5ae",
  "properties": 60,
  "release_offline_locked": "PASS",
  "selfcheck": "14/14",
  "fresh_current_binding": "PASS",
  "all_six_consumers_and14_residuals": "PASS native honest/rejection plus program-free",
  "full_C3_bytes_identical": 835768,
  "full_C3_sha256": "631d1a057a4fe999dc50542ca2e9230f9757b05d512db2f2ca9c8eb7637b6135",
  "matched_vs": {
    "baseline_median_vs_seconds": 5.427679708,
    "candidate_median_vs_seconds": 4.579426725,
    "local_vs_ratio": 1.1852312601420651,
    "native_hostname": "6ab40905d15e"
  },
  "public_plan": {
    "native_sweep_rows": 30,
    "scalar_coefficients": 3434,
    "dynamic_field_forms": 60,
    "eligible_prefix_levels": [
      1,
      2,
      3,
      4,
      5
    ]
  },
  "limits": "source-derived VS stage diagnostic only; independent whole-prover gain not established;120target/0established; required gaps/c309/address semantics OPEN",
  "knowledge_record#4": "pending; no additional store mutations"
}
```
