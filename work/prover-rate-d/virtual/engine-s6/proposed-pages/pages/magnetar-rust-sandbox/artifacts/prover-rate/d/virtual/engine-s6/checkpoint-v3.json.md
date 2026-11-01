```json
{
  "utc": "2026-11-01T14:15:24.674592+00:00",
  "outcome": "CHECKED_VS_ARCHITECTURE_PARTIAL",
  "source_parent": "07136278340acc4800671f819bdb966e09431bf9",
  "source_sha256": {
    "crates/mspartan/src/lib.rs": "103e24342c96d937a80332ea4379eebe2c98a9fccd811dd03370cd0f965614fb",
    "crates/mspartan/src/packed_linear.rs": "883c2f8ea1600bac65d837d7f35c270421ab874cf16837f2cf78f09733561c1f",
    "crates/mspartan/src/sparse_outer.rs": "3bef5908eccbe144f46cfa2ca269bf7116ac3fbb34862b9bd2c5864bbf8f4713",
    "crates/mspartan/src/virtual.rs": "a40b567c137fffc9028e6e1847ef93c246ced9ca7a7e2ecd12c2a923de3b334b",
    "crates/mspartan/src/zbits.rs": "0a7f3ee613ddd88c39481b14d7953140e2e2ca07870b602b26d68be09319bf8b"
  },
  "checks": {
    "mspartan_tests": 61,
    "workspace_passed": 594,
    "workspace_ignored": 2,
    "offline_release_build": "PASS",
    "selfcheck": "14/14",
    "fresh_current_binding": "PASS",
    "native_honest_rejection": "PASS",
    "program_free_six_consumers": "PASS",
    "all14_residual_values_reject": "PASS",
    "all5_explicit_component_and_point_changes_reject": "PASS",
    "full_C3_byte_identity": 835768
  },
  "native_plan": {
    "store_sweep": {
      "binary_instance_active": 1421,
      "binary_rows_retained": 4312,
      "original_instances_checked": 512
    },
    "fibonacci_e16": {
      "binary_instance_active": 771,
      "binary_rows_retained": 4288,
      "original_instances_checked": 65536,
      "scalar_field_coefficients": 3398,
      "dynamic_field_forms": 60
    }
  },
  "matched_vs": {
    "native_hostname": "6ab40905d15e",
    "threads": 8,
    "cpu_max": "800000 100000",
    "memory_max": "17179869184",
    "program_sha256": "186a1deb7794876582f7586e2579e50138f38af2c6a3b4b81de72a9ba7178165",
    "input_sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
    "baseline_median_vs_seconds": 5.242133826,
    "candidate_median_vs_seconds": 1.386360062,
    "local_vs_ratio": 3.781221033183513,
    "binary_sha256": {
      "baseline": "c6a7e98e2709200a9acb45ee9cc32af0523ed94aa4953fd67a20226911dc067e",
      "candidate": "ac4d9ace8c5dc2de26be8f47a0e3bee951c6a9121bada9203ee2eb9fc731ebe0"
    }
  },
  "scope": "same-host uninstrumented VS wall diagnostic; process CPU/RSS includes build/verify/negative controls; no independent or whole-prover/paper-rate gain claimed",
  "limits": {
    "fullbits": 0,
    "target": 120,
    "required_gaps": "OPEN",
    "c309bb08b9af": "OPEN",
    "full_virtual_coverage": "MissingConsumer(1)",
    "complete_address_semantics": "OPEN; root RAM engineer owns",
    "root_C3_PCS_field_hash_transcript_msumcheck": "UNCHANGED"
  },
  "knowledge_record#4": "PENDING; no new mutation was submitted after priority steer"
}
```
