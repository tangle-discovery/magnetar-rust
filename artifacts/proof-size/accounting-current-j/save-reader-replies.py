from pathlib import Path
b=Path(__file__).resolve().parent
replies={
'reference-1':'''1. Use 905,316 bytes; investigate the 517,548-byte execution-data component after required security checks.
2. Counts are highly confident; the large proof was verified but not regenerated. Security remains unestablished.
3. A rerun mismatch, omitted bytes, wrong source/input, or completed security theorem would change the relevant conclusion.
Stuck on: “execution-data component”; “security-repair gates”; “claimed security stays zero, target 120”; “full-system security theorem.”
''',
'reference-2':'''1. Use 905,316 bytes; investigate the execution-data component after the required security checks.
2. Byte-count confidence is high; the large proving run was not repeated, and security remains unestablished.
3. A rerun mismatch, missing category, wrong source/input, or completed security theorem would revise the relevant claim.
Stuck on: “execution-data component,” “security-repair gates,” “native Rust proof-file readers,” “honest proofs,” “modified cases,” “claimed security stays zero,” “target 120,” “full-system security theorem.”
''',
'reference-3':'''1. Use 905,316 bytes; investigate the 517,548-byte execution-data component, subject to repair gates.
2. Measurement confidence is high; security and speed are unestablished, and the large proving run was not repeated.
3. A rerun mismatch, missing category or wrong source/input changes counts; a completed theorem changes the security declaration.
Stuck on: “execution-data component”; “security-repair gates”; “claimed security stays zero”; “target 120”; “full-system security theorem”.
''',
'final-1':'''1. Use 905,316 bytes; finish security repairs before investigating size reductions.
2. Byte counts are highly certain; security and speed remain unresolved.
3. A conflicting rerun would change the counts; a complete security proof would change the security declaration.
Stuck on: “million-row proof”; “proof of claims about execution data”; “retained proofs verify”; “exact instruction limit”; “native checks.”
''',
'final-2':'''1. Use 905,316 bytes; finish security repairs before reducing size.
2. High confidence in bytes; security and speed remain unresolved.
3. Different rerun results or missing accounting change counts; a complete security proof changes the security declaration.
Stuck on: “million-row proof,” “proof of claims about execution data,” “instruction limit,” “opening/category tables,” “security target.”
''',
'final-3':'''1. Finish security repairs, use 905,316 bytes, then investigate the 517,548-byte execution-data portion.
2. High confidence in byte counts; security and speed remain unresolved.
3. Conflicting reruns or mismatched source/input would change counts; a complete security proof would change the security declaration.
Stuck on: “proof of claims about execution data”; “retained proofs verify”; “exact instruction limit.”
'''}
for name,s in replies.items():(b/('coldread-'+name+'.txt')).write_text(s)
