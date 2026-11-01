---
kind: process
---
## Recovery checkpoint after initial reader settlements

Knowledge acknowledged handoff and glossary publication (#4), with no warnings. The previous round's submit_result was refused with `open-work`; nothing was checked. The actual pushed checkpoint was e8f58a0; an incorrect hash in that refused submission is corrected in round-state.json.

The first three reader attempts produced no scoreable reply. Readers s0 and s2 each retained output:null (content address sha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b) and stopped after deadline overspends of 184 and 199 seconds against 120-second reservations. Reader s1 failed with `coordination public endpoint preflight failed: timed out`. These are UNKNOWN/UNKNOWN/UNKNOWN stuck counts. No fabricated reply file was given to coldread --score.

The expert writer s3 failed before a usable receipt: first HTTP 503 host-capacity/CPU pressure failures, then HTTP 422 incomplete provisioning of sandbox-2e4900e45c8c. The causal tail is `HTTP 400: POST /files/write-batch: Refusing to overwrite a file not owned by the subprocess`. No independent memo exists from that attempt. The exact returned failure and original materialization/binding receipts are retained in [recovery journal](../../artifacts/communicator-b/recovery-journal.json). Reported zero spending and absent traces do not establish measured cost.

Supported recovery: coordinator report_blocked replay of the original reader-2 spawn admitted s4. Fresh reader replacements s5 and s6 were admitted sequentially with 600-second startup allowances after the null deadline results; model, subscription source, metadata role, canonical skills, and entire generated task prompt are unchanged. The coordinator replay retains the original 120-second budget. Independent memo replacement s7 has a 600-second allowance after the observed provision/mount failure. No original native-session continuity is claimed.

All four replacements have admission receipts only at this checkpoint; actual output and completion remain pending. The reader pass condition and the expert-memo reference band are still unmet. Root alone monitors the research teams; this communicator has read only its own descendants' required outputs. No new reader-word release or measurement claim accompanies these process repairs.
