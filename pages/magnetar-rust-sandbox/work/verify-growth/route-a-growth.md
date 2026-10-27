---
kind: evidence
status: UNKNOWN
owner: route-a-growth
---

Route A honest growth measurement, sandbox sandbox-9f6c036cf38d.

Field: zero-knowledge proof engineering. This page supports a maintainer deciding whether the tensor-basis Route A verifier scales on actual RV64I execution. Expert moves: reproduce rc3 before crediting a gain; bind source/binaries/ELFs/seed/counts/hardware; separate process-start timing from in-process cryptographic computation. Raw material: a19cd9f35a8602ae5b0e06485a71b82483afcb20 (contains 2adaf6d), rc3 112c26573e242ca91f60ab1f885e1ca956c6faac, native proofs and receipts, full mounted ePrint 2026/2423 text and commission ABI. Methods: detached exact-source release builds, fresh calibrated ALU executions, independent output calculation, native CLI acceptance/rejection, one warm-up and at least three measured repeats in both timing scopes. Outside check: independent agent reruns preserved inputs/proofs/commands on the same host configuration; growth passes only when honest median e20/e12 <=8, with unchanged full gate. Missing/nonfinite/incomplete measurements remain UNKNOWN.

```text
Measure fresh real ALU execution traces at 2^12, intermediate pilot points, and 2^20 using exact main a19cd9f and rc3 on the same host and inputs. Preserve native proofs, command/stdout/stderr/timing/build/hardware receipts and source, ELF, seed, retired, virtual and padded counts. After one warm-up take at least three verification measurements, reporting process-start including parsing/I/O separately from MAGNETAR_VERIFY_REPEAT compute scope. Check independent output and adversarial rejection, then assess <=8x honest growth without treating fixed-trace cycle flags as scale or claiming paper hardware parity.
```

Hypothesis: Route A's tensor-basis encoding removes the exponential Lagrange-fold term and passes <=8x on honest growth. Strongest rival: the earlier flat readings used fixed traces or a different timing scope. Decisive observation: separately generated e12/e20 proofs with confirmed real execution counts, measured under both timing scopes. Artifact: work/verify-growth/route-a-growth/ native evidence and rerunner.

Initial receipt: branch=runs/magnetar-rust-sandbox-20261027f/sandbox-9f6c036cf38d; initial head=5a0224f4b7f714699fd5c75c78426de6ec4e82cc. Exact measured source worktree=/home/agent/route-a-exact-main, detached a19cd9f35a8602ae5b0e06485a71b82483afcb20. No protocol edits authorized by this measurement milestone.

source=a19cd9f; workload=fibonacci-scale; cycles=1048576; result=UNKNOWN; reason=not yet run.

Fresh guest preparation completed: requested N / actual retired / actual virtual executed / padded T = 4096/3141/3141/4096; 16384/11727/11727/16384; 65536/46057/46057/65536; 262144/183372/183372/262144; 1048576/732652/732652/1048576. Each emits 8 bytes, independently matched by the Python RV64I interpreter and wrapping Fibonacci model. The virtual count excludes halted-state padding; T includes the first halted record (the protocol's exact convention). These are fresh executions on a fresh random seed, freshly compiled from the same scale source, not a cycle-flag sweep on a fixed trace.

Both exact-source release builds succeeded offline with Rust1.91.1, opt-level3/thin-LTO/codegen-units4/panic-abort, without instrumenting the source. Native source receipts bind binary hashes. Host actual receipt: AMD EPYC-Genoa Processor under KVM, online/affinity CPUs 0..7, cpu.max=800000/100000 (8 CPUs), memory.max=17179869184 (16GiB), configured MAGNETAR_THREADS=6 and RAYON_NUM_THREADS=6 for both sources. Hardware is different from prior Beelink and paper machines.

MAGNETAR_VERIFY_REPEAT timing wraps verify_c3: it excludes process start and file reads, verifying-key/public JSON parsing, but includes C3 proof decoding, relation reconstruction and cryptographic verification on every iteration. Calling it compute-only uses that precise function scope. Separate process-start measurements include everything from Popen through wait4; they are not cache-cold disk measurements. Warm-up once, then five measured fresh processes; repeat=6 discards run1 and takes median of runs2..6. Native stage timing uses a separate diagnostic process.

Inherited receipts: inputs/previous.md; docs/history/handoff-22a.md section 11; benches/verify-scale/{README.txt,ANALYSIS.md,WARM-LADDER-lagfold.md,warm-ladder-42da8b0.csv}; scripts/routea-{gate3a,prove-rungs,ab-walls}.sh. The inherited warm ladder at 42da8b0 says 9.68x fibonacci, while rc3's later handoff quotes 3.53x: retain source/scope discrepancy pending matched rerun. 22a Route A phase-3a was still in flight at rc4; correctness-public15/15 is not SOLVED. The mounted 21c handoff also contains a rate unit error (2^21/2341 s is about 896 cycles/s, not 0.5M); no inherited rate is adopted as a new measurement.

Keep open: c309bb08b9af (external referee ruling required), floor-versus-ceiling cycle contract (root owned), ROM/QROM-versus-CR-only disclosure, complete required claims and full gate. Preserve S=149, rho=1/8, proven unique-decoding bounds, every binding and transcript order. Table2/6 paper bars use separate workload/scope/hardware: 13ms maximum at 2^22 and mixed-block 10ms at 2^20, on 12 M4 Max performance cores/128GiB, one warm-up then three-run medians. Proving time excludes guest execution/trace construction; end-to-end includes them. Actual seat/dollar cost UNKNOWN.

Environment blockers: Cargo initially absent from PATH; /opt/toolchains empty; /home/agent/.cargo absent. Installed official Rust 1.91.1 locally; native installation stdout/stderr retained. First offline --manifest-path invocation from /home/agent failed to resolve libc because repository .cargo/config.toml was not discovered; rerun in exact worktree is in progress. Runtime knowledge_read/knowledge_record/report_blocked/submit_result are not exposed in this session's ALL_TOOLS. tangle context --json returns HTTP403, current line turn required; tangle hub tools search knowledge exposes unrelated providers. Local page is pending Knowledge publication, with expectedPageDigests unavailable until read capability is restored.
