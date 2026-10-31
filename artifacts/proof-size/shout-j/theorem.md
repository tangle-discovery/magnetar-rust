# BinaryShout: exact-one conditions and repair scope

Exact-one sufficiency: CONDITIONAL on bit-valued committed OHF, the source cubic collision identity as a polynomial identity, nonempty rows, independent full F256 challenges after the early commitment, and every terminal evaluation discharged against that same OHF/PC/fetch/ROM witness. The implemented random tests establish these identities with conditional algebraic error, not absolute certainty. Target120 and manifest0 are unchanged.

The result identifies an implementation defect and a repair of its stated relation. Scope is the active d=1 full fetch-address component. General d requires equal chunk width d|a and a collision check on EACH component. Source relation tables are arbitrary public tables; metadata injectivity is neither required nor assumed. The paper's global virtual-segment discharge, the PCS theorem and the exact noninteractive loss remain separate obligations.

## Source and assumptions

Mounted source: /home/agent/inputs/sources/magnetar-2026-2423.txt, revision2026-10-15, §4.4 pp21–25, Definition7 and Lemma2. The source commits bit-valued components before challenges and discharges component evaluations through the common PCS. The refinement uses r'=r³/(1+r+r²), C=product(1+r+r²), resampling where a denominator vanishes. It requires Boolean table entries for Frobenius A(r²,u)=A(r,u)². BinaryShout's nonzero alpha0 supplies non-emptiness; it never replaces the collision test.

Author-source comparison: https://people.cs.georgetown.edu/jthaler/TwistShout.pdf, 96-page version, §§3.7,4.1–4.2 and6.3. The original one-hot framework distinguishes bit-valued entries from the row-weight condition. Magnetar's characteristic-two refinement is the controlling source here. The Microsoft copy https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf prints October5,2026; do not silently identify that version with the mounted October15 revision. Direct ePrint PDF fetch was unavailable. Source reasoning below was checked against the mounted text; rendered-source verification across versions remains qualified.

## Necessary and sufficient deterministic conditions

For a Boolean row A:{0,1}^a→{0,1}, define f_m(r)=eq(r,m) and
D_A(r)=(sum_m A_m f_m(r))³ + sum_m A_m f_m(r)³.
Then D_A is identically zero if and only if the row's Hamming weight is at most one. Necessity follows immediately for an empty row or singleton. For sufficiency, assume at least two entries are set and choose a pair at minimum Hamming distance h. Fix all coordinates where they agree to that common Boolean value. No third selected point lies on the resulting h-dimensional face: its distance to an endpoint would be strictly less than h. The restricted collision polynomial is f*g*(f+g), where f,g are distinct corner basis polynomials. Each factor is nonzero in the polynomial ring over a field, so their product is nonzero. Thus the original polynomial is nonzero. This argument also covers characteristic two and every finite binary extension field.

Away from the excluded denominators, D_A(r)=A(r)³+C(r)A(r'). Hence Booleanity + D_A≡0 + sum_m A_m=1 is necessary and sufficient for EXACTLY one set entry. Odd parity alone permits all odd weights. For d components, component-wise at-most-one plus full product row mass1 forces every component to be nonempty. Our repair uses d=1.

## All inherited checks together

The active H1 products sum to eq(rho,u)*(sum_m A(u,m)²+1): its two linear A terms cancel. H1 itself does not establish entry-wise Booleanity; that comes from the bit commitment. For Boolean entries, H1 says the selected cardinality is odd. H2 equates the XOR-encoded selected indices with PF, H3 encodes committed PC bits into PF, H4 requires every selected row to have the same gamma-weighted metadata as the fetch, and H5/H6 encode fetch/ROM metadata. Even granting perfect PF/Fy/Ry consistency, these conditions are sufficient for an exact-one row precisely when there is no odd subset of size≥3 of the equal-metadata class whose indices XOR to the claimed PC. For sufficiency uniformly over every claimed PC in the address domain, this is equivalent to every metadata class having cardinality at most2: any three distinct members define a different XOR address, whereas classes of size≤2 have only singleton odd subsets. The source makes no such restriction on metadata classes. Checking individual H1/H2 failures would therefore miss the coordinated gap.

Executed countermodel: two cycles, four ROM rows, two metadata bits. Rows0,1,2 have metadata01; row3 has metadata10. OHF selects rows0,1,2 on each cycle; PC=3 and fetch=01. H1 sees odd parity; H2 sees0 XOR1 XOR2=3; H4 sees identical metadata. All six actual sumchecks pass, as do independent evaluations of EVERY returned committed-table and ROM claim. The claimed fetch nevertheless differs from ROM[PC]. Commit45a8a1b contains the preserved executable test and exact output. The executed result covers an invalid source-relation witness on an admissible public table.

The implementation also treated PF/Fy/Ry as independently free Derived factors at different evaluation points. Separate identities did not bind these occurrences to one polynomial. The repair eliminates those intermediates rather than adding an unbound collision table.

## Implemented repair and consumer binding

The first sumcheck proves sum_u eq(rho,u)*(A(r,u)³+C A(r',u))=0. Every A(r,u) terminal is returned as an OHF claim at (rho_star,r), in the existing (cycle,address) auxiliary layout. The A(r',u) terminal maps to (rho_star,r'). Repeated occurrences all enter the SAME early commitment's evaluation batch.

The second sumcheck proves the source random affine lookup, expanding metadata and PC encodings directly into bit-index variables. Its terms are:

1. eq(rho,u)*OHF(u,m)*delta_b*(alpha0+sum_i alpha_i m_i).
2. eq(rho,u)*delta_m*delta_b*alpha0.
3. eq(rho,u)*delta_m*PCbits(u,i)*alpha_i*delta_unused_b.
4. eq(rho,u)*delta_m*Fetch(u,b)*gamma_b.
5. eq(rho,u)*OHF(u,m)*ROM(m,b)*gamma_b.

The sum is zero. The delta factors ensure unused summation dimensions contribute1 rather than cancel in characteristic two. alpha_i is zero for padded PC-bit lanes, whose meaning remains the source's a address bits. All fetched metadata lanes, including zero padding, receive independently sampled gamma weights. There are no PF/Fy/Ry factors. Public equality factors and weights retain both F256 limbs; public terminals are recomputed by the verifier. PC/fetch terminals map to the existing (column,cycle) segment layout, OHF to (cycle,address), ROM to (address,bit). C3 already appends these claims to the common commitment and ROM openings; no c3.rs edit is needed.

The split-witness control intentionally makes the collision sumcheck use a singleton while the lookup sumcheck uses the countermodel multihot support. Both structural sumchecks pass. Independent evaluation against one common OHF rejects. This demonstrates why a structural sumcheck pass alone cannot justify exact-one sufficiency. Common commitment binding remains an explicit assumption of the conditional theorem and a required native consumer path.

## Conditional algebraic error

Let q=2^256, n=log2T, a=address bits and w=log2(padded metadata width). The numerator collision polynomial has total degree≤3a in r. Coordinate-wise rejection sampling excludes the two roots of1+r+r², giving at most3a/(q-2) chance that a fixed invalid row escapes that draw. Cycle equality testing adds n/q; collision sumcheck degree4 adds4n/q. For the affine lookup, cycle equality testing adds n/q, the independent affine combination adds at most1/q, and the degree2 sumcheck on n+a+w variables adds2(n+a+w)/q. A conservative union bound is:

  epsilon_Shout ≤ 3a/(q-2) + (8n+2a+2w+1)/q.

On the executed n7/a6/w8 instance this is18/(q-2)+85/q, approximately103/q. This is only the interactive algebraic term conditional on fixed Boolean committed witnesses and successful common terminal discharge. It excludes PCS binding/extraction, other reductions, field-library correctness, batching/ring-switching, hash collision and the exact ROM/QROM transformation. No full-system security_bits value follows from it.

## Exact encoding and executed size

Shared ScProof encoding is8+4R+32*(C+F) bytes, where R is round count, C the number of round coefficients and F the number of terminal factor values. A Shout stage is4+sum_SC(4+ScProof_bytes). The legacy six-check schedule has:

  B_old=1356+564n+432a+200w+100p,

where p is log2(padded PC-bit width). The repair has seven collision terminals and21 lookup terminals, giving:

  B_new=924+264n+100a+100w.

On n7/a6/w8/p3, B_old9796 and B_new4172; delta=-5624 bytes. The honest CLI proof totals are462812→457188 bytes, also delta=-5624. The other nine section lengths agree. Measurement uses seed00..1f and fibonacci ELF SHA25637cf6794f5c9a210a49362a7aaccaca5972474bfc98d4100453b72f891e65219. CLI requested4096 cycles; actual padded T is128. This short halted trace is a correctness/encoding diagnostic, not a paper-scale speed or succinctness claim. Baseline initial receipt had an uncommitted code relocation; the isolated clean-ref rerun is the controlling source binding.

Hardware: sandbox-6dcfd5d4f385, AMD EPYC-Genoa x86_64, cgroup cpu.max800000/100000 (8 CPUs), memory.max17179869184 (16GiB), Rust1.90.0. Peak RSS and CPU time of this byte experiment are UNKNOWN. Native wall times and exact command argv, input/binary/proof hashes are in the receipts. General-d costs and paper-scale performance are UNKNOWN.

## Evidence and integration

Clean isolated-ref reproduction passed: `SHOUT_J_REPAIR_REPRODUCED baseline=462812/9796 repaired=457188/4172 delta=-5624`. Release offline locked builds, all5 focused repair tests and honest/modified native proof controls ran independently from both exact Git refs in one clean clone. Development selfcheck on the repaired protocol passed14/14, zero skips. See [isolated receipt](isolated-receipt.json.md), [native runner](native_controls.py.md), [ref runner](rerun.py.md), [legacy log](legacy-falsifier.log.md) and [focused log](focused.log.md). Complete terminal/reduction code is [shout_stage.rs](../../../../crates/mprove/src/shout_stage.rs.md).

Integrate extraction45a8a1b first, then repair416b854. The extraction replaces only the original Shout region in memstages.rs with an include, so merge other memory work without reintroducing that region. The repair owns shout_stage.rs and shout_j_tests.rs only; no c3.rs edits. Keep the current early common-commitment discharge of PC/fetch/OHF plus ROM. If virtual-segment integration removes a committed PC/fetch component, its consumer claims must be redirected and tested before this conditional theorem applies. Independent root remeasurement and whole-system acceptance remain pending.

Reader check: technical appendix,1224 counted words in the first prose pass,0 sentences about itself,8 negations (0.7/100words),2 unglossed uses of hash,19 numbers without machine-detected inline trace links. Evidence links and exact formulas now accompany the measured values. Render audit is UNKNOWN: Chromium is absent. Root owns the reader-facing summary and its cold readers; no cold-reader pass is claimed for this technical appendix.

Skill application: be-ambitious fixed the professional test at the source relation: derive both directions, test all inherited checks together, and rerun exact source refs rather than trusting the stage verifier alone. The decisive pass line is honest acceptance plus every named invalid/control rejection and exact decoded byte equality; a returned structural pass without commitment discharge fails. research-director kept the hypothesis/rival, fixed gates and source-bound nulls; profile-authoring was read for the mounted contract, with no descendants created in this leaf assignment. skill-run-log is unavailable on PATH; no invocation success is claimed.
