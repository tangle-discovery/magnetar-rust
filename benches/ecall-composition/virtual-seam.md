# Root-owned VMEM/A1 caller seam

Pin RAM6eb2d5ba3310a39d0dec74a9337e327e6fb5951b and root A195603f8. Root owns
all production C3, layout, VS and PCS edits. These are exact call expressions
exercised by src/virtual_tests.rs; the prepared witness adapter is the remaining
root prerequisite. The earlier integration.patch remains the complete older
MEM4-register proposal and must not silently replace this owning-query stage.

Move the existing RouterShift block at C3 stage6 to after successful VS and
before the register owner closes. Reuse that single shift proof for the later
wire section; do not prove it again. Its source request is:

```rust
let mut point = shift.proof.sc.rho[21..].to_vec();
point.extend_from_slice(&shift.proof.sc.rho[8..14]);
let request = mpoly::VirtualClaim {
    poly: mpoly::PolyId::Segment(marith::layout::SegId::Rs1v.code()),
    point,
    value: shift.proof.rs1v_claim,
};
// In the complete shared inventory, add this BEFORE take(Registers).
```

The verifier reconstructs the three register VS requests from the COMPLETE
successful VS output and adds this verified router request. The tested stage is:

```rust
let (regs_arch, regs_residual) = crate::virtual_memory::prove(
    &mut ts, &layout, &regs_params, &w_mem.regs, None, &sys.w_rows,
    &complete_register_requests,
)?;
let regs_residual = crate::virtual_memory::verify(
    &mut ts, &layout, &regs_params, &complete_register_requests, &regs_arch,
)?;
```

Prover and verifier execute their respective expression once; the adjacent
expressions above show both sides, not a proposed double transcript execution.
VMEM's canonical payload uses virtual_memory::to_bytes/from_bytes with verifier
layout and params. Preserve the entire VMEM payload in the outer register/A1
framing, then run root's unchanged ecall_a1 consumer. Keep all returned direct
and bytecode obligations, A1 sources, tape/scan and router outputs.

At the staged boundary tested here, Fetch/Pc remain current commitments, so
the bytecode requests rotate [cycle,column] to their actual [column,cycle]
subcube. For root's full uncommitted activation they must instead enter Shout
before that owner closes. Likewise, a full direct-only layout must consume
every remaining Shift/State/RAM request through its owner. The staged experiment
does not authorize committing those virtual sources in the final construction.

The witness preparer must omit the three register-value components and retain
full-layout indices as keys. Map an exact0x80000000|fullIndex selector by finding
fullIndex in the verifier's retained index list; validate its dimension against
the ORIGINAL source cube. Never interpret fullIndex as a compacted ordinal.
Ordinary auxiliary codes require BOTH code and dimension because tape, scan
and memory reuse some numerical codes with different local dimensions. The
companion refuses all three omitted register components at this boundary.

Exactly one existing witness batch/ring switch and one shared total evaluation
argument cover the complete remaining claims and the keyed ROM/RAM0 reductions.
Root must version/bind the changed order, retained layout and all actual PCS
geometry in its existing whole prefix and run the complete native gate. This
file does not propose a partial production activation or a full C3 byte gain.
