//! Staged execution-audit proof system (M1 release candidate).
//!
//! STATUS (see handoff.md + docs/SOUNDNESS.md): this is the M1 staged
//! argument used by the CLIs until the full Virtual-Spartan stack (mspartan,
//! mmem, mpcs) lands in M2/M3. What it provides, cryptographically:
//!
//! - the vk commits the program (SHA-256 of the ELF), the ROM (Merkle tree
//!   over every instruction word of every PF_X segment) and the initial data
//!   image (Merkle tree over the canonical dseg blob);
//! - the proof commits the FULL per-cycle architectural trace: leaf
//!   `g_i = SHA-256("MAGNETAR-STEP" || i_le || step_encoding)` over all
//!   `T = 2^log2_T` cycles (padding after halt repeats the halted snapshot),
//!   plus a sequential hash chain over the leaves;
//! - Fiat-Shamir over (vk, public input, public output, log2_T, retired,
//!   trace root, chain tip) selects k = 8 audit indices;
//! - at each audit index i the prover opens `g_{i-1}`, `g_i` under the trace
//!   root and the instruction word at `pc_before` under cm_ROM; the verifier
//!   REPLAYS that single instruction through the SAME interpreter
//!   (`mvm::interp`) starting from the committed register state and checks
//!   the full post-state (all registers, pc, halt flag, ECALL input/output
//!   effects — ECALL semantics are fully public).
//!
//! Residual gaps of the staged argument (documented, by design — the
//! referee executed all three classes against the unmodified verifier;
//! review/referee-findings.md R1): (A) load values are replayed against
//! zero memory (the loaded register is exempt at audited cycles); (B) no
//! check binds trace step 0 to the ABI initial register file (sp=
//! 0xfffff000, others 0); (C) vk.entry_micro_pc is never read, so a
//! forged entry pc also verifies. Each yields deterministic acceptance
//! of a false statement (knowledge error 1); the C3 wiring closes all
//! three AS IMPLEMENTED (2026-10-20, after referee finding 1 @ rc7):
//! TwistRegs' M0 constant binds the initial register file; the M0 row-0
//! StateIn unit claims (c3.rs assemble_claims — pc = vk.entry_micro_pc,
//! halted=0, retired=0, verifier-folded from the vk at the row-0 cycle
//! point through the mosaic batch) bind the entry pc exactly; the state
//! telescope + s1 constraints bind the rest. Byte-flip rejection,
//! program/vk binding,
//! output binding, cycle-count binding and RV64I register semantics at
//! audited cycles are enforced exactly.

use crate::wire::{ProofReader, ProofWriter, PublicJson, SectionReader, Vk, WireError};
use mhash::merkle::{merkle_leaf, merkle_node, merkle_verify};
use mhash::sha2::sha256;
use mhash::transcript::Transcript;
use mvm::abi::INPUT_LEN;
use mvm::decode::{decode, Inst};
use mvm::elf::{self, Program, PF_R, PF_X};
use mvm::interp::{self, Machine, RunEnd, StepInfo};

/// Number of Fiat-Shamir audit indices.
pub const AUDIT_K: usize = 8;

/// Auto-budget ceiling for the `--cycles` FLOOR semantics: the prover
/// doubles the requested budget until the guest halts, at most to this
/// bound (2^24 keeps the trace tree under ~1 GiB on the Lab host).
pub const AUTO_BUDGET_MAX: u32 = 1 << 24;

const D_VK: u32 = 0x564B_0001;
const D_PUBLIC: u32 = 0x5042_0001;
const D_RUN: u32 = 0x5255_0001;
const D_TRACE: u32 = 0x5452_0001;
const D_CHAIN: u32 = 0x4348_0001;
const D_AUDIT: u32 = 0x4155_0001;

/// Canonical machine-config description hashed into
/// `vk.machine_config_hash`; bump on any semantic change.
pub const MACHINE_CONFIG_DOC: &str =
    "magnetar-m1|rv64i-base|ecall-abi-v1|audit-k8|merkle-sha256-domsep|proof-v1";

pub const STEP_ENC_LEN: usize = 4 + 4 + 8 + 32 * 8 + 8 + 8 + 1 + 1; // 290

/// Canonical StepInfo encoding shared by prover and verifier.
pub fn encode_step(s: &StepInfo) -> [u8; STEP_ENC_LEN] {
    let mut b = [0u8; STEP_ENC_LEN];
    b[0..4].copy_from_slice(&s.pc_before.to_le_bytes());
    b[4..8].copy_from_slice(&s.pc.to_le_bytes());
    b[8..16].copy_from_slice(&s.retired.to_le_bytes());
    for (j, &r) in s.regs.iter().enumerate() {
        b[16 + 8 * j..24 + 8 * j].copy_from_slice(&r.to_le_bytes());
    }
    b[272..280].copy_from_slice(&(s.out_len as u64).to_le_bytes());
    b[280..288].copy_from_slice(&s.appended);
    b[288] = s.appended_len;
    b[289] = s.halted as u8;
    b
}

/// Verifier-side view of a decoded step encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepView {
    pub pc_before: u32,
    pub pc: u32,
    pub retired: u64,
    pub regs: [u64; 32],
    pub out_len: u64,
    pub appended: [u8; 8],
    pub appended_len: u8,
    pub halted: bool,
}

pub fn decode_step(b: &[u8]) -> Result<StepView, String> {
    if b.len() != STEP_ENC_LEN {
        return Err(format!(
            "step encoding has {} bytes, want {STEP_ENC_LEN}",
            b.len()
        ));
    }
    let u32at = |p: usize| u32::from_le_bytes(b[p..p + 4].try_into().unwrap());
    let u64at = |p: usize| u64::from_le_bytes(b[p..p + 8].try_into().unwrap());
    let mut regs = [0u64; 32];
    for (j, r) in regs.iter_mut().enumerate() {
        *r = u64at(16 + 8 * j);
    }
    Ok(StepView {
        pc_before: u32at(0),
        pc: u32at(4),
        retired: u64at(8),
        regs,
        out_len: u64at(272),
        appended: b[280..288].try_into().unwrap(),
        appended_len: b[288],
        halted: b[289] == 1,
    })
}

/// Per-cycle leaf digest: SHA-256("MAGNETAR-STEP" || i_le64 || encoding).
pub fn cycle_leaf(i: u64, enc: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(14 + 8 + enc.len());
    buf.extend_from_slice(b"MAGNETAR-STEP");
    buf.extend_from_slice(&i.to_le_bytes());
    buf.extend_from_slice(enc);
    sha256(&buf)
}

/// Merkle tree over leaf VALUES (any byte length), built once; identical
/// framing to mhash::merkle (leaf i = merkle_leaf(i, value); odd levels
/// duplicate their last node). Kept local so the root and all k openings
/// come from one level structure.
pub struct Tree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl Tree {
    pub fn new(values: &[Vec<u8>]) -> Tree {
        if values.is_empty() {
            return Tree { levels: vec![] };
        }
        let mut cur: Vec<[u8; 32]> = values
            .iter()
            .enumerate()
            .map(|(i, v)| merkle_leaf(i as u64, v))
            .collect();
        let mut levels = Vec::new();
        while cur.len() > 1 {
            if cur.len() % 2 == 1 {
                let last = *cur.last().unwrap();
                cur.push(last);
            }
            let mut next = Vec::with_capacity(cur.len() / 2);
            for pair in cur.chunks_exact(2) {
                next.push(merkle_node(&pair[0], &pair[1]));
            }
            levels.push(cur);
            cur = next;
        }
        levels.push(cur);
        Tree { levels }
    }

    /// Root; empty tree hashes to SHA-256("") per the mhash convention.
    pub fn root(&self) -> [u8; 32] {
        match self.levels.last() {
            Some(l) => l[0],
            None => sha256(&[]),
        }
    }

    pub fn open(&self, index: usize) -> Vec<[u8; 32]> {
        assert!(!self.levels.is_empty(), "open on empty tree");
        let mut path = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[idx ^ 1]);
            idx >>= 1;
        }
        path
    }

    pub fn depth(&self) -> usize {
        self.levels.len().saturating_sub(1)
    }
}

/// Sequential chain over the per-cycle leaves; the tip binds their order.
pub fn chain_tip(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut c = sha256(b"MAGNETAR-CHAIN0");
    for g in leaves {
        let mut buf = Vec::with_capacity(14 + 32 + 32);
        buf.extend_from_slice(b"MAGNETAR-CHAIN");
        buf.extend_from_slice(&c);
        buf.extend_from_slice(g);
        c = sha256(&buf);
    }
    c
}

/// ROM word list: every 4-byte instruction word of every PF_X segment, in
/// segment order, zero-padding a trailing partial word.
pub fn rom_words(prog: &Program) -> Vec<Vec<u8>> {
    let mut words = Vec::new();
    for (_base, bytes) in prog.ximgs.iter() {
        let mut off = 0usize;
        while off < bytes.len() {
            let n = (bytes.len() - off).min(4);
            words.push(bytes[off..off + n].to_vec());
            off += 4;
        }
    }
    words
}

/// Global ROM word index of the instruction at `pc` (None if `pc` does not
/// start a committed word inside an X segment).
pub fn rom_word_index(prog: &Program, pc: u32) -> Option<usize> {
    let mut acc = 0usize;
    for &(base, len) in prog.xsegs.iter() {
        if pc >= base {
            let off = pc - base;
            if off + 4 <= len && off % 4 == 0 {
                return Some(acc + (off / 4) as usize);
            }
        }
        acc += (len as usize).div_ceil(4);
    }
    None
}

/// Canonical initial-data-image blob: per dseg (in order) u32le base,
/// u32le len, bytes.
fn ram0_values(prog: &Program) -> Vec<Vec<u8>> {
    let mut blob = Vec::new();
    for &(base, ref bytes) in prog.dsegs.iter() {
        blob.extend_from_slice(&(base as u32).to_le_bytes());
        blob.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        blob.extend_from_slice(bytes);
    }
    blob.chunks(32).map(<[u8]>::to_vec).collect()
}

/// Build the real vk from a loaded program.
/// STRICT RV64I gate (operator ruling 2026-10-18): reject — do not key —
/// any program whose PF_X words are not all base RV64I. Ok(()) = clean.
pub fn strict_rv64i_gate(prog: &Program) -> Result<(), String> {
    mvm::virt::expand(prog)
        .map(|_| ())
        .map_err(|e| format!("program contains non-RV64I words: {e}"))
}

pub fn preprocess_vk(prog: &Program) -> Vk {
    let rom = rom_words(prog);
    let rom_tree = Tree::new(&rom);
    let ram_tree = Tree::new(&ram0_values(prog));
    let rom_rows = if rom.is_empty() {
        0
    } else {
        rom.len().next_power_of_two().trailing_zeros()
    };
    let ram = ram0_values(prog);
    let ram_rows = if ram.is_empty() {
        0
    } else {
        ram.len().next_power_of_two().trailing_zeros()
    };
    Vk {
        // Honest staged level for the audit engine (referee R2): the
        // workload-statement knowledge error is 1 (three forgery classes,
        // see the module header); the C3 flip raises this to 120 in the
        // same change as the ledger recompute and the manifest update.
        security_bits: 1,
        flags: 0,
        program_sha256: prog.sha256,
        cm_rom: rom_tree.root(),
        log_rows_rom: rom_rows,
        cols_rom: 1,
        cm_ram0: ram_tree.root(),
        log_words_ram: ram_rows,
        entry_micro_pc: prog.entry,
        machine_config_hash: sha256(MACHINE_CONFIG_DOC.as_bytes()),
    }
}

pub struct ProveOutput {
    pub vk: Vk,
    pub proof: Vec<u8>,
    pub public: PublicJson,
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Pad the raw input to exactly 32 bytes (right zero-fill).
pub fn pad_input(raw: &[u8]) -> [u8; INPUT_LEN] {
    let mut input = [0u8; INPUT_LEN];
    let n = raw.len().min(INPUT_LEN);
    input[..n].copy_from_slice(&raw[..n]);
    input
}

/// Run the guest, commit the trace, open the audits; produce proof + public.
///
/// `--cycles` semantics (binding, ARCHITECTURE.md §1): a FLOOR. The prover
/// runs the guest at the requested budget; if the guest has not halted when
/// the budget is spent (ABI: `CycleLimit` is not a fault — mvm/abi.rs), the
/// budget is doubled and the guest re-run, up to [`AUTO_BUDGET_MAX`]. The
/// proof is emitted for the halting power of two `T >= cycles` (padding
/// after halt repeats the halted snapshot as before); the proof header and
/// the Fiat-Shamir transcript carry the ACTUAL `log2_T`. Guests that halt
/// within the requested budget behave exactly as before (T = cycles).
pub fn prove(
    prog_bytes: &[u8],
    input: &[u8; INPUT_LEN],
    cycles: u32,
) -> Result<ProveOutput, String> {
    if cycles == 0 || !cycles.is_power_of_two() {
        return Err("--cycles must be a positive power of two".into());
    }
    let prog = elf::load(prog_bytes).map_err(|e| format!("program: {e}"))?;
    let vk = preprocess_vk(&prog);

    // Pass 1: trace leaves + chain + final snapshot. Auto-budget: if the
    // guest has not halted when the budget is spent (ABI: CycleLimit is not
    // a fault), double and re-run; the LAST iteration's leaves are kept.
    let mut budget = cycles;
    let (mut leaves, mut final_step, mut end) = loop {
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(budget as usize);
        let mut final_step: Option<StepInfo> = None;
        let end = interp::run_traced(&prog, *input, budget as u64, &mut |s: StepInfo| {
            let enc = encode_step(&s);
            leaves.push(cycle_leaf(leaves.len() as u64, &enc));
            if s.halted {
                final_step = Some(s);
            }
        })
        .map_err(|f| format!("guest fault: {f}"))?;
        if matches!(end, RunEnd::Halted { .. }) {
            break (leaves, final_step, end);
        }
        if budget >= AUTO_BUDGET_MAX {
            return Err(format!(
                "guest did not halt within --cycles {cycles} nor the auto-budget cap \
                 of {AUTO_BUDGET_MAX} cycles (invalid execution)"
            ));
        }
        budget *= 2;
    };
    let t = budget as u64;
    let retired = match &end {
        RunEnd::Halted { cycles, .. } => *cycles,
        RunEnd::NotHalted { .. } => {
            return Err("internal: guest halted in probe but not in traced run".into())
        }
    };
    let output = end.output().to_vec();
    let final_step = final_step.ok_or("internal: halted without a final step")?;
    if final_step.retired != retired {
        return Err("internal: final step retired mismatch".into());
    }
    let final_enc = encode_step(&final_step);
    while leaves.len() < t as usize {
        leaves.push(cycle_leaf(leaves.len() as u64, &final_enc));
    }

    let tree = Tree::new(&leaves.iter().map(|g| g.to_vec()).collect::<Vec<_>>());
    let root = tree.root();
    let chain = chain_tip(&leaves);

    // Fiat-Shamir audit indices (same order on the verifier). The transcript
    // binds the ACTUAL padded trace length (budget), not the requested floor.
    let mut ts = Transcript::new("magnetar-m1-exec-audit");
    ts.absorb_bytes(D_VK, &vk.to_bytes());
    ts.absorb_bytes(D_PUBLIC, input);
    ts.absorb_bytes(D_PUBLIC, &output);
    ts.absorb_u32(D_RUN, budget.trailing_zeros());
    ts.absorb_u32(D_RUN, retired as u32);
    ts.absorb_bytes(D_TRACE, &root);
    ts.absorb_bytes(D_CHAIN, &chain);
    let mut indices = Vec::with_capacity(AUDIT_K);
    for _ in 0..AUDIT_K {
        // Sample in [1, T): each audit opens the pair (i-1, i).
        indices.push(ts.challenge_u32(D_AUDIT, budget - 1) as u64 + 1);
    }

    // Pass 2: recollect exactly the audited (real) steps by re-running.
    // Collect j whenever j < retired — including j = i-1 for an audit index
    // i == retired (the opening loop needs it even though the byte branch
    // above took the padding path). [Identical to main 19f1bc8.]
    let mut wanted: Vec<u64> = Vec::new();
    for &i in indices.iter() {
        if i - 1 < retired {
            wanted.push(i - 1);
        }
        if i < retired {
            wanted.push(i);
        }
    }
    wanted.sort_unstable();
    wanted.dedup();
    let mut steps: std::collections::HashMap<u64, StepInfo> = std::collections::HashMap::new();
    let _ = interp::run_traced(&prog, *input, t, &mut |s: StepInfo| {
        let idx = s.retired - 1;
        if wanted.binary_search(&idx).is_ok() {
            steps.insert(idx, s);
        }
    })
    .map_err(|f| format!("guest fault (replay): {f}"))?;

    let rom = rom_words(&prog);
    let rom_tree = Tree::new(&rom);

    // Build the audit section bytes (fallible part done up front).
    let mut sec: Vec<u8> = Vec::new();
    sec.extend_from_slice(&root);
    sec.extend_from_slice(&chain);
    sec.extend_from_slice(&final_enc);
    sec.extend_from_slice(&(AUDIT_K as u32).to_le_bytes());
    for &i in &indices {
        sec.extend_from_slice(&(i as u32).to_le_bytes());
        let prev_bytes;
        let cur_bytes;
        if i < retired {
            prev_bytes = encode_step(steps.get(&(i - 1)).ok_or("missing step i-1")?);
            cur_bytes = encode_step(steps.get(&i).ok_or("missing step i")?);
        } else {
            prev_bytes = final_enc;
            cur_bytes = final_enc;
        }
        sec.extend_from_slice(&prev_bytes);
        sec.extend_from_slice(&cur_bytes);
        for j in [i - 1, i] {
            let enc_j: Vec<u8> = if j < retired {
                encode_step(steps.get(&j).ok_or("missing step j")?).to_vec()
            } else {
                final_enc.to_vec()
            };
            let path = tree.open(j as usize);
            sec.extend_from_slice(&(path.len() as u32).to_le_bytes());
            for sib in &path {
                sec.extend_from_slice(sib);
            }
        }
        if i < retired {
            let cur = steps.get(&i).ok_or("missing step (rom)")?;
            let ridx =
                rom_word_index(&prog, cur.pc_before).ok_or("pc_before outside committed ROM")?;
            let word = &rom[ridx];
            let path = rom_tree.open(ridx);
            sec.extend_from_slice(&(ridx as u32).to_le_bytes());
            sec.extend_from_slice(word);
            sec.extend_from_slice(&(path.len() as u32).to_le_bytes());
            for sib in &path {
                sec.extend_from_slice(sib);
            }
        } else {
            sec.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    let mut w = ProofWriter::new(budget.trailing_zeros(), retired as u32);
    w.section(|b| b.extend_from_slice(&sec));
    let proof = w.finish();

    let public = PublicJson {
        program_hex: hex(&vk.program_sha256),
        input_hex: hex(input),
        output_hex: hex(&output),
    };
    Ok(ProveOutput { vk, proof, public })
}

/// Replay one instruction from committed state through the real
/// interpreter. Returns the post-state and the register (if any) whose value
/// comes from uncommitted memory (loads).
fn replay_step(
    word: u32,
    pc_before: u32,
    regs: &[u64; 32],
    input: &[u8; INPUT_LEN],
) -> Result<(StepInfo, Option<u8>), String> {
    // Synthetic one-instruction program: X segment holds exactly the word at
    // pc_before; all other memory reads as zero.
    let synth = elf::testutil::build_test_elf(
        pc_before,
        &[(pc_before, PF_X | PF_R, word.to_le_bytes().to_vec())],
    );
    let prog = elf::load(&synth).map_err(|e| format!("synthetic program: {e}"))?;
    let mut m = Machine::new(&prog, *input);
    m.x = *regs;
    m.pc = pc_before;
    let end = interp::run_machine(&mut m, 1).map_err(|f| format!("replay fault: {f}"))?;
    if end.cycles() != 1 {
        return Err("replay retired no instruction".into());
    }
    let mut appended = [0u8; 8];
    appended[..m.output.len()].copy_from_slice(&m.output);
    let info = StepInfo {
        pc_before,
        pc: m.pc,
        retired: 1,
        regs: m.x,
        out_len: m.output.len(),
        appended,
        appended_len: m.output.len() as u8,
        halted: m.halted,
    };
    let skip_reg = match decode(word) {
        Ok(Inst::Lb { rd, .. })
        | Ok(Inst::Lh { rd, .. })
        | Ok(Inst::Lw { rd, .. })
        | Ok(Inst::Ld { rd, .. })
        | Ok(Inst::Lbu { rd, .. })
        | Ok(Inst::Lhu { rd, .. })
        | Ok(Inst::Lwu { rd, .. }) => Some(rd),
        _ => None,
    };
    Ok((info, skip_reg))
}

fn werr(e: WireError) -> String {
    format!("audit section: {e}")
}

/// Verify a staged-audit proof in jailed mode (vk + proof + public only).
pub fn verify(
    vk_bytes: &[u8],
    cycles: u32,
    proof: &[u8],
    public: &PublicJson,
) -> Result<(), String> {
    let vk = Vk::from_bytes(vk_bytes).map_err(|e| format!("vk: {e}"))?;
    if cycles == 0 || !cycles.is_power_of_two() {
        return Err("cycles must be a positive power of two".into());
    }
    let (mut reader, log2_t, retired32) =
        ProofReader::new(proof).map_err(|e| format!("proof: {e}"))?;
    if log2_t == 0 || log2_t > 31 {
        return Err(format!(
            "proof trace length 2^{log2_t} out of supported range"
        ));
    }
    // `--cycles` is a FLOOR (ARCHITECTURE.md §1): the proof is for the
    // halting power of two T = 2^log2_t >= cycles. All internal checks use
    // the proof's OWN T; the flag only sets the minimum.
    let t = 1u64 << log2_t;
    if t < cycles as u64 {
        return Err(format!(
            "proof is for 2^{log2_t} cycles, flag (floor) says {cycles}"
        ));
    }
    let retired = retired32 as u64;
    if retired == 0 || retired > t {
        return Err("retired out of range".into());
    }

    // Public bindings.
    let input = decode_hex64(&public.input_hex)
        .ok_or("public input must be exactly 64 lowercase hex chars")?;
    let output = decode_hex(&public.output_hex).ok_or("public output must be lowercase hex")?;
    if public.program_hex != hex(&vk.program_sha256) {
        return Err("public program hash does not match vk".into());
    }
    if vk.security_bits != 1 {
        return Err("vk security_bits must be 1 (the audit engine's honest staged level; 120 arrives with the C3 flip)".into());
    }

    // Audit section.
    let s1 = reader
        .next_section()
        .transpose()
        .map_err(werr)?
        .ok_or("proof missing audit section")?;
    if reader.next_section().is_some() {
        return Err("unexpected trailing section".into());
    }
    let mut sr = SectionReader::new(s1);
    let mut take = |sr: &mut SectionReader, n: usize| -> Result<Vec<u8>, String> {
        sr.take(n).map(<[u8]>::to_vec).map_err(werr)
    };

    let root: [u8; 32] = take(&mut sr, 32)?.try_into().unwrap();
    let chain: [u8; 32] = take(&mut sr, 32)?.try_into().unwrap();
    let final_enc = take(&mut sr, STEP_ENC_LEN)?;
    let final_step = decode_step(&final_enc)?;
    if !final_step.halted || final_step.retired != retired {
        return Err("final step is not the halted retirement".into());
    }
    if final_step.out_len != output.len() as u64 {
        return Err("output length does not match the trace".into());
    }
    if final_step.regs[0] != 0 {
        return Err("x0 not zero".into());
    }
    let k = sr.u32().map_err(werr)? as usize;
    if k != AUDIT_K {
        return Err("audit count mismatch".into());
    }

    // Fiat-Shamir replay (must reproduce the prover's indices, in order).
    // The prover absorbed the ACTUAL T (2^log2_t), not the flag floor.
    let mut ts = Transcript::new("magnetar-m1-exec-audit");
    ts.absorb_bytes(D_VK, &vk.to_bytes());
    ts.absorb_bytes(D_PUBLIC, &input);
    ts.absorb_bytes(D_PUBLIC, &output);
    ts.absorb_u32(D_RUN, log2_t);
    ts.absorb_u32(D_RUN, retired32);
    ts.absorb_bytes(D_TRACE, &root);
    ts.absorb_bytes(D_CHAIN, &chain);
    let mut indices = Vec::with_capacity(AUDIT_K);
    for _ in 0..AUDIT_K {
        indices.push(ts.challenge_u32(D_AUDIT, (t as u32) - 1) as u64 + 1);
    }

    let trace_depth = log2_t as usize;
    let rom_depth = vk.log_rows_rom as usize;

    for &i in &indices {
        if i == 0 || i >= t {
            return Err("audit index out of range".into());
        }
        let claimed = sr.u32().map_err(werr)? as u64;
        if claimed != i {
            return Err("audit openings not in transcript order".into());
        }
        let prev_enc = take(&mut sr, STEP_ENC_LEN)?;
        let cur_enc = take(&mut sr, STEP_ENC_LEN)?;

        // Trace membership for both members of the pair.
        for (j, enc) in [(i - 1, &prev_enc), (i, &cur_enc)] {
            if j >= retired && enc != &final_enc {
                return Err("padding cycle does not repeat the halted snapshot".into());
            }
            let view = decode_step(enc)?;
            if view.regs[0] != 0 {
                return Err("x0 not zero".into());
            }
            let g = cycle_leaf(j, enc);
            let plen = sr.u32().map_err(werr)? as usize;
            if plen != trace_depth {
                return Err("trace path length mismatch".into());
            }
            let mut path: Vec<[u8; 32]> = Vec::with_capacity(plen);
            for _ in 0..plen {
                path.push(take(&mut sr, 32)?.try_into().unwrap());
            }
            if !merkle_verify(&root, j as usize, &g, &path) {
                return Err(format!("trace membership failed at cycle {j}"));
            }
        }

        if i < retired {
            let prev = decode_step(&prev_enc)?;
            let cur = decode_step(&cur_enc)?;
            if cur.pc_before != prev.pc {
                return Err("pc chain broken".into());
            }
            if cur.retired != prev.retired + 1 || cur.retired != i + 1 {
                return Err("retirement counter broken".into());
            }
            if cur.out_len != prev.out_len + cur.appended_len as u64 {
                return Err("output tape length broken".into());
            }
            let ridx = sr.u32().map_err(werr)? as usize;
            let word = u32::from_le_bytes(take(&mut sr, 4)?.try_into().unwrap());
            let plen = sr.u32().map_err(werr)? as usize;
            if plen != rom_depth {
                return Err("ROM path length mismatch".into());
            }
            let mut path: Vec<[u8; 32]> = Vec::with_capacity(plen);
            for _ in 0..plen {
                path.push(take(&mut sr, 32)?.try_into().unwrap());
            }
            if !merkle_verify(&vk.cm_rom, ridx, &word.to_le_bytes(), &path) {
                return Err("instruction word not authenticated by cm_ROM".into());
            }
            let (replayed, skip_reg) = replay_step(word, cur.pc_before, &prev.regs, &input)?;
            if replayed.pc != cur.pc {
                return Err(format!(
                    "pc semantics mismatch at cycle {i}: replay {:#x}, trace {:#x}",
                    replayed.pc, cur.pc
                ));
            }
            if replayed.halted != cur.halted {
                return Err("halt semantics mismatch".into());
            }
            for r in 0..32usize {
                if Some(r as u8) == skip_reg {
                    continue; // staged gap: load value comes from real memory
                }
                if replayed.regs[r] != cur.regs[r] {
                    return Err(format!("register x{r} semantics mismatch at cycle {i}"));
                }
            }
            if replayed.appended_len != cur.appended_len
                || replayed.appended[..replayed.appended_len as usize]
                    != cur.appended[..cur.appended_len as usize]
            {
                return Err("ECALL output-append semantics mismatch".into());
            }
        } else {
            let no_rom = sr.u32().map_err(werr)?;
            if no_rom != 0 {
                return Err("padding audit must not carry a ROM opening".into());
            }
            let prev = decode_step(&prev_enc)?;
            let cur = decode_step(&cur_enc)?;
            // Pads are byte-identical copies of the final snapshot (checked
            // above against final_enc); require halted + stable pc.
            if !prev.halted || !cur.halted || prev.pc != cur.pc {
                return Err("padding cycles must repeat the halted snapshot".into());
            }
        }
    }
    if !sr.done() {
        return Err("trailing bytes in audit section".into());
    }
    Ok(())
}

pub fn decode_hex64(s: &str) -> Option<[u8; 32]> {
    decode_hex(s)?.try_into().ok()
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_encoding_roundtrip() {
        let mut s = StepInfo {
            pc_before: 0x1234,
            pc: 0x1238,
            retired: 7,
            regs: [0; 32],
            out_len: 3,
            appended: [9; 8],
            appended_len: 3,
            halted: false,
        };
        s.regs[31] = 0xdead_beef;
        let enc = encode_step(&s);
        let v = decode_step(&enc).unwrap();
        assert_eq!(v.pc_before, 0x1234);
        assert_eq!(v.pc, 0x1238);
        assert_eq!(v.retired, 7);
        assert_eq!(v.regs[31], 0xdead_beef);
        assert_eq!(v.out_len, 3);
        assert_eq!(v.appended_len, 3);
        assert!(!v.halted);
    }

    #[test]
    fn tree_paths_verify_and_reject_flips() {
        let values: Vec<Vec<u8>> = (0..5u32).map(|i| i.to_le_bytes().to_vec()).collect();
        let tree = Tree::new(&values);
        for i in 0..values.len() {
            let path = tree.open(i);
            assert!(merkle_verify(&tree.root(), i, &values[i], &path));
            let mut bad = tree.root();
            bad[0] ^= 1;
            assert!(!merkle_verify(&bad, i, &values[i], &path));
        }
    }

    // ---- --cycles FLOOR semantics (auto-budget) ----

    /// A tiny looping guest: spins `n` NOPs then exits. Built with the
    /// test-only ELF builder so the test owns the exact cycle count.
    fn spin_guest(n: u64) -> Vec<u8> {
        // addi a0,x0,0 ; addi a7,x0,93 ; [n x nop] ; ecall  -- halt after n+3.
        use mvm::elf::testutil::enc;
        let mut words: Vec<u32> = vec![
            enc::i_type(0, 0, 0, 10, enc::OP_IMM),
            enc::i_type(93, 0, 0, 17, enc::OP_IMM),
        ];
        for _ in 0..n {
            words.push(enc::i_type(0, 0, 0, 0, enc::OP_IMM)); // nop
        }
        words.push(0x00000073); // ecall
        let mut img: Vec<u8> = Vec::new();
        for w in words {
            img.extend_from_slice(&w.to_le_bytes());
        }
        elf::testutil::build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, img)])
    }

    #[test]
    fn floor_semantics_round_up_and_verify_below_floor_rejected() {
        // Guest needs 2 + 300 + 1 = 303 retired cycles: floor 256 rounds to
        // T = 512 (2^9); floor 4096 proves at exactly 4096 (no round-up).
        let prog = spin_guest(300);
        let input = [0u8; INPUT_LEN];
        let p256 = prove(&prog, &input, 256).expect("prove floor 256 must succeed");
        let (_, log2_t, retired) = ProofReader::new(&p256.proof).unwrap();
        assert_eq!((log2_t, retired as u64), (9, 303));
        // Verify at the FLOOR (256 <= 512): accepts.
        verify(&p256.vk.to_bytes(), 256, &p256.proof, &p256.public)
            .expect("verify accepts proof-T above the floor");
        // Verify at the EXACT T: accepts (unchanged behavior).
        verify(&p256.vk.to_bytes(), 512, &p256.proof, &p256.public)
            .expect("verify accepts exact T");
        // Verify ABOVE the proof's T: rejects.
        assert!(verify(&p256.vk.to_bytes(), 1024, &p256.proof, &p256.public).is_err());
        // A guest that fits: floor 4096 proves at exactly 4096.
        let p4096 = prove(&prog, &input, 4096).expect("prove floor 4096 must succeed");
        let (_, log2_t, _) = ProofReader::new(&p4096.proof).unwrap();
        assert_eq!(log2_t, 12);
        verify(&p4096.vk.to_bytes(), 4096, &p4096.proof, &p4096.public).expect("verify exact");
        // Tamper still rejected under floor semantics.
        let mut bad = p256.proof.clone();
        bad[20] ^= 1;
        assert!(verify(&p256.vk.to_bytes(), 256, &bad, &p256.public).is_err());
    }

    #[test]
    fn auto_budget_cap_rejects_non_halting_guest() {
        // jal x0, 0 — never halts; the cap must trip with the loud error.
        let img = 0x0000006fu32.to_le_bytes().to_vec();
        let prog = elf::testutil::build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, img)]);
        let input = [0u8; INPUT_LEN];
        let err = match prove(&prog, &input, 128) {
            Ok(_) => panic!("non-halting guest must fail"),
            Err(e) => e,
        };
        assert!(err.contains("auto-budget cap"), "unexpected error: {err}");
    }
}
