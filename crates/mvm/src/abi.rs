//! Execution ABI ground truth (single source of truth).
//!
//! These constants and fault kinds define the Magnetar guest execution ABI as
//! fixed by `docs/ARCHITECTURE.md` ("Non-negotiable product constraints",
//! items 1-2) and `docs/WORKLOADS.md`. Every consumer of `mvm` (prover
//! preprocessing, trace builder, guests' expectations) must agree with the
//! values in this file, not with local copies.

/// Initial `sp` (register x2). All other registers start at 0.
pub const SP_INIT: u32 = 0xffff_f000;

/// Public input length in bytes (fresh hidden seed per prove).
pub const INPUT_LEN: usize = 32;

/// Public output capacity in bytes (1 MiB). Emitting more is a fault.
pub const OUTPUT_CAP: usize = 1024 * 1024;

/// [repr stage 2] The output window's BYTE base: the `ram_wa` column carries
/// the aligned byte address (30 bits), and the window occupies bytes
/// `[OUT_BASE, OUT_BASE + 2^20)` — bit 29 set, bits 20..28 zero, bits 3..19
/// the window word index (= word 2^26 + k of the RAM space). Guest STOREs
/// whose 30-bit aligned address lands in the window FAULT (a guest writing
/// the window could XOR-correct its content and separate the claimed `out`
/// from the emission stream — the exclusion is soundness-critical, mirrored
/// by s1's store.excl rows). The emissions of ECALL 3 are byte-granular
/// sub-word stores into the window, proven by the store Router (paper §5.4).
/// The window's initial image is zero (RAM0 = dsegs only).
pub const OUT_BASE: u32 = 1 << 29;
/// log2 of the output window's size in bytes (= log2(OUTPUT_CAP)).
pub const OUT_WINDOW_LOG: u32 = 20;

/// Maximum size of a single `PT_LOAD` segment (64 MiB).
pub const SEGMENT_MAX: u64 = 64 * 1024 * 1024;

/// Guest address space is exactly `[0, 2^32)`.
pub const ADDR_LIMIT: u64 = 1 << 32;

/// ECALL a7 = 1: `a0 <- INPUT_LEN` (32).
pub const ECALL_INPUT_LEN: u64 = 1;
/// ECALL a7 = 2: read `min(8, 32-a0)` input bytes at offset `a0`, zero-pad
/// right, LE u64 into `a0` (offset >= 32 gives 0).
pub const ECALL_READ_INPUT: u64 = 2;
/// ECALL a7 = 3: append low `a1` bytes of `a0` LE to the public output;
/// `1 <= a1 <= 8` and the result must stay `<= OUTPUT_CAP`.
pub const ECALL_WRITE_OUTPUT: u64 = 3;
/// ECALL a7 = 93: halt iff `a0 == 0`.
pub const ECALL_EXIT: u64 = 93;

/// Load/store widths in bytes, for `Fault::*Misaligned` payloads.
pub const WIDTH_BYTE: u8 = 1;
pub const WIDTH_HALF: u8 = 2;
pub const WIDTH_WORD: u8 = 4;
pub const WIDTH_DWORD: u8 = 8;

/// A fault is an *invalid execution*: it can never be proven, only rejected.
/// The `Display` text is loud and specific so logs and test failures name the
/// exact violated rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Instruction fetch at a pc that is not 4-byte aligned.
    FetchMisaligned { pc: u32 },
    /// Instruction fetch outside the PF_X union (IMEM), including a word that
    /// straddles the end of an executable segment.
    FetchOutsideImem { pc: u32 },
    /// The fetched word is not a valid uncompressed RV64I encoding.
    DecodeInvalid { pc: u32, word: u32 },
    /// Load effective address not naturally aligned (`addr % width != 0`).
    LoadMisaligned { addr: u32, width: u8 },
    /// Store effective address not naturally aligned.
    StoreMisaligned { addr: u32, width: u8 },
    /// A store whose byte range `[addr, addr+width)` intersects any PF_X
    /// range (IMEM is immutable).
    StoreToImem { addr: u32 },
    /// `EBREAK` executed; always a fault.
    Ebreak { pc: u32 },
    /// ECALL with an a7 outside {1, 2, 3, 93}.
    EcallInvalidA7 { a7: u64 },
    /// ECALL 3 with `a1` not in `1..=8`.
    EcallBadLen { a1: u64 },
    /// ECALL 3 would push the output past `OUTPUT_CAP`.
    OutputOverflow,
    /// ECALL 93 with `a0 != 0` (nonzero exit = invalid execution).
    ExitNonzero { a0: u64 },
    /// A guest STORE whose (mod-2^30) aligned address lands in the
    /// machine-reserved output window (repr stage 2).
    StoreToOutput { addr: u32 },
}

impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Fault::FetchMisaligned { pc } => write!(
                f,
                "FAULT fetch misaligned: pc=0x{pc:08x} is not 4-byte aligned (ABI: 4-byte aligned fetch)"
            ),
            Fault::FetchOutsideImem { pc } => write!(
                f,
                "FAULT fetch outside IMEM: pc=0x{pc:08x} not inside any PF_X segment (Harvard, read-only instructions)"
            ),
            Fault::DecodeInvalid { pc, word } => write!(
                f,
                "FAULT decode invalid: word 0x{word:08x} at pc=0x{pc:08x} is not uncompressed RV64I base (no M/A/F/D/C, no CSR/privileged)"
            ),
            Fault::LoadMisaligned { addr, width } => write!(
                f,
                "FAULT load misaligned: addr=0x{addr:08x} width={width} (ABI: naturally aligned loads)"
            ),
            Fault::StoreMisaligned { addr, width } => write!(
                f,
                "FAULT store misaligned: addr=0x{addr:08x} width={width} (ABI: naturally aligned stores)"
            ),
            Fault::StoreToImem { addr } => write!(
                f,
                "FAULT store into IMEM: addr=0x{addr:08x} intersects a PF_X range (IMEM is immutable)"
            ),
            Fault::Ebreak { pc } => write!(
                f,
                "FAULT ebreak at pc=0x{pc:08x} (ABI: EBREAK faults, it is not a halt)"
            ),
            Fault::EcallInvalidA7 { a7 } => write!(
                f,
                "FAULT ecall a7=0x{a7:016x} not in {{1,2,3,93}} (ABI ECALL table)"
            ),
            Fault::EcallBadLen { a1 } => write!(
                f,
                "FAULT ecall-3 bad length: a1=0x{a1:016x} not in 1..=8 (ABI: 1<=a1<=8)"
            ),
            Fault::OutputOverflow => write!(
                f,
                "FAULT output overflow: emission would exceed OUTPUT_CAP={OUTPUT_CAP} bytes (1 MiB)"
            ),
            Fault::ExitNonzero { a0 } => write!(
                f,
                "FAULT exit nonzero: ecall-93 a0=0x{a0:016x} (nonzero exit is an invalid execution)"
            ),
            Fault::StoreToOutput { addr } => write!(
                f,
                "FAULT store into the machine-reserved output window: addr=0x{addr:08x} (repr stage 2: the output channel rides the store Router)"
            ),
        }
    }
}

impl std::error::Error for Fault {}

/// Outcome of an execution attempt, parameterized over a host-defined payload
/// `H` (e.g. the output tape, a trace handle, or `()`). This is the shared
/// "what happened" vocabulary; `interp::RunEnd` is the concrete instantiation
/// for the plain interpreter.
///
/// - `Halted`: the program executed ECALL 93 with a0 == 0. Carries the cycle
///   count (retired instructions, the halting ECALL included) and `H`.
/// - `CycleLimit`: `max_cycles` retired instructions elapsed without halting.
///   Not a fault: the ABI pads by repeating the halted state, so the prover
///   may re-run with a larger budget.
/// - `Faulted`: invalid execution; see [`Fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<H> {
    Halted { cycles: u64, host: H },
    CycleLimit { cycles: u64, host: H },
    Faulted(Fault),
}

impl<H> Outcome<H> {
    /// Cycles retired so far (equal to `max_cycles` for `CycleLimit`).
    pub fn cycles(&self) -> u64 {
        match *self {
            Outcome::Halted { cycles, .. } | Outcome::CycleLimit { cycles, .. } => cycles,
            Outcome::Faulted(_) => 0,
        }
    }

    /// The fault, if this outcome is a fault.
    pub fn fault(&self) -> Option<Fault> {
        match *self {
            Outcome::Faulted(f) => Some(f),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_display_is_loud_and_specific() {
        let cases: Vec<(Fault, &str)> = vec![
            (Fault::FetchMisaligned { pc: 0x1001 }, "pc=0x00001001"),
            (Fault::FetchOutsideImem { pc: 0x2000 }, "outside IMEM"),
            (
                Fault::DecodeInvalid {
                    pc: 0x10,
                    word: 0xffffffff,
                },
                "0xffffffff",
            ),
            (Fault::LoadMisaligned { addr: 6, width: 4 }, "width=4"),
            (
                Fault::StoreMisaligned { addr: 2, width: 2 },
                "store misaligned",
            ),
            (Fault::StoreToImem { addr: 0x100 }, "IMEM"),
            (Fault::Ebreak { pc: 0x40 }, "ebreak"),
            (Fault::EcallInvalidA7 { a7: 5 }, "a7=0x0000000000000005"),
            (Fault::EcallBadLen { a1: 9 }, "a1=0x0000000000000009"),
            (Fault::OutputOverflow, "overflow"),
            (Fault::ExitNonzero { a0: 3 }, "exit nonzero"),
        ];
        for (f, needle) in cases {
            let s = f.to_string();
            assert!(s.to_lowercase().contains("fault"), "{s}");
            assert!(s.contains(needle), "expected {needle:?} in {s:?}");
        }
    }

    #[test]
    fn outcome_accessors() {
        let o: Outcome<()> = Outcome::Halted {
            cycles: 7,
            host: (),
        };
        assert_eq!(o.cycles(), 7);
        assert_eq!(o.fault(), None);
        let o: Outcome<()> = Outcome::Faulted(Fault::OutputOverflow);
        assert_eq!(o.cycles(), 0);
        assert_eq!(o.fault(), Some(Fault::OutputOverflow));
    }
}
