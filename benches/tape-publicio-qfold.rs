//! Isolated publicIO q-round construction kernel. No production prover edits.
//!
//! Build (after the locked offline workspace build):
//! rustc --edition=2021 -C opt-level=3 -C target-cpu=native -C panic=abort \
//!   benches/tape-publicio-qfold.rs --extern mfield=target/release/libmfield.rlib \
//!   -L dependency=target/release/deps -o target/release/tape-publicio-qfold
//!
//! qfold-v1 fixture: whitespace separated `qfold-v1 a R`, 2^a public
//! table elements, R (unsigned address, weight) pairs, then a challenges.
//! Field tokens are exactly 64 hex digits encoding canonical 32 LE bytes
//! (lo: GF(2^128), hi: GF(2^128)); addresses and dimensions are decimal.
//! q coordinates are LSB first. Rows remain Boolean and may be arbitrary,
//! repeated, random or backward addresses. Weights already include mask/eq
//! and the b phase has already bound; this file does not authenticate them.
//!
//! Round i returns all three coefficients of
//! sum_r prefix[r]*(1+X+A_i[r])*(P[2*h]+X*(P[2*h]+P[2*h+1])),
//! h=A[r]>>(i+1). P has already been folded at prior q challenges.
//! prefix starts at the row weight and accumulates prior affine matches.
//! No endpoint or zero-value sparsity shortcut is used. Complexity across
//! all a rounds: 2^a-1 public pair folds and a*R row events, O(2^a+R+a)
//! additional field slots; no row-by-public-table tensor in the kernel.
//! The deliberately dense reference below is restricted to small gates.
//!
//! This measures a construction, not an integrated Tape speed/byte win.
use mfield::{tower256::F256 as F, K};
use std::{env, fs, hint::black_box, process, time::Instant};

// Immutable parent-owned oracle, copied byte-for-byte from commit4dd28480.
// The archived source is checked against that Git object by run-native.py.
#[allow(dead_code)]
#[path = "../artifacts/proof-size-d/tape-qfold/oracle-4dd28480.rs"]
mod dense_reference;
const INDEPENDENT_ORACLE: &str = "4dd28480c426bc68d8fe98699cb6b2304a2ac3ed";

const DEFAULT_SEED: u64 = 0x7166_6f6c_642d_7631;
const MAX_A: usize = 10;
const MAX_ROWS: usize = 512;

#[derive(Clone, Debug)]
pub struct Row { pub address: usize, pub weight: F }
#[derive(Clone, Debug)]
pub struct Fixture { pub table: Vec<F>, pub rows: Vec<Row>, pub challenges: Vec<F> }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub coefficient_muls: u64, pub prefix_muls: u64,
    pub public_fold_muls: u64, pub final_muls: u64, pub adds: u64,
    pub row_events: u64, pub public_pairs: u64, pub random_table_reads: u64,
    pub additional_field_slots: usize, pub additional_heap_bytes: usize,
}
impl Counts {
    fn add(&mut self, x: F, y: F) -> F { self.adds += 1; x.add(y) }
    fn coefficient_mul(&mut self, x: F, y: F) -> F {
        self.coefficient_muls += 1; x.mul(y)
    }
    pub fn muls(&self) -> u64 {
        self.coefficient_muls + self.prefix_muls + self.public_fold_muls + self.final_muls
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output { pub rounds: Vec<[F; 3]>, pub final_value: F, pub counts: Counts }

fn validate(f: &Fixture) -> Result<(), String> {
    let a = f.challenges.len();
    if a > MAX_A { return Err(format!("address bits exceed bounded microfixture limit {MAX_A}")); }
    if f.table.len() != 1usize << a { return Err("public table length differs from 2^a".into()); }
    if f.rows.len() > MAX_ROWS { return Err(format!("rows exceed bounded microfixture limit {MAX_ROWS}")); }
    if f.rows.iter().any(|r| r.address >= f.table.len()) { return Err("row address outside public table".into()); }
    Ok(())
}

/// Integration seam: call one round, absorb all three coefficients, then
/// obtain a fresh challenge and call bind. Caller owns the transcript,
/// commitment/CPU/mask/address binding, b phase, j/t continuation and PCS.
/// `contract` below accepts a fixed fixture challenge tape for exact replay.
pub struct QFold {
    table: Vec<F>, rows: Vec<(usize, F)>, rounds: Vec<[F; 3]>,
    bit: usize, address_bits: usize, pending: Option<[F; 3]>, counts: Counts,
}
impl QFold {
    pub fn new(table: &[F], rows: &[Row]) -> Result<Self, String> {
        if table.is_empty() || !table.len().is_power_of_two() || table.len() > 1 << MAX_A {
            return Err("table must have power-of-two length within microfixture limit".into());
        }
        if rows.len() > MAX_ROWS || rows.iter().any(|r| r.address >= table.len()) {
            return Err("invalid row count/address".into());
        }
        let address_bits = table.len().trailing_zeros() as usize;
        let table = table.to_vec();
        let rows: Vec<_> = rows.iter().map(|r| (r.address, r.weight)).collect();
        let rounds: Vec<[F;3]> = Vec::with_capacity(address_bits);
        let slots = table.capacity()+rows.capacity()+3*rounds.capacity();
        let bytes = table.capacity()*std::mem::size_of::<F>()
            +rows.capacity()*std::mem::size_of::<(usize,F)>()
            +rounds.capacity()*std::mem::size_of::<[F;3]>();
        Ok(Self { table, rows, rounds, bit: 0, address_bits, pending: None,
            counts: Counts { additional_field_slots: slots, additional_heap_bytes: bytes, ..Counts::default() } })
    }
    pub fn round(&mut self) -> Result<[F; 3], String> {
        if self.bit == self.address_bits { return Err("all q variables already bound".into()); }
        if self.pending.is_some() { return Err("bind pending polynomial before next round".into()); }
        let mut c = [F::ZERO; 3];
        for &(address, prefix) in &self.rows {
            let h = address >> (self.bit + 1);
            let (p0, p1) = (self.table[2*h], self.table[2*h+1]);
            self.counts.row_events += 1;
            self.counts.random_table_reads += 2;
            let delta = self.counts.add(p0, p1);
            let u = self.counts.coefficient_mul(prefix, p0);
            let v = self.counts.coefficient_mul(prefix, delta);
            if (address >> self.bit) & 1 == 0 {
                c[0] = self.counts.add(c[0], u);
                let linear = self.counts.add(u, v);
                c[1] = self.counts.add(c[1], linear);
            } else { c[1] = self.counts.add(c[1], u); }
            c[2] = self.counts.add(c[2], v);
        }
        self.pending = Some(c);
        Ok(c)
    }
    pub fn bind(&mut self, challenge: F) -> Result<(), String> {
        let c = self.pending.take().ok_or("round polynomial required before challenge")?;
        self.rounds.push(c);
        for (address, prefix) in &mut self.rows {
            let factor = if (*address >> self.bit) & 1 == 0 {
                self.counts.add(F::ONE, challenge)
            } else { challenge };
            self.counts.prefix_muls += 1;
            *prefix = prefix.mul(factor);
        }
        let half = self.table.len()/2;
        for h in 0..half {
            let (p0, p1) = (self.table[2*h], self.table[2*h+1]);
            let delta = self.counts.add(p0, p1);
            self.counts.public_fold_muls += 1;
            self.counts.public_pairs += 1;
            self.table[h] = self.counts.add(p0, challenge.mul(delta));
        }
        self.table.truncate(half);
        self.bit += 1;
        Ok(())
    }
    pub fn finish(mut self) -> Result<Output, String> {
        if self.bit != self.address_bits || self.pending.is_some() { return Err("q rounds incomplete".into()); }
        let mut weight = F::ZERO;
        for &(_, prefix) in &self.rows { weight = self.counts.add(weight, prefix); }
        self.counts.final_muls += 1;
        Ok(Output { rounds: self.rounds, final_value: weight.mul(self.table[0]), counts: self.counts })
    }
}
pub fn contract(f: &Fixture) -> Result<Output, String> {
    validate(f)?;
    let mut state = QFold::new(&f.table, &f.rows)?;
    for &challenge in &f.challenges { state.round()?; state.bind(challenge)?; }
    state.finish()
}

/// Dense exact multilinear factor tensors: one public table and a separate
/// match tensor per address bit, each replicated on every row/q point.
/// Every pair is enumerated even when both endpoints or its weight vanish.
/// Generic polynomial convolution is independent of the sparse coefficient
/// formula; factors are separately folded before their products are taken.
fn dense(f: &Fixture) -> Output {
    let a = f.challenges.len();
    assert!(a <= 5 && f.rows.len() <= 24, "dense oracle is small only");
    let mut width = f.table.len();
    let mut factors: Vec<Vec<F>> = (0..=a).map(|k| {
        f.rows.iter().flat_map(|row| (0..width).map(move |q| {
            if k == a { f.table[q] }
            else if ((q ^ row.address) >> k) & 1 == 0 { F::ONE } else { F::ZERO }
        })).collect()
    }).collect();
    let mut rounds = Vec::new();
    for &challenge in &f.challenges {
        let half = width/2;
        let mut all = vec![F::ZERO; a+2];
        for (r, row) in f.rows.iter().enumerate() {
            for q in 0..half {
                let mut polynomial = vec![row.weight];
                for tensor in &factors {
                    let z = r*width+2*q;
                    let base = tensor[z];
                    let slope = tensor[z].add(tensor[z+1]);
                    let mut next = vec![F::ZERO; polynomial.len()+1];
                    for (i, &coefficient) in polynomial.iter().enumerate() {
                        next[i] = next[i].add(coefficient.mul(base));
                        next[i+1] = next[i+1].add(coefficient.mul(slope));
                    }
                    polynomial = next;
                }
                for (sum, value) in all.iter_mut().zip(polynomial) { *sum = sum.add(value); }
            }
        }
        assert!(all.iter().skip(3).all(|x| *x == F::ZERO));
        rounds.push([all[0], all[1], all[2]]);
        for tensor in &mut factors {
            let mut folded = Vec::with_capacity(f.rows.len()*half);
            for r in 0..f.rows.len() { for q in 0..half {
                let z = r*width+2*q;
                folded.push(tensor[z].add(challenge.mul(tensor[z].add(tensor[z+1]))));
            }}
            *tensor = folded;
        }
        width = half;
    }
    let mut final_value = F::ZERO;
    for (r, row) in f.rows.iter().enumerate() {
        let mut value = row.weight;
        for tensor in &factors { value = value.mul(tensor[r]); }
        final_value = final_value.add(value);
    }
    Output { rounds, final_value, counts: Counts::default() }
}
fn poly(c: [F; 3], x: F) -> F { c[2].mul(x).add(c[1]).mul(x).add(c[0]) }
fn direct_final(f: &Fixture) -> F {
    // Independent MLE definition on the original public table (no folding).
    let mut public = F::ZERO;
    for (q, &value) in f.table.iter().enumerate() {
        let mut eq = F::ONE;
        for (i, &x) in f.challenges.iter().enumerate() {
            eq = eq.mul(if q >> i & 1 == 1 { x } else { F::ONE.add(x) });
        }
        public = public.add(eq.mul(value));
    }
    let mut weights = F::ZERO;
    for row in &f.rows {
        let mut value = row.weight;
        for (i, &x) in f.challenges.iter().enumerate() {
            value = value.mul(if row.address >> i & 1 == 1 { x } else { F::ONE.add(x) });
        }
        weights = weights.add(value);
    }
    public.mul(weights)
}
fn consistent(f: &Fixture, out: &Output) -> bool {
    if out.rounds.len() != f.challenges.len() { return false; }
    let mut claim = f.rows.iter().fold(F::ZERO, |v, r| v.add(r.weight.mul(f.table[r.address])));
    for (&challenge, &coeff) in f.challenges.iter().zip(&out.rounds) {
        if coeff[1].add(coeff[2]) != claim { return false; }
        claim = poly(coeff, challenge);
    }
    claim == out.final_value && out.final_value == direct_final(f)
}
fn hex(f: F) -> String { f.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect() }
fn field(s: &str) -> Result<F, String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("field token must encode 32 canonical LE bytes".into()); }
    let mut bytes = [0;32];
    for (i, b) in bytes.iter_mut().enumerate() { *b = u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|e| e.to_string())?; }
    Ok(F::from_canonical_bytes(bytes))
}
fn parse(s: &str) -> Result<Fixture, String> {
    let mut t = s.split_whitespace();
    if t.next() != Some("qfold-v1") { return Err("expected qfold-v1 fixture".into()); }
    let a: usize = t.next().ok_or("missing address bits")?.parse().map_err(|_| "invalid address bits")?;
    let nr: usize = t.next().ok_or("missing row count")?.parse().map_err(|_| "invalid row count")?;
    if a > MAX_A || nr > MAX_ROWS { return Err("fixture exceeds small bounded limits".into()); }
    let mut table = Vec::with_capacity(1<<a);
    for _ in 0..1<<a { table.push(field(t.next().ok_or("missing table element")?)?); }
    let mut rows = Vec::with_capacity(nr);
    for _ in 0..nr {
        let address = t.next().ok_or("missing address")?.parse().map_err(|_| "invalid address")?;
        rows.push(Row { address, weight: field(t.next().ok_or("missing weight")?)? });
    }
    let mut challenges = Vec::with_capacity(a);
    for _ in 0..a { challenges.push(field(t.next().ok_or("missing challenge")?)?); }
    if t.next().is_some() { return Err("extra fixture tokens".into()); }
    let f = Fixture { table, rows, challenges }; validate(&f)?; Ok(f)
}
fn fixture_text(f: &Fixture) -> String {
    let mut text = format!("qfold-v1 {} {}\n", f.challenges.len(), f.rows.len());
    for &p in &f.table { text.push_str(&format!("{}\n", hex(p))); }
    for r in &f.rows { text.push_str(&format!("{} {}\n", r.address, hex(r.weight))); }
    for &x in &f.challenges { text.push_str(&format!("{}\n",hex(x))); }
    text
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn f(&mut self) -> F { F { lo: K((self.next() as u128) | ((self.next() as u128)<<64)), hi: K((self.next() as u128) | ((self.next() as u128)<<64)) } }
}
fn generated(a: usize, nr: usize, seed: u64, variant: usize) -> Fixture {
    let mut rng = Rng(seed.max(1));
    let size = 1 << a;
    let mut table: Vec<_> = (0..size).map(|_| rng.f()).collect();
    for (i,p) in table.iter_mut().enumerate() {
        if variant == 1 || (variant == 2 && i%2 == 0) { *p = F::ZERO; }
        if variant == 3 { *p = if i%2 == 0 { F::ZERO } else { F::ONE }; }
    }
    let rows = (0..nr).map(|r| Row {
        address: match variant%4 { 0 => rng.next() as usize % size, 1 => r%size, 2 => size-1-r%size, _ => size/2 },
        weight: if variant == 4 || r%5 == 3 { F::ZERO } else { rng.f() },
    }).collect();
    let challenges = (0..a).map(|i| {
        if variant == 5 && i%2 == 0 { F::ZERO }
        else if variant == 6 && i%2 == 1 { F::ONE }
        else { let mut x = rng.f(); x.hi.0 |= 1; x }
    }).collect();
    Fixture { table, rows, challenges }
}
fn output_json(out: &Output) -> String {
    let rounds = out.rounds.iter().map(|c| format!("[\"{}\",\"{}\",\"{}\"]",hex(c[0]),hex(c[1]),hex(c[2]))).collect::<Vec<_>>().join(",");
    let c = out.counts;
    format!("{{\"rounds\":[{rounds}],\"finalvalue\":\"{}\",\"counts\":{{\"coefficient_muls\":{},\"prefix_muls\":{},\"public_fold_muls\":{},\"final_muls\":{},\"f256_muls\":{},\"f256_adds\":{},\"row_events\":{},\"public_pairs\":{},\"random_table_reads\":{},\"additional_field_slots\":{},\"additional_heap_bytes\":{}}}}}",hex(out.final_value),c.coefficient_muls,c.prefix_muls,c.public_fold_muls,c.final_muls,c.muls(),c.adds,c.row_events,c.public_pairs,c.random_table_reads,c.additional_field_slots,c.additional_heap_bytes)
}
fn check_counts(f: &Fixture, c: Counts) {
    let events = (f.challenges.len()*f.rows.len()) as u64;
    assert_eq!(c.row_events, events);
    assert_eq!(c.coefficient_muls, 2*events);
    assert_eq!(c.prefix_muls, events);
    assert_eq!(c.public_fold_muls, (f.table.len()-1) as u64);
    assert_eq!(c.public_pairs,c.public_fold_muls);
    assert_eq!(c.random_table_reads,2*events);
    assert_eq!(c.final_muls,1);
    assert_eq!(c.muls(),3*events+f.table.len() as u64);
    let zeros = f.rows.iter().map(|r| (0..f.challenges.len()).filter(|&i| r.address>>i & 1 == 0).count() as u64).sum::<u64>();
    assert_eq!(c.adds,3*events+3*zeros+2*(f.table.len()-1) as u64+f.rows.len() as u64);
    assert_eq!(c.additional_field_slots,f.table.len()+f.rows.len()+3*f.challenges.len());
    assert_eq!(c.additional_heap_bytes,f.table.len()*std::mem::size_of::<F>()
        +f.rows.len()*std::mem::size_of::<(usize,F)>()
        +f.challenges.len()*std::mem::size_of::<[F;3]>());
}
fn independent(f: &Fixture) -> (Vec<[F;3]>, F) {
    let addresses: Vec<_> = f.rows.iter().map(|r| r.address).collect();
    let weights: Vec<_> = f.rows.iter().map(|r| r.weight).collect();
    dense_reference::dense_rounds(&f.table,&addresses,&weights,&f.challenges)
}
fn matches_independent(out: &Output, expected: &(Vec<[F;3]>, F)) -> bool {
    out.rounds == expected.0 && out.final_value == expected.1
}
fn selfcheck(seed: u64) {
    let mixed = Fixture { table: vec![F::ZERO,F::ONE], rows: vec![Row {address:0,weight:F::ONE}], challenges: vec![F {lo:K(2),hi:K(1)}] };
    let m = contract(&mixed).unwrap();
    assert_eq!(m.rounds,vec![[F::ZERO,F::ONE,F::ONE]]);
    assert_eq!(poly(m.rounds[0],F::ZERO),F::ZERO);
    assert_eq!(poly(m.rounds[0],F::ONE),F::ZERO);
    assert_ne!(m.final_value,F::ZERO);
    let mixed_independent = independent(&mixed);
    assert!(matches_independent(&m,&mixed_independent));
    let mut endpoint_only = m.clone(); endpoint_only.rounds[0] = [F::ZERO;3];
    assert!(!consistent(&mixed,&endpoint_only),"endpoint-only canary must fail");
    assert!(!matches_independent(&endpoint_only,&mixed_independent));
    let mut independent_cases = 1; let mut independent_rounds = 1;
    // Parent's own fixture family tests a separately authored generator too.
    let mut peer_fixture_cases = 1;
    for a in 0..=5 { for nr in [0,1,7] { for peer_seed in [0x5eed_a11_u64,0xc0ff_ee_u64] {
        let (table,addresses,weights,challenges) = dense_reference::fixture(a,nr,peer_seed);
        let rows = addresses.into_iter().zip(weights).map(|(address,weight)|Row{address,weight}).collect();
        let fixture = Fixture {table,rows,challenges};
        let actual = contract(&fixture).unwrap();
        assert!(matches_independent(&actual,&independent(&fixture)));
        assert!(consistent(&fixture,&actual)); check_counts(&fixture,actual.counts);
        independent_cases += 1; independent_rounds += a; peer_fixture_cases += 1;
    }}}
    let mut cases = 0; let mut rounds = 0; let mut degraded = 1;
    let mut total_muls = 0; let mut total_adds = 0;
    for a in 0..=5 { for nr in [0,1,2,3,7,8,9,17] { for variant in 0..8 {
        let f = generated(a,nr,seed ^ ((a as u64)<<32) ^ ((nr as u64)<<8) ^ variant as u64,variant);
        let actual = contract(&f).unwrap(); let reference = dense(&f);
        let outside = independent(&f);
        assert!(matches_independent(&actual,&outside),"parent oracle a={a} R={nr} variant={variant}");
        independent_cases += 1; independent_rounds += a;
        assert_eq!(actual.rounds,reference.rounds,"coefficients a={a} R={nr} variant={variant}");
        assert_eq!(actual.final_value,reference.final_value);
        assert!(consistent(&f,&actual)); check_counts(&f,actual.counts);
        let replay = parse(&fixture_text(&f)).unwrap();
        assert_eq!(contract(&replay).unwrap(),actual);
        // Perturb each coefficient. The dense gate compares all coefficients,
        // including ones not detectable from Boolean endpoint sums alone.
        for i in 0..a { for k in 0..3 {
            let mut bad = actual.clone(); bad.rounds[i][k] = bad.rounds[i][k].add(F::ONE);
            assert!(!matches_independent(&bad,&outside)); degraded += 1;
        }}
        let mut bad = actual.clone(); bad.final_value = bad.final_value.add(F::ONE);
        assert!(!consistent(&f,&bad)); assert!(!matches_independent(&bad,&outside)); degraded += 1;
        cases += 1; rounds += a;
        total_muls += actual.counts.muls(); total_adds += actual.counts.adds;
    }}}
    // State-machine and malformed-input gates.
    let mut state = QFold::new(&mixed.table,&mixed.rows).unwrap();
    assert!(state.bind(F::ONE).is_err()); state.round().unwrap();
    assert!(state.round().is_err()); state.bind(mixed.challenges[0]).unwrap();
    assert!(state.round().is_err()); state.finish().unwrap();
    assert!(QFold::new(&[],&[]).is_err());
    assert!(QFold::new(&[F::ZERO;3],&[]).is_err());
    assert!(QFold::new(&[F::ZERO],&[Row{address:1,weight:F::ONE}]).is_err());
    assert!(QFold::new(&mixed.table,&mixed.rows).unwrap().finish().is_err());
    for bad in ["", "qfold-v2 0 0", "qfold-v1 1000 0", "qfold-v1 0 513", "qfold-v1 0 0 ff"] { assert!(parse(bad).is_err()); }
    assert!(parse(&(fixture_text(&mixed)+" extra")).is_err());
    assert!(field(&"é".repeat(32)).is_err());
    println!("{{\"gate\":\"qfold dense differential PASS\",\"seed\":\"{seed:016x}\",\"cases\":{cases},\"rounds\":{rounds},\"independent_oracle_commit\":\"{INDEPENDENT_ORACLE}\",\"independent_cases\":{independent_cases},\"independent_rounds\":{independent_rounds},\"peer_fixture_cases\":{peer_fixture_cases},\"degraded_rejected\":{degraded},\"kernel_f256_muls\":{total_muls},\"kernel_f256_adds\":{total_adds},\"mixed_zero\":{}}}",output_json(&m));
}
#[cfg(target_arch="x86_64")]
fn ticks() -> Option<u64> { unsafe { core::arch::x86_64::_mm_lfence(); let t=core::arch::x86_64::_rdtsc(); core::arch::x86_64::_mm_lfence(); Some(t) } }
#[cfg(not(target_arch="x86_64"))]
fn ticks() -> Option<u64> { None }
fn arg(args: &[String], name: &str, default: usize) -> Result<usize,String> {
    match args.iter().position(|x|x==name) { Some(i)=>args.get(i+1).ok_or(format!("missing {name}"))?.parse().map_err(|_|format!("invalid {name}")),None=>Ok(default) }
}
// Source contract schedule before b is bound: b[3], q[a], j[3], t[n].
// These are arithmetic prices, not an implemented proof/CPU/PCS certificate.
fn lookup_degrees(n: usize, a: usize) -> Vec<usize> {
    let mut degrees = vec![2; 3+a];
    degrees.extend(std::iter::repeat_n(a+2,n+3));
    degrees
}
fn ledger(n: usize, a: usize) -> Result<(),String> {
    if n>30 || a>20 { return Err("ledger dimensions outside contract envelope".into()); }
    let input=lookup_degrees(n,5); let output=lookup_degrees(n,a);
    let input_sum:usize=input.iter().sum(); let output_sum:usize=output.iter().sum();
    let local=4*n+1; let successor=6*n+1;
    // Conditional repair scenarios, NOT implemented production predicates.
    // Current Twist verifier rejects p>2; an expansion can keep p=2 but
    // requires new authenticated rows/links and complete geometry repricing.
    let ecout = format!("{{\"current_authenticated_register_reads\":2,\"full_a1_read_bound\":false,\"guarded_local_predicates_if_added\":125,\"guarded_local_degree\":3,\"guarded_local_error_numerator_if_separate\":{},\"guarded_local_forwarded_evaluations_if_unrolled\":137,\"generic_p3_currently_accepted\":false,\"generic_p3_extra_Q_numerator\":{},\"generic_p3_extra_Qminus2_numerator\":18,\"generic_p3_extra_stage_claim_occurrences\":14,\"virtual_expansion_fixed_n_extra_read_sequences\":0,\"actual_repair_price\":null,\"read_leaf_adapter_error\":null,\"new_geometry_PCS_error\":null}}",4*n+1,29*n+67);
    println!("{{\"kind\":\"conditional arithmetic only\",\"field\":\"GF(2^256)\",\"ideal_support\":\"2^256 including zero and one\",\"log_rows\":{n},\"output_address_bits\":{a},\"input_lookup_degrees\":{input:?},\"output_lookup_degrees\":{output:?},\"input_lookup_sum\":{input_sum},\"output_lookup_sum\":{output_sum},\"q_kernel_round_degrees\":{:?},\"q_kernel_degree_sum\":{},\"local_block_if_implemented\":{local},\"counter_successor_if_implemented\":{successor},\"accounted_design_subtotal\":{},\"lookup_leaf_occurrences\":{},\"counter_successor_leaf_occurrences\":42,\"exact_counter_boundary_leaf_occurrences\":42,\"full_tape_len_flag_leaf_occurrences\":5,\"local_leaf_occurrences\":null,\"PCS_error\":null,\"ecout_repair\":{ecout},\"complete_bound\":null,\"established_bits\":0,\"target_bits\":120}}", vec![2;a],2*a,input_sum+output_sum+local+successor,7+a);
    Ok(())
}
fn run() -> Result<(),String> {
    let args: Vec<_> = env::args().skip(1).collect();
    let seed = match args.iter().position(|x|x=="--seed") {
        Some(i)=>u64::from_str_radix(args.get(i+1).ok_or("missing seed")?.trim_start_matches("0x"),16).map_err(|_|"invalid hex seed")?,None=>DEFAULT_SEED };
    if args.is_empty() || args[0]=="--self-check" { selfcheck(seed); return Ok(()); }
    if args[0]=="--ledger" { return ledger(arg(&args,"--log-rows",20)?,arg(&args,"--output-bits",20)?); }
    if args[0]=="--fixture" {
        let f=parse(&fs::read_to_string(args.get(1).ok_or("missing fixture path")?).map_err(|e|e.to_string())?)?;
        println!("{}",output_json(&contract(&f)?)); return Ok(());
    }
    if args[0]=="--generate" || args[0]=="--micro" {
        let a=arg(&args,"--address-bits",5)?; let nr=arg(&args,"--rows",17)?;
        if a>MAX_A || nr>MAX_ROWS { return Err("only small bounded microfixtures allowed".into()); }
        let f=generated(a,nr,seed,0);
        if args[0]=="--generate" {
            fs::write(args.get(1).ok_or("missing fixture destination")?,fixture_text(&f)).map_err(|e|e.to_string())?;
            println!("{}",output_json(&contract(&f)?)); return Ok(());
        }
        let iterations=arg(&args,"--iterations",5)?;
        if iterations==0 || iterations>100 { return Err("iterations must be 1..100".into()); }
        let want=contract(&f)?; assert!(consistent(&f,&want)); check_counts(&f,want.counts);
        black_box(contract(&f)?); // warm-up
        let start=Instant::now(); let t0=ticks();
        for _ in 0..iterations { let got=black_box(contract(black_box(&f))?); assert_eq!(got,want); }
        let t1=ticks(); let elapsed=start.elapsed().as_nanos();
        let ticks=match (t0,t1) { (Some(x),Some(y))=>y.saturating_sub(x).to_string(),_=>"null".into() };
        println!("{{\"kind\":\"construction microfixture only\",\"seed\":\"{seed:016x}\",\"address_bits\":{a},\"rows\":{nr},\"iterations\":{iterations},\"elapsed_ns\":{elapsed},\"tsc_ticks\":{ticks},\"tsc_is_cpu_cycles\":false,\"result\":{}}}",output_json(&want));
        return Ok(());
    }
    Err("use --ledger [--log-rows N --output-bits A], --self-check [--seed HEX], --fixture FILE, --generate FILE or --micro [--address-bits A --rows R --iterations N --seed HEX]".into())
}
fn main() { if let Err(e)=run() { eprintln!("qfold: {e}"); process::exit(2); } }
