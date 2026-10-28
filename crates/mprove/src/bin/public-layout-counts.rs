//! Source audit instrument: calls public constructors without a trace/program.
use mprove::{memstages, pcs, protocol3, public_layout_profile as prof};
use mfield::{K, tower256::F256};
#[global_allocator]
static ALLOC: prof::CountingAllocator = prof::CountingAllocator;

fn main() {
    let a_rom = std::env::args().nth(1).unwrap_or("6".into()).parse::<u32>().unwrap();
    prof::enable();
    for lt in 12..=20 {
        let label = format!("dual_a{a_rom}_e{lt}");
        let b = prof::snapshot();
        let (dual, seg, w) = protocol3::build_dual_relation(a_rom, lt).unwrap();
        prof::report(&label, &b);
        let nnz: Vec<usize> = [&dual.bin.base, &dual.fld.base].iter()
            .flat_map(|r| [&r.a, &r.b, &r.c].map(|m| m.entries.len())).collect();
        println!("{{\"kind\":\"dual\",\"a_rom\":{a_rom},\"log_t\":{lt},\"w_vars\":{w},\"segments\":{},\"nnz\":{:?}}}", seg.segments.len(), nnz);
        for lq in [0, 3, 12, 16, 20] {
            let extra = mprove::c3::stage_extra_lens(lt, lq, a_rom);
            let label = format!("layout_a{a_rom}_e{lt}_q{lq}");
            let b = prof::snapshot();
            let (layout, _, l) = pcs::mosaic_layout_for(a_rom, lt, &extra).unwrap();
            prof::report(&label, &b);
            let n = layout.n_components();
            println!("{{\"kind\":\"layout\",\"log_t\":{lt},\"lq\":{lq},\"components\":{n},\"l\":{l},\"one_attempt_intervals\":{},\"one_attempt_overlap_tests\":{}}}", n*(n-1)/2, n*(n-1)/2);
        }
    }
    for len in [0usize, 8, 4095, 4096, 4097, 65536, 1048576] {
        let l = len.max(1).next_power_of_two();
        let lq = l.trailing_zeros();
        for pattern in [0u8, 0xff] {
            let out = vec![pattern; len];
            let point = vec![K(0x123456789abc); lq as usize + 3];
            let label = format!("q8_len{len}_pattern{pattern}");
            let b = prof::snapshot();
            let v = memstages::q8_public_mle(&out, lq, &point);
            prof::report(&label, &b);
            println!("{{\"kind\":\"q8\",\"len\":{len},\"pattern\":{pattern},\"padded\":{l},\"expected_alloc_calls\":3,\"expected_requested_bytes\":{},\"fold_muls\":{},\"value\":\"{:032x}\"}}", 264*l, 8*l-1, v.0);
        }
    }
    // Exercise all closed public shapes at deliberately large trace coordinates.
    let rho = vec![F256::from_k(K(123)); 64];
    let tabs = [
        memstages::PubTab::EqAt { point: vec![K(234); 24], positions: (0..24).collect() },
        memstages::PubTab::DeltaZero { from: 0, to: 24 },
        memstages::PubTab::BitsLinear { from: 0, to: 24 },
        memstages::PubTab::LessThan { from: 0, to: 20, bound: (1<<20)-1 },
        memstages::PubTab::Small { vars: (0..7).collect(), table: vec![K::ONE; 128] },
    ];
    for (i, tab) in tabs.iter().enumerate() {
        let label = format!("pubtab_{i}");
        let b = prof::snapshot();
        std::hint::black_box(tab.eval(&rho));
        prof::report(&label, &b);
    }
}
