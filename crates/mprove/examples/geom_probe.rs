//! Scratch probe (pcs-batch worker): mosaic geometry for a guest at a budget.
//! NOT product surface. Run: cargo run --release --offline --example geom_probe -- <elf> <cycles>
use mprove::protocol3::build_vs;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let elf = &args[1];
    let budget: u64 = args[2].parse().unwrap();
    let bytes = std::fs::read(elf).unwrap();
    let prog = mvm::elf::load(&bytes).unwrap();
    let input = [0u8; 32];
    let sys = build_vs(&prog, &input, budget).unwrap();
    let layout = marith::layout::Layout::new(sys.a_rom, 32, sys.log_t);
    let base_l = sys.log_t as usize + layout.log_total_cols() as usize;
    let scs = layout.seg_subcubes();
    let comp_lens: Vec<usize> = scs
        .iter()
        .map(|sc| sys.log_t as usize + sc.log_len as usize)
        .collect();
    let mut hist = std::collections::BTreeMap::new();
    for &cl in &comp_lens {
        *hist.entry(cl).or_insert(0usize) += 1;
    }
    println!(
        "a_rom={} log_t={} log_total_cols={} n_seg_components={} sum_2^li={}",
        sys.a_rom,
        sys.log_t,
        layout.log_total_cols(),
        comp_lens.len(),
        comp_lens.iter().map(|&li| 1u128 << li).sum::<u128>()
    );
    println!("component log-len histogram: {:?}", hist);
    let l = mprove::pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &[])
        .unwrap()
        .2;
    println!("segment-only mosaic l={}", l);
    // full extras as c3 builds them (log_l2 from the output length)
    let out = [0u8; 32]; // log_l2 differs per guest; sweep a few
    for &fake_out_len in &[32usize, 128, 512, 1024] {
        let log_l2 = fake_out_len.max(1).next_power_of_two().trailing_zeros();
        let lens = mprove::c3::stage_extra_lens(sys.log_t, log_l2, sys.a_rom);
        let (ml, _, l) = mprove::pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &lens).unwrap();
        let mut hist = std::collections::BTreeMap::new();
        for &cl in &comp_lens {
            *hist.entry(cl).or_insert(0usize) += 1;
        }
        for &(_, ll) in &lens {
            *hist.entry(ll).or_insert(0usize) += 1;
        }
        println!(
            "out_len={fake_out_len} log_l2={log_l2}: mosaic l={} comps={} (h={}GiB; hist={:?}); max comp log_len={} eq={}MiB",
            l,
            ml.n_components(),
            (1u64 << l) * 32 / (1 << 30),
            hist,
            hist.keys().copied().max().unwrap(),
            (1usize << hist.keys().copied().max().unwrap()) * 32 / (1 << 20)
        );
    }
}
