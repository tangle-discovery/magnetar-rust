//! layout-audit (scratch, vm lead 2) — (1) packed PCS geometry vs the mpcs
//! envelope at scale; (2) dead-column audit: which witness bits s1/s2
//! actually reference. NOT part of the product surface.
use marith::cols::Cols;
use marith::layout::{Layout, SegId};
use marith::r1cs::ZCols;
use marith::s1::build_s1;
use marith::s2::build_s2;
use marith::visa::MachineConfig;

fn main() {
    // (1) envelope: mosaic l and Ligerito vars at T=2^20, v1 vs v2 geometry.
    for (label, total_log) in [("v1 (32768 cols)", 15u32), ("v2 (8192 cols)", 13u32)] {
        let log_t = 20u32;
        let l = log_t as usize + total_log as usize;
        let n_lig = (l - mpcs::ringswitch::PACK_VARS) as u32;
        let params = mpcs::params::params_for_log_len(n_lig);
        println!(
            "{label}: T=2^20 mosaic l={l} (ledger form log_t+log_cols={l}), Ligerito vars={n_lig} <= MAX_LOG_LEN {} ok, dims={:?}",
            mpcs::params::MAX_LOG_LEN,
            params.dims
        );
    }
    println!();

    // (2) dead-column audit: columns referenced by NO s1/s2 row are free
    // variables (committed but unconstrained by the R1CS layer; some are
    // bound later by memory stages / boundary instead — noted below).
    for a_rom in [6u32, 12, 13] {
        let log_t = 7u32;
        let layout = Layout::new(a_rom, 32, log_t);
        let total = layout.total_cols() as usize;
        let cols = Cols::new(layout.clone());
        let zc = ZCols::new(a_rom, layout.total_cols());
        let cfg = MachineConfig::FULL;
        let s1 = build_s1(&cols, &cfg, &zc);
        let s2 = build_s2(&cols, &cfg, &zc);
        let mut touched = vec![false; zc.len as usize];
        macro_rules! touch {
            ($entries:expr) => {
                for &(c, _) in $entries.iter() {
                    if (c as usize) < touched.len() {
                        touched[c as usize] = true;
                    }
                }
            };
        }
        macro_rules! touch_mats {
            ($mats:expr) => {
                for row in $mats.rows.iter().chain($mats.next_rows.iter()) {
                    touch!(row.a);
                    touch!(row.b);
                    touch!(row.c);
                }
            };
        }
        touch_mats!(&s1.mats);
        touch_mats!(&s2.mats);
        // boundary-bound columns (initial/final linear forms) count as used.
        let spec = marith::layout::BoundarySpec {
            entry_micro_pc: 0,
            final_retired: 0,
        };
        for b in layout
            .initial_bounds(&spec)
            .into_iter()
            .chain(layout.final_bounds(&spec))
        {
            let c = layout.col_base(b.seg) as usize + b.bit as usize;
            touched[c] = true;
        }
        let dead_total = touched[..total].iter().filter(|&&b| !b).count();
        println!(
            "a_rom={a_rom}: total_cols={total}, subcubes={}, dead columns (no s1/s2/boundary ref) = {dead_total}",
            layout.subcubes().len()
        );
        for spec in &layout.segs {
            let (a, b) = if marith::layout::is_pinned(spec.id) {
                (spec.base as usize, spec.base as usize + spec.alloc as usize)
            } else {
                (spec.base as usize, spec.base as usize + spec.width as usize)
            };
            let used = touched[a..b].iter().filter(|&&x| x).count();
            let span = b - a;
            println!(
                "  {:10} cols [{a:5},{b:5}) span={span:5} s1s2_used={used:5} dead={}",
                spec.id.name(),
                span - used
            );
        }
        let _ = SegId::Pc;
    }
}
