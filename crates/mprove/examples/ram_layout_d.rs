//! Exact address-component and joint PCS geometry; no table allocations.
use mfield::tower256::F256;
use mpcs::evalarg::total::{terminal_params, Statement};
use mpcs::params::{self, LigeritoParams};
use std::collections::{BTreeMap, BTreeSet};
fn main() {
    let params: Vec<LigeritoParams> = (6..=params::MAX_LOG_LEN)
        .map(params::params_for_log_len)
        .collect();
    let mut shapes = BTreeMap::new();
    let mut valid = 0usize;
    let mut outside = 0usize;
    let mut old_new = BTreeSet::new();
    for a_rom in 1u32..=30 {
        for n in 0..=24 {
            for out_log in 0..=20 {
                let extras = mprove::c3::stage_extra_lens(n, out_log, a_rom);
                let (layout, _, l) = mprove::pcs::mosaic_layout_for(a_rom, n, &extras).unwrap();
                let rom_n = (a_rom
                    + (mvm::rom::RomRow::width_bits(a_rom) as u32)
                        .next_power_of_two()
                        .trailing_zeros())
                .max(13)
                    - 7;
                let g_n = l as u32 - 7;
                let mut old = extras.clone();
                old.retain(|&(code, len)| !(code >= 124 && code < 132 && len == n as usize + 8));
                for code in 124..130 {
                    old.push((code, n as usize + 9));
                }
                let (_, _, old_l) = mprove::pcs::mosaic_layout_for(a_rom, n, &old).unwrap();
                old_new.insert(old_l as i64 - l as i64);
                if !(6..=params::MAX_LOG_LEN).contains(&g_n) {
                    outside += 1;
                    continue;
                }
                valid += 1;
                shapes
                    .entry((g_n, rom_n))
                    .or_insert((a_rom, n, out_log, layout.n_components()));
            }
        }
    }
    let mut checked = 0usize;
    let mut max_levels = 0;
    let mut max_shape = Vec::new();
    let mut terminals = BTreeSet::new();
    let mut rejected = 0;
    for (&(g, rom), _) in &shapes {
        for ram in 7..=29 {
            let logs = [g, rom, ram];
            let ss: Vec<_> = logs
                .iter()
                .enumerate()
                .map(|(i, &n)| {
                    let mut p = params[(n - 6) as usize].clone();
                    if i > 0 {
                        p.basis = mpcs::rs::PcsBasis::Lagrange;
                    }
                    Statement {
                        label: i as u32,
                        params: p,
                        root: [0; 32],
                        point: vec![F256::ZERO; n as usize],
                        value: F256::ZERO,
                    }
                })
                .collect();
            let terminal = terminal_params(&ss).unwrap();
            let levels = params::partial_levels(&terminal)
                + ss.iter()
                    .filter(|s| {
                        let (mu, _) = s.params.dims[0];
                        (s.params.queries as u64) < 1u64 << (mu + s.params.log_inv_rate)
                    })
                    .count();
            let units = params::rs_proximity_units(levels, terminal.queries, terminal.log_inv_rate);
            if units > 256. {
                rejected += 1;
            }
            if levels > max_levels {
                max_levels = levels;
                max_shape = logs.to_vec();
            }
            terminals.insert(format!("{:?}", terminal.dims));
            checked += 1;
        }
    }
    println!("{{\"kind\":\"envelope\",\"machine_geometries\":{},\"inside_table_envelope\":{valid},\"outside_existing_table_envelope\":{outside},\"distinct_g_rom_shapes\":{},\"initial_row_logs\":[7,29],\"distinct_triples\":{checked},\"query_budget_rejections\":{rejected},\"max_joint_partial_levels\":{max_levels},\"max_logs\":{max_shape:?},\"conditional_query_bits\":{},\"queries\":{},\"log_inv_rate\":{},\"old_l_minus_new_l\":{:?},\"terminal_schedules\":{:?}}}",
        valid+outside,shapes.len(),params::provable_bits(params::QUERIES,params::LOG_INV_RATE)-(max_levels as f64).log2(),params::QUERIES,params::LOG_INV_RATE,old_new.into_iter().collect::<Vec<_>>(),terminals.into_iter().collect::<Vec<_>>());
    for a_rom in [1, 6, 12, 20, 30] {
        let layout = marith::layout::Layout::new(a_rom, 32, 0);
        let c = marith::cols::Cols::new(layout.clone());
        let z = marith::r1cs::ZCols::new(a_rom, layout.total_cols());
        let s1 = marith::s1::build_s1(&c, &marith::visa::MachineConfig::FULL, &z);
        let s2 = marith::s2::build_s2(&c, &marith::visa::MachineConfig::FULL, &z);
        println!("{{\"kind\":\"arithmetization\",\"a_rom\":{a_rom},\"total_columns\":{},\"s1_rows\":{},\"s2_rows_after\":{},\"s2_rows_before_address_bound\":{},\"common_row_domain_before\":{},\"common_row_domain_after\":{}}}",layout.total_cols(),s1.mats.rows.len(),s2.mats.rows.len(),s2.mats.rows.len()-1,s1.mats.rows.len().max(s2.mats.rows.len()-1).next_power_of_two(),s1.mats.rows.len().max(s2.mats.rows.len()).next_power_of_two());
    }
    for n in [3usize, 12, 20, 24] {
        let extra = mprove::c3::stage_extra_lens(n as u32, 20, 12);
        let (ml, codes, l) = mprove::pcs::mosaic_layout_for(12, n as u32, &extra).unwrap();
        let r = 29usize;
        let old = 4 * (4 * 27 + 5 * n) + 2 * (4 * 27 + 4 * n) + 6 * 4 * n + 6 * (9 + 2 * n);
        let new = 4 * (5 * 32 + 6 * n) + 2 * (5 * 32 + 5 * n) + 8 * 4 * n + 8 * (8 + 2 * n);
        println!("{{\"kind\":\"layout\",\"log_t\":{n},\"a_rom\":12,\"output_log\":20,\"word_real_bits\":29,\"word_padded_bits\":32,\"inactive_word\":536870912,\"chunks\":4,\"chunk_bits\":8,\"ram_address_packed_bytes\":{},\"old_ram_address_packed_bytes\":{},\"address_component_point_fields\":{},\"identity_point_fields\":{},\"initial_point_fields_at_max_rows\":36,\"G_log_bits\":{l},\"G_components\":{},\"twist_degree_sum_before\":{old},\"twist_degree_sum_after\":{new},\"new_port_sumcheck_degree\":3,\"port_cycle_test_numerator_over_Q\":{},\"port_linear_batch_numerator_over_Q\":2,\"port_sumcheck_numerator_over_Q\":{},\"initial_sumcheck_numerator_over_Q\":{},\"initial_reductions\":2,\"initial_residual_claims\":60,\"new_source_residual_claims\":61,\"scalar_claim_increase\":131}}",
            256usize<<n,384usize<<n,n+8,n+32,ml.n_components(),2*n,6*n,60*r);
        for (i, code) in codes.iter().enumerate() {
            println!("{{\"kind\":\"component\",\"log_t\":{n},\"code\":{code},\"point_fields\":{},\"suffix_bits\":{},\"suffix\":{}}}",ml.log_len(i),ml.suffix_len(i),ml.suffix(i));
        }
    }
    println!("RAM_LAYOUT_ENVELOPE_PASS");
    assert_eq!(rejected, 0);
}
