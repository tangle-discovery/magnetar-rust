use mfield::{K, tower256::F256};
use mhash::{Transcript, dom};
use mpcs::mosaic::MosaicLayout;
#[path="/home/agent/workspace/repo/crates/mprove/src/state_continuity.rs"] mod state_continuity;
pub fn mosaic_layout_for(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)], // (component code, log_len) after segments
) -> Result<(MosaicLayout, Vec<u32>, usize), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let base_l = log_t as usize + layout.log_total_cols() as usize;
    let scs = layout.seg_subcubes();
    let mut comp_lens: Vec<usize> = scs
        .iter()
        .map(|sc| log_t as usize + sc.log_len as usize)
        .collect();
    let mut codes: Vec<u32> = scs.iter().map(|sc| sc.id.unwrap().code()).collect();
    for (code, len) in extra {
        comp_lens.push(*len);
        codes.push(*code);
    }
    let mut l = base_l;
    // Fresh-ELF battery: the AUX_OHF component is lt + a_rom wide, which can
    // EXCEED base_l (log_t + log_total_cols) for a_rom past the manifest
    // workloads (a_rom=15, log_t=6: OHF 21 > base 19) — start the search at
    // the largest component so the first feasible l is found (the layout
    // stays a deterministic function of (a_rom, log_t, extra)).
    if let Some(&mx) = comp_lens.iter().max() {
        l = l.max(mx);
    }
    let l0 = l;
    loop {
        if let Ok(ml) = MosaicLayout::with_log_len(&comp_lens, l) {
            return Ok((ml, codes, l));
        }
        if l >= l0 + 2 || l >= 62 {
            return Err(format!(
                "mosaic layout does not close for a_rom={a_rom} log_t={log_t} at l={l}"
            ));
        }
        l += 1;
    }
}

pub enum ExtraTab {
    Bytes(Vec<u8>),
    /// [scale-memory DIET#9] bit-packed 0/1 table (same logical table as
    /// `Bytes`, one bit per entry — the aux comps were 8 GiB as bytes at
    /// fib e21).
    Packed(msumcheck::BitTab),
    /// 1 at each support index, 0 elsewhere; `log_len` = log2 of the
    /// implied table length (the component's committed geometry).
    Ohf {
        sup: Vec<u64>,
        log_len: usize,
    },
}

impl ExtraTab {
    /// log2 of the implied table length (the extra-lens entry).
    pub fn log_len(&self) -> usize {
        match self {
            ExtraTab::Bytes(b) => b.len().trailing_zeros() as usize,
            ExtraTab::Packed(t) => t.bits.trailing_zeros() as usize,
            ExtraTab::Ohf { log_len, .. } => *log_len,
        }
    }
}

pub fn build_g_direct(
    w_bits: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    mut extra: Vec<(u32, ExtraTab)>,
    ml: &mpcs::mosaic::MosaicLayout,
) -> Result<(Vec<K>, Vec<u32>), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let q = 1usize << log_t;
    if w_bits.rows() != q {
        return Err(format!(
            "trace has {} rows, expected q = 2^{log_t}",
            w_bits.rows()
        ));
    }
    let l = ml.l();
    assert!(l >= 7, "packed G needs at least one K word");
    let scs = layout.seg_subcubes();
    if ml.n_components() != scs.len() + extra.len() {
        return Err(format!(
            "mosaic has {} components for {} subcubes + {} extras",
            ml.n_components(),
            scs.len(),
            extra.len()
        ));
    }
    let mut g = vec![K::ZERO; 1usize << (l - 7)];
    // Disjoint bit positions (each index belongs to one component; OR is
    // idempotent regardless) — set-only writes, LSB-first within the word.
    let mut set = |g: &mut [K], i: usize| {
        g[i >> 7].0 |= 1u128 << (i & 127);
    };
    let mut codes: Vec<u32> = Vec::with_capacity(scs.len() + extra.len());
    for (ci, sc) in scs.iter().enumerate() {
        let log_len = sc.log_len as usize;
        let base = sc.start as usize;
        if w_bits.w_vars() < base + (1usize << log_len) {
            return Err("trace row narrower than segment subcube".into());
        }
        debug_assert_eq!(ml.log_len(ci), log_t as usize + log_len);
        let start = ml.block_start(ci);
        for u in 0..q {
            for i in 0..(1usize << log_len) {
                if w_bits.bit(u, base + i) == 1 {
                    set(&mut g, start + (u << log_len) + i);
                }
            }
        }
        codes.push(sc.id.unwrap().code());
    }
    for (ci, (code, b)) in extra.drain(..).enumerate() {
        let start = ml.block_start(scs.len() + ci);
        debug_assert_eq!(ml.log_len(scs.len() + ci), b.log_len());
        match b {
            ExtraTab::Bytes(b) => {
                if !b.len().is_power_of_two() || b.len() < 2 {
                    return Err(format!("extra table {code} len {} not pow2", b.len()));
                }
                for (i, &byte) in b.iter().enumerate() {
                    if byte & 1 == 1 {
                        set(&mut g, start + i);
                    }
                }
            }
            ExtraTab::Packed(t) => {
                if !t.bits.is_power_of_two() || t.bits < 2 {
                    return Err(format!("extra table {code} bits {} not pow2", t.bits));
                }
                for i in 0..t.bits {
                    if t.bit(i) {
                        set(&mut g, start + i);
                    }
                }
            }
            ExtraTab::Ohf { sup, log_len } => {
                let n = 1usize << log_len;
                // block is zeroed already; scatter the t ones (packed: set-only
                // writes, LSB-first within the word — same bits as the dense form)
                for i in &sup {
                    if *i as usize >= n {
                        return Err(format!(
                            "extra table {code} support {i} out of range (len 2^{log_len})"
                        ));
                    }
                    set(&mut g, start + *i as usize);
                }
            }
        }
        codes.push(code);
    }
    Ok((g, codes))
}

fn continuity_claims_to_pcs(
    claims: Vec<crate::state_continuity::ComponentClaim>,
    log_t: u32,
    width: u32,
) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
    let columns = width.next_power_of_two().trailing_zeros() as usize;
    let rows = log_t as usize;
    let expected = [
        marith::layout::SegId::StateIn.code(),
        marith::layout::SegId::StateOut.code(),
    ];
    if claims.len() != expected.len() {
        return Err("state continuity must bind both committed segments".into());
    }
    claims
        .into_iter()
        .zip(expected)
        .map(|((code, point, value), want)| {
            if code != want || point.len() != rows + columns {
                return Err("state continuity component geometry".into());
            }
            let rotated = point[rows..]
                .iter()
                .chain(&point[..rows])
                .copied()
                .collect();
            Ok((code, rotated, value))
        })
        .collect()
}

fn committed_state_words(
    witness: &mspartan::WitnessBits,
    layout: &marith::layout::Layout,
    segment: marith::layout::SegId,
    width: u32,
) -> Result<Vec<u128>, String> {
    if width == 0 || width > 128 || layout.alloc_width(segment) != width.next_power_of_two() {
        return Err("state segment width differs from continuity geometry".into());
    }
    let base = layout.col_base(segment) as usize;
    Ok((0..witness.rows())
        .map(|row| {
            (0..width as usize).fold(0u128, |word, bit| {
                word | ((witness.bit_padded(row, base + bit) as u128) << bit)
            })
        })
        .collect())
}
fn main() {
    let a_rom=6; let log_t=3; let width=a_rom+33; let initial=17u128;
    let layout=marith::layout::Layout::new(a_rom,30,log_t);
    let outs: Vec<u128>=(0..8).map(|i| (i*7+3) as u128 | ((i as u128)<<20) | (1u128<<38)).collect();
    let mut ins=vec![initial];ins.extend_from_slice(&outs[..7]);
    let witness_of=|input:&[u128],output:&[u128]| {
        let mut rows=vec![vec![0u8;layout.total_cols() as usize];8];
        for (seg,words) in [(marith::layout::SegId::StateIn,input),(marith::layout::SegId::StateOut,output)] {
            let base=layout.col_base(seg) as usize;
            for (r,&word) in words.iter().enumerate() {for b in 0..width as usize {rows[r][base+b]=((word>>b)&1) as u8;}}
        }
        mspartan::WitnessBits::from_bits(&rows,layout.total_cols() as usize)
    };
    let witness=witness_of(&ins,&outs);
    assert_eq!(committed_state_words(&witness,&layout,marith::layout::SegId::StateIn,width).unwrap(),ins);
    assert_eq!(committed_state_words(&witness,&layout,marith::layout::SegId::StateOut,width).unwrap(),outs);
    let (ml,codes,l)=mosaic_layout_for(a_rom,log_t,&[]).unwrap();
    let (g,_)=build_g_direct(&witness,a_rom,log_t,vec![],&ml).unwrap();
    let params=mpcs::params::params_for_log_len((l-7) as u32);
    let (cm,_)=mpcs::commit::commit(&g,&params);
    let mut tp=Transcript::new("C3-continuity-G-seam-native");tp.absorb_bytes(dom::PCS,&cm);
    let (proof,raw)=state_continuity::prove(&mut tp,width,initial,&ins,&outs).unwrap();
    let mut tv=Transcript::new("C3-continuity-G-seam-native");tv.absorb_bytes(dom::PCS,&cm);
    assert_eq!(raw,state_continuity::verify(&mut tv,log_t,width,initial,&proof).unwrap());
    let mapped=continuity_claims_to_pcs(raw.clone(),log_t,width).unwrap();
    let eval=|code:u32,point:&[F256]| {
        let ci=codes.iter().position(|&c|c==code).unwrap();assert_eq!(ml.log_len(ci),point.len());
        let base=ml.block_start(ci);let mut sum=F256::ZERO;
        for i in 0..1usize<<point.len() {
            if (g[(base+i)>>7].0>>((base+i)&127))&1==1 {
                let mut weight=F256::ONE;
                for (b,&r) in point.iter().enumerate(){weight=weight.mul(if(i>>b)&1==1{r}else{F256::ONE.add(r)});}
                sum=sum.add(weight);
            }
        }
        sum
    };
    let checking=if std::env::args().any(|a|a=="--degraded-unrotated"){&raw}else{&mapped};
    for (code,point,value) in checking {assert_eq!(eval(*code,point),*value,"actual packed-G MLE");}
    let wrong=raw.iter().filter(|(c,p,v)|eval(*c,p)!=*v).count();assert!(wrong>=1);
    assert!(mapped.iter().any(|(_,p,v)|v.hi!=K::ZERO||p.iter().any(|r|r.hi!=K::ZERO)));
    let encoded=proof.to_bytes();assert_eq!(encoded.len(),64+96*log_t as usize);
    let decoded=state_continuity::StateContinuityProof::from_bytes(&encoded,log_t).unwrap();
    assert_eq!(decoded.input_value,proof.input_value);assert_eq!(decoded.output_value,proof.output_value);
    assert!(state_continuity::StateContinuityProof::from_bytes(&encoded[..encoded.len()-1],log_t).is_err());
    let mut bad_in=ins.clone();let mut bad_out=outs.clone();bad_in[4]^=1;bad_out[4]^=1;
    for i in 0..8 {assert_eq!(ins[i]^outs[i],bad_in[i]^bad_out[i]);}
    let bad_w=witness_of(&bad_in,&bad_out);let (bad_g,_)=build_g_direct(&bad_w,a_rom,log_t,vec![],&ml).unwrap();
    let (bad_cm,_)=mpcs::commit::commit(&bad_g,&params);
    let mut bad_ts=Transcript::new("C3-continuity-G-seam-native");bad_ts.absorb_bytes(dom::PCS,&bad_cm);
    assert!(state_continuity::prove(&mut bad_ts,width,initial,&bad_in,&bad_out).is_err());
    println!("CONTINUITY_G_ORDER_PASS mapped=2 raw_wrong={} broken_telescope_preserving_edges=REJECT fullF256=true codec_bytes={}",wrong,encoded.len());
}
