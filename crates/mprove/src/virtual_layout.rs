//! Verifier-derived direct-only component layout and explicit A1 index map.
//!
//! A1's EXACT_COMPONENT identities always refer to the FULL arithmetic
//! layout. This map is the only place they become compact PCS indices.
//! Construction 3 must use this same public layout before committing G.
use crate::{ecall_a1::EXACT_COMPONENT, virtual_consumer::StageClaim};
use marith::layout::Layout;

pub struct DirectLayout {
    pub mosaic: mpcs::mosaic::MosaicLayout,
    codes: Vec<u32>,
    lengths: Vec<usize>,
    full_to_direct: Vec<Option<usize>>,
    full_count: usize,
    source_layout: Layout,
    full_indices: Vec<usize>,
}

impl DirectLayout {
    pub fn new(layout: &Layout, extras: &[(u32, usize)]) -> Result<Self, String> {
        if layout.log_t > 24 || !(1..=30).contains(&layout.a_rom) || layout.a_ram != 30 {
            return Err("direct-only layout geometry".into());
        }
        let cubes = layout.seg_subcubes();
        let mut codes = Vec::new();
        let mut lengths = Vec::new();
        let mut full_to_direct = vec![None; cubes.len()];
        let full_indices = crate::virtual_memory::direct_components(layout)?;
        for (i, cube) in cubes.iter().enumerate() {
            let segment = cube.id.ok_or("direct-only layout padding component")?;
            if full_indices.contains(&i) {
                full_to_direct[i] = Some(codes.len());
                codes.push(segment.code());
                lengths.push(cube.log_len as usize + layout.log_t as usize);
            }
        }
        for &(code, length) in extras {
            if code < 100
                || code & EXACT_COMPONENT != 0
                || codes
                    .iter()
                    .zip(&lengths)
                    .any(|(&c, &l)| c == code && l == length)
                || length > 40
            {
                return Err("direct-only auxiliary identity or dimensions".into());
            }
            codes.push(code);
            lengths.push(length);
        }
        let mosaic = mpcs::mosaic::MosaicLayout::new(&lengths)?;
        Ok(Self {
            mosaic,
            codes,
            lengths,
            full_to_direct,
            full_count: cubes.len(),
            source_layout: layout.clone(),
            full_indices,
        })
    }

    pub fn full_to_direct(&self) -> &[Option<usize>] {
        &self.full_to_direct
    }
    pub fn codes(&self) -> &[u32] {
        &self.codes
    }
    pub fn lengths(&self) -> &[usize] {
        &self.lengths
    }

    /// Map a FULL-layout exact claim, or an unambiguous direct/auxiliary
    /// claim, to the public compact layout. The point is already local to
    /// its source cube and is preserved byte for byte (column then cycle).
    pub fn map(
        &self,
        claim: &StageClaim,
    ) -> Result<(usize, Vec<mfield::tower256::F256>, mfield::tower256::F256), String> {
        let index = if claim.0 & EXACT_COMPONENT != 0 {
            let old = (claim.0 & !EXACT_COMPONENT) as usize;
            if old >= self.full_count {
                return Err("direct-only exact full index".into());
            }
            crate::virtual_memory::remap_exact(
                &self.source_layout,
                &self.full_indices,
                claim.0,
                claim.1.len(),
            )?
        } else {
            let matches: Vec<_> = self
                .codes
                .iter()
                .zip(&self.lengths)
                .enumerate()
                .filter(|(_, (&code, &len))| code == claim.0 && len == claim.1.len())
                .map(|(i, _)| i)
                .collect();
            if matches.len() != 1 {
                return Err(
                    "direct-only missing or ambiguous component; exact index required".into(),
                );
            }
            matches[0]
        };
        if self.lengths[index] != claim.1.len() {
            return Err("direct-only component point dimensions".into());
        }
        Ok((index, claim.1.clone(), claim.2))
    }
}
