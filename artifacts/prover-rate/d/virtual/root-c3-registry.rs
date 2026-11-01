/// Proposed C3 seam: complete public registry; unresolved virtual arguments
/// remain rejecting obligations. Run root owns commitment geometry activation.
pub fn virtual_consumer_plan(
    vk: &Vk,
    layout: &marith::layout::Layout,
) -> Result<mspartan::consumer::ConsumerPlan, String> {
    use marith::layout::SegId;
    use mspartan::consumer::{ConsumerPlan, PrefixState, SegmentRoute};
    vk.check_c3().map_err(|e| e.to_string())?;
    if layout.a_rom != vk.log_rows_rom || layout.a_ram != 30 {
        return Err("virtual consumer geometry differs from trusted VK".into());
    }
    let segment_layout = crate::protocol3::segment_layout_from(layout)?;
    let mut routes = Vec::new();
    for cube in layout.seg_subcubes() {
        let id = cube
            .id
            .ok_or("consumer registry missing segment identity")?;
        let route = match id {
            SegId::StateIn | SegId::StateOut => {
                let width = layout.alloc_width(id) as usize;
                if width != layout.alloc_width(SegId::IncState) as usize
                    || width != 1usize << cube.log_len {
                    return Err("state consumer requires whole matching subcubes".into());
                }
                let initial = (0..width).map(|bit| {
                    if bit < layout.a_rom as usize {
                        ((vk.entry_micro_pc >> bit) & 1) as u8
                    } else { 0 }
                }).collect();
                SegmentRoute::PrefixState(PrefixState::new(
                    mpoly::PolyId::Segment(id.code()),
                    mpoly::PolyId::Segment(SegId::IncState.code()),
                    layout.log_t as usize, cube.log_len as usize, initial,
                    id == SegId::StateOut,
                ).map_err(|e| format!("state consumer definition: {e:?}"))?)
            }
            SegId::Rs1v | SegId::Rs2v | SegId::Rdv => SegmentRoute::Pending(
                "TwistRegs must consume exact VS value and point, then authenticate every leaf".into()),
            SegId::RamR | SegId::RamWv => SegmentRoute::Pending(
                "TwistRam must consume exact VS value and point, then authenticate every leaf".into()),
            SegId::RamWa => SegmentRoute::Pending(
                "RAM address virtualization must bind address bits to authenticated one-hot components".into()),
            SegId::ShiftOut => SegmentRoute::Pending(
                "RouterShift must start at exact VS output and discharge Rs1v/Fetch recursively".into()),
            SegId::Pc | SegId::Fetch => SegmentRoute::Pending(
                "Shout must discharge exact PC/Fetch claims against preprocessed ROM and exact-one OHF".into()),
            SegId::Alu | SegId::Flags | SegId::StoreCopy | SegId::LowBits
                | SegId::Tape | SegId::IncState => SegmentRoute::Direct,
            _ => return Err("unregistered witness segment".into()),
        };
        routes.push(route);
    }
    ConsumerPlan::new(&segment_layout, layout.log_t as usize, routes)
        .map_err(|e| format!("virtual consumer registry: {e:?}"))
}
