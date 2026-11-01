```diff
--- a/crates/mprove/src/c3.rs
+++ b/crates/mprove/src/c3.rs
@@ -2785,3 +2785,193 @@
         assert_eq!(bad, 0, "regs sim write values differ from Rdv witness");
     }
 }
+
+/// Proposed C3 seam: complete public registry; unresolved virtual arguments
+/// remain rejecting obligations. Run root owns commitment geometry activation.
+pub fn virtual_consumer_plan(
+    vk: &Vk,
+    layout: &marith::layout::Layout,
+) -> Result<mspartan::consumer::ConsumerPlan, String> {
+    use marith::layout::SegId;
+    use mspartan::consumer::{ConsumerPlan, PrefixState, SegmentRoute};
+    vk.check_c3().map_err(|e| e.to_string())?;
+    if layout.a_rom != vk.log_rows_rom || layout.a_ram != 30 {
+        return Err("virtual consumer geometry differs from trusted VK".into());
+    }
+    let segment_layout = crate::protocol3::segment_layout_from(layout)?;
+    let mut routes = Vec::new();
+    for cube in layout.seg_subcubes() {
+        let id = cube
+            .id
+            .ok_or("consumer registry missing segment identity")?;
+        let route = match id {
+            SegId::StateIn | SegId::StateOut => {
+                let width = layout.alloc_width(id) as usize;
+                if width != layout.alloc_width(SegId::IncState) as usize
+                    || width != 1usize << cube.log_len {
+                    return Err("state consumer requires whole matching subcubes".into());
+                }
+                let initial = (0..width).map(|bit| {
+                    if bit < layout.a_rom as usize {
+                        ((vk.entry_micro_pc >> bit) & 1) as u8
+                    } else { 0 }
+                }).collect();
+                SegmentRoute::PrefixState(PrefixState::new(
+                    mpoly::PolyId::Segment(id.code()),
+                    mpoly::PolyId::Segment(SegId::IncState.code()),
+                    layout.log_t as usize, cube.log_len as usize, initial,
+                    id == SegId::StateOut,
+                ).map_err(|e| format!("state consumer definition: {e:?}"))?)
+            }
+            SegId::Rs1v | SegId::Rs2v => SegmentRoute::Pending(
+                "TwistRegs must consume exact VS value and point, then authenticate every leaf".into()),
+            SegId::Rdv => SegmentRoute::Projection(virtual_rdv_spec(layout)?),
+            SegId::RamWv => SegmentRoute::Store(virtual_store_spec(layout)?),
+            SegId::RamR => SegmentRoute::Pending(
+                "TwistRam must consume exact VS value and point, then authenticate every leaf".into()),
+            SegId::RamWa => SegmentRoute::Projection(virtual_ram_address_spec(layout)?),
+            SegId::ShiftOut => SegmentRoute::Pending(
+                "RouterShift must start at exact VS output and discharge Rs1v/Fetch recursively".into()),
+            SegId::Pc => SegmentRoute::Projection(virtual_pc_spec(vk,layout)?),
+            SegId::Fetch => SegmentRoute::Pending(
+                "Shout must discharge exact PC/Fetch claims against preprocessed ROM and exact-one OHF".into()),
+            SegId::Alu | SegId::Flags | SegId::StoreCopy | SegId::LowBits
+                | SegId::Tape | SegId::IncState => SegmentRoute::Direct,
+            _ => return Err("unregistered witness segment".into()),
+        };
+        routes.push(route);
+    }
+    ConsumerPlan::new(&segment_layout, layout.log_t as usize, routes)
+        .map_err(|e| format!("virtual consumer registry: {e:?}"))
+}
+
+/// Verifier-owned computing-argument identity. LowBits=4+1 columns and
+/// Flags=32+16 columns in registry v2; derive rather than assuming widths.
+pub fn virtual_store_spec(layout: &marith::layout::Layout)
+    -> Result<mspartan::store_consumer::StoreRouter, String> {
+    use marith::layout::SegId;
+    use mspartan::store_consumer::{ColumnTarget, StoreRouter};
+    let column = |id: SegId, bit: usize| -> Result<ColumnTarget, String> {
+        let absolute = layout.col_base(id) + bit as u64;
+        let cube = layout.seg_subcubes().into_iter().find(|c|
+            c.id == Some(id) && absolute >= c.start && absolute < c.start + (1u64 << c.log_len))
+            .ok_or("store consumer column has no exact subcube")?;
+        ColumnTarget::new(mpoly::PolyId::Segment(id.code()), cube.log_len as usize,
+            cube.start >> cube.log_len, (absolute-cube.start) as usize)
+            .map_err(|e| format!("store column: {e:?}"))
+    };
+    let low = (0..5).map(|b| column(SegId::LowBits,b)).collect::<Result<Vec<_>,_>>()?;
+    StoreRouter::new(mpoly::PolyId::Segment(SegId::RamWv.code()),
+        mpoly::PolyId::Segment(SegId::StoreCopy.code()),layout.log_t as usize,
+        low.try_into().map_err(|_| "store lowbits shape")?,
+        column(SegId::Flags, marith::layout::flags_bits::STORE_EN as usize)?)
+        .map_err(|e| format!("store consumer: {e:?}"))
+}
+
+/// These are RESIDUAL claims, not virtual claims. Only call after the
+/// exact consumer verified; existing PCS must authenticate every tuple.
+pub fn virtual_store_residuals(receipt: &mspartan::consumer::ReductionReceipt,
+    log_t: u32) -> Result<Vec<(u32,Vec<mfield::tower256::F256>,mfield::tower256::F256)>,String> {
+    if receipt.projection_residuals().is_some() { return Err("projection requires exact subcube residual adapter".into()); }
+    receipt.outputs().iter().map(|c| {
+        let code = match c.poly { mpoly::PolyId::Segment(code) => code,
+            _ => return Err("store consumer emitted nonsegment leaf".into()) };
+        let n=log_t as usize;
+        if c.point.len()<n { return Err("short store leaf".into()); }
+        let point=c.point[n..].iter().chain(&c.point[..n]).copied().collect();
+        Ok((code,point,c.value))
+    }).collect()
+}
+
+/// Exact Pc is the exclusive state prefix restricted to the micro-PC bits.
+/// Initial bits come from the checked VK. No StateIn scalar is trusted.
+pub fn virtual_pc_spec(vk:&Vk,layout:&marith::layout::Layout)
+    ->Result<mspartan::projection_consumer::Projection,String> {
+    use marith::layout::SegId;
+    let cubes=layout.seg_subcubes();
+    let target=|id|->Result<mspartan::Segment,String>{
+        let matches:Vec<_>=cubes.iter().filter(|c|c.id==Some(id)).collect();
+        if matches.len()!=1{return Err("projection requires whole output/source".into());}
+        let c=matches[0];Ok(mspartan::Segment{id:mpoly::PolyId::Segment(id.code()),
+            log_len:c.log_len as usize,suffix:c.start>>c.log_len,padding:false})
+    };
+    let initial=(0..layout.alloc_width(SegId::IncState)).map(|b|
+        if b<layout.a_rom {((vk.entry_micro_pc>>b)&1) as u8}else{0}).collect();
+    mspartan::projection_consumer::Projection::prefix(target(SegId::Pc)?,target(SegId::IncState)?,
+        layout.log_t as usize,(0..layout.a_rom as usize).map(|b|(b,b)).collect(),initial)
+        .map_err(|e|format!("Pc projection: {e:?}"))
+}
+
+/// Actual RamWa is a 30-bit aligned BYTE address, zero on non-store cycles.
+/// The lower 3 columns and allocated columns 30,31 are zero. All SUM
+/// columns must reside in one exact source cube (currently ALU +128..384).
+pub fn virtual_ram_address_spec(layout:&marith::layout::Layout)
+    ->Result<mspartan::projection_consumer::Projection,String> {
+    use marith::layout::{SegId,flags_bits};
+    use mspartan::store_consumer::ColumnTarget;
+    let cubes=layout.seg_subcubes();
+    let first=layout.col_base(SegId::Alu)+marith::visa::alu_bits::SUM as u64+3;
+    let source=cubes.iter().find(|c|c.id==Some(SegId::Alu) && first>=c.start && first+26<c.start+(1u64<<c.log_len))
+        .ok_or("RamWa SUM range crosses source subcubes")?;
+    let whole:Vec<_>=cubes.iter().filter(|c|c.id==Some(SegId::RamWa)).collect();
+    if whole.len()!=1{return Err("RamWa must be whole".into());}
+    let output=whole[0];
+    let gate_abs=layout.col_base(SegId::Flags)+flags_bits::STORE_EN as u64;
+    let gate=cubes.iter().find(|c|c.id==Some(SegId::Flags) && gate_abs>=c.start && gate_abs<c.start+(1u64<<c.log_len))
+        .ok_or("RamWa gate has no source subcube")?;
+    let segment=|c:&marith::layout::Subcube|mspartan::Segment{id:mpoly::PolyId::Segment(c.id.unwrap().code()),
+        log_len:c.log_len as usize,suffix:c.start>>c.log_len,padding:false};
+    mspartan::projection_consumer::Projection::gated(segment(output),segment(source),layout.log_t as usize,
+        (3..30usize).map(|b|(b,(first-source.start) as usize+b-3)).collect(),
+        ColumnTarget::new(mpoly::PolyId::Segment(SegId::Flags.code()),gate.log_len as usize,
+            gate.start>>gate.log_len,(gate_abs-gate.start) as usize).map_err(|e|format!("RamWa gate: {e:?}"))?)
+        .map_err(|e|format!("RamWa projection: {e:?}"))
+}
+
+/// Diagnostic adapter seam ONLY: high-bit labels name exact component indices.
+/// The accompanying PCS patch checks the index and length. Root's maintained
+/// Statement{label,params,root,point,value} adapter should carry the same
+/// verifier-derived subcube identity. No proof supplies or selects this label.
+pub fn virtual_projection_residuals(receipt:&mspartan::consumer::ReductionReceipt,
+    layout:&marith::layout::Layout)->Result<Vec<(u32,Vec<mfield::tower256::F256>,mfield::tower256::F256)>,String>{
+    let cubes=layout.seg_subcubes();
+    let leaves=receipt.projection_residuals().ok_or("not a projection receipt")?;
+    leaves.into_iter().map(|(target,c)|{
+        if c.poly!=target.id || c.point.len()!=layout.log_t as usize+target.log_len || target.padding{
+            return Err("projection residual shape".into());
+        }
+        let matches:Vec<_>=cubes.iter().enumerate().filter(|(_,sc)|
+            mpoly::PolyId::Segment(sc.id.unwrap().code())==target.id && sc.log_len as usize==target.log_len
+            && sc.start>>sc.log_len==target.suffix).collect();
+        if matches.len()!=1{return Err("projection source identity missing or ambiguous".into());}
+        let label=0x80000000u32|u32::try_from(matches[0].0).map_err(|_|"component index overflow")?;
+        let n=layout.log_t as usize;
+        let point=c.point[n..].iter().chain(&c.point[..n]).copied().collect();
+        Ok((label,point,c.value))
+    }).collect()
+}
+
+/// Exact register write-value consumer. trace.rs computes rdv_seg as
+/// WEFF*OUT, and s2 rd.weff enforces the same identity on every row.
+/// All64 output bits map into one exact ALU subcube; WEFF is direct Flags15.
+pub fn virtual_rdv_spec(layout:&marith::layout::Layout)
+    ->Result<mspartan::projection_consumer::Projection,String>{
+    use marith::layout::{SegId,flags_bits};
+    use mspartan::store_consumer::ColumnTarget;
+    let cubes=layout.seg_subcubes();
+    let first=layout.col_base(SegId::Alu)+marith::visa::alu_bits::OUT as u64;
+    let source=cubes.iter().find(|c|c.id==Some(SegId::Alu)&&first>=c.start&&first+63<c.start+(1u64<<c.log_len))
+        .ok_or("Rdv OUT range crosses source subcubes")?;
+    let whole:Vec<_>=cubes.iter().filter(|c|c.id==Some(SegId::Rdv)).collect();
+    if whole.len()!=1{return Err("Rdv must be whole".into());}
+    let gate_abs=layout.col_base(SegId::Flags)+flags_bits::WEFF as u64;
+    let gate=cubes.iter().find(|c|c.id==Some(SegId::Flags)&&gate_abs>=c.start&&gate_abs<c.start+(1u64<<c.log_len))
+        .ok_or("Rdv gate has no source subcube")?;
+    let segment=|c:&marith::layout::Subcube|mspartan::Segment{id:mpoly::PolyId::Segment(c.id.unwrap().code()),
+        log_len:c.log_len as usize,suffix:c.start>>c.log_len,padding:false};
+    mspartan::projection_consumer::Projection::gated(segment(whole[0]),segment(source),layout.log_t as usize,
+        (0..64usize).map(|b|(b,(first-source.start) as usize+b)).collect(),
+        ColumnTarget::new(mpoly::PolyId::Segment(SegId::Flags.code()),gate.log_len as usize,
+            gate.start>>gate.log_len,(gate_abs-gate.start) as usize).map_err(|e|format!("Rdv gate: {e:?}"))?)
+        .map_err(|e|format!("Rdv projection: {e:?}"))
+}
```
