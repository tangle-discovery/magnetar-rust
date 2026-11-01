//! Bounded canonical envelope for the activated owner graph. It reuses
//! each owner's existing codecs; proof-supplied labels/layouts never occur.
use crate::{
    address_bind::AddressProof,
    memory_construction as memory,
    memstages::{self, ScProof},
    memwire_stages256 as router,
    virtual_batch::BatchProof,
    virtual_memory::MemoryProof,
    virtual_owners::{Params, Proof},
    virtual_shift::ShiftProof,
    virtual_state::StateEvaluationProof,
    wire::{put_field256, put_fields256, put_u32, SectionReader},
};
const MAGIC: &[u8; 8] = b"VOWN0001";
const MAX_BYTES: usize = 16 << 20;
fn put_blob(out: &mut Vec<u8>, value: &[u8]) {
    put_u32(out, value.len() as u32);
    out.extend_from_slice(value);
}
fn count(r: &mut SectionReader<'_>, max: usize) -> Result<usize, String> {
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n > max {
        return Err("virtual owner codec count bound".into());
    }
    Ok(n)
}
fn blob<'a>(r: &mut SectionReader<'a>) -> Result<&'a [u8], String> {
    let n = count(r, MAX_BYTES)?;
    r.take(n).map_err(|e| e.to_string())
}
fn put_address(out: &mut Vec<u8>, proof: &AddressProof) {
    put_blob(out, &memstages::sc_to_bytes(&proof.sc));
    put_u32(out, proof.columns.len() as u32);
    put_fields256(out, &proof.columns);
}
fn address(r: &mut SectionReader<'_>, n: usize) -> Result<AddressProof, String> {
    let mut s = SectionReader::new(blob(r)?);
    let rounds = count(&mut s, n)?;
    if rounds != n {
        return Err("virtual owner address round count".into());
    }
    let mut polys = Vec::with_capacity(n);
    for _ in 0..n {
        let d = count(&mut s, 41)?;
        if d < 2 {
            return Err("virtual owner address degree".into());
        }
        polys.push(s.fields256(d).map_err(|e| e.to_string())?);
    }
    let nf = count(&mut s, 128)?;
    let finals = s.fields256(nf).map_err(|e| e.to_string())?;
    if !s.done() {
        return Err("virtual owner address trailing bytes".into());
    }
    let nc = count(r, 128)?;
    let columns = r.fields256(nc).map_err(|e| e.to_string())?;
    Ok(AddressProof {
        sc: ScProof {
            rounds: polys,
            finals,
        },
        columns,
    })
}
fn put_memory(out: &mut Vec<u8>, p: &MemoryProof) {
    put_u32(out, p.batch.rounds.len() as u32);
    for r in &p.batch.rounds {
        put_fields256(out, r);
    }
    put_u32(out, p.batch.values.len() as u32);
    put_fields256(out, &p.batch.values);
    put_blob(out, &memory::to_bytes(&p.memory));
    put_u32(out, p.write_address.is_some() as u32);
    if let Some(p) = &p.write_address {
        put_address(out, p);
    }
}
fn get_memory(r: &mut SectionReader<'_>, n: usize) -> Result<MemoryProof, String> {
    let nr = count(r, n + 6)?;
    if nr != n + 6 {
        return Err("virtual owner batch round count".into());
    }
    let mut rounds = Vec::with_capacity(nr);
    for _ in 0..nr {
        rounds.push(
            r.fields256(3)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "virtual owner batch coefficient count")?,
        );
    }
    if count(r, 3)? != 3 {
        return Err("virtual owner batch value count".into());
    }
    let values = r.fields256(3).map_err(|e| e.to_string())?;
    let memory = memory::from_bytes(blob(r)?)?;
    let write_address = if count(r, 1)? == 1 {
        Some(address(r, n)?)
    } else {
        None
    };
    Ok(MemoryProof {
        batch: BatchProof { rounds, values },
        memory,
        write_address,
    })
}
impl Proof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put_u32(&mut out, self.shift.queries.len() as u32);
        for p in &self.shift.queries {
            put_blob(&mut out, &router::shift_stage_to_bytes(p));
        }
        put_memory(&mut out, &self.registers);
        put_memory(&mut out, &self.ram);
        put_blob(&mut out, &memstages::shout_folded_to_bytes(&self.bytecode));
        put_u32(&mut out, self.state.len() as u32);
        for p in &self.state {
            put_u32(&mut out, p.rounds.len() as u32);
            for r in &p.rounds {
                put_fields256(&mut out, r);
            }
            put_field256(&mut out, p.increment_value);
        }
        out
    }
    pub fn from_bytes(bytes: &[u8], params: Params) -> Result<Self, String> {
        params.layout()?;
        if bytes.len() > MAX_BYTES {
            return Err("virtual owner envelope byte bound".into());
        }
        let mut r = SectionReader::new(bytes);
        if r.take(8).map_err(|e| e.to_string())? != MAGIC {
            return Err("virtual owner envelope version".into());
        }
        let ns = count(&mut r, 256)?;
        if ns == 0 {
            return Err("virtual owner shift group empty".into());
        }
        let mut queries = Vec::with_capacity(ns);
        for _ in 0..ns {
            queries.push(router::shift_stage_from_bytes(blob(&mut r)?)?);
        }
        let n = params.log_t as usize;
        let registers = get_memory(&mut r, n)?;
        let ram = get_memory(&mut r, n)?;
        let bytecode = memstages::shout_folded_from_bytes(blob(&mut r)?)?;
        let nc = count(&mut r, 256)?;
        if nc == 0 {
            return Err("virtual owner state group empty".into());
        }
        let mut state = Vec::with_capacity(nc);
        for _ in 0..nc {
            let nr = count(&mut r, n)?;
            if nr != 0 && nr != n {
                return Err("virtual owner state round count".into());
            }
            let mut rounds = Vec::with_capacity(nr);
            for _ in 0..nr {
                rounds.push(
                    r.fields256(3)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "virtual owner state coefficient count")?,
                );
            }
            state.push(StateEvaluationProof {
                rounds,
                increment_value: r.field256().map_err(|e| e.to_string())?,
            });
        }
        if !r.done() {
            return Err("virtual owner envelope trailing bytes".into());
        }
        Ok(Proof {
            shift: ShiftProof { queries },
            registers,
            ram,
            bytecode,
            state,
        })
    }
}
