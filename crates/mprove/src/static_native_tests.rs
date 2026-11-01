//! Native full-C3 controls for the disposable owner-patch rehearsal. The hook
//! exists only in test builds and mutates the verifier's returned claim lists.
//! No proof-supplied claim inventory, dummy reduction, or new PCS is used.
use super::*;
use std::{cell::RefCell, fs, path::Path};

type Claim = (Vec<F256>, F256);
#[derive(Default)]
struct Probe {
    action: Option<(usize, usize, u8)>,
    seen: Vec<[Vec<Claim>; 2]>,
}
thread_local! { static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) }; }

pub(super) fn probe(rom: &[Claim], ram0: &[Claim]) -> Option<[Vec<Claim>; 2]> {
    PROBE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let p = slot.as_mut()?;
        let mut lists = [rom.to_vec(), ram0.to_vec()];
        p.seen.push(lists.clone());
        let (oracle, index, mode) = p.action?;
        match mode {
            0 => { lists[oracle].remove(index); }
            1 => lists[oracle][index].1 = lists[oracle][index].1.add(F256::ONE),
            2 => lists[oracle][index].0[0] = lists[oracle][index].0[0].add(F256::ONE),
            3 => { let c = lists[oracle][index].clone(); lists[oracle].insert(index, c); }
            4 => { let n = lists[oracle].len(); lists[oracle].swap(index, (index + 1) % n); }
            _ => unreachable!(),
        }
        Some(lists)
    })
}

#[test]
fn every_actual_native_static_consumer_reaches_the_one_total_argument() {
    let Ok(directory) = std::env::var("MAGNETAR_STATIC_NATIVE_DIR") else {
        println!("NATIVE_STATIC_REHEARSAL_NOT_REQUESTED");
        return;
    };
    let dir = Path::new(&directory);
    let bytes = fs::read(dir.join("proof.bin")).unwrap();
    let vk = Vk::from_bytes(&fs::read(dir.join("vk.bin")).unwrap()).unwrap();
    let pj = crate::wire::PublicJson::from_json(&fs::read_to_string(dir.join("public.json")).unwrap()).unwrap();
    let input: [u8; 32] = crate::audit::decode_hex(&pj.input_hex).unwrap().try_into().unwrap();
    let output = crate::audit::decode_hex(&pj.output_hex).unwrap();
    let proof = crate::c3::c3_from_bytes(&bytes).unwrap();
    assert_eq!(&proof.mosaic_section[32..40], b"MPC3S001", "requires disposable owner patch");
    let verify = || crate::c3::verify_c3_for_cycles(&vk, &input, &output, &bytes, proof.requested_cycles as u64);
    PROBE.with(|slot| *slot.borrow_mut() = Some(Probe::default()));
    verify().expect("honest native full proof");
    let capture = PROBE.with(|slot| slot.borrow_mut().take().unwrap());
    assert_eq!(capture.seen.len(), 1, "exactly one complete static discharge");
    let lists = &capture.seen[0];
    assert!(lists.iter().all(|list| !list.is_empty()));
    let mut rejected = 0;
    let mut nontrivial_reorders = 0;
    for oracle in 0..2 {
        for index in 0..lists[oracle].len() {
            for mode in 0..5 {
                if mode == 4 {
                    let next = (index + 1) % lists[oracle].len();
                    if lists[oracle][index] == lists[oracle][next] { continue; }
                    nontrivial_reorders += 1;
                }
                PROBE.with(|slot| *slot.borrow_mut() = Some(Probe {
                    action: Some((oracle, index, mode)), seen: Vec::new(),
                }));
                let result = verify();
                let probe = PROBE.with(|slot| slot.borrow_mut().take().unwrap());
                assert_eq!(probe.seen.len(), 1, "native consumer seam must be reached");
                assert!(result.is_err(), "accepted oracle={oracle} index={index} mode={mode}");
                rejected += 1;
            }
        }
    }
    let report = format!("{{\"rom_claims\":{},\"ram0_claims\":{},\"native_claim_mutations_rejected\":{rejected},\"nontrivial_reorders\":{nontrivial_reorders},\"discharges\":1}}\n", lists[0].len(), lists[1].len());
    fs::write(dir.join("native-claim-controls.json"), report).unwrap();
    println!("NATIVE_STATIC_ALL_RETURNED_CLAIMS_PASS rom={} ram0={} rejected={rejected} reordered={nontrivial_reorders} one_total_argument=1", lists[0].len(), lists[1].len());
}
