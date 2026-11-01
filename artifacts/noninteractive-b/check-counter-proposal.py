#!/usr/bin/env python3
"""Native-check a reviewable shared-interface proposal, restore active source.

No production file remains changed. Root decides integration. This deliberately
does not change the Fiat--Shamir hash chain or claim a compiler theorem.
"""
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "artifacts/noninteractive-b"
PATH = ROOT / "crates/mhash/src/transcript.rs"
original = PATH.read_bytes()
source = original.decode()
needle = "self.counter = self.counter.wrapping_add(1);"
if source.count(needle) != 1:
    raise SystemExit("COUNTER_PROPOSAL_REJECT: unaudited source")
changed = source.replace(needle, 'self.counter = self.counter.checked_add(1)\n'
                         '            .expect("transcript challenge counter exhausted");')
tests = r'''

#[cfg(test)]
mod finite_counter_controls_b {
    use super::*;
    use crate::dom;

    #[test]
    fn final_allowed_draw_matches_independent_sha256_frame() {
        let mut t=Transcript::new("finite-counter-b");
        t.counter=u32::MAX-1;
        let mut frame=b"MAGNETAR-CHAL".to_vec();
        frame.extend_from_slice(&dom::PCS.to_be_bytes());
        frame.extend_from_slice(&t.state);
        frame.extend_from_slice(&(u32::MAX-1).to_be_bytes());
        assert_eq!(t.challenge_field256(dom::PCS).canonical_bytes(),sha256(&frame));
        assert_eq!(t.counter,u32::MAX);
    }

    #[test]
    fn exhausted_counter_refuses_all_challenge_interfaces() {
        for api in 0..4 {
            let mut t=Transcript::new("finite-counter-b");
            t.counter=u32::MAX;
            let before=t.state;
            let stopped=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match api {
                    0=>{t.challenge_field(dom::PCS);},
                    1=>{t.challenge_field256(dom::PCS);},
                    2=>{t.challenge_u32(dom::PCS,7);},
                    _=>{t.challenge_u64(dom::PCS,7);},
                }
            }));
            assert!(stopped.is_err(),"api={api} reused exhausted counter");
            assert_eq!(t.state,before);
            assert_eq!(t.counter,u32::MAX);
        }
    }

    #[test]
    fn exhausted_rejection_stream_does_not_wrap() {
        let mut t=Transcript::new("finite-counter-b");
        t.counter=u32::MAX-1;
        // At n=MAX the acceptance interval excludes exactly MAX. Burn
        // one independently framed last draw, then the next API must stop.
        t.challenge_u32(dom::PCS,1);
        let stopped=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            t.challenge_u64(dom::PCS,(1u64<<63)+1);
        }));
        assert!(stopped.is_err());
        assert_eq!(t.counter,u32::MAX);
    }
}
'''

diff = ''.join(difflib.unified_diff(source.splitlines(True),changed.splitlines(True),
               fromfile="a/crates/mhash/src/transcript.rs",tofile="b/crates/mhash/src/transcript.rs"))
(OUT / "counter-cap.patch").write_text(diff)
cargo = shutil.which("cargo") or "/home/agent/.cargo/bin/cargo"
env = dict(os.environ)
env.pop("RUSTC_WRAPPER", None)
env["PATH"] = str(Path(cargo).parent)+os.pathsep+env.get("PATH", "")
commands=[]
try:
    # Positive candidate controls and inherited exact codec vectors.
    PATH.write_text(changed+tests)
    argv=[cargo,"test","--release","--offline","--locked","-p","mhash","--lib","transcript","--","--nocapture"]
    run=subprocess.run(argv,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (OUT/"native-counter-candidate.log").write_bytes(run.stdout)
    matched=re.findall(rb"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored",run.stdout)
    if run.returncode or len(matched)!=1 or matched[0]!=(b"16",b"0",b"0"):
        raise RuntimeError("candidate or codec controls failed")
    commands.append({"argv":argv,"exit":run.returncode,"passed":16,
                     "log_sha256":hashlib.sha256(run.stdout).hexdigest()})
    # Test the ruler against the inherited wrapping implementation.
    PATH.write_text(source+tests)
    degraded=subprocess.run([cargo,"test","--release","--offline","--locked","-p","mhash","--lib",
                            "finite_counter_controls_b","--","--nocapture"],
                            cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (OUT/"native-counter-degraded.log").write_bytes(degraded.stdout)
    if degraded.returncode==0 or b"test result: FAILED. 1 passed; 2 failed;" not in degraded.stdout:
        raise RuntimeError("degraded wrapping source did not fail expected controls")
    commands.append({"case":"inherited wrapping source plus same controls","exit":degraded.returncode,
                     "expected_failed":2,"log_sha256":hashlib.sha256(degraded.stdout).hexdigest()})
finally:
    PATH.write_bytes(original)

receipt={"schema":"magnetar.counter-proposal-b.v1","production_source_restored":PATH.read_bytes()==original,
         "source_sha256":hashlib.sha256(original).hexdigest(),
         "proposed_source_sha256":hashlib.sha256(changed.encode()).hexdigest(),
         "patch_sha256":hashlib.sha256(diff.encode()).hexdigest(),
         "max_successful_challenge_hashes":str((1<<32)-1),
         "changes_hash_chain":False,"proof_bytes_delta":0,
         "regime":"finite distinct verifier challenge inputs only; not adversary query cap or extraction theorem",
         "checks":commands}
(OUT/"counter-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print("COUNTER_PROPOSAL_PASS; inherited-wrap-control=REJECTED; production_source_restored=true")
