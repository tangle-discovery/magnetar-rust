//! ABI-only driver: bytecode execution, arithmetic and rollback belong to upstream revm.
use revm::{Evm, InMemoryDB, primitives::{AccountInfo, Address, Bytecode, Bytes, SpecId, TxKind, U256}};
use serde_json::{json, Value};
use std::io::{self, BufRead};

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn word(v: &Value) -> U256 { U256::from_str_radix(v.as_str().unwrap(), 16).unwrap() }

fn execute(v: Value) -> Value {
    let addr = Address::from_slice(&unhex("0000000000000000000000000000000000000100"));
    let caller = Address::from_slice(&unhex("0000000000000000000000000000000000000200"));
    let code = Bytecode::new_raw(Bytes::from(unhex(v["code_hex"].as_str().unwrap())));
    let mut db = InMemoryDB::default();
    db.insert_account_info(addr, AccountInfo::new(U256::ZERO, 0, code.hash_slow(), code));
    db.insert_account_info(caller, AccountInfo { balance: U256::MAX, ..Default::default() });
    let storage = v["storage_hex"].as_object().unwrap();
    for (k, val) in storage {
        db.insert_account_storage(addr, U256::from_str_radix(k, 16).unwrap(), word(val)).unwrap();
    }
    let mut results = Vec::new();
    for calldata in v["calldata_hex"].as_array().unwrap() {
        let mut evm = Evm::builder().with_db(&mut db).with_spec_id(SpecId::CANCUN)
            .modify_tx_env(|tx| {
                tx.caller = caller;
                tx.transact_to = TxKind::Call(addr);
                tx.data = Bytes::from(unhex(calldata.as_str().unwrap()));
                tx.gas_limit = 1_000_000;
                tx.gas_price = U256::ZERO;
                tx.nonce = None;
            }).build();
        let res = evm.transact_commit().expect("actual revm transaction failed validation");
        drop(evm);
        let post: serde_json::Map<String, Value> = storage.keys().map(|k| {
            let key = U256::from_str_radix(k, 16).unwrap();
            let value = db.accounts[&addr].storage.get(&key).copied().unwrap_or_default();
            (k.clone(), json!(format!("{value:064x}")))
        }).collect();
        results.push(json!({"success":res.is_success(), "result":format!("{res:?}"),
            "gas_used":res.gas_used(), "return_hex":res.output().map(|x|hex(x)).unwrap_or_default(),
            "storage_hex":post}));
    }
    json!({"engine":"revm", "version":"19.7.0", "spec":"CANCUN", "calls":results})
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", execute(v));
    }
}
