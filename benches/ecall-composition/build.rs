//! Compile immutable owner sources without modifying their production files.
use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut modules = String::new();
    for (name, revision) in [
        ("address_bind", "50831d977b01a948146edaaffc3b2fcb1e67fa35"),
        ("ram_init", "50831d977b01a948146edaaffc3b2fcb1e67fa35"),
        ("memory_construction", "50831d977b01a948146edaaffc3b2fcb1e67fa35"),
        ("memwire256", "50831d977b01a948146edaaffc3b2fcb1e67fa35"),
        ("ecall_a1", "95603f8503164304964b3b77162e1e285d684809"),
    ] {
        let source = format!("{revision}:crates/mprove/src/{name}.rs");
        let bytes = Command::new("git").args(["show", &source]).current_dir(&root).output().unwrap();
        assert!(bytes.status.success(), "missing immutable owner source {source}");
        let file = out.join(format!("{name}.rs"));
        fs::write(&file, bytes.stdout).unwrap();
        modules.push_str(&format!("#[path = {:?}] pub mod {name};\n", file));
    }
    fs::write(out.join("owners.rs"), modules).unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
