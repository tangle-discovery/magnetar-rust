//! Compile immutable owner sources without modifying their production files.
use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut modules = String::new();
    let virtual_owner = env::var_os("CARGO_FEATURE_VIRTUAL_MEMORY_OWNER").is_some();
    let memory_revision = if virtual_owner { "6eb2d5ba3310a39d0dec74a9337e327e6fb5951b" }
        else { "50831d977b01a948146edaaffc3b2fcb1e67fa35" };
    let mut sources = vec![
        ("address_bind", memory_revision),
        ("ram_init", memory_revision),
        ("memory_construction", memory_revision),
        ("memwire256", memory_revision),
        ("ecall_a1", "95603f8503164304964b3b77162e1e285d684809"),
    ];
    if virtual_owner {
        sources.extend([("virtual_batch", memory_revision), ("virtual_consumer", memory_revision),
            ("virtual_memory", memory_revision)]);
    }
    for (name, revision) in sources {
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
