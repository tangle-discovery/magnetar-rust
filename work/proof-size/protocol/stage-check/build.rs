// Compile the exact pure ROM layout function from its production source.
// The rest of native memstages still awaits the externally owned Eq256 API.
fn main() {
    let source = "../../../../crates/mprove/src/memstages.rs";
    println!("cargo:rerun-if-changed={source}");
    let text = std::fs::read_to_string(source).unwrap();
    let start = text.find("pub fn rom_bit_table(").unwrap();
    let end = start + text[start..].find("\n}\n").unwrap() + 3;
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("rom_bit_table.rs"), &text[start..end]).unwrap();
}
