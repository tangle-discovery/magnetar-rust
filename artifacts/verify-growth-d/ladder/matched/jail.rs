//! Tiny native Landlock launcher; execs verifier in the same measured process.
//! Unlike Python preexec_fn, its pre-exec RSS does not include a Python heap.
use std::ffi::{c_int, c_long, c_void};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn prctl(option: c_int, ...) -> c_int;
}

#[repr(C)]
struct Ruleset { handled_access_fs: u64 }
#[repr(C, packed)]
struct PathRule { allowed_access: u64, parent_fd: i32 }

fn check(result: c_long, name: &str) -> Result<c_long, String> {
    if result < 0 { Err(format!("{name}: {}", std::io::Error::last_os_error())) }
    else { Ok(result) }
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    // DIRECTORY DENY_ELF DENY_SOURCE VERIFIER [native verifier args...]
    if args.len() < 5 { return Err("jail DIR DENY_ELF DENY_SOURCE VERIFIER [args...]".into()); }
    let handled = 1u64 | 4 | 8; // EXECUTE | READ_FILE | READ_DIR
    let abi = unsafe { check(syscall(444, 0 as *const c_void, 0usize, 1u32), "ABI")? };
    if abi < 1 { return Err("Landlock ABI < 1".into()); }
    let ruleset = Ruleset { handled_access_fs: handled };
    let fd = unsafe { check(syscall(444, &ruleset, std::mem::size_of::<Ruleset>(), 0u32), "create")? };
    for path in [&args[1], "/lib", "/lib64", "/usr/lib", "/etc/ld.so.cache",
                 "/dev/null", "/proc/cpuinfo", "/sys/devices/system/cpu"] {
        let path = Path::new(path);
        if !path.exists() { continue; }
        let file = File::open(path).map_err(|e| e.to_string())?;
        let rule = PathRule { allowed_access: if path.is_dir() { handled } else { 4 },
                              parent_fd: file.as_raw_fd() };
        unsafe { check(syscall(445, fd as c_int, 1u32, &rule, 0u32), "add rule")?; }
    }
    unsafe {
        check(prctl(38, 1usize, 0usize, 0usize, 0usize) as c_long, "no new privs")?;
        check(syscall(446, fd as c_int, 0u32), "restrict")?;
    }
    for path in [&args[2], &args[3]] {
        match File::open(path) {
            Err(e) if e.raw_os_error() == Some(13) => (),
            other => return Err(format!("deny control failed {path}: {other:?}")),
        }
    }
    eprintln!("LANDLOCK_ABI={abi}; guest=EACCES; source=EACCES");
    let error = Command::new(&args[4]).args(&args[5..]).exec();
    Err(error.to_string())
}

fn main() -> ExitCode {
    match run() { Ok(()) => ExitCode::SUCCESS, Err(e) => {
        eprintln!("native jail failed: {e}"); ExitCode::from(125)
    }}
}
