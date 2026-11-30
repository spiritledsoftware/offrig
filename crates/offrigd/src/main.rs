mod supervisor;
mod sync;
mod telemetry;
mod worker;

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use offrig_protocol::PROTOCOL_VERSION;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("worker") => {
            let mut workspace: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--workspace" => match args.next() {
                        Some(dir) => workspace = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--workspace`");
                            return ExitCode::from(2);
                        }
                    },
                    "--state-dir" => match args.next() {
                        Some(dir) => state_dir = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--state-dir`");
                            return ExitCode::from(2);
                        }
                    },
                    other => {
                        eprintln!("offrigd worker: unexpected argument `{other}`");
                        return ExitCode::from(2);
                    }
                }
            }
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("offrigd worker: failed to start runtime: {err}");
                    return ExitCode::from(1);
                }
            };
            match rt.block_on(worker::run_stdio_worker(workspace, state_dir)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd worker: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("supervisor") => {
            if let Some(extra) = args.next() {
                eprintln!("offrigd supervisor: unexpected argument `{extra}`");
                return ExitCode::from(2);
            }
            supervisor::run_supervisor()
        }
        Some("--protocol-version") => {
            println!("{PROTOCOL_VERSION}");
            ExitCode::SUCCESS
        }
        Some("--fingerprint") => match compute_self_fingerprint() {
            Ok(fp) => {
                println!("{fp}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("offrigd --fingerprint: {err}");
                ExitCode::from(1)
            }
        },
        Some("--replace") => {
            let Some(dest) = args.next() else {
                eprintln!("offrigd --replace: missing destination path");
                return ExitCode::from(2);
            };
            if let Some(extra) = args.next() {
                eprintln!("offrigd --replace: unexpected argument `{extra}`");
                return ExitCode::from(2);
            }
            match replace_self(Path::new(&dest)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd --replace: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("--version" | "-V") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            println!();
            println!("Usage:");
            println!("  offrigd worker [--workspace <dir>] [--state-dir <dir>]");
            println!("  offrigd supervisor");
            println!("  offrigd --protocol-version");
            println!("  offrigd --fingerprint");
            println!("  offrigd --replace <dest>");
            println!("  offrigd --version");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("offrigd: unknown argument `{other}` (run `offrigd --help`)");
            ExitCode::from(2)
        }
        None => {
            eprintln!("offrigd: missing subcommand (run `offrigd --help`)");
            ExitCode::from(2)
        }
    }
}

fn compute_self_fingerprint() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|err| format!("failed to locate self: {err}"))?;
    let mut file =
        File::open(&exe).map_err(|err| format!("failed to open `{}`: {err}", exe.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading `{}`: {err}", exe.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{PROTOCOL_VERSION}:{}", hasher.finalize().to_hex()))
}

fn replace_self(dest: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("failed to locate self: {err}"))?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))
        .map_err(|err| format!("failed setting mode on `{}`: {err}", exe.display()))?;
    fs::rename(&exe, dest).map_err(|err| {
        format!(
            "failed atomically renaming `{}` -> `{}`: {err}",
            exe.display(),
            dest.display()
        )
    })?;
    Ok(())
}
