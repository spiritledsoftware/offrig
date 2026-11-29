mod worker;

use std::process::ExitCode;

use offrig_protocol::PROTOCOL_VERSION;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("worker") => {
            if let Some(extra) = args.next() {
                eprintln!("offrigd worker: unexpected argument `{extra}`");
                return ExitCode::from(2);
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
            match rt.block_on(worker::run_stdio_worker()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd worker: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("--protocol-version") => {
            println!("{PROTOCOL_VERSION}");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            println!();
            println!("Usage:");
            println!("  offrigd worker");
            println!("  offrigd --protocol-version");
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
