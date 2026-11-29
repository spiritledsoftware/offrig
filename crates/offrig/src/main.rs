mod cli;
mod loopback;

use std::process::ExitCode;

use clap::Parser;
use offrig_protocol::PROTOCOL_VERSION;

use crate::cli::{Cli, Command};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            println!(
                "offrig {} (protocol v{PROTOCOL_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Command::Loopback { worker, cwd, cmd } => {
            match loopback::run_loopback(worker, cwd, cmd).await {
                Ok(code) => ExitCode::from(code),
                Err(err) => {
                    eprintln!("offrig: {err}");
                    ExitCode::from(err.exit_code())
                }
            }
        }
    }
}
