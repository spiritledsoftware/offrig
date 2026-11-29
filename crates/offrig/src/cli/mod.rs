use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "offrig",
    version,
    about = "Offload local commands onto snapshotted remote containers and VMs"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print CLI and wire protocol version information.
    Version,

    /// Internal development command: spawn `offrigd worker` over stdio, Ping, and execute a Run.
    #[command(name = "_loopback", hide = true)]
    Loopback {
        /// Path to the `offrigd` Worker binary (defaults to sibling `offrigd`, then `PATH`).
        #[arg(long)]
        worker: Option<PathBuf>,

        /// Working directory for the remote Run.
        #[arg(long)]
        cwd: Option<String>,

        /// Command and arguments to execute.
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
}
