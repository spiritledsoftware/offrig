use std::process::ExitCode;

use rustix::io::Errno;
use rustix::process::{WaitOptions, wait};
use tokio::signal::unix::{SignalKind, signal};

/// Minimal PID-1 supervisor for `local`/`ssh` **Sandboxes** (`ADR-0008`).
///
/// Reaps all reparented zombie children (`waitpid(-1, ..., WNOHANG)`) on every
/// `SIGCHLD` and exits cleanly with code `0` on `SIGTERM` or `SIGINT`.
pub(crate) fn run_supervisor() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("offrigd supervisor: failed to start runtime: {err}");
            return ExitCode::from(1);
        }
    };

    rt.block_on(async {
        let mut sigchld = match signal(SignalKind::child()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("offrigd supervisor: failed to listen for SIGCHLD: {err}");
                return ExitCode::from(1);
            }
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("offrigd supervisor: failed to listen for SIGTERM: {err}");
                return ExitCode::from(1);
            }
        };
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("offrigd supervisor: failed to listen for SIGINT: {err}");
                return ExitCode::from(1);
            }
        };

        reap_zombies();

        loop {
            tokio::select! {
                _ = sigchld.recv() => {
                    reap_zombies();
                }
                _ = sigterm.recv() => {
                    reap_zombies();
                    return ExitCode::SUCCESS;
                }
                _ = sigint.recv() => {
                    reap_zombies();
                    return ExitCode::SUCCESS;
                }
            }
        }
    })
}

/// Drain every exited child across all process groups (`pid = -1`).
pub(crate) fn reap_zombies() -> usize {
    let mut reaped = 0usize;
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some(_)) => {
                reaped += 1;
            }
            Ok(None) | Err(Errno::CHILD) => break,
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
    reaped
}
