use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    offrig::run_cli().await
}
