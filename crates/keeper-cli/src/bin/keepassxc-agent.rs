//! Scoped agent CLI (`keepassxc-agent.exe`).

#[tokio::main]
async fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(keeper_cli::cli::run_keepassxc_agent_binary().await)
}
