//! Fixed-endpoint isolated agent task launcher (`keeper-agent.exe`).

#[tokio::main]
async fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(keeper_cli::entrypoint::run_keeper_agent_binary().await)
}
