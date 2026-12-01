//! Binary entrypoint for `keeper-connect` (MCP stdio <-> local Named Pipe / Unix socket proxy).

use std::process::ExitCode;

use keeper_mcp::connect::{run_with_client, validate_profile_name};
#[cfg(windows)]
use keeper_win_sandbox::ipc::connect_pipe_path;
#[cfg(not(windows))]
use keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportClient;
#[cfg(windows)]
use keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeClient;
use keeper_win_sandbox::ipc::LocalTransportClient;

fn parse_cli_args(args: &[String]) -> Result<(Option<String>, bool), i32> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!(
            "Usage: keeper-connect [--profile NAME]\nStart Keeper MCP on standard input and output."
        );
        return Ok((None, true));
    }
    if args.is_empty() {
        return Ok((None, false));
    }
    if args.len() != 2 || args[0] != "--profile" {
        eprintln!("Usage: keeper-connect [--profile NAME]");
        return Err(2);
    }
    let profile = &args[1];
    if let Err(msg) = validate_profile_name(profile) {
        eprintln!("{msg}");
        return Err(2);
    }
    Ok((Some(profile.clone()), false))
}

fn default_endpoint_and_client() -> anyhow::Result<(String, Box<dyn LocalTransportClient>)> {
    #[cfg(windows)]
    {
        let sid = keeper_mcp::current_windows_user_sid()?;
        let endpoint = connect_pipe_path(&sid)?;
        let expected_server_sids = if keeper_win_sandbox::service::is_windows_service_installed(
            keeper_win_sandbox::paths::KEEPER_RUNNER_SERVICE_NAME,
        )? {
            // When the OS-isolated KeeperRunner service is installed, pin strictly to its
            // Virtual Service Account SID so a same-user process cannot squat the connect pipe.
            vec![keeper_win_sandbox::paths::KEEPER_RUNNER_SERVICE_SID.to_owned()]
        } else {
            vec![
                sid,
                keeper_win_sandbox::paths::KEEPER_RUNNER_SERVICE_SID.to_owned(),
            ]
        };
        let client = WindowsNamedPipeClient {
            expected_server_sids,
        };
        Ok((endpoint, Box::new(client)))
    }
    #[cfg(not(windows))]
    {
        let uid = keeper_mcp::current_effective_uid()?;
        let endpoint = format!("/run/keeper-connect-{uid}.sock");
        Ok((endpoint, Box::new(UnixLocalTransportClient)))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (profile, helped) = match parse_cli_args(&args) {
        Ok(v) => v,
        Err(code) => return ExitCode::from(code as u8),
    };
    if helped {
        return ExitCode::SUCCESS;
    }

    let (endpoint, client) = match default_endpoint_and_client() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Could not determine Keeper endpoint: {err}");
            return ExitCode::FAILURE;
        }
    };

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    if let Err(err) = run_with_client(
        client.as_ref(),
        &endpoint,
        stdin,
        stdout,
        profile.as_deref(),
    )
    .await
    {
        eprintln!("Could not connect to Keeper socket {endpoint}: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
