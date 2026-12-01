//! Binary entrypoint for `keeper-runner` (MCP JSON-RPC 2.0 server over stdio or local IPC).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::io::BufReader;

use keeper_mcp::broker::{BrokerTransport, LocalPipeBrokerClient};
use keeper_mcp::runner::{McpRunner, RunnerAttribution, RunnerMode};
#[cfg(not(windows))]
use keeper_win_sandbox::ipc::mock_pipe::{UnixLocalTransportClient, UnixLocalTransportServer};
#[cfg(windows)]
use keeper_win_sandbox::ipc::windows_pipe::{WindowsNamedPipeClient, WindowsNamedPipeServer};
#[cfg(windows)]
use keeper_win_sandbox::ipc::{
    broker_pipe_path, build_connect_pipe_sddl, build_runner_connect_pipe_sddl, connect_pipe_path,
    validate_windows_sid, PipeServerConfig,
};
use keeper_win_sandbox::ipc::{LocalTransportClient, LocalTransportServer};

#[derive(Debug, Parser)]
#[command(
    name = "keeper-runner",
    about = "Expose Keeper's 27 scoped MCP tools over JSON-RPC 2.0."
)]
struct Cli {
    /// Absolute path or Named Pipe endpoint of the owner's broker (`\\.\pipe\keeper-broker-<SID>`).
    /// Optional in `--service` mode when `--owner-sid` is provided.
    #[arg(
        long = "socket",
        visible_alias = "broker-endpoint",
        value_name = "ENDPOINT"
    )]
    socket: Option<PathBuf>,

    /// Absolute runner-owned single profile directory.
    #[arg(long = "profile-dir", conflicts_with = "project_profiles")]
    profile_dir: Option<PathBuf>,

    /// Private profile root for a trusted project MCP connection.
    #[arg(long = "project-profiles", conflicts_with = "profile_dir")]
    project_profiles: Option<PathBuf>,

    /// Support MCP clients without `_meta` thread metadata (4-level profile resolution).
    #[arg(long = "connection-profiles")]
    connection_profiles: bool,

    /// Optional local IPC listener endpoint (`\\.\pipe\keeper-connect-<SID>` or Unix socket path)
    /// to accept incoming `keeper-connect` streams instead of serving a single stdio session.
    #[arg(long = "listen")]
    listen: Option<String>,

    /// Run as a Windows Service under SCM (e.g. `--service KeeperRunner` under
    /// `NT SERVICE\KeeperRunner`) for OS-isolated per-profile bearer token storage.
    #[arg(long = "service")]
    service: Option<String>,

    /// Desktop user SID served by this runner when running under `NT SERVICE\KeeperRunner`.
    #[arg(long = "owner-sid")]
    owner_sid: Option<String>,
}

fn validate_endpoint(path: &Path) -> Result<String, String> {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if raw.starts_with(r"\\.\pipe\") {
            keeper_win_sandbox::ipc::validate_pipe_path(&raw).map_err(|e| e.to_string())?;
            return Ok(raw.into_owned());
        }
    }
    if !path.is_absolute() {
        return Err("Socket and profile paths must be absolute.".to_owned());
    }
    Ok(raw.into_owned())
}

fn build_transport_client(
    #[cfg_attr(not(windows), allow(unused_variables))] owner_sid: &str,
) -> anyhow::Result<Arc<dyn LocalTransportClient>> {
    #[cfg(windows)]
    {
        Ok(Arc::new(WindowsNamedPipeClient {
            expected_server_sids: vec![owner_sid.to_owned()],
        }))
    }
    #[cfg(not(windows))]
    {
        Ok(Arc::new(UnixLocalTransportClient))
    }
}

fn build_runner_mode(cli: &Cli) -> Result<RunnerMode, String> {
    if cli.connection_profiles && cli.project_profiles.is_none() {
        return Err("Connection profiles require a private project profile root.".to_owned());
    }
    if let Some(dir) = &cli.profile_dir {
        if !dir.is_absolute() {
            return Err("Socket and profile paths must be absolute.".to_owned());
        }
        return Ok(RunnerMode::FixedProfile {
            profile_dir: dir.clone(),
        });
    }
    if let Some(root) = &cli.project_profiles {
        if !root.is_absolute() {
            return Err("Socket and profile paths must be absolute.".to_owned());
        }
        return Ok(RunnerMode::ProjectProfiles {
            profiles_root: root.clone(),
            connection_profiles: cli.connection_profiles,
        });
    }
    Err("Either --profile-dir or --project-profiles is required.".to_owned())
}

fn bind_listener(
    endpoint: &str,
    #[cfg_attr(not(windows), allow(unused_variables))] owner_sid: &str,
) -> anyhow::Result<Box<dyn LocalTransportServer>> {
    #[cfg(windows)]
    {
        let current_sid = keeper_mcp::current_windows_user_sid()?;
        let (sddl, allowed) = if current_sid.eq_ignore_ascii_case(owner_sid) {
            (
                build_connect_pipe_sddl(owner_sid)?,
                vec![owner_sid.to_owned()],
            )
        } else {
            // OS-isolated service mode (`NT SERVICE\KeeperRunner`): pipe is owned by the
            // virtual service account SID and grants GRGW to the desktop owner SID.
            (
                build_runner_connect_pipe_sddl(&current_sid, owner_sid)?,
                vec![owner_sid.to_owned(), current_sid],
            )
        };
        let cfg = PipeServerConfig::new(endpoint.to_owned(), sddl, allowed)?;
        Ok(Box::new(WindowsNamedPipeServer::bind(cfg)?))
    }
    #[cfg(not(windows))]
    {
        let uid = keeper_mcp::current_effective_uid()?;
        Ok(Box::new(UnixLocalTransportServer::bind(
            endpoint, uid, "S-1-5-18",
        )?))
    }
}

async fn run_listen_loop(
    server: Box<dyn LocalTransportServer>,
    broker: Arc<dyn BrokerTransport>,
    mode: RunnerMode,
    attribution: RunnerAttribution,
    mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    loop {
        if let Some(ref mut rx) = shutdown_rx {
            if *rx.borrow() {
                break;
            }
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
                accepted = server.accept() => {
                    match accepted {
                        Ok(conn) => {
                            let b = Arc::clone(&broker);
                            let m = mode.clone();
                            let a = attribution.clone();
                            tokio::spawn(async move {
                                let Ok(mut runner) = McpRunner::new(b, m, a) else {
                                    return;
                                };
                                let (r, w) = tokio::io::split(conn);
                                let _ = runner.serve(BufReader::new(r), w).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "rejected or failed incoming MCP connection");
                        }
                    }
                }
            }
        } else {
            match server.accept().await {
                Ok(conn) => {
                    let b = Arc::clone(&broker);
                    let m = mode.clone();
                    let a = attribution.clone();
                    tokio::spawn(async move {
                        let Ok(mut runner) = McpRunner::new(b, m, a) else {
                            return;
                        };
                        let (r, w) = tokio::io::split(conn);
                        let _ = runner.serve(BufReader::new(r), w).await;
                    });
                }
                Err(err) => {
                    tracing::warn!(error = %err, "rejected or failed incoming MCP connection");
                }
            }
        }
    }
}

fn resolve_owner_sid(cli: &Cli) -> Result<String, String> {
    #[cfg(windows)]
    {
        if let Some(ref explicit) = cli.owner_sid {
            validate_windows_sid(explicit).map_err(|e| e.to_string())?;
            return Ok(explicit.clone());
        }
        keeper_mcp::current_windows_user_sid().map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Ok(cli
            .owner_sid
            .clone()
            .unwrap_or_else(|| "S-1-5-21-0-0-0-1000".to_owned()))
    }
}

fn resolve_endpoints(cli: &Cli, owner_sid: &str) -> Result<(String, Option<String>), String> {
    let broker_endpoint = if let Some(ref sock) = cli.socket {
        validate_endpoint(sock)?
    } else {
        #[cfg(windows)]
        {
            broker_pipe_path(owner_sid).map_err(|e| e.to_string())?
        }
        #[cfg(not(windows))]
        {
            let _ = owner_sid;
            return Err("--socket is required.".to_owned());
        }
    };

    let listen_endpoint = if let Some(ref ep) = cli.listen {
        Some(ep.clone())
    } else if cli.service.is_some() {
        #[cfg(windows)]
        {
            Some(connect_pipe_path(owner_sid).map_err(|e| e.to_string())?)
        }
        #[cfg(not(windows))]
        {
            None
        }
    } else {
        None
    };

    Ok((broker_endpoint, listen_endpoint))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let owner_sid = match resolve_owner_sid(&cli) {
        Ok(sid) => sid,
        Err(err) => {
            eprintln!("keeper-runner failed to resolve Windows owner SID: {err}");
            return ExitCode::from(2);
        }
    };
    let (broker_endpoint, listen_endpoint) = match resolve_endpoints(&cli, &owner_sid) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let mode = match build_runner_mode(&cli) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    let client = match build_transport_client(&owner_sid) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("keeper-runner failed to initialize local transport: {err}");
            return ExitCode::from(2);
        }
    };
    let broker: Arc<dyn BrokerTransport> =
        Arc::new(LocalPipeBrokerClient::new(broker_endpoint, client));
    let attribution = RunnerAttribution::from_env();

    #[cfg(windows)]
    if let Some(service_name) = cli.service {
        let Some(listen_ep) = listen_endpoint else {
            eprintln!("--service mode requires a listener endpoint.");
            return ExitCode::from(2);
        };
        let res = keeper_win_sandbox::service::windows_scm::run_windows_service_callback(
            service_name,
            move |shutdown_rx| {
                let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                else {
                    return 1;
                };
                rt.block_on(async move {
                    let server = match bind_listener(&listen_ep, &owner_sid) {
                        Ok(s) => s,
                        Err(err) => {
                            tracing::error!(error = %err, endpoint = %listen_ep, "KeeperRunner failed to bind listener");
                            return 1;
                        }
                    };
                    run_listen_loop(server, broker, mode, attribution, Some(shutdown_rx)).await;
                    0
                })
            },
        );
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("KeeperRunner SCM dispatcher failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        if let Some(listen_ep) = listen_endpoint {
            let server = match bind_listener(&listen_ep, &owner_sid) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("Keeper runner failed to bind {listen_ep}: {err}");
                    return ExitCode::FAILURE;
                }
            };
            run_listen_loop(server, broker, mode, attribution, None).await;
        } else {
            let mut runner = match McpRunner::new(broker, mode, attribution) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            let stdin = BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            if let Err(err) = runner.serve(stdin, stdout).await {
                eprintln!("Keeper runner I/O failure: {err}");
                return ExitCode::FAILURE;
            }
        }
        ExitCode::SUCCESS
    })
}
