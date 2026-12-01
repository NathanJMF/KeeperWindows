//! `keeper-service` binary: Windows Service dispatcher (`KeeperConnectService` and
//! `KeeperBrokerService`) and foreground WFP helper mode.

use std::str::FromStr;

use keeper_win_sandbox::ipc::validate_windows_sid;
use keeper_win_sandbox::service::KeeperServiceKind;
use keeper_win_sandbox::{Result, SandboxError};

struct CliArgs {
    kind: KeeperServiceKind,
    service_name: String,
    owner_sid: String,
    foreground: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut args = std::env::args().skip(1);
    let mut kind = KeeperServiceKind::Broker;
    let mut service_name = kind.service_name().to_owned();
    let mut owner_sid: Option<String> = None;
    let mut foreground = false;

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--service" => {
                let val = args.next().ok_or_else(|| {
                    SandboxError::Service("--service requires a service name".into())
                })?;
                kind = KeeperServiceKind::from_str(&val)?;
                service_name = val;
            }
            "--owner-sid" => {
                let val = args.next().ok_or_else(|| {
                    SandboxError::Service("--owner-sid requires a Windows SID".into())
                })?;
                validate_windows_sid(&val)?;
                owner_sid = Some(val);
            }
            "--foreground" => foreground = true,
            other => {
                return Err(SandboxError::Service(format!(
                    "unexpected keeper-service argument: {other}"
                )));
            }
        }
    }

    let owner_sid =
        owner_sid.ok_or_else(|| SandboxError::Service("--owner-sid <SID> is required".into()))?;

    Ok(CliArgs {
        kind,
        service_name,
        owner_sid,
        foreground,
    })
}

fn run_service() -> Result<()> {
    let cli = parse_args()?;

    #[cfg(windows)]
    {
        if !cli.foreground {
            return keeper_win_sandbox::service::windows_scm::run_windows_service_dispatcher_named(
                cli.kind,
                cli.service_name,
                cli.owner_sid,
            );
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        rt.block_on(async move {
            let (_tx, rx) = tokio::sync::watch::channel(false);
            match cli.kind {
                KeeperServiceKind::Broker => {
                    let pipe_cfg =
                        keeper_win_sandbox::service::wfp_pipe_server_config(&cli.owner_sid)?;
                    let pipe_srv = std::sync::Arc::new(
                        keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeServer::bind(
                            pipe_cfg,
                        )?,
                    );
                    let wfp_mgr = std::sync::Arc::new(
                        keeper_win_sandbox::wfp::windows_wfp::WindowsWfpManager::open_dynamic()?,
                    );
                    let server = keeper_win_sandbox::service::WfpPipeServer::new(
                        cli.owner_sid,
                        pipe_srv,
                        wfp_mgr,
                    )?;
                    server.run(rx).await
                }
                KeeperServiceKind::Connect => Ok(()),
            }
        })
    }

    #[cfg(not(windows))]
    {
        let _ = (cli.kind, cli.owner_sid, cli.foreground);
        Err(SandboxError::Service(
            "Windows Service dispatcher requires Windows OS".into(),
        ))
    }
}

fn main() {
    if let Err(err) = run_service() {
        eprintln!("keeper-service error: {err}");
        std::process::exit(1);
    }
}
