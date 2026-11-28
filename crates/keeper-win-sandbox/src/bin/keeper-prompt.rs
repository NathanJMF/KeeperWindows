//! `keeper-prompt` binary: `_ASKPASS` prompt verifier, `--proxy-stdio <host> <port>`
//! relay client, and sandbox prompt launcher.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;

use keeper_win_sandbox::ipc::LocalTransportClient;
use keeper_win_sandbox::prompt::{
    parse_declared_env_json, read_launch_secret_frame, run_askpass_to_writer, run_proxy_stdio,
    serve_one_shot_prompt, PromptMatchPolicy, ProxyStdioTarget,
};
use keeper_win_sandbox::socks5::Socks5AuthCredentials;
use keeper_win_sandbox::{Result, SandboxError};
use zeroize::Zeroizing;

fn build_local_client() -> impl LocalTransportClient {
    #[cfg(windows)]
    {
        let expected = std::env::var("KEEPER_PROMPT_SERVER_SID")
            .ok()
            .filter(|s| !s.is_empty())
            .into_iter()
            .collect();
        keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeClient {
            expected_server_sids: expected,
        }
    }
    #[cfg(not(windows))]
    {
        keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportClient
    }
}

fn build_one_shot_prompt_server(
    endpoint: &str,
) -> Result<Box<dyn keeper_win_sandbox::ipc::LocalTransportServer>> {
    #[cfg(windows)]
    {
        let owner_sid = std::env::var("KEEPER_OWNER_SID")
            .map_err(|_| SandboxError::Prompt("missing KEEPER_OWNER_SID".into()))?;
        let sddl = keeper_win_sandbox::ipc::build_pipe_sddl(&owner_sid, &owner_sid)?;
        let cfg = keeper_win_sandbox::ipc::PipeServerConfig::new(
            endpoint.to_owned(),
            sddl,
            vec![owner_sid],
        )?;
        Ok(Box::new(
            keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeServer::bind(cfg)?,
        ))
    }
    #[cfg(not(windows))]
    {
        let uid = current_euid();
        let owner_sid = std::env::var("KEEPER_OWNER_SID")
            .unwrap_or_else(|_| "S-1-5-21-0-0-0-1000".to_owned());
        Ok(Box::new(
            keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportServer::bind(
                endpoint, uid, owner_sid,
            )?,
        ))
    }
}

#[cfg(not(windows))]
fn current_euid() -> u32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(eff) = rest.split_whitespace().nth(1) {
                    if let Ok(uid) = eff.parse() {
                        return uid;
                    }
                }
            }
        }
    }
    0
}

struct BoxedClient;

#[async_trait::async_trait]
impl LocalTransportClient for BoxedClient {
    async fn connect(
        &self,
        endpoint: &str,
    ) -> Result<Box<dyn keeper_win_sandbox::ipc::AsyncTransportStream>> {
        build_local_client().connect(endpoint).await
    }
}

struct BoxedServer(Arc<dyn keeper_win_sandbox::ipc::LocalTransportServer>);

#[async_trait::async_trait]
impl keeper_win_sandbox::ipc::LocalTransportServer for BoxedServer {
    async fn accept(&self) -> Result<keeper_win_sandbox::ipc::LocalConnection> {
        self.0.accept().await
    }

    fn endpoint(&self) -> &str {
        self.0.endpoint()
    }
}

async fn run_cli() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();

    if args.len() == 2 && !args[1].starts_with("--") {
        let prompt = &args[1];
        let generic = std::env::var("KEEPER_GENERIC_PROMPT").as_deref() == Ok("1");
        let needle = std::env::var("KEEPER_PROMPT_CONTAINS").ok();
        let policy = PromptMatchPolicy::from_settings(generic, needle.as_deref())?;
        let endpoint = std::env::var("KEEPER_PROMPT_PIPE")
            .map_err(|_| SandboxError::Prompt("missing KEEPER_PROMPT_PIPE".into()))?;
        let client = BoxedClient;
        let mut stdout = tokio::io::stdout();
        run_askpass_to_writer(prompt, &policy, &client, &endpoint, &mut stdout).await?;
        return Ok(0);
    }

    if args.len() == 4 && args[1] == "--proxy-stdio" {
        let host = &args[2];
        let port: u16 = args[3]
            .parse()
            .map_err(|_| SandboxError::Proxy("invalid proxy-stdio port".into()))?;

        let target = if let Ok(pipe) = std::env::var("KEEPER_PROXY_PIPE") {
            if std::env::var("KEEPER_PROXY_RAW").as_deref() == Ok("1") {
                ProxyStdioTarget::RawLocalTransport { endpoint: pipe }
            } else {
                ProxyStdioTarget::Socks5LocalTransport {
                    endpoint: pipe,
                    credentials: read_socks_credentials_from_env()?,
                }
            }
        } else if let Ok(addr_str) = std::env::var("KEEPER_SOCKS_ADDR") {
            let relay_addr: SocketAddr = addr_str
                .parse()
                .map_err(|_| SandboxError::Proxy("invalid KEEPER_SOCKS_ADDR".into()))?;
            ProxyStdioTarget::Socks5Tcp {
                relay_addr,
                credentials: read_socks_credentials_from_env()?,
            }
        } else {
            return Err(SandboxError::Proxy(
                "missing KEEPER_PROXY_PIPE or KEEPER_SOCKS_ADDR".into(),
            ));
        };

        let client = BoxedClient;
        run_proxy_stdio(
            host,
            port,
            &target,
            Some(&client),
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await?;
        return Ok(0);
    }

    if args.len() >= 4 && args[1] == "--launch" {
        return run_launcher(&args[2], &args[3..], false, None, BTreeMap::new()).await;
    }

    if args.len() >= 6 && args[1] == "--launch-generic" {
        let declared = parse_declared_env_json(&args[4])?;
        return run_launcher(
            &args[2],
            &args[5..],
            true,
            Some(args[3].clone()),
            declared,
        )
        .await;
    }

    Err(SandboxError::Prompt("invalid keeper-prompt invocation".into()))
}

fn read_socks_credentials_from_env() -> Result<Option<Socks5AuthCredentials>> {
    match (
        std::env::var("KEEPER_SOCKS_USER").ok(),
        std::env::var("KEEPER_SOCKS_PASS").ok(),
    ) {
        (Some(username), Some(pass)) => {
            let creds = Socks5AuthCredentials {
                username,
                password: Zeroizing::new(pass),
            };
            creds.validate()?;
            Ok(Some(creds))
        }
        (None, None) => Ok(None),
        _ => Err(SandboxError::Proxy(
            "KEEPER_SOCKS_USER and KEEPER_SOCKS_PASS must be paired".into(),
        )),
    }
}

async fn run_launcher(
    prompt_variable: &str,
    command: &[String],
    generic: bool,
    prompt_contains: Option<String>,
    declared: BTreeMap<String, String>,
) -> Result<i32> {
    if command.is_empty() {
        return Err(SandboxError::Prompt("missing command for launcher".into()));
    }
    let prompt_endpoint = std::env::var("KEEPER_PROMPT_PIPE")
        .map_err(|_| SandboxError::Prompt("missing KEEPER_PROMPT_PIPE".into()))?;
    let server = BoxedServer(Arc::from(build_one_shot_prompt_server(&prompt_endpoint)?));

    let mut stdout = tokio::io::stdout();
    let mut stdin = tokio::io::stdin();
    let secret = read_launch_secret_frame(&mut stdout, &mut stdin).await?;

    let serve_task = tokio::spawn(async move {
        let _ = serve_one_shot_prompt(&server, secret).await;
    });

    let self_exe = std::env::current_exe()?;
    let mut child_cmd = Command::new(&command[0]);
    child_cmd
        .args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    child_cmd.env(prompt_variable, self_exe);
    child_cmd.env("KEEPER_PROMPT_PIPE", &prompt_endpoint);
    if prompt_variable == "SSH_ASKPASS" {
        child_cmd.env("SSH_ASKPASS_REQUIRE", "force");
        child_cmd.env("DISPLAY", "keeper");
    }
    if generic {
        for (k, v) in declared {
            child_cmd.env(k, v);
        }
        child_cmd.env("KEEPER_GENERIC_PROMPT", "1");
        child_cmd.env(
            "KEEPER_PROMPT_CONTAINS",
            prompt_contains.as_deref().unwrap_or("password"),
        );
    }

    let status = tokio::task::spawn_blocking(move || child_cmd.status())
        .await
        .map_err(|e| SandboxError::Prompt(format!("launcher wait failed: {e}")))??;
    serve_task.abort();
    Ok(status.code().unwrap_or(1))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let code = match run_cli().await {
        Ok(code) => code,
        Err(_) => 1,
    };
    std::process::exit(code);
}
