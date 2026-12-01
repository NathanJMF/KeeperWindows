//! Default [`TransportBackend`] implementation combining pinned HTTPS, result delivery,
//! account provisioning, SSH/SFTP, VNC WebSocket console, and isolated HTML form analysis.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use rustls::pki_types::CertificateDer;

use crate::account_provision;
use crate::contract::{
    AccountProvisionRequest, AccountProvisionResponse, BrowserFormRequest, BrowserFormResponse,
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
    ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest, HttpsActionResponse,
    HttpsResultRequest, HttpsResultResponse, SshDownloadRequest, SshExecRequest, SshResultResponse,
    SshUploadRequest, TransportBackend, TransportError,
};
use crate::html_worker;
use crate::https;
use crate::result_delivery::{self, SessionLoginCache};
use crate::ssh;
use crate::tls::TlsTrustOptions;
use crate::vnc::ConsolePool;

/// Live [`TransportBackend`] driving all Keeper network & isolated HTML form transports.
#[derive(Clone)]
pub struct DefaultTransportBackend {
    login_cache: Arc<SessionLoginCache>,
    console_pool: Arc<ConsolePool>,
    tls_trust: TlsTrustOptions,
    html_worker_path: Option<PathBuf>,
}

impl std::fmt::Debug for DefaultTransportBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultTransportBackend")
            .field("tls_trust", &self.tls_trust)
            .field("html_worker_path", &self.html_worker_path)
            .field("cached_logins", &self.login_cache.len())
            .finish()
    }
}

impl Default for DefaultTransportBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultTransportBackend {
    /// Creates a new [`DefaultTransportBackend`] with fresh session login cache and console pool.
    pub fn new() -> Self {
        Self {
            login_cache: Arc::new(SessionLoginCache::default()),
            console_pool: Arc::new(ConsolePool::new()),
            tls_trust: TlsTrustOptions::default(),
            html_worker_path: None,
        }
    }

    /// Configures a custom [`SessionLoginCache`] capacity/TTL.
    pub fn with_login_cache(mut self, cache: SessionLoginCache) -> Self {
        self.login_cache = Arc::new(cache);
        self
    }

    /// Adds custom CA certificates (for private PKI or test CAs) alongside native/WebPKI roots.
    pub fn with_extra_roots(mut self, extra_roots: Vec<CertificateDer<'static>>) -> Self {
        self.tls_trust.extra_roots = extra_roots;
        self
    }

    /// Overrides the `keeper-html-worker` binary path used by `inspect_html_forms`.
    pub fn with_html_worker_path(mut self, path: PathBuf) -> Self {
        self.html_worker_path = Some(path);
        self
    }

    /// Returns a reference to the shared HTTPS session login cache.
    pub fn login_cache(&self) -> &SessionLoginCache {
        &self.login_cache
    }
}

#[async_trait]
impl TransportBackend for DefaultTransportBackend {
    async fn https_action(
        &self,
        request: HttpsActionRequest,
    ) -> Result<HttpsActionResponse, TransportError> {
        https::execute_https_action_with_worker(
            &request,
            &self.tls_trust,
            self.html_worker_path.as_deref(),
        )
        .await
    }

    async fn https_results(
        &self,
        request: HttpsResultRequest,
    ) -> Result<HttpsResultResponse, TransportError> {
        result_delivery::execute_https_results(&request, &self.login_cache, &self.tls_trust).await
    }

    async fn provision_account(
        &self,
        request: AccountProvisionRequest,
    ) -> Result<AccountProvisionResponse, TransportError> {
        account_provision::provision_account(&request, &self.login_cache, &self.tls_trust).await
    }

    async fn ssh_exec(&self, request: SshExecRequest) -> Result<SshResultResponse, TransportError> {
        ssh::ssh_exec(&request).await
    }

    async fn ssh_upload(
        &self,
        request: SshUploadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        ssh::ssh_upload(&request).await
    }

    async fn ssh_download(
        &self,
        request: SshDownloadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        ssh::ssh_download(&request).await
    }

    async fn console_open(
        &self,
        request: ConsoleOpenRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.console_pool
            .console_open(&request, &self.tls_trust)
            .await
    }

    async fn console_view(
        &self,
        request: ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.console_pool.console_view(&request).await
    }

    async fn console_input(
        &self,
        request: ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.console_pool.console_input(&request).await
    }

    async fn console_wait(
        &self,
        request: ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.console_pool.console_wait(&request).await
    }

    async fn console_close(
        &self,
        request: ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.console_pool.console_close(&request).await
    }

    async fn inspect_html_forms(
        &self,
        request: BrowserFormRequest,
    ) -> Result<BrowserFormResponse, TransportError> {
        html_worker::inspect_html_forms(&request, self.html_worker_path.as_deref()).await
    }
}
