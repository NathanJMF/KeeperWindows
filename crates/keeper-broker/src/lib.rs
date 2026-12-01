//! Scoped broker orchestration, rate limits, concurrency guards, NDJSON IPC server, and
//! guest/console/SSH/workflow session coordinators.

pub mod console;
pub mod error;
pub mod guest;
pub mod scoped;
pub mod server;
pub mod ssh;
pub mod vault_provider;
pub mod workflow;

pub(crate) mod sandbox;
pub(crate) mod util;

pub use keeper_policy;
pub use keeper_transports;
pub use keeper_vault;

pub use console::{ConsoleAccess, MAX_CONSOLES, MAX_CONSOLE_PNG_BYTES, MAX_REUSABLE_CONSOLES};
pub use error::{protocol_error_to_json, BrokerError, BrokerResult};
pub use guest::{GuestAccess, GUEST_JOB_SECONDS, MAX_GUEST_JOBS, MAX_JOBS_PER_TOKEN};
pub use scoped::{
    access_details, convert_owner_snapshot, BrokerRequestContext, BrokerState, CallerIdentity,
    CommandOutcome, CommandRequest, CommandRunner, SandboxCommandRunner, ScopedBroker,
    BROKER_RATE_LIMIT, COMMAND_SEMAPHORE_LIMIT, RATE_LIMIT_WINDOW_SECS, TOKEN_RATE_LIMIT,
};
pub use server::{BrokerServer, BrokerServerConfig, BrokerService, PeerCallerMapping};
pub use ssh::{SshAccess, MAX_SSH_DOWNLOAD_BYTES, MAX_SSH_PERMITS};
pub use vault_provider::{
    InProcessKdbxProvider, VaultEntryView, VaultSecretProvider, VaultWorkerProvider,
};
pub use workflow::{WorkflowAccess, DEFAULT_WORKFLOW_MINUTES, MAX_WORKFLOWS};

/// Crate identifier for broker diagnostics.
pub const BROKER_CRATE_NAME: &str = "keeper-broker";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::{CallerTier, RateLimiter};
    use crate::util::{decode_base64, encode_base64, sha256_hex, validate_params_safe};
    use keeper_core::json_guard::REQUEST_MAX_DEPTH;
    use keeper_core::protocol::{ErrorCode, ProtocolError};
    use keeper_transports::contract::TransportError;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn base64_roundtrip_and_strict_validation() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello keeper-broker!\x00\xff",
        ] {
            let enc = encode_base64(sample);
            let dec = decode_base64(&enc).expect("valid base64");
            assert_eq!(dec, sample);
        }
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("YQ==YQ==").is_err());
        // Non-canonical trailing bits ('B' instead of 'A' for single byte).
        assert!(decode_base64("YB==").is_err());
        assert!(decode_base64("@@@@").is_err());
    }

    #[test]
    fn error_mapping_preserves_codes_and_scrubs_secrets() {
        let secret = "SuperSecretTokenValue!99";
        let err = BrokerError::Transport(TransportError::Unavailable(format!(
            "upstream failed with password={secret} on /login"
        )));
        let proto = err.into_protocol_error(&[secret]);
        assert_eq!(proto.error, ErrorCode::Unavailable);
        let detail = proto.detail.as_deref().unwrap_or("");
        assert!(
            !detail.contains(secret),
            "secret leaked in detail: {detail}"
        );

        let mismatch = BrokerError::Transport(TransportError::HostKeyMismatch {
            origin: "ssh://host.example:22".to_owned(),
        })
        .into_protocol_error(&[]);
        assert_eq!(mismatch.error, ErrorCode::HostKeyMismatch);

        let err_json = protocol_error_to_json(
            &ProtocolError::new(ErrorCode::AuditUnavailable, Some("sqlite read-only")),
            &[],
        );
        assert_eq!(err_json["error"], "audit_unavailable");
        assert_eq!(err_json["detail"], "sqlite read-only");
    }

    #[test]
    fn param_guard_blocks_raw_and_encoded_credential_variants() {
        let pw = "MyUltraSecret987!";
        let val = json!({
            "version": 1,
            "operation": "discover",
            "query": format!("prefix-{pw}-suffix")
        });
        let err = validate_params_safe(&val, &[pw], REQUEST_MAX_DEPTH).unwrap_err();
        assert_eq!(err.error, ErrorCode::InvalidRequest);

        let b64_variant = encode_base64(pw.as_bytes());
        let nested = json!({
            "version": 1,
            "context": { "note": b64_variant }
        });
        let err2 = validate_params_safe(&nested, &[pw], REQUEST_MAX_DEPTH).unwrap_err();
        assert_eq!(err2.error, ErrorCode::InvalidRequest);
    }

    #[test]
    fn rate_limiter_isolates_active_and_unapproved_pools() {
        let mut rl = RateLimiter::new(Duration::from_secs(60), 3, 5);
        for _ in 0..3 {
            assert!(rl.check_and_record(CallerTier::Unapproved, "u1").is_ok());
        }
        assert!(rl.check_and_record(CallerTier::Unapproved, "u1").is_err());
        assert!(rl.check_and_record(CallerTier::Unapproved, "u2").is_ok());
        assert!(rl.check_and_record(CallerTier::Unapproved, "u2").is_ok());
        // Global unapproved pool hits 5 -> u3 blocked.
        assert!(rl.check_and_record(CallerTier::Unapproved, "u3").is_err());

        // Active pool remains completely independent.
        assert!(rl.check_and_record(CallerTier::Active, "a1").is_ok());

        rl.advance_by(Duration::from_secs(61));
        assert!(rl.check_and_record(CallerTier::Unapproved, "u1").is_ok());
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
