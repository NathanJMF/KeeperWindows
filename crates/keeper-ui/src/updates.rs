//! `installation.json` metadata persistence and non-destructive update-check model.
//!
//! Defaults strictly to the Windows upstream repository
//! `https://github.com/NathanJMF/KeeperWindows.git` (distinct from the Linux
//! `KeePassXCAgentAccess` upstream) and never mutates binaries or runs installers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical upstream Git repository for KeeperWindows.
pub const DEFAULT_UPSTREAM_REPO: &str = "https://github.com/NathanJMF/KeeperWindows.git";

/// Canonical upstream GitHub Releases feed for non-destructive version checks.
pub const DEFAULT_RELEASE_FEED_URL: &str =
    "https://github.com/NathanJMF/KeeperWindows/releases/latest";

/// Metadata filename stored inside the Keeper data directory.
pub const INSTALLATION_METADATA_FILENAME: &str = "installation.json";

/// Current schema version for `installation.json`.
pub const INSTALLATION_SCHEMA_VERSION: u32 = 1;

const LINUX_UPSTREAM_MARKER: &str = "KeePassXCAgentAccess";

/// Release channel tracked by this KeeperWindows installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

/// How KeeperWindows was provisioned on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMethod {
    #[default]
    Msi,
    Winget,
    Portable,
    Cargo,
}

/// Persistent installation record saved to `<data_dir>/installation.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallationMetadata {
    pub version: u32,
    pub install_id: String,
    pub installed_version: String,
    pub repository_url: String,
    pub release_feed_url: String,
    pub channel: UpdateChannel,
    pub install_method: InstallMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_known_version: Option<String>,
}

impl Default for InstallationMetadata {
    fn default() -> Self {
        Self {
            version: INSTALLATION_SCHEMA_VERSION,
            install_id: String::new(),
            installed_version: env!("CARGO_PKG_VERSION").to_owned(),
            repository_url: DEFAULT_UPSTREAM_REPO.to_owned(),
            release_feed_url: DEFAULT_RELEASE_FEED_URL.to_owned(),
            channel: UpdateChannel::Stable,
            install_method: InstallMethod::Msi,
            install_dir: None,
            last_checked_at: None,
            latest_known_version: None,
        }
    }
}

impl InstallationMetadata {
    /// Constructs default metadata for a given `install_id` and optional installation folder.
    pub fn new(install_id: impl Into<String>, install_dir: Option<String>) -> Self {
        Self {
            install_id: install_id.into(),
            install_dir,
            ..Self::default()
        }
    }

    /// Validates schema invariants and rejects non-Windows upstream URLs (`KeePassXCAgentAccess`).
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.version != INSTALLATION_SCHEMA_VERSION {
            return Err(UpdateError::Validation(format!(
                "Unsupported installation.json schema version {}",
                self.version
            )));
        }
        if self.install_id.trim().is_empty() {
            return Err(UpdateError::Validation(
                "install_id must not be empty.".to_owned(),
            ));
        }
        if !self.repository_url.starts_with("https://") {
            return Err(UpdateError::Validation(
                "repository_url must use https://.".to_owned(),
            ));
        }
        if !self.release_feed_url.starts_with("https://") {
            return Err(UpdateError::Validation(
                "release_feed_url must use https://.".to_owned(),
            ));
        }
        if self.repository_url.contains(LINUX_UPSTREAM_MARKER)
            || self.release_feed_url.contains(LINUX_UPSTREAM_MARKER)
        {
            return Err(UpdateError::Validation(
                "KeeperWindows installation metadata must not target the Linux KeePassXCAgentAccess repository."
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Errors produced while reading, validating, or checking `installation.json`.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("Installation metadata validation failed: {0}")]
    Validation(String),
    #[error("Installation metadata I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid installation or release JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Parsed upstream release metadata used by [`evaluate_update_non_destructive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAdvisory {
    pub version: String,
    pub tag: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

/// Outcome of a read-only / non-destructive update check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable,
    AheadOfRelease,
    CheckSkipped { reason: String },
}

/// Structured, non-destructive update check result presented to the UI or diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckOutcome {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub status: UpdateStatus,
    pub repository_url: String,
    pub release_url: String,
    pub checked_at: i64,
    /// Always `true`: update checks only inspect release metadata and never modify binaries.
    pub non_destructive: bool,
    pub notes: String,
}

/// Parses a GitHub Releases API JSON response (`/releases/latest`) into [`ReleaseAdvisory`].
pub fn parse_github_release_advisory(raw_json: &str) -> Result<ReleaseAdvisory, UpdateError> {
    #[derive(Deserialize)]
    struct RawRelease {
        tag_name: String,
        html_url: String,
        #[serde(default)]
        published_at: Option<String>,
    }

    let raw: RawRelease = serde_json::from_str(raw_json)?;
    if !raw.html_url.starts_with("https://") {
        return Err(UpdateError::Validation(
            "Release html_url must use https://.".to_owned(),
        ));
    }
    if raw.html_url.contains(LINUX_UPSTREAM_MARKER) {
        return Err(UpdateError::Validation(
            "Release html_url must belong to KeeperWindows, not KeePassXCAgentAccess.".to_owned(),
        ));
    }
    let version = normalize_version_tag(&raw.tag_name).ok_or_else(|| {
        UpdateError::Validation(format!("Invalid semantic release tag '{}'.", raw.tag_name))
    })?;
    Ok(ReleaseAdvisory {
        version,
        tag: raw.tag_name,
        release_url: raw.html_url,
        sha256: None,
        published_at: raw.published_at,
    })
}

/// Evaluates whether a newer upstream release exists without touching installed binaries.
///
/// Returns an updated copy of [`InstallationMetadata`] (updating only `last_checked_at` and
/// `latest_known_version`) alongside an [`UpdateCheckOutcome`] with `non_destructive: true`.
pub fn evaluate_update_non_destructive(
    meta: &InstallationMetadata,
    advisory: Option<&ReleaseAdvisory>,
    now_secs: i64,
) -> Result<(InstallationMetadata, UpdateCheckOutcome), UpdateError> {
    meta.validate()?;
    let mut updated = meta.clone();
    updated.last_checked_at = Some(now_secs);

    let Some(adv) = advisory else {
        return Ok((
            updated,
            UpdateCheckOutcome {
                current_version: meta.installed_version.clone(),
                latest_version: meta.latest_known_version.clone(),
                status: UpdateStatus::CheckSkipped {
                    reason: "No release advisory queried (offline/deferred check).".to_owned(),
                },
                repository_url: meta.repository_url.clone(),
                release_url: meta.release_feed_url.clone(),
                checked_at: now_secs,
                non_destructive: true,
                notes: "Check completed non-destructively without modifying installation files."
                    .to_owned(),
            },
        ));
    };

    if !adv.release_url.starts_with("https://") || adv.release_url.contains(LINUX_UPSTREAM_MARKER) {
        return Err(UpdateError::Validation(
            "Release advisory URL failed KeeperWindows repository validation.".to_owned(),
        ));
    }

    let current = parse_semver(&meta.installed_version).ok_or_else(|| {
        UpdateError::Validation(format!(
            "Invalid installed version '{}'.",
            meta.installed_version
        ))
    })?;
    let latest = parse_semver(&adv.version).ok_or_else(|| {
        UpdateError::Validation(format!("Invalid advisory version '{}'.", adv.version))
    })?;

    updated.latest_known_version = Some(adv.version.clone());

    let (status, notes) = if latest > current {
        (
            UpdateStatus::UpdateAvailable,
            format!(
                "KeeperWindows {} is available (installed {}). Download MSI manually from {}.",
                adv.version, meta.installed_version, adv.release_url
            ),
        )
    } else if latest == current {
        (
            UpdateStatus::UpToDate,
            format!("KeeperWindows {} is up to date.", meta.installed_version),
        )
    } else {
        (
            UpdateStatus::AheadOfRelease,
            format!(
                "Installed build {} is newer than release {}.",
                meta.installed_version, adv.version
            ),
        )
    };

    Ok((
        updated,
        UpdateCheckOutcome {
            current_version: meta.installed_version.clone(),
            latest_version: Some(adv.version.clone()),
            status,
            repository_url: meta.repository_url.clone(),
            release_url: adv.release_url.clone(),
            checked_at: now_secs,
            non_destructive: true,
            notes,
        },
    ))
}

/// Loads `<data_dir>/installation.json`, or creates and validates it if absent.
pub fn load_or_init_installation(
    data_dir: &Path,
    default_install_id: &str,
    default_install_dir: Option<&str>,
) -> Result<InstallationMetadata, UpdateError> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(INSTALLATION_METADATA_FILENAME);
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        let mut parsed: InstallationMetadata = serde_json::from_str(&raw)?;
        if parsed.install_id.trim().is_empty() {
            parsed.install_id = default_install_id.to_owned();
        }
        if parsed.install_dir.is_none() {
            parsed.install_dir = default_install_dir.map(str::to_owned);
        }
        parsed.validate()?;
        return Ok(parsed);
    }

    let fresh = InstallationMetadata::new(
        default_install_id,
        default_install_dir.map(str::to_owned),
    );
    fresh.validate()?;
    save_installation(data_dir, &fresh)?;
    Ok(fresh)
}

/// Atomically persists `<data_dir>/installation.json` after schema validation.
pub fn save_installation(data_dir: &Path, meta: &InstallationMetadata) -> Result<(), UpdateError> {
    meta.validate()?;
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(INSTALLATION_METADATA_FILENAME);
    let tmp_path = data_dir.join(format!(
        ".{INSTALLATION_METADATA_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let mut payload = serde_json::to_vec_pretty(meta)?;
    payload.push(b'\n');

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }

    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn normalize_version_tag(tag: &str) -> Option<String> {
    let trimmed = tag.trim().strip_prefix('v').unwrap_or(tag.trim());
    let _ = parse_semver(trimmed)?;
    Some(trimmed.to_owned())
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw.trim().split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn defaults_point_to_keeper_windows_git_not_linux_upstream() {
        let meta = InstallationMetadata::new("install-01", None);
        assert_eq!(meta.repository_url, DEFAULT_UPSTREAM_REPO);
        assert_eq!(
            meta.repository_url,
            "https://github.com/NathanJMF/KeeperWindows.git"
        );
        assert!(!meta.repository_url.contains("KeePassXCAgentAccess"));
        assert!(meta.validate().is_ok());

        let mut linux_polluted = meta.clone();
        linux_polluted.repository_url =
            "https://github.com/NathanJMF/KeePassXCAgentAccess.git".to_owned();
        assert!(linux_polluted.validate().is_err());
    }

    #[test]
    fn load_init_and_non_destructive_update_check() {
        let dir = tempdir().expect("tempdir");
        let loaded = load_or_init_installation(
            dir.path(),
            "win-inst-42",
            Some(r"C:\Program Files\Keeper"),
        )
        .expect("init installation.json");
        assert!(dir.path().join("installation.json").is_file());
        assert_eq!(loaded.install_id, "win-inst-42");

        let advisory = parse_github_release_advisory(
            r#"{"tag_name":"v9.9.9","html_url":"https://github.com/NathanJMF/KeeperWindows/releases/tag/v9.9.9","published_at":"2026-11-28T00:00:00Z"}"#,
        )
        .expect("parse advisory");
        let (updated, outcome) =
            evaluate_update_non_destructive(&loaded, Some(&advisory), 1_764_346_000)
                .expect("evaluate update");
        assert!(outcome.non_destructive);
        assert_eq!(outcome.status, UpdateStatus::UpdateAvailable);
        assert_eq!(updated.latest_known_version.as_deref(), Some("9.9.9"));
        assert_eq!(updated.last_checked_at, Some(1_764_346_000));
        assert_eq!(updated.installed_version, loaded.installed_version);
    }
}
