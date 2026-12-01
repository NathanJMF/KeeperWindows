//! Random password generation and HTTPS account provisioning delivery.

use std::collections::{BTreeMap, BTreeSet};

use keeper_core::origin::Destination;
use keeper_core::ProvisionAccountFields;
use serde::Deserialize;
use serde_json::{Map, Value};
use ssh_key::rand_core::{OsRng, RngCore};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::contract::{
    AccountProvisionRequest, AccountProvisionResponse, HttpsResultRequest, SecretMaterial,
    TransportError,
};
use crate::result_delivery::{
    execute_https_results_internal, parse_and_validate_descriptor, BodyOverride, SessionLoginCache,
};
use crate::tls::TlsTrustOptions;

const LOWERCASE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT_CHARS: &[u8] = b"0123456789";
const SYMBOL_CHARS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";
const AMBIGUOUS_BYTES: &[u8] = b"0O1lI";

const DEFAULT_PASSWORD_LENGTH: usize = 24;
const MIN_PASSWORD_LENGTH: usize = 8;
const MAX_PASSWORD_LENGTH: usize = 128;

/// Configurable password generation policy for [`generate_password`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PasswordRules {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub symbol_charset: Option<String>,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self {
            length: DEFAULT_PASSWORD_LENGTH,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            symbol_charset: None,
            exclude_ambiguous: false,
        }
    }
}

impl PasswordRules {
    /// Validates the rule constraints and builds enabled character class pools.
    pub fn validated_pools(&self) -> Result<Vec<Vec<u8>>, TransportError> {
        if self.length < MIN_PASSWORD_LENGTH || self.length > MAX_PASSWORD_LENGTH {
            return Err(TransportError::InvalidUsage(format!(
                "generated password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}"
            )));
        }

        let mut pools: Vec<Vec<u8>> = Vec::new();
        let filter_bytes = |bytes: &[u8]| -> Vec<u8> {
            bytes
                .iter()
                .copied()
                .filter(|b| !self.exclude_ambiguous || !AMBIGUOUS_BYTES.contains(b))
                .collect()
        };

        if self.lowercase {
            let pool = filter_bytes(LOWERCASE_CHARS);
            if pool.is_empty() {
                return Err(TransportError::InvalidUsage(
                    "lowercase character pool is empty".to_string(),
                ));
            }
            pools.push(pool);
        }
        if self.uppercase {
            let pool = filter_bytes(UPPERCASE_CHARS);
            if pool.is_empty() {
                return Err(TransportError::InvalidUsage(
                    "uppercase character pool is empty".to_string(),
                ));
            }
            pools.push(pool);
        }
        if self.digits {
            let pool = filter_bytes(DIGIT_CHARS);
            if pool.is_empty() {
                return Err(TransportError::InvalidUsage(
                    "digit character pool is empty".to_string(),
                ));
            }
            pools.push(pool);
        }
        if self.symbols {
            let pool: Vec<u8> = match &self.symbol_charset {
                Some(custom) => {
                    let filtered: Vec<u8> = custom
                        .bytes()
                        .filter(|b| (0x21..=0x7e).contains(b) && !b.is_ascii_alphanumeric())
                        .collect();
                    filter_bytes(&filtered)
                }
                None => filter_bytes(SYMBOL_CHARS),
            };
            if pool.is_empty() {
                return Err(TransportError::InvalidUsage(
                    "symbol character pool is empty".to_string(),
                ));
            }
            pools.push(pool);
        }

        if pools.is_empty() {
            return Err(TransportError::InvalidUsage(
                "at least one password character set must be enabled".to_string(),
            ));
        }
        if self.length < pools.len() {
            return Err(TransportError::InvalidUsage(
                "password length is smaller than the number of required character classes"
                    .to_string(),
            ));
        }
        Ok(pools)
    }
}

/// Generates a cryptographically random password satisfying `rules` using OS CSPRNG
/// with unbiased rejection sampling and Fisher-Yates shuffling.
pub fn generate_password(rules: &PasswordRules) -> Result<Zeroizing<String>, TransportError> {
    let pools = rules.validated_pools()?;
    let mut combined = Zeroizing::new(Vec::new());
    for pool in &pools {
        for &b in pool {
            if !combined.contains(&b) {
                combined.push(b);
            }
        }
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(rules.length));
    for pool in &pools {
        let idx = uniform_index(pool.len());
        buf.push(pool[idx]);
    }
    while buf.len() < rules.length {
        let idx = uniform_index(combined.len());
        buf.push(combined[idx]);
    }

    // Fisher-Yates shuffle to eliminate predictable class positions.
    for i in (1..buf.len()).rev() {
        let j = uniform_index(i + 1);
        buf.swap(i, j);
    }

    let s = String::from_utf8(buf.to_vec())
        .map_err(|_| TransportError::Unavailable("generated invalid UTF-8 password".to_string()))?;
    Ok(Zeroizing::new(s))
}

fn uniform_index(upper_exclusive: usize) -> usize {
    assert!(upper_exclusive > 0 && upper_exclusive <= u32::MAX as usize);
    let bound = upper_exclusive as u32;
    let limit = u32::MAX - (u32::MAX % bound);
    loop {
        let candidate = OsRng.next_u32();
        if candidate < limit {
            return (candidate % bound) as usize;
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawProvisionConfig {
    #[serde(default)]
    entry: Option<String>,
    body_type: String,
    fields: ProvisionAccountFields,
}

fn is_valid_provision_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Provisions an existing vault account entry non-destructively (matching Linux `account_provision.py`):
/// 1. Validates `body_type`, `fields` (`{"password": "<api_field>", "username"?: "<api_field>"}`),
///    and the protected `https_results` one-time write descriptor.
/// 2. Reads the EXISTING `account_secret` entry's password (and optional username) without generating
///    or overwriting any vault password.
/// 3. Merges the account fields into the descriptor's static JSON/form body (rejecting collisions)
///    and delivers over pinned HTTPS (`execute_https_results_internal`), adding account credentials
///    and the rendered request body to `extra_forbidden` so they can never echo back in `data`.
pub async fn provision_account(
    request: &AccountProvisionRequest,
    cache: &SessionLoginCache,
    trust: &TlsTrustOptions,
) -> Result<AccountProvisionResponse, TransportError> {
    let parsed_cfg: RawProvisionConfig = serde_json::from_value(request.provision.clone())
        .map_err(|e| TransportError::InvalidUsage(format!("invalid provision config: {e}")))?;

    if let Some(entry_id) = &parsed_cfg.entry {
        if entry_id.trim().is_empty() || entry_id.len() > 128 {
            return Err(TransportError::InvalidUsage(
                "invalid provision entry identifier".to_string(),
            ));
        }
    }

    let body_type = parsed_cfg.body_type.trim().to_ascii_lowercase();
    if body_type != "json" && body_type != "form" {
        return Err(TransportError::InvalidUsage(
            "provision body_type must be 'json' or 'form'".to_string(),
        ));
    }

    if !is_valid_provision_field_name(&parsed_cfg.fields.password) {
        return Err(TransportError::InvalidUsage(
            "Bind the account password and optional username to named fields.".to_string(),
        ));
    }
    let mut target_fields_lower = BTreeSet::new();
    target_fields_lower.insert(parsed_cfg.fields.password.to_ascii_lowercase());
    if let Some(ref uname_field) = parsed_cfg.fields.username {
        if !is_valid_provision_field_name(uname_field) {
            return Err(TransportError::InvalidUsage(
                "Bind the account password and optional username to named fields.".to_string(),
            ));
        }
        if !target_fields_lower.insert(uname_field.to_ascii_lowercase()) {
            return Err(TransportError::InvalidUsage(
                "Use a one-time write with unassigned account body fields.".to_string(),
            ));
        }
    }

    let origin_dest = Destination::parse_https_origin(&request.origin)
        .map_err(|e| TransportError::InvalidUsage(format!("invalid provision origin: {e}")))?;

    // Check descriptor validity and prevent field collision before delivering.
    let result_req_preview = HttpsResultRequest {
        origin: origin_dest.url(),
        certificate_sha256: request.certificate_sha256.clone(),
        pinned_certificates: request.pinned_certificates.clone(),
        descriptor: request.descriptor.clone(),
        upload: None,
        session_cache_key: None,
        vault_id: None,
        entry_id: None,
        use_revision: None,
        allow_username: request.allow_username,
        secret: request.secret.clone(),
    };
    let desc = parse_and_validate_descriptor(&result_req_preview)?;
    let method = desc
        .request
        .method
        .unwrap_or(keeper_core::usage::HttpMethod::Get);
    if !matches!(
        method,
        keeper_core::usage::HttpMethod::Post | keeper_core::usage::HttpMethod::Put
    ) || desc.approve_write_once != Some(true)
    {
        return Err(TransportError::InvalidUsage(
            "Use a one-time write with unassigned account body fields.".to_string(),
        ));
    }

    if body_type == "json" && desc.request.form.is_some()
        || body_type == "form" && desc.request.json.is_some()
    {
        return Err(TransportError::InvalidUsage(
            "Use a one-time write with unassigned account body fields.".to_string(),
        ));
    }

    check_field_collisions(
        &target_fields_lower,
        desc.request.json.as_ref(),
        desc.request.form.as_ref(),
    )?;

    let account = request.account_secret.as_ref().ok_or_else(|| {
        TransportError::InvalidUsage("The stored account fields are unavailable.".to_string())
    })?;

    if account.password.is_empty() || account.password.len() > 4096 {
        return Err(TransportError::InvalidUsage(
            "The stored account fields are unavailable.".to_string(),
        ));
    }
    if parsed_cfg.fields.username.is_some()
        && (account.username.is_empty() || account.username.len() > 4096)
    {
        return Err(TransportError::InvalidUsage(
            "The stored account fields are unavailable.".to_string(),
        ));
    }

    let mut extra_forbidden: Vec<Zeroizing<String>> = Vec::new();
    extra_forbidden.push(account.password.clone());
    if !account.username.is_empty() {
        extra_forbidden.push(Zeroizing::new(account.username.clone()));
        extra_forbidden.push(Zeroizing::new(format!(
            "{}:{}",
            account.username,
            account.password.as_str()
        )));
    }
    for v in &account.forbidden_variants {
        if !v.is_empty() {
            extra_forbidden.push(Zeroizing::new(v.clone()));
        }
    }

    let (body_override, rendered_body_text) = build_provision_body_override(
        &body_type,
        &parsed_cfg.fields,
        desc.request.json.as_ref(),
        desc.request.form.as_ref(),
        account,
    )?;
    if !rendered_body_text.is_empty() {
        extra_forbidden.push(rendered_body_text);
    }

    let deliver_req = HttpsResultRequest {
        origin: origin_dest.url(),
        certificate_sha256: request.certificate_sha256.clone(),
        pinned_certificates: request.pinned_certificates.clone(),
        descriptor: request.descriptor.clone(),
        upload: None,
        session_cache_key: None,
        vault_id: None,
        entry_id: None,
        use_revision: None,
        allow_username: request.allow_username,
        secret: request.secret.clone(),
    };

    let resp = execute_https_results_internal(
        &deliver_req,
        cache,
        trust,
        Some(body_override),
        &extra_forbidden,
    )
    .await?;

    Ok(AccountProvisionResponse {
        generated_password: Zeroizing::new(String::new()),
        payload: resp.payload,
    })
}

fn check_field_collisions(
    target_fields_lower: &BTreeSet<String>,
    desc_json: Option<&Value>,
    desc_form: Option<&BTreeMap<String, String>>,
) -> Result<(), TransportError> {
    if let Some(Value::Object(static_obj)) = desc_json {
        for key in static_obj.keys() {
            if target_fields_lower.contains(&key.to_ascii_lowercase()) {
                return Err(TransportError::InvalidUsage(format!(
                    "provision field '{key}' collides with descriptor json field"
                )));
            }
        }
    }
    if let Some(static_form) = desc_form {
        for key in static_form.keys() {
            if target_fields_lower.contains(&key.to_ascii_lowercase()) {
                return Err(TransportError::InvalidUsage(format!(
                    "provision field '{key}' collides with descriptor form field"
                )));
            }
        }
    }
    Ok(())
}

fn build_provision_body_override(
    body_type: &str,
    fields: &ProvisionAccountFields,
    desc_json: Option<&Value>,
    desc_form: Option<&BTreeMap<String, String>>,
    account: &SecretMaterial,
) -> Result<(BodyOverride, Zeroizing<String>), TransportError> {
    if body_type == "json" {
        let mut json_map = match desc_json {
            Some(Value::Object(map)) => map.clone(),
            None => Map::new(),
            _ => {
                return Err(TransportError::InvalidUsage(
                    "Provisioning JSON descriptor body must be a JSON object.".to_string(),
                ));
            }
        };
        json_map.insert(
            fields.password.clone(),
            Value::String(account.password.to_string()),
        );
        if let Some(ref uname_field) = fields.username {
            json_map.insert(uname_field.clone(), Value::String(account.username.clone()));
        }
        let val = Value::Object(json_map);
        let serialized =
            Zeroizing::new(serde_json::to_string(&val).map_err(|e| {
                TransportError::InvalidUsage(format!("JSON serialization error: {e}"))
            })?);
        if serialized.len() > keeper_core::usage::HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        Ok((BodyOverride::Json(val), serialized))
    } else {
        let mut form_map: BTreeMap<String, Zeroizing<String>> = desc_form
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
                    .collect()
            })
            .unwrap_or_default();
        form_map.insert(fields.password.clone(), account.password.clone());
        if let Some(ref uname_field) = fields.username {
            form_map.insert(
                uname_field.clone(),
                Zeroizing::new(account.username.clone()),
            );
        }
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &form_map {
            ser.append_pair(k, v);
        }
        let encoded = Zeroizing::new(ser.finish());
        if encoded.len() > keeper_core::usage::HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        Ok((BodyOverride::Form(form_map), encoded))
    }
}
