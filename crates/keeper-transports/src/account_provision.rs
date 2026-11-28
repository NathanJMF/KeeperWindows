//! Random password generation and HTTPS account provisioning delivery.

use std::collections::BTreeMap;

use keeper_core::origin::Destination;
use keeper_core::totp::validate_custom_attr_name;
use serde::Deserialize;
use serde_json::{Map, Value};
use ssh_key::rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::contract::{
    AccountProvisionRequest, AccountProvisionResponse, HttpsResultRequest, SecretMaterial,
    TransportError,
};
use crate::https::render_template_string;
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
    entry: Option<String>,
    body_type: String,
    fields: Map<String, Value>,
    #[serde(default)]
    rules: Option<PasswordRules>,
}

/// Provisions a new account password:
/// 1. Validates provisioning fields, character-set rules, and target write descriptor.
/// 2. Generates a fresh CSPRNG password (`Zeroizing<String>`).
/// 3. Sends the registration payload over pinned HTTPS (`execute_https_results_internal`),
///    scrubbing both existing secrets and the generated password from any returned payload.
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

    if parsed_cfg.fields.is_empty() || parsed_cfg.fields.len() > 16 {
        return Err(TransportError::InvalidUsage(
            "provision fields must contain 1 to 16 entries".to_string(),
        ));
    }

    let origin_dest = Destination::parse_https_origin(&request.origin).map_err(|e| {
        TransportError::InvalidUsage(format!("invalid provision origin: {e}"))
    })?;

    // Check descriptor validity and prevent field collision before generating/delivering.
    let result_req_preview = HttpsResultRequest {
        origin: origin_dest.url(),
        certificate_sha256: request.certificate_sha256.clone(),
        pinned_certificates: request.pinned_certificates.clone(),
        descriptor: request.descriptor.clone(),
        upload: None,
        session_cache_key: None,
        secret: request.secret.clone(),
    };
    let desc = parse_and_validate_descriptor(&result_req_preview)?;
    let method = desc.request.method.unwrap_or(keeper_core::usage::HttpMethod::Post);
    if !matches!(
        method,
        keeper_core::usage::HttpMethod::Post
            | keeper_core::usage::HttpMethod::Put
            | keeper_core::usage::HttpMethod::Patch
    ) {
        return Err(TransportError::InvalidUsage(
            "account provisioning endpoint must use POST, PUT, or PATCH".to_string(),
        ));
    }

    check_field_collisions(&parsed_cfg.fields, desc.request.json.as_ref(), desc.request.form.as_ref())?;

    let rules = parsed_cfg.rules.unwrap_or_default();
    let generated_password = generate_password(&rules)?;

    let body_override = build_provision_body_override(
        &body_type,
        &parsed_cfg.fields,
        &request.secret,
        &generated_password,
    )?;

    // Ensure the underlying descriptor uses a write method if `method` was omitted.
    let mut normalized_descriptor = request.descriptor.clone();
    if let Some(req_obj) = normalized_descriptor
        .as_object_mut()
        .and_then(|root| root.get_mut("request"))
        .and_then(Value::as_object_mut)
    {
        if !req_obj.contains_key("method") {
            req_obj.insert("method".to_string(), Value::String("POST".to_string()));
        }
    }

    let deliver_req = HttpsResultRequest {
        origin: origin_dest.url(),
        certificate_sha256: request.certificate_sha256.clone(),
        pinned_certificates: request.pinned_certificates.clone(),
        descriptor: normalized_descriptor,
        upload: None,
        session_cache_key: None,
        secret: request.secret.clone(),
    };

    let extra_forbidden = [generated_password.clone()];
    let resp = execute_https_results_internal(
        &deliver_req,
        cache,
        trust,
        Some(body_override),
        &extra_forbidden,
    )
    .await?;

    Ok(AccountProvisionResponse {
        generated_password,
        payload: resp.payload,
    })
}

fn check_field_collisions(
    fields: &Map<String, Value>,
    desc_json: Option<&Value>,
    desc_form: Option<&BTreeMap<String, String>>,
) -> Result<(), TransportError> {
    if let Some(Value::Object(static_obj)) = desc_json {
        for key in fields.keys() {
            if static_obj.contains_key(key) {
                return Err(TransportError::InvalidUsage(format!(
                    "provision field '{key}' collides with descriptor json field"
                )));
            }
        }
    }
    if let Some(static_form) = desc_form {
        for key in fields.keys() {
            if static_form.contains_key(key) {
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
    fields: &Map<String, Value>,
    secret: &SecretMaterial,
    generated_password: &Zeroizing<String>,
) -> Result<BodyOverride, TransportError> {
    let mut temp_secret = secret.clone();
    temp_secret.password = generated_password.clone();

    let mut uses_password = false;
    let mut json_map = Map::new();
    let mut form_map = BTreeMap::new();

    for (field_name, raw_spec) in fields {
        if field_name.is_empty() || field_name.len() > 128 {
            return Err(TransportError::InvalidUsage(
                "invalid provision field name".to_string(),
            ));
        }

        let spec_str = raw_spec.as_str().ok_or_else(|| {
            TransportError::InvalidUsage(format!(
                "provision field '{field_name}' mapping must be a string"
            ))
        })?;

        let rendered: Zeroizing<String> = match spec_str {
            "username" => Zeroizing::new(secret.username.clone()),
            "password" => {
                uses_password = true;
                generated_password.clone()
            }
            "totp" => secret.totp_code.clone().ok_or_else(|| {
                TransportError::InvalidUsage("TOTP requested but entry has no TOTP".to_string())
            })?,
            _ if spec_str.starts_with("attr.") && !spec_str.contains("{{") => {
                let attr_name = &spec_str["attr.".len()..];
                validate_custom_attr_name(attr_name).map_err(|_| {
                    TransportError::InvalidUsage(format!(
                        "invalid custom attribute name '{attr_name}'"
                    ))
                })?;
                secret
                    .custom_attributes
                    .get(attr_name)
                    .cloned()
                    .ok_or_else(|| {
                        TransportError::InvalidUsage(format!(
                            "custom attribute '{attr_name}' is not present on entry"
                        ))
                    })?
            }
            _ => {
                if spec_str.contains("{{password}}") {
                    uses_password = true;
                }
                render_template_string(spec_str, &temp_secret)?
            }
        };

        if body_type == "json" {
            json_map.insert(field_name.clone(), Value::String(rendered.to_string()));
        } else {
            form_map.insert(field_name.clone(), rendered);
        }
    }

    if !uses_password {
        return Err(TransportError::InvalidUsage(
            "account provision fields must reference 'password' or '{{password}}'".to_string(),
        ));
    }

    if body_type == "json" {
        Ok(BodyOverride::Json(Value::Object(json_map)))
    } else {
        Ok(BodyOverride::Form(form_map))
    }
}
