//! KDBX4 `<Entry><Binary>` attachment preservation and fail-closed save verification.
//!
//! `keepass` 0.8.21 preserves KDBX4 `header_attachments` on save, but omits `<Binary>`
//! elements inside `<Entry>` when dumping XML. This module post-processes freshly-saved
//! in-memory KDBX4 bytes to re-inject each entry's `<Binary><Key>...</Key><Value Ref="..."/></Binary>`
//! references into the inner XML without touching any inner-cipher-protected `<Value Protected="True">`
//! fields, re-encrypts the outer payload with a fresh random IV, and verifies round-trip integrity
//! fail-closed before any save is returned or committed.

use std::collections::HashMap;
use std::io::{Read, Write};

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use cipher::block_padding::Pkcs7;
use cipher::{BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use twofish::Twofish;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult};

const KDBX4_SIG1: u32 = 0x9AA2_D903;
const KDBX4_SIG2: u32 = 0xB54B_FB67;

const HEADER_END: u8 = 0;
const HEADER_OUTER_ENCRYPTION_ID: u8 = 2;
const HEADER_COMPRESSION_ID: u8 = 3;
const HEADER_MASTER_SEED: u8 = 4;
const HEADER_ENCRYPTION_IV: u8 = 7;
const HEADER_KDF_PARAMS: u8 = 11;

const INNER_HEADER_END: u8 = 0;

const CIPHERSUITE_AES256: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CIPHERSUITE_TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];
const CIPHERSUITE_CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];

const KDF_AES_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_AES_KDBX4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

#[derive(Clone, Copy)]
enum OuterCipher {
    Aes256,
    Twofish,
    ChaCha20,
}

#[derive(Clone, Copy)]
enum CompressionMode {
    None,
    GZip,
}

enum KdfParams {
    Aes {
        seed: Vec<u8>,
        rounds: u64,
    },
    Argon2 {
        algorithm: Algorithm,
        salt: Vec<u8>,
        memory: u64,
        iterations: u64,
        parallelism: u32,
        version: Version,
    },
}

struct ParsedOuterHeader {
    header_end: usize,
    outer_cipher: OuterCipher,
    compression: CompressionMode,
    master_seed: Vec<u8>,
    outer_iv_offset: usize,
    outer_iv: Vec<u8>,
    kdf: KdfParams,
}

/// All `<Binary><Key>...</Key><Value Ref="..."/></Binary>` references across a KDBX4 vault,
/// covering both active entries and `<History>` snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct VaultBinaryRefs {
    /// Active `<Entry><Binary>` references keyed by entry UUID.
    pub active: HashMap<Uuid, Vec<(String, String)>>,
    /// Historical `<History><Entry><Binary>` references keyed by `(entry_uuid, last_modification_time)`.
    /// KeePass historical snapshots preserve their `<LastModificationTime>` immutably across saves.
    pub history: HashMap<(Uuid, String), Vec<(String, String)>>,
}

impl VaultBinaryRefs {
    pub fn is_empty(&self) -> bool {
        self.active.is_empty() && self.history.is_empty()
    }
}

/// Post-processes freshly-dumped KDBX4 bytes to inject both active and historical
/// `<Entry><Binary>` references into the XML payload and re-encrypts the outer payload
/// with a fresh random IV.
pub(crate) fn inject_binary_refs_into_kdbx4(
    kdbx4_bytes: &[u8],
    password: Option<&str>,
    keyfile_bytes: Option<&[u8]>,
    binary_refs: &VaultBinaryRefs,
) -> VaultResult<Zeroizing<Vec<u8>>> {
    if binary_refs.is_empty() {
        return Ok(Zeroizing::new(kdbx4_bytes.to_vec()));
    }

    let hdr = parse_outer_header(kdbx4_bytes)?;
    let header_data = &kdbx4_bytes[..hdr.header_end];
    let header_sha256 = kdbx4_bytes
        .get(hdr.header_end..hdr.header_end + 32)
        .ok_or_else(|| VaultError::SaveFailed("Truncated KDBX4 header SHA-256.".to_string()))?;
    let header_hmac = kdbx4_bytes
        .get(hdr.header_end + 32..hdr.header_end + 64)
        .ok_or_else(|| VaultError::SaveFailed("Truncated KDBX4 header HMAC.".to_string()))?;
    let hmac_stream = kdbx4_bytes
        .get(hdr.header_end + 64..)
        .ok_or_else(|| VaultError::SaveFailed("Truncated KDBX4 HMAC block stream.".to_string()))?;

    if Sha256::digest(header_data).as_slice() != header_sha256 {
        return Err(VaultError::SaveFailed(
            "KDBX4 header SHA-256 mismatch during attachment preservation.".to_string(),
        ));
    }

    let composite_key = compute_composite_key(password, keyfile_bytes)?;
    let transformed_key = run_kdf(&hdr.kdf, &composite_key)?;

    let mut master_key_hasher = Sha256::new();
    master_key_hasher.update(&hdr.master_seed);
    master_key_hasher.update(*transformed_key);
    let master_key = Zeroizing::new(master_key_hasher.finalize().to_vec());

    let mut hmac_key_hasher = Sha512::new();
    hmac_key_hasher.update(&hdr.master_seed);
    hmac_key_hasher.update(*transformed_key);
    hmac_key_hasher.update([0x01u8]);
    let hmac_key = Zeroizing::new(hmac_key_hasher.finalize().to_vec());

    let header_hmac_key = hmac_block_key(u64::MAX, &hmac_key);
    if calculate_hmac_sha256(&[header_data], header_hmac_key.as_slice()).as_slice() != header_hmac {
        return Err(VaultError::SaveFailed(
            "KDBX4 header HMAC mismatch during attachment preservation.".to_string(),
        ));
    }

    let payload_encrypted = read_hmac_block_stream(hmac_stream, &hmac_key)?;
    let payload_compressed = Zeroizing::new(decrypt_outer(
        hdr.outer_cipher,
        &master_key,
        &hdr.outer_iv,
        &payload_encrypted,
    )?);
    let payload = Zeroizing::new(decompress_payload(hdr.compression, &payload_compressed)?);

    let inner_header_end = find_inner_header_end(&payload)?;
    let inner_header = &payload[..inner_header_end];
    let xml_bytes = &payload[inner_header_end..];
    let xml_str = std::str::from_utf8(xml_bytes)
        .map_err(|e| VaultError::SaveFailed(format!("Invalid UTF-8 in KDBX4 XML: {e}")))?;

    let patched_xml = Zeroizing::new(inject_entry_binary_refs_xml(xml_str, binary_refs));

    let mut new_payload =
        Zeroizing::new(Vec::with_capacity(inner_header.len() + patched_xml.len()));
    new_payload.extend_from_slice(inner_header);
    new_payload.extend_from_slice(patched_xml.as_bytes());

    let new_compressed = Zeroizing::new(compress_payload(hdr.compression, &new_payload)?);

    // Use a fresh outer IV so we never publish two ciphertexts under the same (key, IV).
    let mut new_outer_iv = vec![0u8; hdr.outer_iv.len()];
    OsRng.fill_bytes(&mut new_outer_iv);

    let mut new_header_data = header_data.to_vec();
    new_header_data[hdr.outer_iv_offset..hdr.outer_iv_offset + new_outer_iv.len()]
        .copy_from_slice(&new_outer_iv);

    let new_header_sha256 = Sha256::digest(&new_header_data);
    let new_header_hmac = calculate_hmac_sha256(&[&new_header_data], header_hmac_key.as_slice());

    let new_encrypted = encrypt_outer(
        hdr.outer_cipher,
        &master_key,
        &new_outer_iv,
        &new_compressed,
    )?;
    let new_hmac_stream = write_hmac_block_stream(&new_encrypted, &hmac_key);

    let mut out = Zeroizing::new(Vec::with_capacity(
        new_header_data.len() + 64 + new_hmac_stream.len(),
    ));
    out.extend_from_slice(&new_header_data);
    out.extend_from_slice(&new_header_sha256);
    out.extend_from_slice(&new_header_hmac);
    out.extend_from_slice(&new_hmac_stream);
    Ok(out)
}

/// Injects `<Binary><Key>...</Key><Value Ref="..."/></Binary>` children into both active
/// `<Entry>` elements (keyed by `<UUID>`) and `<History><Entry>` elements (keyed by
/// `(UUID, LastModificationTime)`).
pub(crate) fn inject_entry_binary_refs_xml(xml: &str, refs: &VaultBinaryRefs) -> String {
    if refs.is_empty() {
        return xml.to_owned();
    }

    let extra_cap = (refs.active.len() + refs.history.len()) * 96;
    let mut out = String::with_capacity(xml.len() + extra_cap);
    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    let mut stack: Vec<String> = Vec::new();
    let mut history_depth: usize = 0;
    // (entry_uuid, last_modification_time, already_injected, is_history)
    let mut entry_stack: Vec<(Option<Uuid>, Option<String>, bool, bool)> = Vec::new();

    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else {
            out.push_str(&xml[pos..]);
            break;
        };
        let text = &xml[pos..pos + lt_rel];
        if let Some(top_tag) = stack.last() {
            if top_tag == "UUID" && stack.len() >= 2 && stack[stack.len() - 2] == "Entry" {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
                        if let Ok(uuid) = Uuid::from_slice(&raw) {
                            if let Some(current) = entry_stack.last_mut() {
                                current.0 = Some(uuid);
                            }
                        }
                    }
                }
            } else if top_tag == "LastModificationTime"
                && stack.len() >= 3
                && stack[stack.len() - 2] == "Times"
                && stack[stack.len() - 3] == "Entry"
            {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Some(current) = entry_stack.last_mut() {
                        current.1 = Some(trimmed.to_owned());
                    }
                }
            }
        }
        out.push_str(text);
        pos += lt_rel;

        if xml[pos..].starts_with("<!--") {
            if let Some(end) = xml[pos + 4..].find("-->") {
                let end_pos = pos + 4 + end + 3;
                out.push_str(&xml[pos..end_pos]);
                pos = end_pos;
                continue;
            } else {
                out.push_str(&xml[pos..]);
                break;
            }
        }
        if xml[pos..].starts_with("<?") {
            if let Some(end) = xml[pos + 2..].find("?>") {
                let end_pos = pos + 2 + end + 2;
                out.push_str(&xml[pos..end_pos]);
                pos = end_pos;
                continue;
            } else {
                out.push_str(&xml[pos..]);
                break;
            }
        }
        if xml[pos..].starts_with("<![CDATA[") {
            if let Some(end) = xml[pos + 9..].find("]]>") {
                let end_pos = pos + 9 + end + 3;
                out.push_str(&xml[pos..end_pos]);
                pos = end_pos;
                continue;
            } else {
                out.push_str(&xml[pos..]);
                break;
            }
        }

        let Some(gt_rel) = xml[pos + 1..].find('>') else {
            out.push_str(&xml[pos..]);
            break;
        };
        let tag_end = pos + 1 + gt_rel + 1;
        let full_tag = &xml[pos..tag_end];
        let raw_tag = xml[pos + 1..pos + 1 + gt_rel].trim();
        pos = tag_end;

        if raw_tag.is_empty() || raw_tag.starts_with('!') {
            out.push_str(full_tag);
            continue;
        }

        if let Some(end_name) = raw_tag.strip_prefix('/') {
            let name = end_name.trim();
            if name == "Entry" {
                if let Some((maybe_uuid, maybe_mod_time, injected, is_history)) = entry_stack.pop()
                {
                    if !injected {
                        if let Some(uuid) = maybe_uuid {
                            if is_history {
                                let key = (uuid, maybe_mod_time.unwrap_or_default());
                                if let Some(list) = refs.history.get(&key) {
                                    append_binary_list(&mut out, list);
                                }
                            } else if let Some(list) = refs.active.get(&uuid) {
                                append_binary_list(&mut out, list);
                            }
                        }
                    }
                }
            }
            if stack.last().map(String::as_str) == Some(name) {
                stack.pop();
            }
            if name == "History" && history_depth > 0 {
                history_depth -= 1;
            }
            out.push_str(full_tag);
            continue;
        }

        let self_closing = raw_tag.ends_with('/');
        let inner = if self_closing {
            raw_tag[..raw_tag.len() - 1].trim()
        } else {
            raw_tag
        };
        let tag_name = match inner.find(char::is_whitespace) {
            Some(idx) => &inner[..idx],
            None => inner,
        };

        if tag_name == "History" {
            // Inject active entry's <Binary> elements right before its <History> block.
            if history_depth == 0 && stack.last().map(String::as_str) == Some("Entry") {
                if let Some((maybe_uuid, _, injected, is_history)) = entry_stack.last_mut() {
                    if !*injected && !*is_history {
                        if let Some(uuid) = *maybe_uuid {
                            if let Some(list) = refs.active.get(&uuid) {
                                append_binary_list(&mut out, list);
                            }
                        }
                        *injected = true;
                    }
                }
            }
            if !self_closing {
                history_depth += 1;
                stack.push(tag_name.to_string());
            }
            out.push_str(full_tag);
            continue;
        }

        if tag_name == "Entry" && !self_closing {
            entry_stack.push((None, None, false, history_depth > 0));
        }
        if !self_closing {
            stack.push(tag_name.to_string());
        }
        out.push_str(full_tag);
    }

    out
}

fn append_binary_list(out: &mut String, refs: &[(String, String)]) {
    for (key, ref_id) in refs {
        out.push_str("<Binary><Key>");
        push_xml_escaped(out, key);
        out.push_str("</Key><Value Ref=\"");
        push_xml_escaped(out, ref_id);
        out.push_str("\" /></Binary>");
    }
}

fn push_xml_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

fn parse_outer_header(data: &[u8]) -> VaultResult<ParsedOuterHeader> {
    if data.len() < 12 {
        return Err(VaultError::SaveFailed(
            "KDBX4 buffer too short.".to_string(),
        ));
    }
    let sig1 = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let sig2 = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let major = u16::from_le_bytes(data[10..12].try_into().unwrap());
    if sig1 != KDBX4_SIG1 || sig2 != KDBX4_SIG2 || major != 4 {
        return Err(VaultError::SaveFailed(
            "Expected KDBX4 header during attachment preservation.".to_string(),
        ));
    }

    let mut pos = 12usize;
    let mut outer_cipher: Option<OuterCipher> = None;
    let mut compression: Option<CompressionMode> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv_offset: Option<usize> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf: Option<KdfParams> = None;

    loop {
        if pos + 5 > data.len() {
            return Err(VaultError::SaveFailed(
                "Truncated KDBX4 outer header TLV.".to_string(),
            ));
        }
        let tag = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let val_start = pos + 5;
        let val_end = val_start
            .checked_add(len)
            .ok_or_else(|| VaultError::SaveFailed("KDBX4 header length overflow.".to_string()))?;
        if val_end > data.len() {
            return Err(VaultError::SaveFailed(
                "Truncated KDBX4 outer header field.".to_string(),
            ));
        }
        let val = &data[val_start..val_end];
        pos = val_end;

        match tag {
            HEADER_END => break,
            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(if val == CIPHERSUITE_AES256 {
                    OuterCipher::Aes256
                } else if val == CIPHERSUITE_TWOFISH {
                    OuterCipher::Twofish
                } else if val == CIPHERSUITE_CHACHA20 {
                    OuterCipher::ChaCha20
                } else {
                    return Err(VaultError::SaveFailed(
                        "Unsupported KDBX4 outer cipher suite.".to_string(),
                    ));
                });
            }
            HEADER_COMPRESSION_ID => {
                if val.len() != 4 {
                    return Err(VaultError::SaveFailed(
                        "Invalid KDBX4 compression field.".to_string(),
                    ));
                }
                compression = Some(match u32::from_le_bytes(val.try_into().unwrap()) {
                    0 => CompressionMode::None,
                    1 => CompressionMode::GZip,
                    _ => {
                        return Err(VaultError::SaveFailed(
                            "Unsupported KDBX4 compression suite.".to_string(),
                        ))
                    }
                });
            }
            HEADER_MASTER_SEED => master_seed = Some(val.to_vec()),
            HEADER_ENCRYPTION_IV => {
                outer_iv_offset = Some(val_start);
                outer_iv = Some(val.to_vec());
            }
            HEADER_KDF_PARAMS => {
                kdf = Some(parse_kdf_variant_dict(val)?);
            }
            _ => {}
        }
    }

    Ok(ParsedOuterHeader {
        header_end: pos,
        outer_cipher: outer_cipher
            .ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 outer cipher.".to_string()))?,
        compression: compression
            .ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 compression.".to_string()))?,
        master_seed: master_seed
            .ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 master seed.".to_string()))?,
        outer_iv_offset: outer_iv_offset
            .ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 outer IV.".to_string()))?,
        outer_iv: outer_iv
            .ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 outer IV.".to_string()))?,
        kdf: kdf.ok_or_else(|| VaultError::SaveFailed("Missing KDBX4 KDF params.".to_string()))?,
    })
}

fn parse_kdf_variant_dict(buf: &[u8]) -> VaultResult<KdfParams> {
    if buf.len() < 2 {
        return Err(VaultError::SaveFailed(
            "Truncated KDBX4 KDF variant dictionary.".to_string(),
        ));
    }
    let mut pos = 2usize; // skip version
    let mut uuid: Option<Vec<u8>> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut rounds: Option<u64> = None;
    let mut memory: Option<u64> = None;
    let mut iterations: Option<u64> = None;
    let mut parallelism: Option<u32> = None;
    let mut version: Option<u32> = None;

    while pos < buf.len() {
        let vtype = buf[pos];
        pos += 1;
        if vtype == 0 {
            break;
        }
        if pos + 4 > buf.len() {
            return Err(VaultError::SaveFailed(
                "Truncated variant dict key length.".to_string(),
            ));
        }
        let klen = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + klen + 4 > buf.len() {
            return Err(VaultError::SaveFailed(
                "Truncated variant dict key.".to_string(),
            ));
        }
        let key = std::str::from_utf8(&buf[pos..pos + klen]).map_err(|_| {
            VaultError::SaveFailed("Invalid UTF-8 in variant dict key.".to_string())
        })?;
        pos += klen;
        let vlen = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + vlen > buf.len() {
            return Err(VaultError::SaveFailed(
                "Truncated variant dict value.".to_string(),
            ));
        }
        let val = &buf[pos..pos + vlen];
        pos += vlen;

        match (key, vtype) {
            ("$UUID", 0x42) => uuid = Some(val.to_vec()),
            ("S", 0x42) => salt = Some(val.to_vec()),
            ("R", 0x05) if val.len() == 8 => {
                rounds = Some(u64::from_le_bytes(val.try_into().unwrap()))
            }
            ("M", 0x05) if val.len() == 8 => {
                memory = Some(u64::from_le_bytes(val.try_into().unwrap()))
            }
            ("I", 0x05) if val.len() == 8 => {
                iterations = Some(u64::from_le_bytes(val.try_into().unwrap()))
            }
            ("P", 0x04) if val.len() == 4 => {
                parallelism = Some(u32::from_le_bytes(val.try_into().unwrap()))
            }
            ("V", 0x04) if val.len() == 4 => {
                version = Some(u32::from_le_bytes(val.try_into().unwrap()))
            }
            _ => {}
        }
    }

    let uuid = uuid.ok_or_else(|| VaultError::SaveFailed("Missing KDF UUID.".to_string()))?;
    let salt = salt.ok_or_else(|| VaultError::SaveFailed("Missing KDF salt.".to_string()))?;

    if uuid.as_slice() == KDF_ARGON2 || uuid.as_slice() == KDF_ARGON2ID {
        let algorithm = if uuid.as_slice() == KDF_ARGON2ID {
            Algorithm::Argon2id
        } else {
            Algorithm::Argon2d
        };
        let ver = match version
            .ok_or_else(|| VaultError::SaveFailed("Missing Argon2 version.".to_string()))?
        {
            0x10 => Version::V0x10,
            0x13 => Version::V0x13,
            _ => {
                return Err(VaultError::SaveFailed(
                    "Unsupported Argon2 version.".to_string(),
                ))
            }
        };
        Ok(KdfParams::Argon2 {
            algorithm,
            salt,
            memory: memory
                .ok_or_else(|| VaultError::SaveFailed("Missing Argon2 memory.".to_string()))?,
            iterations: iterations
                .ok_or_else(|| VaultError::SaveFailed("Missing Argon2 iterations.".to_string()))?,
            parallelism: parallelism
                .ok_or_else(|| VaultError::SaveFailed("Missing Argon2 parallelism.".to_string()))?,
            version: ver,
        })
    } else if uuid.as_slice() == KDF_AES_KDBX4 || uuid.as_slice() == KDF_AES_KDBX3 {
        Ok(KdfParams::Aes {
            seed: salt,
            rounds: rounds
                .ok_or_else(|| VaultError::SaveFailed("Missing AES KDF rounds.".to_string()))?,
        })
    } else {
        Err(VaultError::SaveFailed(
            "Unsupported KDBX4 KDF UUID.".to_string(),
        ))
    }
}

fn find_inner_header_end(payload: &[u8]) -> VaultResult<usize> {
    let mut pos = 0usize;
    loop {
        if pos + 5 > payload.len() {
            return Err(VaultError::SaveFailed(
                "Truncated KDBX4 inner header.".to_string(),
            ));
        }
        let tag = payload[pos];
        let len = u32::from_le_bytes(payload[pos + 1..pos + 5].try_into().unwrap()) as usize;
        pos = pos
            .checked_add(5 + len)
            .ok_or_else(|| VaultError::SaveFailed("KDBX4 inner header overflow.".to_string()))?;
        if pos > payload.len() {
            return Err(VaultError::SaveFailed(
                "Truncated KDBX4 inner header entry.".to_string(),
            ));
        }
        if tag == INNER_HEADER_END {
            return Ok(pos);
        }
    }
}

fn compute_composite_key(
    password: Option<&str>,
    keyfile_bytes: Option<&[u8]>,
) -> VaultResult<Zeroizing<[u8; 32]>> {
    let mut hasher = Sha256::new();
    let mut any = false;
    if let Some(pw) = password {
        let pw_hash = Sha256::digest(pw.as_bytes());
        hasher.update(pw_hash);
        any = true;
    }
    if let Some(kf) = keyfile_bytes {
        let kf_elem = Zeroizing::new(parse_keyfile_element(kf));
        hasher.update(&*kf_elem);
        any = true;
    }
    if !any {
        return Err(VaultError::InvalidCredentials);
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Matches `keepass-0.8.21/src/key/mod.rs:parse_keyfile`.
fn parse_keyfile_element(buffer: &[u8]) -> Vec<u8> {
    if let Some(v) = parse_xml_keyfile(buffer) {
        v
    } else if buffer.len() == 32 {
        buffer.to_vec()
    } else if buffer.len() == 64 {
        if let Ok(decoded) = hex::decode(buffer) {
            decoded
        } else {
            Sha256::digest(buffer).to_vec()
        }
    } else {
        Sha256::digest(buffer).to_vec()
    }
}

fn parse_xml_keyfile(xml: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(xml).ok()?;
    let trimmed = text.trim();
    if !trimmed.contains("<KeyFile") || !trimmed.contains("<Data") {
        return None;
    }
    // Extract <Version> inside <Meta> if present, and <Data ...>...</Data> inside <Key>.
    let version = extract_simple_tag_text(trimmed, "Version");
    let data = extract_simple_tag_text(trimmed, "Data")?;
    if version.as_deref().map(str::trim) == Some("2.0") {
        let hex_clean: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Ok(decoded) = hex::decode(&hex_clean) {
            return Some(decoded);
        }
        return Some(data.as_bytes().to_vec());
    }
    let b64_clean: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64_clean.as_bytes()) {
        Some(decoded)
    } else {
        Some(data.as_bytes().to_vec())
    }
}

fn extract_simple_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let start = xml.find(&open_prefix)?;
    let after_open = &xml[start + open_prefix.len()..];
    // Ensure tag boundary (space, '>', or '/')
    let next_ch = after_open.chars().next()?;
    if next_ch != '>' && !next_ch.is_ascii_whitespace() {
        return None;
    }
    let gt = after_open.find('>')?;
    let body_start = &after_open[gt + 1..];
    let end = body_start.find(&close_tag)?;
    Some(body_start[..end].to_owned())
}

fn run_kdf(kdf: &KdfParams, composite_key: &[u8; 32]) -> VaultResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    match kdf {
        KdfParams::Argon2 {
            algorithm,
            salt,
            memory,
            iterations,
            parallelism,
            version,
        } => {
            let mem_kib = u32::try_from(*memory / 1024)
                .map_err(|_| VaultError::SaveFailed("Argon2 memory out of range.".to_string()))?;
            let time_cost = u32::try_from(*iterations).map_err(|_| {
                VaultError::SaveFailed("Argon2 iterations out of range.".to_string())
            })?;
            let params = Params::new(mem_kib, time_cost, *parallelism, Some(32))
                .map_err(|e| VaultError::SaveFailed(format!("Invalid Argon2 params: {e}")))?;
            let argon2 = Argon2::new(*algorithm, *version, params);
            argon2
                .hash_password_into(composite_key, salt, &mut *out)
                .map_err(|e| VaultError::SaveFailed(format!("Argon2 KDF failed: {e}")))?;
        }
        KdfParams::Aes { seed, rounds } => {
            if seed.len() != 32 {
                return Err(VaultError::SaveFailed(
                    "Invalid AES KDF seed length.".to_string(),
                ));
            }
            let cipher = Aes256::new_from_slice(seed)
                .map_err(|e| VaultError::SaveFailed(format!("AES KDF init failed: {e}")))?;
            let mut b1 = aes::Block::clone_from_slice(&composite_key[..16]);
            let mut b2 = aes::Block::clone_from_slice(&composite_key[16..]);
            for _ in 0..*rounds {
                cipher.encrypt_block(&mut b1);
                cipher.encrypt_block(&mut b2);
            }
            let mut hasher = Sha256::new();
            hasher.update(b1);
            hasher.update(b2);
            out.copy_from_slice(&hasher.finalize());
        }
    }
    Ok(out)
}

fn hmac_block_key(block_index: u64, hmac_key: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    out
}

fn calculate_hmac_sha256(parts: &[&[u8]], key: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn read_hmac_block_stream(data: &[u8], hmac_key: &[u8]) -> VaultResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut block_index = 0u64;
    while pos < data.len() {
        let block_hmac = data
            .get(pos..pos + 32)
            .ok_or_else(|| VaultError::SaveFailed("Truncated HMAC block.".to_string()))?;
        let size_bytes = data
            .get(pos + 32..pos + 36)
            .ok_or_else(|| VaultError::SaveFailed("Truncated HMAC block size.".to_string()))?;
        let size = u32::from_le_bytes(size_bytes.try_into().unwrap()) as usize;
        let block = data
            .get(pos + 36..pos + 36 + size)
            .ok_or_else(|| VaultError::SaveFailed("Truncated HMAC block payload.".to_string()))?;

        let key = hmac_block_key(block_index, hmac_key);
        let idx_bytes = block_index.to_le_bytes();
        let expected = calculate_hmac_sha256(&[&idx_bytes, size_bytes, block], key.as_slice());
        if expected.as_slice() != block_hmac {
            return Err(VaultError::SaveFailed(
                "HMAC block mismatch during attachment preservation.".to_string(),
            ));
        }
        pos += 36 + size;
        block_index += 1;
        if size == 0 {
            break;
        }
        out.extend_from_slice(block);
    }
    Ok(out)
}

fn write_hmac_block_stream(data: &[u8], hmac_key: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 1024 * 1024;
    let mut out = Vec::with_capacity(data.len() + 72);
    let mut pos = 0usize;
    let mut block_index = 0u64;

    while pos < data.len() {
        let size = (data.len() - pos).min(BLOCK_SIZE);
        let block = &data[pos..pos + size];
        let size_bytes = (size as u32).to_le_bytes();
        let idx_bytes = block_index.to_le_bytes();
        let key = hmac_block_key(block_index, hmac_key);
        let mac = calculate_hmac_sha256(&[&idx_bytes, &size_bytes, block], key.as_slice());
        out.extend_from_slice(&mac);
        out.extend_from_slice(&size_bytes);
        out.extend_from_slice(block);
        pos += size;
        block_index += 1;
    }

    // Final empty terminating block.
    let size_bytes = 0u32.to_le_bytes();
    let idx_bytes = block_index.to_le_bytes();
    let key = hmac_block_key(block_index, hmac_key);
    let mac = calculate_hmac_sha256(&[&idx_bytes, &size_bytes, &[]], key.as_slice());
    out.extend_from_slice(&mac);
    out.extend_from_slice(&size_bytes);
    out
}

fn decrypt_outer(
    cipher: OuterCipher,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> VaultResult<Vec<u8>> {
    match cipher {
        OuterCipher::Aes256 => {
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|e| VaultError::SaveFailed(format!("AES decrypt init failed: {e}")))?;
            let mut buf = ciphertext.to_vec();
            let plain = dec
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|e| VaultError::SaveFailed(format!("AES decrypt failed: {e}")))?;
            let len = plain.len();
            buf.truncate(len);
            Ok(buf)
        }
        OuterCipher::Twofish => {
            let dec = cbc::Decryptor::<Twofish>::new_from_slices(key, iv)
                .map_err(|e| VaultError::SaveFailed(format!("Twofish decrypt init failed: {e}")))?;
            let mut buf = ciphertext.to_vec();
            let plain = dec
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|e| VaultError::SaveFailed(format!("Twofish decrypt failed: {e}")))?;
            let len = plain.len();
            buf.truncate(len);
            Ok(buf)
        }
        OuterCipher::ChaCha20 => {
            let mut dec = chacha20::ChaCha20::new_from_slices(key, iv).map_err(|e| {
                VaultError::SaveFailed(format!("ChaCha20 decrypt init failed: {e}"))
            })?;
            let mut buf = ciphertext.to_vec();
            dec.apply_keystream(&mut buf);
            Ok(buf)
        }
    }
}

fn encrypt_outer(
    cipher: OuterCipher,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> VaultResult<Vec<u8>> {
    match cipher {
        OuterCipher::Aes256 => {
            let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|e| VaultError::SaveFailed(format!("AES encrypt init failed: {e}")))?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        OuterCipher::Twofish => {
            let enc = cbc::Encryptor::<Twofish>::new_from_slices(key, iv)
                .map_err(|e| VaultError::SaveFailed(format!("Twofish encrypt init failed: {e}")))?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        OuterCipher::ChaCha20 => {
            let mut enc = chacha20::ChaCha20::new_from_slices(key, iv).map_err(|e| {
                VaultError::SaveFailed(format!("ChaCha20 encrypt init failed: {e}"))
            })?;
            let mut buf = plaintext.to_vec();
            enc.apply_keystream(&mut buf);
            Ok(buf)
        }
    }
}

fn decompress_payload(mode: CompressionMode, data: &[u8]) -> VaultResult<Vec<u8>> {
    match mode {
        CompressionMode::None => Ok(data.to_vec()),
        CompressionMode::GZip => {
            let mut decoder = GzDecoder::new(data);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| VaultError::SaveFailed(format!("GZip decompress failed: {e}")))?;
            Ok(out)
        }
    }
}

fn compress_payload(mode: CompressionMode, data: &[u8]) -> VaultResult<Vec<u8>> {
    match mode {
        CompressionMode::None => Ok(data.to_vec()),
        CompressionMode::GZip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(data)
                .map_err(|e| VaultError::SaveFailed(format!("GZip compress failed: {e}")))?;
            encoder
                .finish()
                .map_err(|e| VaultError::SaveFailed(format!("GZip finish failed: {e}")))
        }
    }
}
