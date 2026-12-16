//! Additive beacon token rotation (PHAROS-358).
//!
//! An operator stages the SHA-256 of a host's next beacon token in a small
//! root-owned file named by `PHAROS_BEACON_TOKEN_ROTATION_FILE`. While the hash
//! is staged, `/report` accepts the host's current token and the staged one.
//! The first report that presents the staged token makes it the host's only
//! token in the store, so the old token stops working from that moment on.
//!
//! The file holds hashes only, never a token. Pharos never writes it, never
//! returns it and never logs its contents or its path. A missing file means no
//! rotation is staged. A file that is unsafe or malformed stages nothing, so
//! only the stored tokens keep working.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

pub(crate) const ROTATION_FILE_ENV: &str = "PHAROS_BEACON_TOKEN_ROTATION_FILE";
pub(crate) const ROTATION_SCHEMA: &str = "inspr.pharos.beacon-token-rotation.v1";
const MAX_ROTATION_FILE_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationFile {
    schema: String,
    pending: BTreeMap<String, String>,
}

/// Why a rotation file stages nothing. Carries no path and no content.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RotationFileError {
    Unavailable,
    Unsafe,
    Malformed,
}

impl std::fmt::Display for RotationFileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "unavailable",
            Self::Unsafe => {
                "not a regular file owned by root or this user, or writable by group or others"
            }
            Self::Malformed => "malformed",
        })
    }
}

/// The staged token hash for `host`, if the file stages one.
pub(crate) fn staged_hash(path: &Path, host: &str) -> Result<Option<String>, RotationFileError> {
    let pending = load(path)?;
    Ok(pending.get(host).cloned())
}

fn load(path: &Path) -> Result<BTreeMap<String, String>, RotationFileError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err(RotationFileError::Unavailable),
    }
    let bytes = crate::probe_support::read_trusted_runtime_file(
        path,
        MAX_ROTATION_FILE_BYTES,
        0o022,
        false,
    )
    .ok_or(RotationFileError::Unsafe)?;
    parse(&bytes)
}

fn parse(bytes: &[u8]) -> Result<BTreeMap<String, String>, RotationFileError> {
    let file: RotationFile =
        serde_json::from_slice(bytes).map_err(|_| RotationFileError::Malformed)?;
    if file.schema != ROTATION_SCHEMA {
        return Err(RotationFileError::Malformed);
    }
    if file
        .pending
        .iter()
        .any(|(host, hash)| !valid_host_name(host) || !valid_sha256_hex(hash))
    {
        return Err(RotationFileError::Malformed);
    }
    Ok(file.pending)
}

fn valid_host_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn doc(pending: serde_json::Value) -> Vec<u8> {
        serde_json::json!({ "schema": ROTATION_SCHEMA, "pending": pending })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_valid_file_stages_hashes_by_host() {
        let pending = parse(&doc(
            serde_json::json!({ "ares": HASH_A, "hermes-2.lan": HASH_A }),
        ))
        .expect("valid rotation file");
        assert_eq!(pending.get("ares").map(String::as_str), Some(HASH_A));
        assert_eq!(pending.len(), 2);
        assert!(parse(&doc(serde_json::json!({}))).unwrap().is_empty());
    }

    #[test]
    fn any_invalid_entry_stages_nothing() {
        for bad in [
            doc(serde_json::json!({ "ares": HASH_A.to_uppercase() })),
            doc(serde_json::json!({ "ares": &HASH_A[1..] })),
            doc(serde_json::json!({ "ares": format!("{HASH_A}0") })),
            doc(serde_json::json!({ "ares": "pharos_not_a_hash" })),
            doc(serde_json::json!({ "ares": HASH_A, "": HASH_A })),
            doc(serde_json::json!({ "ares": HASH_A, "bad host": HASH_A })),
            doc(serde_json::json!({ "ares": 1 })),
            serde_json::json!({ "schema": "other", "pending": {} })
                .to_string()
                .into_bytes(),
            serde_json::json!({ "schema": ROTATION_SCHEMA, "pending": {}, "extra": 1 })
                .to_string()
                .into_bytes(),
            serde_json::json!({ "pending": {} })
                .to_string()
                .into_bytes(),
            b"not json".to_vec(),
        ] {
            assert_eq!(parse(&bad), Err(RotationFileError::Malformed));
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_custody_is_checked_and_a_missing_file_stages_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "pharos-rotation-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let missing = directory.join("missing.json");
        assert_eq!(staged_hash(&missing, "ares"), Ok(None));

        let good = directory.join("good.json");
        std::fs::write(&good, doc(serde_json::json!({ "ares": HASH_A }))).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(staged_hash(&good, "ares"), Ok(Some(HASH_A.to_string())));
        assert_eq!(staged_hash(&good, "hermes"), Ok(None));

        let writable = directory.join("writable.json");
        std::fs::write(&writable, doc(serde_json::json!({ "ares": HASH_A }))).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            staged_hash(&writable, "ares"),
            Err(RotationFileError::Unsafe)
        );

        let link = directory.join("link.json");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert_eq!(staged_hash(&link, "ares"), Err(RotationFileError::Unsafe));

        let empty = directory.join("empty.json");
        std::fs::write(&empty, b"").unwrap();
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(staged_hash(&empty, "ares"), Err(RotationFileError::Unsafe));

        std::fs::remove_dir_all(&directory).unwrap();
    }
}
