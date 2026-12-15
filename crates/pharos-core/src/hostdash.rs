//! Host-reported service verdicts. This is intentionally a small closed
//! contract: no web targets, raw checks, free-form explanations or probe results.

use std::collections::BTreeSet;

use icu_properties::{
    props::{GeneralCategory, GeneralCategoryGroup},
    CodePointMapData,
};
use serde::{Deserialize, Serialize};

use crate::{safe_observation_text, valid_canonical_hostname, UnixSeconds, MAX_UNIX_TIMESTAMP};

pub const HOSTDASH_SCHEMA: &str = "inspr.hostdash.services.v1";
pub const MAX_HOSTDASH_BYTES: usize = 64 * 1024;
pub const HOSTDASH_TTL_SECS: UnixSeconds = 300;
const MAX_FUTURE_SECS: UnixSeconds = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostdashSnapshot {
    pub schema: String,
    pub host: String,
    /// Original source time. An authenticated heartbeat must never renew it.
    pub generated: UnixSeconds,
    /// Display order is part of the snapshot.
    pub services: Vec<HostdashService>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostdashService {
    pub id: String,
    pub group: String,
    pub name: String,
    pub state: HostdashState,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostdashState {
    Running,
    /// A successful last run is distinct from a running service.
    Ok,
    Stopped,
    Fault,
    Muted,
    Unknown,
}

impl HostdashSnapshot {
    pub fn is_fresh(&self, now: UnixSeconds) -> bool {
        (1..=MAX_UNIX_TIMESTAMP).contains(&self.generated)
            && (-MAX_FUTURE_SECS..HOSTDASH_TTL_SECS).contains(&now.saturating_sub(self.generated))
    }

    pub fn validate_for(&self, host: &str) -> Result<(), &'static str> {
        if self.schema != HOSTDASH_SCHEMA
            || self.host != host
            || !valid_canonical_hostname(host)
            || !(1..=MAX_UNIX_TIMESTAMP).contains(&self.generated)
            || !(1..=128).contains(&self.services.len())
        {
            return Err("invalid HostDash snapshot");
        }
        let mut ids = BTreeSet::new();
        for service in &self.services {
            if !service.id.strip_prefix("svc-").is_some_and(|id| {
                id.len() == 16
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            }) || !ids.insert(&service.id)
                || !valid_label(&service.name)
                || !valid_label(&service.group)
            {
                return Err("invalid HostDash service");
            }
        }
        Ok(())
    }
}

fn valid_label(text: &str) -> bool {
    if text.len() > 96 || !safe_observation_text(text) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("api_key")
        || lower.split(' ').any(|word| {
            ["pat_", "sk-", "ghp_", "github_pat_", "xoxb-"]
                .into_iter()
                .any(|prefix| word.starts_with(prefix))
        })
    {
        return false;
    }
    // Same letter, mark, number and punctuation set as the HostDash exporter.
    let categories = CodePointMapData::<GeneralCategory>::new();
    let allowed = GeneralCategoryGroup::Letter
        .union(GeneralCategoryGroup::Mark)
        .union(GeneralCategoryGroup::Number);
    text.chars()
        .all(|c| " ._-'()&+".contains(c) || allowed.contains(categories.get(c)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        HostReport, HOST_REPORT_SCHEMA, HOST_REPORT_VERSION, SUPPORTED_HOST_REPORT_CONTRACTS,
    };
    use serde_json::json;

    fn sample() -> HostdashSnapshot {
        serde_json::from_value(json!({
            "schema": HOSTDASH_SCHEMA, "host":"node-a", "generated": 1000,
            "services":[{"id":"svc-0123456789abcdef","group":"Web & Cache", "name":"Cache", "state":"running"}]
        })).unwrap()
    }

    #[test]
    fn only_a_current_report_can_carry_service_lights() {
        let mut report: HostReport = serde_json::from_value(json!({
            "schema":HOST_REPORT_SCHEMA, "version":HOST_REPORT_VERSION,
            "name":"node-a","role":"server","is_nix":true,"heartbeat_interval_secs":60,
            "freshness":{"applicable":true},"hostdash":sample()
        }))
        .unwrap();
        report.validate_contract().unwrap();
        for (schema, version) in SUPPORTED_HOST_REPORT_CONTRACTS {
            report.schema = schema.to_string();
            report.version = version;
            assert_eq!(report.validate_contract().is_ok(), version >= 8);
        }
        report.name = "node-b".into();
        assert!(report.validate_contract().is_err());
    }

    #[test]
    fn a_heartbeat_never_renews_a_snapshot() {
        let board = sample();
        for (now, fresh) in [
            (879, false),
            (880, true),
            (1299, true),
            (1300, false),
            (i64::MAX, false),
            (i64::MIN, false),
        ] {
            assert_eq!(board.is_fresh(now), fresh);
        }
        for generated in [0, -1, i64::MAX] {
            let board = HostdashSnapshot {
                generated,
                ..sample()
            };
            assert!(!board.is_fresh(generated));
            assert!(board.validate_for("node-a").is_err());
        }
    }

    #[test]
    fn closed_schema_and_labels() {
        let valid = sample();
        valid.validate_for("node-a").unwrap();
        assert!(valid.validate_for("node-b").is_err());
        for v in ["stopped", "fault", "muted", "unknown", "running", "ok"] {
            let state: HostdashState = serde_json::from_value(json!(v)).unwrap();
            assert_eq!(serde_json::to_value(state).unwrap(), json!(v));
        }
        for (path, value) in [
            ("/services/0/state", json!("up")),
            ("/generated", json!("1000")),
            ("/generated", json!(42.1)),
        ] {
            let mut board = serde_json::to_value(&valid).unwrap();
            *board.pointer_mut(path).unwrap() = value;
            assert!(serde_json::from_value::<HostdashSnapshot>(board).is_err());
        }
        for pointer in ["", "/services/0"] {
            let mut board = serde_json::to_value(&valid).unwrap();
            board.pointer_mut(pointer).unwrap()["url"] = json!("redacted");
            assert!(serde_json::from_value::<HostdashSnapshot>(board).is_err());
        }
        for label in [
            "Home – Page",
            " ",
            " padded",
            "stale ",
            "a\nb",
            "a\u{202e}b",
            "a\0b",
            "<b>",
            "https://example.test",
            "foo/bar",
            "a@b",
            "Bearer value",
            "label api_key",
            "Password",
            "demo sk-value",
            &"ä".repeat(49),
        ] {
            assert!(!valid_label(label));
        }
        for label in [
            "Example.net",
            "Büro & Café",
            "Caf\u{301}e",
            "Timer (A+B)",
            "sys_unit",
            &"ä".repeat(48),
        ] {
            assert!(valid_label(label));
        }
    }

    #[test]
    fn requires_unique_stable_ids_and_bounded_service_count() {
        let mut board = sample();
        board.schema.push('x');
        assert!(board.validate_for("node-a").is_err());
        let mut board = sample();
        for id in [
            "svc-123",
            "svc-0123456789abcdeA",
            "svc-0123456789abcdef0",
            "0123456789abcdef",
        ] {
            board.services[0].id = id.into();
            assert!(board.validate_for("node-a").is_err());
        }
        board.services.clear();
        assert!(board.validate_for("node-a").is_err());
        let item = sample().services.pop().unwrap();
        for n in 0..128 {
            board.services.push(HostdashService {
                id: format!("svc-{n:016x}"),
                ..item.clone()
            });
        }
        board.validate_for("node-a").unwrap();
        board.services.push(item);
        assert!(board.validate_for("node-a").is_err());
        board.services.pop();
        board.services[0] = board.services[1].clone();
        assert!(board.validate_for("node-a").is_err());
    }
}
