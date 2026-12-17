//! A browser preference only. The host store and machine routes never consult it.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::durable_file::{atomic_write_json, load_optional_json};

type HiddenHosts = BTreeMap<String, BTreeSet<String>>;

pub(super) struct Visibility {
    path: Option<PathBuf>,
    // None means unreadable. Show all hosts and never overwrite a damaged file.
    hosts: Mutex<Option<HiddenHosts>>,
}

impl Visibility {
    pub(super) fn new(db: Option<&Path>) -> Self {
        let path = db.map(|db| {
            let mut path = db.as_os_str().to_owned();
            path.push(".visibility.json");
            PathBuf::from(path)
        });
        let hosts = match path.as_deref().map(load_optional_json).transpose() {
            Ok(data) => Some(data.flatten().unwrap_or_default()),
            Err(_) => {
                tracing::warn!("Host preferences unavailable, showing the entire fleet");
                None
            }
        };
        Self {
            path,
            hosts: Mutex::new(hosts),
        }
    }

    pub(super) fn hidden(&self, owner: &str) -> Option<BTreeSet<String>> {
        let hosts = self.hosts.lock().ok()?;
        Some(hosts.as_ref()?.get(owner).cloned().unwrap_or_default())
    }

    // Explicit, idempotent actions. Edits from two tabs cannot undo each other.
    pub(super) fn set_hidden(&self, owner: &str, host: &str, hide: bool) -> Result<(), ()> {
        let mut guard = self.hosts.lock().map_err(|_| ())?;
        let current = guard.as_mut().ok_or(())?;
        let mut next = current.clone();
        let names = next.entry(owner.to_owned()).or_default();
        if hide {
            names.insert(host.to_owned());
        } else {
            names.remove(host);
            if names.is_empty() {
                next.remove(owner);
            }
        }
        if *current == next {
            return Ok(());
        }
        if let Some(path) = &self.path {
            if let Err(error) = atomic_write_json(path, &next) {
                if error.final_file_replaced() {
                    *current = next;
                }
                return Err(());
            }
        }
        *current = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn separate_operators_restart_and_safe_storage_failure() {
        let dir = std::env::temp_dir().join(format!(
            "pharos-visibility-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let db = dir.join("hosts.json");
        let prefs = dir.join("hosts.json.visibility.json");
        let state = Visibility::new(Some(&db));
        state.set_hidden("first", "ares", true).unwrap();
        state.set_hidden("second", "atlas", true).unwrap();
        state.set_hidden("first", "ares", true).unwrap();
        let reopened = Visibility::new(Some(&db));
        assert_eq!(
            reopened.hidden("first").unwrap(),
            BTreeSet::from(["ares".into()])
        );
        assert_eq!(
            reopened.hidden("second").unwrap(),
            BTreeSet::from(["atlas".into()])
        );
        assert!(!db.exists());
        reopened.set_hidden("first", "ares", false).unwrap();
        assert!(Visibility::new(Some(&db))
            .hidden("first")
            .unwrap()
            .is_empty());
        fs::write(&prefs, "invalid").unwrap();
        let broken = Visibility::new(Some(&db));
        assert!(broken.hidden("first").is_none());
        assert!(broken.set_hidden("first", "atlas", true).is_err());
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "invalid");
        fs::remove_file(&prefs).unwrap();
        let locked = Visibility::new(Some(&db));
        fs::create_dir(&prefs).unwrap();
        assert!(locked.set_hidden("first", "atlas", true).is_err());
        assert!(locked.hidden("first").unwrap().is_empty());
        fs::remove_dir(&prefs).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
