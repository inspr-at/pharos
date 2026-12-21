//! A browser preference only. The host store and machine routes never consult it.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::durable_file::{atomic_write_json, load_optional_json, sync_parent, DurableFileError};

type HiddenHosts = BTreeMap<String, BTreeSet<String>>;

struct Preferences {
    hosts: HiddenHosts,
    sync_pending: bool,
}

pub(super) struct Visibility {
    path: Option<PathBuf>,
    // None means unreadable. Show all hosts and never overwrite a damaged file.
    preferences: Mutex<Option<Preferences>>,
}

fn load(path: &Path) -> Option<HiddenHosts> {
    match load_optional_json(path) {
        Ok(data) => Some(data.unwrap_or_default()),
        Err(error) => {
            // Serde's type errors can quote the offending value.
            let cause = match error {
                DurableFileError::Decode(error) if error.is_data() => format!(
                    "unexpected JSON type at line {} column {}",
                    error.line(),
                    error.column()
                ),
                _ => error.to_string(),
            };
            tracing::warn!(path = %path.display(), %cause, "Host preferences unavailable, showing the entire fleet");
            None
        }
    }
}

impl Visibility {
    pub(super) fn new(db: Option<&Path>) -> Self {
        let path = db.map(|db| {
            let mut path = db.as_os_str().to_owned();
            path.push(".visibility.json");
            PathBuf::from(path)
        });
        let hosts = path
            .as_deref()
            .map_or_else(|| Some(HiddenHosts::new()), load);
        Self {
            path,
            preferences: Mutex::new(hosts.map(|hosts| Preferences {
                hosts,
                sync_pending: false,
            })),
        }
    }

    pub(super) fn hidden(&self, owner: &str) -> Option<BTreeSet<String>> {
        let guard = self.preferences.lock().ok()?;
        let current = guard.as_ref()?;
        Some(current.hosts.get(owner).cloned().unwrap_or_default())
    }

    // Explicit, idempotent actions. Edits from two tabs cannot undo each other.
    pub(super) fn set_hidden(&self, owner: &str, host: &str, hide: bool) -> Result<(), ()> {
        let mut guard = self.preferences.lock().map_err(|_| ())?;
        let current = guard.as_mut().ok_or(())?;
        let mut next = current.hosts.clone();
        let names = next.entry(owner.to_owned()).or_default();
        if hide {
            names.insert(host.to_owned());
        } else {
            names.remove(host);
            if names.is_empty() {
                next.remove(owner);
            }
        }
        if let Some(path) = &self.path {
            if current.hosts == next {
                // A failed directory sync leaves the rename visible. A retry
                // must confirm it even though the preference already matches.
                if current.sync_pending {
                    sync_parent(path).map_err(|_| ())?;
                    current.sync_pending = false;
                }
                return Ok(());
            }
            if let Err(error) = atomic_write_json(path, &next) {
                if error.final_file_replaced() {
                    current.hosts = next;
                    current.sync_pending = true;
                }
                return Err(());
            }
        }
        current.hosts = next;
        current.sync_pending = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn directory() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pharos-visibility-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn identical_retry_must_confirm_the_directory_sync() {
        let dir = directory();
        let db = dir.join("hosts.json");
        let mut state = Visibility::new(Some(&db));
        state.set_hidden("first", "ares", true).unwrap();
        // Model the visible rename with its parent still unconfirmed.
        let preferences = state.preferences.get_mut().unwrap();
        preferences.as_mut().unwrap().sync_pending = true;
        let moved = dir.with_extension("moved");
        fs::rename(&dir, &moved).unwrap();
        for _ in 0..2 {
            assert!(state.set_hidden("first", "ares", true).is_err());
        }
        fs::rename(&moved, &dir).unwrap();
        state.set_hidden("first", "ares", true).unwrap();
        fs::remove_file(dir.join("hosts.json.visibility.json")).unwrap();
        fs::remove_dir(&dir).unwrap();
        state.set_hidden("first", "ares", true).unwrap();
    }

    #[test]
    fn warnings_identify_the_file_and_cause_without_quoting_values() {
        let dir = directory();
        let prefs = dir.join("hosts.json.visibility.json");
        let log = dir.join("warnings");
        let file = fs::File::create(&log).unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || file.try_clone().unwrap())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for contents in [
                r#"{"first":"example-value"}"#,
                r#"{"first":["example-value"]"#,
            ] {
                fs::write(&prefs, contents).unwrap();
                assert!(load(&prefs).is_none());
            }
            assert!(load(&dir).is_none());
        });
        let warnings = fs::read_to_string(&log).unwrap();
        assert!(warnings.contains(&prefs.display().to_string()));
        assert!(warnings.contains("unexpected JSON type at line"));
        assert!(warnings.contains("EOF while parsing an object"));
        assert!(warnings.contains("durable file read failed"));
        assert!(!warnings.contains("example-value"));
        fs::remove_file(log).unwrap();
        fs::remove_file(prefs).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn separate_operators_restart_and_safe_storage_failure() {
        let dir = directory();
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
