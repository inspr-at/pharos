//! pharos-beacon — per-host agent (PHAROS-6 / PHAROS-15).
//!
//! Computes this host's Nix freshness (flake.lock age + commits behind nixcfg)
//! and reports it to pharosd. With PHAROS_INTERVAL set it loops as a recurring
//! service; otherwise it reports once and exits.
//!
//! Env: PHAROS_URL (required pharosd base),
//!      PHAROS_HOSTDASH_FILE (optional host service snapshot),
//!      PHAROS_INTERVAL (secs; loop if set), NIXCFG_DIR (flake checkout;
//!      auto-detected otherwise), PHAROS_HOSTNAME / PHAROS_ROLE (overrides),
//!      PHAROS_NIX_DEPLOYMENT_EVIDENCE_FILE (active-generation evidence),
//!      PHAROS_DEPLOYED_ARTIFACT_CONTAINER (allowlisted running container),
//!      PHAROS_DEPLOYED_ARTIFACT_RELEASE_ENVELOPE_FILE (digest-bound release tuple),
//!      PHAROS_NIXCFG_REMOTE_URL / PHAROS_NIXCFG_REMOTE_REF (authoritative Git),
//!      PHAROS_NIXPKGS_CHANNEL_BASE_URL (authoritative channel publication),
//!      PHAROS_NIXPKGS_REMOTE_URL (legacy/custom authoritative Git fallback),
//!      PHAROS_TOKEN / PHAROS_TOKEN_FILE (per-host bearer token from /register),
//!      PHAROS_BACKUP_MODE (auto/off/restic/status-file/command),
//!      PHAROS_SERVICE_OBSERVATION_MODE (auto/off/compose; fixed local probe).

mod hostdash;

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pharos_core::{
    classify_image_identity, configured_container_matches_measurement,
    evidence_from_running_container, parse_approved_release_envelope,
    parse_image_descriptor_format, parse_running_container_format,
    resolve_config_digest_from_image_archive, valid_allowlisted_container_ref,
    BackupConfiguredState, BackupEngine, BackupObservation, BackupPostureState, BackupRunState,
    DeployedArtifactEvidence, GitRevisionRelation, HostLocation, HostLocationSource,
    HostPreferences, HostPreferencesRegistry, HostReport, ImageConfigDigestCache,
    ImageIdentityClass, KernelPosture, NixDeploymentEvidence, NixFreshness, NixcfgGitComparison,
    NixpkgsGitComparison, NixpkgsInputFreshness, NixpkgsRevisionRelation, ServiceObservation,
    ServiceObservationState, HOST_REPORT_SCHEMA, HOST_REPORT_VERSION,
    IMAGE_DESCRIPTOR_DOCKER_FORMAT, MAX_DEPLOYED_ARTIFACT_EVIDENCE_BYTES,
    MAX_HEARTBEAT_INTERVAL_SECS, MAX_INBOUND_RTT_MS, MAX_SERVICE_OBSERVATIONS,
    MIN_HEARTBEAT_INTERVAL_SECS, RUNNING_CONTAINER_DOCKER_FORMAT,
};
use sha2::{Digest, Sha256};
use url::Url;

const LOCATION_COMMAND_OUTPUT_LIMIT_BYTES: usize = 64 * 1024;
const GIT_COMPARISON_TIMEOUT: Duration = Duration::from_secs(12);
/// What the nixcfg reference clone may hold before it is started afresh. It
/// keeps commits only, about 4 MB for a history of 9,500 commits, and it shares
/// a 32 MB `/tmp` with the container health state (PHAROS-372).
const MAX_REFERENCE_REPO_BYTES: u64 = 8 * 1024 * 1024;
/// How long the comparison rests when the clone does not fit, so the same
/// download does not start again every minute.
const REFERENCE_REPO_PAUSE: Duration = Duration::from_secs(3_600);
/// A download that broke off after this much is not repeated before the pause
/// is over; less than that is tried again in the next cycle.
const MAX_REPEATED_DOWNLOAD_BYTES: u64 = 256 * 1024;
/// Written first into every clone: only a directory with this mark is the
/// beacon's own and may be used or removed.
const REFERENCE_REPO_MARK: &str = "pharos-reference";
const REFERENCE_REPO_PAUSE_MARK: &str = "pharos-paused";
const NIXPKGS_CHANNEL_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_NIXPKGS_REVISION_BYTES: u64 = 128;
const DEFAULT_NIXPKGS_CHANNEL_BASE_URL: &str = "https://channels.nixos.org/";
const OFFICIAL_NIXPKGS_GIT_REMOTE: &str = "https://github.com/NixOS/nixpkgs.git";
const SYSTEM_PROFILES_DIR: &str = "/nix/var/nix/profiles";
const MAX_DEPLOYMENT_EVIDENCE_BYTES: u64 = 4 * 1024;
const MAX_FLAKE_LOCK_BYTES: u64 = 8 * 1024 * 1024;
const BEACON_HEALTH_PATH: &str = "/tmp/pharos-beacon-health-v1";
const BEACON_HEALTH_PATH_ENV: &str = "PHAROS_BEACON_HEALTH_FILE";
const BEACON_HEALTH_STALE_INTERVALS: u64 = 3;
const COMPOSE_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const COMPOSE_COMMAND_OUTPUT_LIMIT_BYTES: usize = 128 * 1024;
const DEPLOYED_ARTIFACT_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const DEPLOYED_ARTIFACT_COMMAND_OUTPUT_LIMIT_BYTES: usize = 4 * 1024;
const DEPLOYED_ARTIFACT_IMAGE_SAVE_TIMEOUT: Duration = Duration::from_secs(15);
const DEPLOYED_ARTIFACT_IMAGE_SAVE_STREAM_LIMIT_BYTES: u64 = 512 * 1024 * 1024;
const IMAGE_CONFIG_CACHE_MAX_ENTRIES: usize = 32;
const DEFAULT_SERVICE_OBSERVATION_INTERVAL_SECS: u64 = 300;
const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";
const COMPOSE_DOCKER_FORMAT: &str = "{{.Label \"com.docker.compose.project\"}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.oneoff\"}}\t{{.State}}\t{{.Status}}";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReportEndpoint {
    request_url: String,
    safe_origin: String,
}

fn report_endpoint(raw: &str) -> Result<ReportEndpoint, &'static str> {
    let mut base = Url::parse(raw.trim()).map_err(|_| "invalid_url")?;
    if !matches!(base.scheme(), "http" | "https")
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("unsafe_url");
    }
    if !base.path().ends_with('/') {
        let mut path = base.path().to_string();
        path.push('/');
        base.set_path(&path);
    }
    let endpoint = base.join("report").map_err(|_| "invalid_url")?;
    Ok(ReportEndpoint {
        request_url: endpoint.as_str().to_string(),
        safe_origin: endpoint.origin().ascii_serialization(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestDeadlines {
    connect: Duration,
    read: Duration,
    write: Duration,
    overall: Duration,
}

impl RequestDeadlines {
    fn for_cadence(cadence_secs: u64) -> Result<Self, &'static str> {
        if !(MIN_HEARTBEAT_INTERVAL_SECS..=MAX_HEARTBEAT_INTERVAL_SECS).contains(&cadence_secs) {
            return Err("invalid_cadence");
        }
        let overall_secs = cadence_secs.saturating_sub(1).min(15);
        Ok(Self {
            connect: Duration::from_secs(overall_secs.min(5)),
            read: Duration::from_secs(overall_secs.min(10)),
            write: Duration::from_secs(overall_secs.min(10)),
            overall: Duration::from_secs(overall_secs),
        })
    }

    fn agent(self) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_connect(Some(self.connect))
            .timeout_send_request(Some(self.write))
            .timeout_send_body(Some(self.write))
            .timeout_recv_response(Some(self.read))
            .timeout_recv_body(Some(self.read))
            .timeout_global(Some(self.overall))
            .max_redirects(0)
            .build()
            .into()
    }
}

fn retry_delay(cadence_secs: u64, consecutive_failures: u32, jitter_seed: u64) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(6);
    let base_millis = 1_000_u64
        .saturating_mul(1_u64 << exponent)
        .min(cadence_secs.saturating_mul(500).max(1_000));
    let jitter_window = (base_millis / 2).max(1);
    let cap_millis = cadence_secs.saturating_mul(1_000).saturating_sub(1);
    Duration::from_millis(
        base_millis
            .saturating_add(jitter_seed % jitter_window)
            .min(cap_millis),
    )
}

fn report_failure_delay(
    failure: ReportFailure,
    cadence_secs: u64,
    consecutive_failures: u32,
    jitter_seed: u64,
) -> Option<Duration> {
    (failure.disposition == ReportFailureDisposition::Retryable)
        .then(|| retry_delay(cadence_secs, consecutive_failures, jitter_seed))
}

fn jitter_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
        ^ u64::from(std::process::id())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportFailureDisposition {
    Retryable,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportFailureCode {
    LocalContract,
    Dns,
    Tls,
    Timeout,
    Connection,
    Transport,
    HttpContract,
    HttpAuthentication,
    HttpRetired,
    HttpRetryable,
    HttpRejected,
}

impl ReportFailureCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::LocalContract => "local.contract",
            Self::Dns => "transport.dns",
            Self::Tls => "transport.tls",
            Self::Timeout => "transport.timeout",
            Self::Connection => "transport.connection",
            Self::Transport => "transport.other",
            Self::HttpContract => "http.contract",
            Self::HttpAuthentication => "http.authentication",
            Self::HttpRetired => "http.retired",
            Self::HttpRetryable => "http.retryable",
            Self::HttpRejected => "http.rejected",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "local.contract" => Self::LocalContract,
            "transport.dns" => Self::Dns,
            "transport.tls" => Self::Tls,
            "transport.timeout" => Self::Timeout,
            "transport.connection" => Self::Connection,
            "transport.other" => Self::Transport,
            "http.contract" => Self::HttpContract,
            "http.authentication" => Self::HttpAuthentication,
            "http.retired" => Self::HttpRetired,
            "http.retryable" => Self::HttpRetryable,
            "http.rejected" => Self::HttpRejected,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReportFailure {
    code: ReportFailureCode,
    http_status: Option<u16>,
    disposition: ReportFailureDisposition,
}

impl ReportFailure {
    fn local_contract() -> Self {
        Self {
            code: ReportFailureCode::LocalContract,
            http_status: None,
            disposition: ReportFailureDisposition::Terminal,
        }
    }

    fn from_http_status(status: u16) -> Self {
        let (code, disposition) = match status {
            400 | 409 | 422 => (
                ReportFailureCode::HttpContract,
                ReportFailureDisposition::Terminal,
            ),
            401 | 403 => (
                ReportFailureCode::HttpAuthentication,
                ReportFailureDisposition::Terminal,
            ),
            410 => (
                ReportFailureCode::HttpRetired,
                ReportFailureDisposition::Terminal,
            ),
            408 | 425 | 429 | 500..=599 => (
                ReportFailureCode::HttpRetryable,
                ReportFailureDisposition::Retryable,
            ),
            _ => (
                ReportFailureCode::HttpRejected,
                ReportFailureDisposition::Terminal,
            ),
        };
        Self {
            code,
            http_status: Some(status),
            disposition,
        }
    }

    fn from_ureq(error: &ureq::Error) -> Self {
        if let ureq::Error::StatusCode(status) = error {
            return Self::from_http_status(*status);
        }
        let code = match error {
            ureq::Error::HostNotFound => ReportFailureCode::Dns,
            ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::TlsRequired => {
                ReportFailureCode::Tls
            }
            ureq::Error::Timeout(_) => ReportFailureCode::Timeout,
            ureq::Error::ConnectionFailed => ReportFailureCode::Connection,
            ureq::Error::Io(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                ) =>
            {
                ReportFailureCode::Connection
            }
            ureq::Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                ReportFailureCode::Timeout
            }
            _ => ReportFailureCode::Transport,
        };
        Self {
            code,
            http_status: None,
            disposition: ReportFailureDisposition::Retryable,
        }
    }

    fn owner(self) -> &'static str {
        match self.code {
            ReportFailureCode::LocalContract | ReportFailureCode::HttpContract => {
                "Pharos release owner"
            }
            ReportFailureCode::HttpAuthentication => "beacon credential owner",
            ReportFailureCode::HttpRetired => "fleet configuration owner",
            ReportFailureCode::Dns
            | ReportFailureCode::Tls
            | ReportFailureCode::Timeout
            | ReportFailureCode::Connection
            | ReportFailureCode::Transport => "host network owner",
            ReportFailureCode::HttpRetryable => "Pharos service owner",
            ReportFailureCode::HttpRejected => "Pharos access owner",
        }
    }

    fn next_step(self) -> &'static str {
        match self.code {
            ReportFailureCode::LocalContract => "update or repair the beacon report producer",
            ReportFailureCode::HttpContract => {
                "update the beacon and receiver to compatible releases"
            }
            ReportFailureCode::HttpAuthentication => "rotate or reissue the host credential",
            ReportFailureCode::HttpRetired => {
                "choose governed host re-enrolment or remove the retired beacon declaration"
            }
            ReportFailureCode::Dns => "restore control-plane name resolution",
            ReportFailureCode::Tls => "repair the control-plane TLS trust path",
            ReportFailureCode::Timeout | ReportFailureCode::Connection => {
                "restore connectivity to the control plane"
            }
            ReportFailureCode::Transport => "check the host-to-control-plane network path",
            ReportFailureCode::HttpRetryable => "wait for the bounded automatic retry",
            ReportFailureCode::HttpRejected => "review the host access policy",
        }
    }

    fn diagnostic(self) -> String {
        let status = self
            .http_status
            .map(|status| format!("; HTTP {status}"))
            .unwrap_or_default();
        format!(
            "reason_code={}{}; owner={}; next={}",
            self.code.as_str(),
            status,
            self.owner(),
            self.next_step()
        )
    }
}

#[cfg(target_os = "linux")]
fn systemd_notify(message: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let Some(socket_name) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let socket_name = socket_name.as_encoded_bytes();
    let Ok(socket) = UnixDatagram::unbound() else {
        return;
    };
    if let Some(abstract_name) = socket_name.strip_prefix(b"@") {
        if let Ok(address) = SocketAddr::from_abstract_name(abstract_name) {
            let _ = socket.send_to_addr(message.as_bytes(), &address);
        }
    } else if let Ok(path) = std::str::from_utf8(socket_name) {
        let _ = socket.send_to(message.as_bytes(), path);
    }
}

#[cfg(not(target_os = "linux"))]
fn systemd_notify(_message: &str) {}

fn publish_report_failure(
    health_path: &Path,
    generation: Option<&ProcessGeneration>,
    last_success_at: Option<i64>,
    failure: ReportFailure,
) {
    let diagnostic = failure.diagnostic();
    systemd_notify(&format!("STATUS=Report failed; {diagnostic}"));
    eprintln!("pharos-beacon: report failed ({diagnostic})");
    if generation.is_some_and(|generation| {
        write_beacon_failure(health_path, last_success_at, generation, failure).is_err()
    }) {
        eprintln!("pharos-beacon: could not publish the report failure to container health");
    }
}

fn hold_terminal_report_failure(cadence_secs: u64, failure: ReportFailure) -> ! {
    let status = format!("STATUS=Report quarantined; {}", failure.diagnostic());
    loop {
        thread::sleep(Duration::from_secs(cadence_secs));
        systemd_notify(&format!("WATCHDOG=1\n{status}"));
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// A hidden sibling of the marker, `.<marker>.<suffix>`, in the marker's own
/// directory so that renaming it over the marker stays on one filesystem.
fn beacon_health_sibling_path(path: &Path, suffix: &str) -> std::io::Result<PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "health path has no parent",
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "health path has no file name",
            )
        })?;
    Ok(parent.join(format!(".{file_name}.{suffix}")))
}

/// Sibling names are fixed, never unique per process or moment: a run that
/// is killed midway (the container healthcheck timeout, a beacon restart)
/// leaves at most one file per name, and the next run removes it before it
/// starts. Unique names would let such leftovers pile up without bound.
const BEACON_HEALTH_WRITE_TEMP: &str = "tmp";
const BEACON_HEALTH_PROBE_TEMP: &str = "probe-tmp";
const BEACON_HEALTH_PROBE_LINK: &str = "probe-link";
/// Lock shared by the beacon's marker writes and the container probe, so a
/// probe never recovers or replaces anything while a refresh is in flight.
/// It is the one artifact that stays: removing a lock file races its users.
const BEACON_HEALTH_LOCK: &str = "lock";
const BEACON_HEALTH_LOCK_WAIT: Duration = Duration::from_secs(2);
const MAX_BEACON_HEALTH_MARKER_BYTES: u64 = 256;

/// Identity of the beacon process that wrote a marker: its pid plus the
/// kernel's start token for that pid (Linux: boot id and start time in ticks
/// from `/proc/<pid>/stat`; macOS: the BSD process start time). A marker is
/// only ever trusted while that exact process is still running, so state left
/// by a previous run can never become healthy merely because an obstacle to
/// resetting it clears; only a successful report by the current process can
/// restore health (PHAROS-203).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessGeneration {
    pid: u32,
    start: String,
}

impl ProcessGeneration {
    fn current() -> std::io::Result<Self> {
        Self::for_pid(std::process::id())
    }

    fn for_pid(pid: u32) -> std::io::Result<Self> {
        Ok(Self {
            pid,
            start: process_start_token(pid)?,
        })
    }

    /// Whether the process this generation names is still the same process.
    fn is_running(&self) -> Result<(), String> {
        match process_start_token(self.pid) {
            Ok(start) if start == self.start => Ok(()),
            Ok(_) => Err(format!(
                "pid {} now belongs to a different process",
                self.pid
            )),
            Err(err) => Err(format!("pid {} is not running: {err}", self.pid)),
        }
    }
}

/// Whether `boot_id` is exactly what the kernel writes to
/// `/proc/sys/kernel/random/boot_id` (after the trailing newline is
/// trimmed): a canonical UUID of 8-4-4-4-12 hex digits with hyphens at
/// positions 8, 13, 18 and 23 and nothing else. The kernel formats it with
/// `%pU`, which only ever emits lowercase hex, so uppercase is rejected:
/// anything else did not come from the kernel.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_canonical_boot_id(boot_id: &str) -> bool {
    boot_id.len() == 36
        && boot_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
}

/// Builds the Linux start token `<boot_id>:<starttime ticks>` from the raw
/// `/proc/<pid>/stat` line and the boot id read. The boot id is mandatory
/// and must be canonical: pid plus boot-relative ticks can repeat across
/// reboots, so an unreadable, empty or malformed boot id fails closed
/// instead of falling back to ticks alone.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_start_token(stat: &str, boot_id: std::io::Result<String>) -> std::io::Result<String> {
    let invalid =
        |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string());
    let boot_id = boot_id?;
    let boot_id = boot_id.strip_suffix('\n').unwrap_or(&boot_id);
    if !is_canonical_boot_id(boot_id) {
        return Err(invalid("boot id is not a canonical lowercase UUID"));
    }
    // The command name is parenthesised and may contain spaces; fields after
    // it start with the state. starttime is field 22 overall.
    let after_comm = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest)
        .ok_or_else(|| invalid("malformed stat"))?;
    let start_ticks = after_comm
        .split_ascii_whitespace()
        .nth(19)
        .filter(|ticks| ticks.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| invalid("short or malformed stat"))?;
    Ok(format!("{boot_id}:{start_ticks}"))
}

#[cfg(target_os = "linux")]
fn process_start_token(pid: u32) -> std::io::Result<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    linux_start_token(
        &stat,
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
    )
}

#[cfg(target_os = "macos")]
fn process_start_token(pid: u32) -> std::io::Result<String> {
    let pid = i32::try_from(pid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pid out of range"))?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`, a
    // correctly sized and aligned proc_bsdinfo, and returns the byte count.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if written != size {
        return Err(std::io::Error::last_os_error());
    }
    Ok(format!(
        "{}.{:06}",
        info.pbi_start_tvsec, info.pbi_start_tvusec
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_start_token(_pid: u32) -> std::io::Result<String> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "process start time is not available on this platform",
    ))
}

/// Takes the marker lock, waiting a bounded time for a concurrent writer or
/// probe. The lock file is opened without following symlinks; an immutable
/// or read-only lock file still locks, so only a missing or non-regular lock
/// path fails.
fn lock_beacon_health(path: &Path) -> Result<File, String> {
    lock_beacon_health_within(path, BEACON_HEALTH_LOCK_WAIT)
}

fn lock_beacon_health_within(path: &Path, wait: Duration) -> Result<File, String> {
    let lock_path =
        beacon_health_sibling_path(path, BEACON_HEALTH_LOCK).map_err(|err| err.to_string())?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = match options.open(&lock_path) {
        Ok(file) => file,
        Err(create_err) => {
            let mut fallback = OpenOptions::new();
            fallback.read(true);
            #[cfg(unix)]
            fallback.custom_flags(libc::O_NOFOLLOW);
            fallback.open(&lock_path).map_err(|_| {
                format!(
                    "cannot open the marker lock {}: {create_err}",
                    lock_path.display()
                )
            })?
        }
    };
    if !file
        .metadata()
        .map_err(|err| {
            format!(
                "cannot inspect the marker lock {}: {err}",
                lock_path.display()
            )
        })?
        .is_file()
    {
        return Err(format!(
            "the marker lock {} is not a regular file",
            lock_path.display()
        ));
    }
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "the marker lock {} has been held by another beacon write or probe for over {:?}",
                        lock_path.display(),
                        wait
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::Error(err)) => {
                return Err(format!(
                    "cannot lock the marker lock {}: {err}",
                    lock_path.display()
                ));
            }
        }
    }
}

/// Removes a leftover artifact of an earlier run; a missing file is fine.
/// `remove_file` unlinks the name itself and never follows a symlink.
fn remove_beacon_health_leftover(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Creates a private temporary file at a fixed sibling name, replacing any
/// leftover from a run that was killed before it could clean up.
fn create_beacon_health_temp(temporary: &Path) -> std::io::Result<File> {
    remove_beacon_health_leftover(temporary)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(temporary)
}

/// Atomically publishes a successful report under the marker lock, replacing
/// any leftover of its own fixed temp name first.
fn write_beacon_health(
    path: &Path,
    last_success_at: i64,
    generation: &ProcessGeneration,
) -> std::io::Result<()> {
    let lock = lock_beacon_health(path).map_err(std::io::Error::other)?;
    write_health_reclaiming_space(path, &nixcfg_reference_dir(), || {
        write_beacon_health_locked(path, last_success_at, generation, None, &lock)
    })
}

fn write_beacon_failure(
    path: &Path,
    last_success_at: Option<i64>,
    generation: &ProcessGeneration,
    failure: ReportFailure,
) -> std::io::Result<()> {
    let lock = lock_beacon_health(path).map_err(std::io::Error::other)?;
    write_health_reclaiming_space(path, &nixcfg_reference_dir(), || {
        write_beacon_health_locked(
            path,
            last_success_at.unwrap_or(0),
            generation,
            Some(failure),
            &lock,
        )
    })
}

/// The health state and the nixcfg reference clone share one small `/tmp`. The
/// clone can be fetched again, the health state cannot wait: when there is no
/// space left to write it, the clone gives its own back and the write is
/// repeated once, so the clone never turns a reporting beacon unhealthy
/// (PHAROS-372). Any other error has nothing to do with the clone. The caller
/// holds the marker lock throughout.
fn write_health_reclaiming_space(
    health_path: &Path,
    reference_dir: &Path,
    mut write: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let Err(error) = write() else {
        return Ok(());
    };
    let full = matches!(
        error.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    );
    if !full
        || !owns_reference_repo(reference_dir)
        || !reference_dir.join("HEAD").is_file()
        || !shares_filesystem(health_path.parent(), reference_dir)
        || !discard_reference_repo(reference_dir)
    {
        return Err(error);
    }
    let repeated = write();
    pause_reference_repo(reference_dir);
    repeated
}

#[cfg(unix)]
fn shares_filesystem(directory: Option<&Path>, reference_dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let device = |path: &Path| std::fs::metadata(path).map(|metadata| metadata.dev()).ok();
    directory
        .and_then(device)
        .is_some_and(|wanted| device(reference_dir) == Some(wanted))
}

#[cfg(not(unix))]
fn shares_filesystem(_directory: Option<&Path>, _reference_dir: &Path) -> bool {
    false
}

/// The write itself; `_lock` is the caller's held marker lock, so this can
/// only be reached with the lock taken.
fn write_beacon_health_locked(
    path: &Path,
    last_success_at: i64,
    generation: &ProcessGeneration,
    last_failure: Option<ReportFailure>,
    _lock: &File,
) -> std::io::Result<()> {
    let temporary = beacon_health_sibling_path(path, BEACON_HEALTH_WRITE_TEMP)?;
    let write_result = (|| -> std::io::Result<()> {
        let mut file = create_beacon_health_temp(&temporary)?;
        let (failure_code, http_status) = last_failure
            .map(|failure| (failure.code.as_str(), failure.http_status.unwrap_or(0)))
            .unwrap_or(("none", 0));
        writeln!(
            file,
            "v3 {last_success_at} {} {} {failure_code} {http_status}",
            generation.pid, generation.start
        )?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write_result
}

/// What sits at the marker path, opened without following a final symlink.
enum BeaconHealthMarker {
    Missing,
    NotRegular,
    Regular(File),
}

/// Opens the marker for reading with `O_NOFOLLOW` (and `O_NONBLOCK`, so a
/// FIFO cannot stall the probe). A symlink or any other non-regular file at
/// the marker path is never followed, read, linked, truncated or otherwise
/// reached through this path: the beacon only ever produces regular files by
/// rename, so anything else is not its state (PHAROS-203).
fn open_beacon_health_marker(path: &Path) -> std::io::Result<BeaconHealthMarker> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BeaconHealthMarker::Missing);
        }
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(BeaconHealthMarker::NotRegular);
        }
        Err(err) => return Err(err),
    };
    if !file.metadata()?.is_file() {
        return Ok(BeaconHealthMarker::NotRegular);
    }
    Ok(BeaconHealthMarker::Regular(file))
}

/// Explains a refused hard link. `EPERM` is what immutable or append-only
/// markers produce, but also what filesystems without hard links return, so
/// both readings are offered; either way the verdict stays fail-closed.
fn beacon_health_link_refusal(err: &std::io::Error) -> String {
    let advisory = match err.raw_os_error() {
        Some(code) if code == libc::EMLINK => {
            "the marker has reached the filesystem's hard-link limit"
        }
        Some(code) if code == libc::ENOTSUP || code == libc::EOPNOTSUPP => {
            "this filesystem does not support hard links"
        }
        Some(code) if code == libc::EPERM => {
            "an immutable or append-only flag on the marker, or a filesystem without hard links, refused it"
        }
        _ => "the marker could not be linked",
    };
    format!(
        "the existing marker cannot be replaced (linking it was refused: {err}; {advisory}; point {BEACON_HEALTH_PATH_ENV} at a writable tmpfs if this location cannot take the probe)"
    )
}

/// Proves that this process can perform the marker's atomic temp+rename
/// write right now, without ever writing, moving or racing the marker's own
/// name (PHAROS-203):
///
/// 1. create+write+sync a sibling temp file, exactly what the beacon writes;
/// 2. when a regular-file marker exists, hard-link it to a sibling name and
///    rename the temp over that link. The link shares the marker's inode,
///    owner, flags and ACLs, so the kernel applies the checks
///    `rename(temp, marker)` would face: immutable or append-only flags
///    (`chflags uchg`, `chattr +i`), deny-delete ACLs or policies, and the
///    sticky-directory rule (target owner, directory owner, or root). A
///    marker that survives the beacon's reset and refresh says nothing about
///    the running beacon, however recent it reads.
///
/// All artifacts use fixed sibling names and are removed first and last, so
/// a probe killed midway is repaired by the next one; whatever cannot be
/// removed is reported by path.
fn probe_beacon_health_location(path: &Path) -> Result<(), String> {
    let _lock = lock_beacon_health(path)?;
    // Under the lock no write is in flight, so a writer temp is a leftover of
    // a killed or blocked write. It must go, or the beacon cannot refresh:
    // an immutable or foreign temp there blocks every future write.
    let writer_temp = beacon_health_sibling_path(path, BEACON_HEALTH_WRITE_TEMP)
        .map_err(|err| err.to_string())?;
    remove_beacon_health_leftover(&writer_temp).map_err(|err| {
        format!(
            "the beacon's write temporary {} cannot be removed, so the marker cannot be refreshed: {err}",
            writer_temp.display()
        )
    })?;
    let temporary = beacon_health_sibling_path(path, BEACON_HEALTH_PROBE_TEMP)
        .map_err(|err| err.to_string())?;
    let link = beacon_health_sibling_path(path, BEACON_HEALTH_PROBE_LINK)
        .map_err(|err| err.to_string())?;
    remove_beacon_health_leftover(&link).map_err(|err| {
        format!(
            "a previous probe link {} cannot be removed: {err}",
            link.display()
        )
    })?;
    let result = probe_beacon_health_location_with(path, &temporary, &link);
    let _ = std::fs::remove_file(&temporary);
    result
}

fn probe_beacon_health_location_with(
    path: &Path,
    temporary: &Path,
    link: &Path,
) -> Result<(), String> {
    let mut file = create_beacon_health_temp(temporary)
        .map_err(|err| format!("cannot create a temporary file next to the marker: {err}"))?;
    file.write_all(b"probe\n")
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("cannot write a temporary file next to the marker: {err}"))?;
    drop(file);

    match open_beacon_health_marker(path) {
        // No marker: the rename would create the name, and creating a file
        // here was just proven. The read reports the missing state.
        Ok(BeaconHealthMarker::Missing) => return Ok(()),
        // A symlink, directory or device is never the beacon's state; the
        // read reports it as invalid, and nothing follows or links it.
        Ok(BeaconHealthMarker::NotRegular) => return Ok(()),
        Err(err) => return Err(format!("cannot inspect the marker: {err}")),
        Ok(BeaconHealthMarker::Regular(_)) => {}
    }

    std::fs::hard_link(path, link).map_err(|err| beacon_health_link_refusal(&err))?;
    let replaced = std::fs::rename(temporary, link).map_err(|err| {
        format!("the existing marker cannot be replaced (renaming over a link to it was refused): {err}")
    });
    // On success the link name now holds the probe file; on failure it is
    // still a second name for the marker. Remove it either way; a concurrent
    // probe (a manual `healthcheck` next to the container's own) may already
    // have removed it, which is fine.
    let removed = remove_beacon_health_leftover(link)
        .map_err(|err| format!("could not remove probe file {}: {err}", link.display()));
    replaced?;
    removed
}

/// Identity of whatever the marker name currently points at, read without
/// following symlinks: enough to tell later whether the very same file is
/// still there. `None` means no marker.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MarkerObservation(Option<(u64, u64, u64, Option<SystemTime>)>);

fn observe_beacon_health_marker(path: &Path) -> std::io::Result<MarkerObservation> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            #[cfg(unix)]
            let (dev, ino) = {
                use std::os::unix::fs::MetadataExt;
                (metadata.dev(), metadata.ino())
            };
            #[cfg(not(unix))]
            let (dev, ino) = (0, 0);
            Ok(MarkerObservation(Some((
                dev,
                ino,
                metadata.len(),
                metadata.modified().ok(),
            ))))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(MarkerObservation(None)),
        Err(err) => Err(err),
    }
}

/// Removes the marker only if it is still exactly the file observed before
/// the failed reset, and only while the caller holds the marker lock. Unlink
/// only: the name goes away and nothing is ever written into an inode
/// reached through the marker path, so a symlink or foreign file placed
/// there can never be damaged.
fn invalidate_beacon_health_locked(
    path: &Path,
    observed: &MarkerObservation,
    _lock: &File,
) -> Result<&'static str, String> {
    let now = observe_beacon_health_marker(path)
        .map_err(|err| format!("previous state could not be re-inspected: {err}"))?;
    if now.0.is_none() {
        return Ok("no previous state present");
    }
    if now != *observed {
        return Ok("the marker changed during initialization and was left in place");
    }
    remove_beacon_health_leftover(path)
        .map(|()| "previous state removed")
        .map_err(|err| format!("previous state could not be removed either: {err}"))
}

/// Startup reset of the marker under one lock scope: take the marker lock,
/// remember what the marker name points at, attempt the sentinel write, and
/// if that fails unlink the marker only if it is still the very file that
/// was observed. A lock that cannot be taken touches nothing: another writer
/// may be mid-publish. No marker from a previous run may survive readable
/// when this beacon could reset it; the healthcheck never trusts one it
/// could not (PHAROS-203).
fn initialize_beacon_health(path: &Path, generation: &ProcessGeneration) -> Result<(), String> {
    initialize_beacon_health_within(path, generation, BEACON_HEALTH_LOCK_WAIT)
}

fn initialize_beacon_health_within(
    path: &Path,
    generation: &ProcessGeneration,
    wait: Duration,
) -> Result<(), String> {
    let lock = lock_beacon_health_within(path, wait).map_err(|err| {
        format!(
            "could not initialize container health state at {}: {err}; nothing was removed",
            path.display()
        )
    })?;
    let observed = observe_beacon_health_marker(path).map_err(|err| {
        format!(
            "could not initialize container health state at {}: cannot inspect the marker: {err}; nothing was removed",
            path.display()
        )
    })?;
    let Err(write_err) = write_beacon_health_locked(path, 0, generation, None, &lock) else {
        return Ok(());
    };
    match invalidate_beacon_health_locked(path, &observed, &lock) {
        Ok(outcome) => Err(format!(
            "could not initialize container health state at {}: {write_err}; {outcome}",
            path.display()
        )),
        Err(reason) => Err(format!(
            "could not initialize container health state at {}: {write_err}; {reason}",
            path.display()
        )),
    }
}

/// Where the beacon records its last successful report for the container
/// probe. Overridable so a deployment without a writable `/tmp` can still
/// publish truthful health (PHAROS-203).
fn beacon_health_path() -> PathBuf {
    env_value(BEACON_HEALTH_PATH_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(BEACON_HEALTH_PATH))
}

/// Every way the beacon container can be unhealthy, each with a reason an
/// operator can act on from `docker inspect` output alone (PHAROS-203).
#[derive(Debug, Clone, PartialEq, Eq)]
enum BeaconHealthProblem {
    OneShot,
    InvalidInterval,
    StateMissing(PathBuf),
    LocationUnwritable {
        path: PathBuf,
        error: String,
    },
    StateUnreadable {
        path: PathBuf,
        error: String,
    },
    StateInvalid(PathBuf),
    NotCurrentGeneration {
        path: PathBuf,
        pid: u32,
        detail: String,
    },
    NoSuccessfulReportYet,
    ReportFailed(ReportFailure),
    ClockSkew {
        last_success_at: i64,
        now: i64,
    },
    Stale {
        age_secs: u64,
        limit_secs: u64,
        cadence_secs: u64,
    },
}

impl std::fmt::Display for BeaconHealthProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OneShot => write!(
                f,
                "PHAROS_INTERVAL is not set, so this is a one-shot beacon that publishes no container health; \
                 set PHAROS_INTERVAL for a recurring beacon or disable the container healthcheck"
            ),
            Self::InvalidInterval => write!(
                f,
                "PHAROS_INTERVAL must be between {MIN_HEARTBEAT_INTERVAL_SECS} and {MAX_HEARTBEAT_INTERVAL_SECS} seconds"
            ),
            Self::StateMissing(path) => write!(
                f,
                "no report state at {}; the beacon has not started, or cannot write there (mount a writable tmpfs or set {BEACON_HEALTH_PATH_ENV})",
                path.display()
            ),
            Self::LocationUnwritable { path, error } => write!(
                f,
                "report state location for {} cannot be written ({error}); the beacon cannot reset or refresh its marker, so a recent one is not trusted (mount a writable tmpfs or set {BEACON_HEALTH_PATH_ENV})",
                path.display()
            ),
            Self::NotCurrentGeneration { path, pid, detail } => write!(
                f,
                "marker at {} was written by beacon process {pid}, which is not the running one ({detail}); only a successful report by the current beacon process restores health",
                path.display()
            ),
            Self::StateUnreadable { path, error } => write!(
                f,
                "report state at {} could not be read: {error}",
                path.display()
            ),
            Self::StateInvalid(path) => write!(
                f,
                "report state at {} is not a pharos-beacon health record",
                path.display()
            ),
            Self::NoSuccessfulReportYet => {
                write!(f, "no successful report to the control plane yet")
            }
            Self::ReportFailed(failure) => {
                write!(f, "last report failed ({})", failure.diagnostic())
            }
            Self::ClockSkew {
                last_success_at,
                now,
            } => write!(
                f,
                "last successful report is stamped {last_success_at} but the clock reads {now}; refusing to trust a future report"
            ),
            Self::Stale {
                age_secs,
                limit_secs,
                cadence_secs,
            } => write!(
                f,
                "last successful report was {age_secs}s ago, beyond {limit_secs}s ({BEACON_HEALTH_STALE_INTERVALS} x PHAROS_INTERVAL={cadence_secs})"
            ),
        }
    }
}

/// Reads the recorded last-success timestamp. `Ok(None)` is the startup
/// marker: the beacon is running but has not reported successfully yet.
/// The marker's content: when the last report succeeded (`None` for the
/// startup sentinel) and which process wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BeaconHealthRecord {
    last_success_at: Option<i64>,
    last_failure: Option<ReportFailure>,
    generation: ProcessGeneration,
}

fn read_beacon_health(path: &Path) -> Result<BeaconHealthRecord, BeaconHealthProblem> {
    let unreadable = |err: std::io::Error| BeaconHealthProblem::StateUnreadable {
        path: path.to_path_buf(),
        error: err.to_string(),
    };
    let invalid = || BeaconHealthProblem::StateInvalid(path.to_path_buf());
    let mut file = match open_beacon_health_marker(path) {
        Ok(BeaconHealthMarker::Regular(file)) => file,
        Ok(BeaconHealthMarker::Missing) => {
            return Err(BeaconHealthProblem::StateMissing(path.to_path_buf()));
        }
        Ok(BeaconHealthMarker::NotRegular) => return Err(invalid()),
        Err(err) => return Err(unreadable(err)),
    };
    if file.metadata().map_err(unreadable)?.len() > MAX_BEACON_HEALTH_MARKER_BYTES {
        return Err(invalid());
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(unreadable)?;
    let fields: Vec<&str> = raw.split_ascii_whitespace().collect();
    match fields.as_slice() {
        ["v3", stamp, pid, start, failure_code, status] => {
            let last_success_at = stamp.parse::<i64>().map_err(|_| invalid())?;
            let pid = pid.parse::<u32>().map_err(|_| invalid())?;
            let status = status.parse::<u16>().map_err(|_| invalid())?;
            let last_success_at = match last_success_at {
                0 => None,
                stamp if stamp > 0 => Some(stamp),
                _ => return Err(invalid()),
            };
            let last_failure = match (*failure_code, status) {
                ("none", 0) => None,
                ("none", _) => return Err(invalid()),
                (code, status) => {
                    let code = ReportFailureCode::parse(code).ok_or_else(invalid)?;
                    let http_status = match code {
                        ReportFailureCode::HttpContract
                        | ReportFailureCode::HttpAuthentication
                        | ReportFailureCode::HttpRetired
                        | ReportFailureCode::HttpRetryable
                        | ReportFailureCode::HttpRejected
                            if status >= 100 =>
                        {
                            Some(status)
                        }
                        ReportFailureCode::LocalContract
                        | ReportFailureCode::Dns
                        | ReportFailureCode::Tls
                        | ReportFailureCode::Timeout
                        | ReportFailureCode::Connection
                        | ReportFailureCode::Transport
                            if status == 0 =>
                        {
                            None
                        }
                        _ => return Err(invalid()),
                    };
                    let expected = http_status
                        .map(ReportFailure::from_http_status)
                        .unwrap_or_else(|| ReportFailure {
                            code,
                            http_status: None,
                            disposition: if code == ReportFailureCode::LocalContract {
                                ReportFailureDisposition::Terminal
                            } else {
                                ReportFailureDisposition::Retryable
                            },
                        });
                    if expected.code != code {
                        return Err(invalid());
                    }
                    Some(expected)
                }
            };
            Ok(BeaconHealthRecord {
                last_success_at,
                last_failure,
                generation: ProcessGeneration {
                    pid,
                    start: (*start).to_string(),
                },
            })
        }
        ["v2", stamp, pid, start] => {
            let last_success_at = stamp.parse::<i64>().map_err(|_| invalid())?;
            let pid = pid.parse::<u32>().map_err(|_| invalid())?;
            let last_success_at = match last_success_at {
                0 => None,
                stamp if stamp > 0 => Some(stamp),
                _ => return Err(invalid()),
            };
            Ok(BeaconHealthRecord {
                last_success_at,
                last_failure: None,
                generation: ProcessGeneration {
                    pid,
                    start: (*start).to_string(),
                },
            })
        }
        // Markers from beacons before process generations existed: nothing
        // proves which process wrote them, so they are never trusted.
        ["v1", _] => Err(BeaconHealthProblem::NotCurrentGeneration {
            path: path.to_path_buf(),
            pid: 0,
            detail: "the marker predates process generations".to_string(),
        }),
        _ => Err(invalid()),
    }
}

/// Container health verdict for a recurring beacon: `Ok(age)` when the last
/// successful report is within the staleness window, otherwise the reason.
fn beacon_health_verdict(
    path: &Path,
    cadence_secs: u64,
    now: i64,
) -> Result<u64, BeaconHealthProblem> {
    beacon_health_verdict_with(path, cadence_secs, now, probe_beacon_health_location)
}

/// `beacon_health_verdict` with the location probe injected, so the
/// fail-closed decision is testable regardless of the test user's privileges.
fn beacon_health_verdict_with(
    path: &Path,
    cadence_secs: u64,
    now: i64,
    probe_location: impl Fn(&Path) -> Result<(), String>,
) -> Result<u64, BeaconHealthProblem> {
    if RequestDeadlines::for_cadence(cadence_secs).is_err() {
        return Err(BeaconHealthProblem::InvalidInterval);
    }
    probe_location(path).map_err(|error| BeaconHealthProblem::LocationUnwritable {
        path: path.to_path_buf(),
        error,
    })?;
    let record = read_beacon_health(path)?;
    record
        .generation
        .is_running()
        .map_err(|detail| BeaconHealthProblem::NotCurrentGeneration {
            path: path.to_path_buf(),
            pid: record.generation.pid,
            detail,
        })?;
    if let Some(failure) = record.last_failure {
        return Err(BeaconHealthProblem::ReportFailed(failure));
    }
    let last_success_at = record
        .last_success_at
        .ok_or(BeaconHealthProblem::NoSuccessfulReportYet)?;
    let age_secs = now
        .checked_sub(last_success_at)
        .and_then(|age| u64::try_from(age).ok())
        .ok_or(BeaconHealthProblem::ClockSkew {
            last_success_at,
            now,
        })?;
    let limit_secs = cadence_secs.saturating_mul(BEACON_HEALTH_STALE_INTERVALS);
    if age_secs > limit_secs {
        return Err(BeaconHealthProblem::Stale {
            age_secs,
            limit_secs,
            cadence_secs,
        });
    }
    Ok(age_secs)
}

fn beacon_container_healthcheck() -> Result<String, BeaconHealthProblem> {
    let cadence = match reporting_interval() {
        Ok(Some(cadence)) => cadence,
        Ok(None) => return Err(BeaconHealthProblem::OneShot),
        Err(_) => return Err(BeaconHealthProblem::InvalidInterval),
    };
    let path = beacon_health_path();
    let age_secs = beacon_health_verdict(&path, cadence, now_unix())?;
    Ok(format!(
        "healthy: last successful report {age_secs}s ago (limit {}s)",
        cadence.saturating_mul(BEACON_HEALTH_STALE_INTERVALS)
    ))
}

fn report_rtt_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis())
        .unwrap_or(MAX_INBOUND_RTT_MS)
        .clamp(1, MAX_INBOUND_RTT_MS)
}

fn hostname() -> String {
    std::env::var("PHAROS_HOSTNAME")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn bearer_token() -> Result<Option<String>, pharos_core::secret_input::SecretInputError> {
    pharos_core::secret_input::optional_secret("PHAROS_TOKEN")
}

fn parse_host_preferences(raw: &str, host: &str) -> Result<HostPreferences, &'static str> {
    let registry = serde_json::from_str::<HostPreferencesRegistry>(raw)
        .map_err(|_| "host preference registry is invalid")?;
    registry
        .validate_contract()
        .map_err(|_| "host preference registry is invalid")?;
    registry
        .preferences_for(host)
        .cloned()
        .ok_or("host preference registry does not contain this host")
}

fn read_host_preferences(path: &Path, host: &str) -> Result<HostPreferences, &'static str> {
    let raw =
        std::fs::read_to_string(path).map_err(|_| "host preference registry is unavailable")?;
    parse_host_preferences(&raw, host)
}

/// Locate a flake checkout (one containing flake.lock).
fn nixcfg_dir() -> Option<String> {
    if let Ok(d) = std::env::var("NIXCFG_DIR") {
        return Some(d);
    }
    ["/etc/nixos"]
        .into_iter()
        .find(|d| Path::new(&format!("{d}/flake.lock")).exists())
        .map(String::from)
}

fn kernel_running_path() -> PathBuf {
    env_value("PHAROS_RUNNING_KERNEL_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc/sys/kernel/osrelease"))
}

/// Where the next boot's kernel is listed, when the system profile is visible.
///
/// `nixos-rebuild boot` moves only this profile, so `/run/current-system` misses
/// a staged kernel. A bind of the resolved modules path is fixed when the
/// container starts, so seeing later generations takes the profiles directory
/// and the store, each mounted read-only at its own path. Once the profile is
/// there it decides: if it no longer resolves the answer is unknown, not an
/// older directory.
fn next_boot_modules_dir(profiles: &Path) -> Option<PathBuf> {
    std::fs::symlink_metadata(profiles.join("system"))
        .is_ok()
        .then(|| profiles.join("system/kernel-modules/lib/modules"))
}

fn kernel_expected_modules_dir() -> PathBuf {
    if let Some(path) = next_boot_modules_dir(Path::new(SYSTEM_PROFILES_DIR)) {
        return path;
    }
    if let Some(path) = env_value("PHAROS_CURRENT_KERNEL_MODULES_DIR") {
        return PathBuf::from(path);
    }
    [
        "/host/run/current-system/kernel-modules/lib/modules",
        "/run/current-system/kernel-modules/lib/modules",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_dir())
    .unwrap_or_else(|| PathBuf::from("/run/current-system/kernel-modules/lib/modules"))
}

fn read_running_kernel(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn read_single_kernel_module_version(path: &Path) -> Option<String> {
    let mut entries = std::fs::read_dir(path)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned());
    let version = entries.next()?;
    entries.next().is_none().then_some(version)
}

fn collect_kernel_posture_at(
    is_nix: bool,
    observed_at: i64,
    running_path: &Path,
    expected_modules_dir: &Path,
) -> KernelPosture {
    KernelPosture::observed(
        is_nix,
        read_running_kernel(running_path),
        is_nix
            .then(|| read_single_kernel_module_version(expected_modules_dir))
            .flatten(),
        observed_at,
    )
}

fn collect_kernel_posture(is_nix: bool, observed_at: i64) -> KernelPosture {
    collect_kernel_posture_at(
        is_nix,
        observed_at,
        &kernel_running_path(),
        &kernel_expected_modules_dir(),
    )
}

fn deployment_evidence_path() -> PathBuf {
    env_value("PHAROS_NIX_DEPLOYMENT_EVIDENCE_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/host/pharos-deployment/evidence.json"))
}

fn read_deployment_evidence(path: &Path) -> Option<NixDeploymentEvidence> {
    let mut raw = String::new();
    File::open(path)
        .ok()?
        .take(MAX_DEPLOYMENT_EVIDENCE_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_DEPLOYMENT_EVIDENCE_BYTES {
        return None;
    }
    let evidence: NixDeploymentEvidence = serde_json::from_str(&raw).ok()?;
    evidence.validate_contract().ok()?;
    Some(evidence)
}

fn deployed_artifact_container_ref() -> Option<String> {
    env_value("PHAROS_DEPLOYED_ARTIFACT_CONTAINER")
        .filter(|value| valid_allowlisted_container_ref(value))
}

fn deployed_artifact_envelope_path() -> Result<Option<PathBuf>, &'static str> {
    let Some(path) = env_value("PHAROS_DEPLOYED_ARTIFACT_RELEASE_ENVELOPE_FILE") else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    if !path.is_absolute()
        || path.as_os_str().len() > 4_096
        || path.to_str().is_none()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err("deployed artifact envelope path is invalid");
    }
    Ok(Some(path))
}

fn read_approved_release_envelope(
    path: &Path,
) -> Result<pharos_core::ApprovedReleaseEnvelope, &'static str> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "deployed artifact envelope unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("deployed artifact envelope must be a regular file");
    }
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o002 != 0 {
            return Err("deployed artifact envelope is world-writable");
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|_| "deployed artifact envelope unavailable")?;
    let mut raw = Vec::new();
    file.take(MAX_DEPLOYED_ARTIFACT_EVIDENCE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "deployed artifact envelope unavailable")?;
    parse_approved_release_envelope(&raw).map_err(|_| "deployed artifact envelope is invalid")
}

fn image_config_cache() -> &'static Mutex<ImageConfigDigestCache> {
    static CACHE: OnceLock<Mutex<ImageConfigDigestCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ImageConfigDigestCache::new(IMAGE_CONFIG_CACHE_MAX_ENTRIES)))
}

fn docker_cli(command: &str, socket: &Path) -> Result<Command, &'static str> {
    let socket = socket
        .to_str()
        .ok_or("Compose discovery configuration is invalid")?;
    let mut command = Command::new(command);
    command
        .arg("--host")
        .arg(format!("unix://{socket}"))
        .env_remove("DOCKER_HOST")
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_TLS_VERIFY")
        .env_remove("DOCKER_CERT_PATH")
        .env_remove("DOCKER_API_VERSION")
        .env_remove("DOCKER_CUSTOM_HEADERS")
        .env_remove("DOCKER_AUTH_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    isolate_process_group(&mut command);
    Ok(command)
}

fn run_docker_text_command(
    command: &str,
    socket: &Path,
    args: &[&str],
) -> Result<String, &'static str> {
    let mut command = docker_cli(command, socket)?;
    command.args(args);
    let mut child = command
        .spawn()
        .map_err(|_| "deployed artifact command failed")?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| drain_bounded(pipe, DEPLOYED_ARTIFACT_COMMAND_OUTPUT_LIMIT_BYTES))
        .ok_or("deployed artifact output unavailable")?;
    let deadline = Instant::now() + DEPLOYED_ARTIFACT_COMMAND_TIMEOUT;
    let status = wait_for_child(&mut child, deadline).map_err(|reason| match reason {
        "timeout" => "deployed artifact command timed out",
        _ => "deployed artifact command failed",
    })?;
    let stdout = collect_bounded(&stdout, deadline)
        .and_then(output_string)
        .map_err(|reason| match reason {
            "output_limit" => "deployed artifact output exceeded the limit",
            _ => "deployed artifact output unavailable",
        })?;
    if !status.success() {
        return Err("deployed artifact command failed");
    }
    Ok(stdout)
}

fn run_running_container_command(
    command: &str,
    socket: &Path,
    container: &str,
) -> Result<String, &'static str> {
    if !valid_allowlisted_container_ref(container) {
        return Err("deployed artifact container is not allowlisted");
    }
    run_docker_text_command(
        command,
        socket,
        &[
            "inspect",
            "--type",
            "container",
            "--format",
            RUNNING_CONTAINER_DOCKER_FORMAT,
            container,
        ],
    )
}

fn run_image_descriptor_command(
    command: &str,
    socket: &Path,
    identity: &str,
) -> Result<String, &'static str> {
    if !valid_allowlisted_container_ref(identity) {
        return Err("deployed artifact container is not allowlisted");
    }
    run_docker_text_command(
        command,
        socket,
        &[
            "inspect",
            "--type",
            "image",
            "--format",
            IMAGE_DESCRIPTOR_DOCKER_FORMAT,
            identity,
        ],
    )
}

struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "image archive stream exceeded the bound",
            ));
        }
        let cap = usize::try_from(self.remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let read = self.inner.read(&mut buf[..cap])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

fn host_oci_platform() -> Option<(&'static str, &'static str)> {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return None,
    };
    match std::env::consts::OS {
        "linux" => Some(("linux", architecture)),
        _ => None,
    }
}

fn resolve_config_from_image_save(
    command: &str,
    socket: &Path,
    identity: &str,
    class: Option<ImageIdentityClass>,
) -> Result<String, &'static str> {
    if !valid_allowlisted_container_ref(identity) {
        return Err("deployed artifact container is not allowlisted");
    }
    let platform = match class {
        Some(ImageIdentityClass::Index) => Some(
            host_oci_platform()
                .ok_or("deployed artifact image index has no unique host platform")?,
        ),
        Some(ImageIdentityClass::Manifest) => None,
        Some(ImageIdentityClass::Config) => return Ok(identity.to_string()),
        None => host_oci_platform(),
    };
    let mut command = docker_cli(command, socket)?;
    command.args(["save", identity]);
    let mut child = command
        .spawn()
        .map_err(|_| "deployed artifact command failed")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("deployed artifact output unavailable")?;
    let identity = identity.to_string();
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let reader = LimitedReader {
            inner: stdout,
            remaining: DEPLOYED_ARTIFACT_IMAGE_SAVE_STREAM_LIMIT_BYTES,
        };
        let result = resolve_config_digest_from_image_archive(reader, &identity, class, platform)
            .map_err(|_| "deployed artifact image descriptor chain is invalid");
        let _ = sender.send(result);
    });
    let deadline = Instant::now() + DEPLOYED_ARTIFACT_IMAGE_SAVE_TIMEOUT;
    let resolved = match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(result) => result,
        Err(_) => {
            terminate_process_tree(&mut child);
            return Err("deployed artifact command timed out");
        }
    };
    terminate_process_tree(&mut child);
    resolved
}

fn measured_image_config_digest(
    command: &str,
    socket: &Path,
    identity: &str,
    cache: &Mutex<ImageConfigDigestCache>,
) -> Result<String, &'static str> {
    let class = match run_image_descriptor_command(command, socket, identity) {
        Ok(raw) => {
            let measurement = parse_image_descriptor_format(&raw)
                .map_err(|_| "deployed artifact image descriptor is invalid")?;
            if measurement.image_id != identity {
                return Err("deployed artifact image identity changed during measurement");
            }
            Some(
                classify_image_identity(&measurement)
                    .map_err(|_| "deployed artifact image descriptor class is invalid")?,
            )
        }
        Err(_) => None,
    };
    {
        let cache = cache
            .lock()
            .map_err(|_| "deployed artifact cache is unavailable")?;
        if let Some((config, cached_class)) = cache.get_with_class(identity) {
            let class_matches = class.is_none() || cached_class == class;
            let config_matches_class =
                class != Some(ImageIdentityClass::Config) || config == identity;
            if class_matches && config_matches_class {
                return Ok(config.to_string());
            }
        }
    }
    let config = match class {
        Some(ImageIdentityClass::Config) => identity.to_string(),
        class => resolve_config_from_image_save(command, socket, identity, class)?,
    };
    cache
        .lock()
        .map_err(|_| "deployed artifact cache is unavailable")?
        .insert_with_class(identity.to_string(), config.clone(), class);
    Ok(config)
}

fn collect_measured_deployed_artifact_at(
    command: &str,
    socket: &Path,
    container: &str,
    envelope: Option<&pharos_core::ApprovedReleaseEnvelope>,
    now: i64,
    cache: &Mutex<ImageConfigDigestCache>,
) -> Option<DeployedArtifactEvidence> {
    let raw = run_running_container_command(command, socket, container).ok()?;
    let observation = parse_running_container_format(&raw).ok()?;
    if !configured_container_matches_measurement(container, &observation.container_id) {
        return None;
    }
    let image_config_digest =
        measured_image_config_digest(command, socket, &observation.image_identity, cache).ok()?;
    let final_raw = run_running_container_command(command, socket, container).ok()?;
    let final_observation = parse_running_container_format(&final_raw).ok()?;
    if !configured_container_matches_measurement(container, &final_observation.container_id)
        || final_observation.container_id != observation.container_id
        || final_observation.image_identity != observation.image_identity
    {
        return None;
    }
    evidence_from_running_container(&final_observation, &image_config_digest, envelope, now).ok()
}

fn collect_measured_deployed_artifact(now: i64) -> Option<DeployedArtifactEvidence> {
    let container = deployed_artifact_container_ref()?;
    let socket = docker_socket_path().ok()?;
    let envelope = match deployed_artifact_envelope_path() {
        Ok(Some(path)) => Some(read_approved_release_envelope(&path).ok()?),
        Ok(None) => None,
        Err(_) => return None,
    };
    collect_measured_deployed_artifact_at(
        "docker",
        &socket,
        &container,
        envelope.as_ref(),
        now,
        image_config_cache(),
    )
}

fn sha256_hex(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

/// Read the checkout lock only when its digest and primary node exactly match
/// the active generation. A checkout may move independently after activation;
/// treating that newer mutable file as deployed state would be false evidence.
fn matching_flake_lock(dir: &str, evidence: &NixDeploymentEvidence) -> Option<serde_json::Value> {
    let path = format!("{dir}/flake.lock");
    if std::fs::metadata(&path).ok()?.len() > MAX_FLAKE_LOCK_BYTES {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    if sha256_hex(&raw) != evidence.flake_lock_sha256 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let nodes = value.get("nodes")?.as_object()?;
    let root_name = value
        .get("root")
        .and_then(|root| root.as_str())
        .unwrap_or("root");
    let target = nodes.get(root_name)?.get("inputs")?.get("nixpkgs")?;
    let node = nodes.get(input_target_name(target)?)?;
    if node.get("locked")?.get("rev")?.as_str()? != evidence.nixpkgs_revision
        || node.get("locked")?.get("lastModified")?.as_i64()? != evidence.nixpkgs_last_modified
        || nixpkgs_channel(node).as_deref() != Some(evidence.nixpkgs_channel.as_str())
    {
        return None;
    }
    Some(value)
}

/// Days since the newest input in the generation-matched flake.lock.
fn flake_lock_age_days(lock: &serde_json::Value) -> Option<u32> {
    let v = lock;
    let newest = v
        .get("nodes")?
        .as_object()?
        .values()
        .filter_map(|n| n.get("locked")?.get("lastModified")?.as_i64())
        .max()?;
    days_since(newest)
}

fn days_since(unix_seconds: i64) -> Option<u32> {
    u32::try_from((now_unix() - unix_seconds).max(0) / 86_400).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CollectedNixpkgsFreshness {
    age_days: u32,
    channel: Option<String>,
    secondary: Option<NixpkgsInputFreshness>,
}

/// PHAROS-193/196/201: the system nixpkgs plus secondary root-input context.
///
/// `flake_lock_age_days` reports the newest input, so one freshly bumped helper
/// hides a frozen nixpkgs behind a reassuring `0d`. Security fixes arrive
/// through the system nixpkgs, so report that as primary posture and preserve
/// the stalest other root nixpkgs input as explicitly secondary context.
fn nixpkgs_freshness(
    v: &serde_json::Value,
    evidence: &NixDeploymentEvidence,
) -> Option<CollectedNixpkgsFreshness> {
    let nodes = v.get("nodes")?.as_object()?;
    // PHAROS-196: resolve the flake's own `nixpkgs` input rather than scanning
    // for the oldest node whose name happens to contain "nixpkgs". A lock mixes
    // the input the system is built from, other root inputs that may be
    // unreferenced, and transitive inputs of unrelated flakes. Reporting the
    // worst of all three describes the lock file, not the host.
    let root_name = v
        .get("root")
        .and_then(|root| root.as_str())
        .unwrap_or("root");
    let root_inputs = nodes.get(root_name)?.get("inputs")?.as_object()?;
    let target = root_inputs.get("nixpkgs")?;
    let node_name = input_target_name(target)?;
    let node = nodes.get(node_name)?;
    let modified = node.get("locked")?.get("lastModified")?.as_i64()?;
    let channel = nixpkgs_channel(node);
    if modified != evidence.nixpkgs_last_modified
        || channel.as_deref() != Some(evidence.nixpkgs_channel.as_str())
        || node.get("locked")?.get("rev")?.as_str()? != evidence.nixpkgs_revision
    {
        return None;
    }

    // Only other root inputs are secondary context. Transitive nixpkgs nodes
    // belong to unrelated flakes and must not be presented as this host's lock
    // maintenance. Aliases that resolve to the system node are excluded too.
    let secondary = root_inputs
        .iter()
        .filter(|(input, _)| {
            input.as_str() != "nixpkgs"
                && input.to_ascii_lowercase().contains("nixpkgs")
                && pharos_core::valid_nix_input_name(input)
        })
        .filter_map(|(input, target)| {
            let secondary_node_name = input_target_name(target)?;
            if secondary_node_name == node_name {
                return None;
            }
            let secondary_node = nodes.get(secondary_node_name)?;
            let modified = secondary_node
                .get("locked")?
                .get("lastModified")?
                .as_i64()?;
            Some(NixpkgsInputFreshness {
                input: input.clone(),
                age_days: days_since(modified)?,
                channel: nixpkgs_channel(secondary_node),
            })
        })
        .max_by(|left, right| {
            left.age_days
                .cmp(&right.age_days)
                .then_with(|| right.input.cmp(&left.input))
        });

    Some(CollectedNixpkgsFreshness {
        age_days: days_since(evidence.nixpkgs_last_modified)?,
        channel: Some(evidence.nixpkgs_channel.clone()),
        secondary,
    })
}

fn nixpkgs_channel(node: &serde_json::Value) -> Option<String> {
    node.get("original")
        .and_then(|original| original.get("ref"))
        .and_then(|reference| reference.as_str())
        .filter(|reference| pharos_core::valid_nix_channel(reference))
        .map(str::to_string)
}

/// An `inputs` entry is either a node name or, for a `follows`, the path to the
/// node being followed. Only the first element names a node.
fn input_target_name(target: &serde_json::Value) -> Option<&str> {
    match target {
        serde_json::Value::String(name) => Some(name.as_str()),
        serde_json::Value::Array(path) => path.first()?.as_str(),
        _ => None,
    }
}

fn safe_git_remote(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() > 2_048 {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.to_string())
}

fn safe_git_branch_ref(raw: &str) -> Option<String> {
    let reference = raw.trim();
    let branch = reference.strip_prefix("refs/heads/")?;
    (!branch.is_empty()
        && reference.len() <= 256
        && !reference.contains("..")
        && !reference.contains("@{")
        && !reference.ends_with('/')
        && !reference.ends_with('.')
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte)))
    .then(|| reference.to_string())
}

/// The reference clone leaves objects out on purpose. Git answers a question
/// about a missing one by downloading it, and for a commit that means its
/// whole history with every tree, about 7 MB each time (PHAROS-372). The beacon
/// asks for what it needs itself, so that is switched off.
fn git_command(args: &[String]) -> Command {
    let mut command = Command::new("git");
    command.args(args).env("GIT_NO_LAZY_FETCH", "1");
    command
}

fn git_output(args: &[String]) -> Option<String> {
    run_bounded_command(git_command(args), GIT_COMPARISON_TIMEOUT).ok()
}

/// Asks the reference clone with the host checkout's objects at hand, so a
/// commit that was never pushed is known too. Only questions may see them: a
/// fetch would copy them into the clone (git 2.48 and newer, 28 MB here).
fn git_answer(reference_dir: &str, checkout_objects: &Path, question: &[&str]) -> Option<String> {
    let mut args = vec!["-C".to_string(), reference_dir.to_string()];
    args.extend(question.iter().map(|part| (*part).to_string()));
    let mut command = git_command(&args);
    command.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", checkout_objects);
    run_bounded_command(command, GIT_COMPARISON_TIMEOUT).ok()
}

fn exact_revision(raw: &str) -> Option<String> {
    let revision = raw.trim();
    ((revision.len() == 40 || revision.len() == 64)
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| revision.to_string())
}

fn git_success(args: &[String]) -> bool {
    git_output(args).is_some()
}

fn nixcfg_reference_dir() -> PathBuf {
    // Not the place of earlier releases, whose clone borrowed from the host
    // checkout: that one stays untouched until the system clears its /tmp.
    PathBuf::from("/tmp/pharos-nixcfg-commits.git")
}

/// The clone lives below the temporary directory and nowhere else.
fn usable_reference_dir(reference_dir: &Path) -> bool {
    let temporary = std::env::temp_dir();
    reference_dir.is_absolute()
        && reference_dir != temporary
        && reference_dir.starts_with(&temporary)
        && !reference_dir
            .components()
            .any(|part| part == std::path::Component::ParentDir)
}

/// Whether what sits at the clone's place was made by this beacon: a real
/// directory of this user with the beacon's mark. Everything else is neither
/// used nor removed.
fn owns_reference_repo(reference_dir: &Path) -> bool {
    usable_reference_dir(reference_dir)
        && std::fs::symlink_metadata(reference_dir)
            .is_ok_and(|metadata| metadata.is_dir() && belongs_to_this_user(&metadata))
        && reference_dir.join(REFERENCE_REPO_MARK).is_file()
}

#[cfg(unix)]
fn belongs_to_this_user(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    metadata.uid() == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn belongs_to_this_user(_metadata: &std::fs::Metadata) -> bool {
    true
}

/// Removes the reference clone; the next comparison starts a fresh one.
/// Returns whether there was one to remove. `HEAD` goes first and the mark
/// last, so a removal that breaks off leaves neither half a clone that looks
/// whole nor a directory the beacon no longer knows as its own.
fn discard_reference_repo(reference_dir: &Path) -> bool {
    let remove = || {
        let head = reference_dir.join("HEAD");
        if head.is_file() {
            std::fs::remove_file(head)?;
        }
        for entry in std::fs::read_dir(reference_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else if entry.file_name() != REFERENCE_REPO_MARK {
                std::fs::remove_file(entry.path())?;
            }
        }
        std::fs::remove_file(reference_dir.join(REFERENCE_REPO_MARK))?;
        std::fs::remove_dir(reference_dir)
    };
    owns_reference_repo(reference_dir) && remove().is_ok()
}

/// Creates the marked directory, closed to every other user. Both steps refuse
/// anything that is already there, so no one else's file is taken over or
/// written through.
fn create_reference_dir(reference_dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(reference_dir)?;
    create_mark(reference_dir, REFERENCE_REPO_MARK).inspect_err(|_| {
        let _ = std::fs::remove_dir(reference_dir);
    })
}

fn create_mark(reference_dir: &Path, mark: &str) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(reference_dir.join(mark))
        .map(drop)
}

fn directory_bytes(directory: &Path) -> std::io::Result<u64> {
    let mut total = 0_u64;
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        total = total.saturating_add(if metadata.is_dir() {
            directory_bytes(&entry.path())?
        } else {
            metadata.len()
        });
    }
    Ok(total)
}

/// Whether the last change of a file is less than one pause ago. A time in the
/// future comes from a clock that was set back and does not count.
fn within_reference_pause(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|changed| {
            changed
                .elapsed()
                .is_ok_and(|age| age < REFERENCE_REPO_PAUSE)
        })
}

/// Lets the comparison rest, with the clone as it is or without one.
fn pause_reference_repo(reference_dir: &Path) {
    if (owns_reference_repo(reference_dir) || create_reference_dir(reference_dir).is_ok())
        && create_mark(reference_dir, REFERENCE_REPO_PAUSE_MARK).is_ok()
    {
        eprintln!(
            "pharos-beacon: no room for the nixcfg history at {}; comparing again in {} minutes",
            reference_dir.display(),
            REFERENCE_REPO_PAUSE.as_secs() / 60
        );
    }
}

/// Systems clear files out of `/tmp` that nobody has used for some days. Git
/// reads the clone's own files, the mark is only looked at; without it the
/// beacon would no longer know its clone. Its time of change stays: that is
/// when the clone began.
fn keep_mark_from_ageing(reference_dir: &Path) {
    let used = std::fs::FileTimes::new().set_accessed(SystemTime::now());
    let _ = OpenOptions::new()
        .write(true)
        .open(reference_dir.join(REFERENCE_REPO_MARK))
        .and_then(|mark| mark.set_times(used));
}

/// Whether the clone is there and small enough to go on with. One above the
/// limit is removed; if it got there within a single pause it would only do so
/// again, so the comparison rests first.
fn keep_reference_repo(reference_dir: &Path) -> bool {
    if !reference_dir.join("HEAD").is_file() {
        // Given up before a pause, or never completed.
        discard_reference_repo(reference_dir);
        return false;
    }
    if directory_bytes(reference_dir).is_ok_and(|bytes| bytes <= MAX_REFERENCE_REPO_BYTES) {
        return true;
    }
    let young = within_reference_pause(&reference_dir.join(REFERENCE_REPO_MARK));
    if discard_reference_repo(reference_dir) && young {
        pause_reference_repo(reference_dir);
    }
    false
}

fn prepare_reference_repo(reference_dir: &Path) -> Option<()> {
    if !usable_reference_dir(reference_dir) {
        return None;
    }
    if owns_reference_repo(reference_dir) {
        let pause = reference_dir.join(REFERENCE_REPO_PAUSE_MARK);
        if within_reference_pause(&pause) {
            return None;
        }
        let _ = std::fs::remove_file(&pause);
        if keep_reference_repo(reference_dir) {
            keep_mark_from_ageing(reference_dir);
            return Some(());
        }
    } else {
        // At most an empty directory, left by a start that ended before the
        // mark was written; the system refuses to remove anything else.
        let _ = std::fs::remove_dir(reference_dir);
    }
    // Refuses whatever is still or already there, a resting one included.
    create_reference_dir(reference_dir).ok()?;
    let path = reference_dir.to_str()?.to_string();
    if !git_success(&["init".into(), "--bare".into(), "--quiet".into(), path]) {
        discard_reference_repo(reference_dir);
        return None;
    }
    Some(())
}

/// Removes what an interrupted download left behind (git names these files
/// `tmp_*`) and lets the comparison rest when that was a large one.
fn give_up_download(reference_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(reference_dir.join("objects/pack")) else {
        return;
    };
    let lost: u64 = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("tmp_"))
        .filter_map(|entry| {
            let bytes = entry.metadata().ok()?.len();
            std::fs::remove_file(entry.path()).ok().map(|()| bytes)
        })
        .sum();
    if lost > MAX_REPEATED_DOWNLOAD_BYTES {
        pause_reference_repo(reference_dir);
    }
}

fn checkout_objects_dir(checkout: &str) -> Option<PathBuf> {
    let git_dir = git_output(&[
        "-C".into(),
        checkout.into(),
        "rev-parse".into(),
        "--absolute-git-dir".into(),
    ])?;
    let objects = PathBuf::from(git_dir.trim()).join("objects");
    objects.is_dir().then_some(objects)
}

fn nixcfg_git_comparison(checkout: &str, deployed_revision: &str) -> Option<NixcfgGitComparison> {
    let remote = safe_git_remote(&env_value("PHAROS_NIXCFG_REMOTE_URL")?)?;
    let remote_ref = safe_git_branch_ref(&env_value("PHAROS_NIXCFG_REMOTE_REF")?)?;
    let reference_dir = nixcfg_reference_dir();
    nixcfg_git_comparison_from_remote(
        checkout,
        deployed_revision,
        &remote,
        &remote_ref,
        &reference_dir,
    )
}

fn nixcfg_git_comparison_from_remote(
    checkout: &str,
    deployed_revision: &str,
    remote: &str,
    remote_ref: &str,
    reference_dir: &Path,
) -> Option<NixcfgGitComparison> {
    let deployed_revision = exact_revision(deployed_revision)?;
    let checkout_objects = checkout_objects_dir(checkout)?;
    prepare_reference_repo(reference_dir)?;
    let reference_path = reference_dir.to_str()?;
    let local_ref = "refs/remotes/pharos/authoritative";
    // Ancestry needs commits only, neither trees nor files. A fetch that fails
    // leaves the clone as it was; the next one continues from there.
    let fetch = |wanted: String| {
        let complete = git_success(&[
            "-C".into(),
            reference_path.into(),
            "fetch".into(),
            "--quiet".into(),
            "--force".into(),
            "--no-tags".into(),
            "--filter=tree:0".into(),
            remote.to_string(),
            wanted,
        ]);
        if !complete {
            give_up_download(reference_dir);
        }
        complete
    };
    fetch(format!("+{remote_ref}:{local_ref}")).then_some(())?;
    let answer = |question: &[&str]| git_answer(reference_path, &checkout_objects, question);
    let upstream_revision =
        exact_revision(&answer(&["rev-parse", &format!("{local_ref}^{{commit}}")])?)?;
    if upstream_revision == deployed_revision {
        return Some(NixcfgGitComparison {
            upstream_revision,
            relation: GitRevisionRelation::Current,
            commits_behind: Some(0),
        });
    }
    // A host can run a commit that is on a branch only. An ordinary fetch of
    // that one commit brings just what is missing; a commit that neither the
    // checkout nor the remote has stays unknown.
    let common = || answer(&["merge-base", &deployed_revision, &upstream_revision]);
    let merge_base = exact_revision(
        &common().or_else(|| fetch(deployed_revision.clone()).then(common).flatten())?,
    )?;
    if merge_base == deployed_revision {
        let count = answer(&[
            "rev-list",
            "--count",
            &format!("{deployed_revision}..{upstream_revision}"),
        ])?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|count| *count > 0)?;
        return Some(NixcfgGitComparison {
            upstream_revision,
            relation: GitRevisionRelation::Behind,
            commits_behind: Some(count),
        });
    }
    let relation = if merge_base == upstream_revision {
        GitRevisionRelation::Ahead
    } else {
        GitRevisionRelation::Diverged
    };
    Some(NixcfgGitComparison {
        upstream_revision,
        relation,
        commits_behind: None,
    })
}

fn safe_nixpkgs_channel_base_url(raw: &str) -> Option<Url> {
    let mut url = Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    if !url.path().ends_with('/') {
        let mut path = url.path().to_string();
        path.push('/');
        url.set_path(&path);
    }
    Some(url)
}

fn nixpkgs_channel_revision_url(channel: &str, base_url: &str) -> Option<Url> {
    if !pharos_core::valid_nix_channel(channel) {
        return None;
    }
    let base = safe_nixpkgs_channel_base_url(base_url)?;
    base.join(&format!("{channel}/git-revision")).ok()
}

fn safe_nixpkgs_channel_redirect(source: &Url, location: &str) -> Option<Url> {
    let target = source.join(location).ok()?;
    if target.scheme() != "https"
        || target.host_str().is_none()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.query().is_some()
        || target.fragment().is_some()
        || !target.path().ends_with("/git-revision")
    {
        return None;
    }
    let same_host = target.host_str() == source.host_str()
        && target.port_or_known_default() == source.port_or_known_default();
    let official_release_redirect = source.host_str() == Some("channels.nixos.org")
        && target.host_str() == Some("releases.nixos.org")
        && target.path().starts_with("/nixos/");
    (same_host || official_release_redirect).then_some(target)
}

fn read_bounded_nixpkgs_revision(reader: impl Read) -> Option<String> {
    let mut body = String::new();
    reader
        .take(MAX_NIXPKGS_REVISION_BYTES + 1)
        .read_to_string(&mut body)
        .ok()?;
    ((body.len() as u64) <= MAX_NIXPKGS_REVISION_BYTES)
        .then_some(())
        .and_then(|()| exact_revision(&body))
}

fn fetch_nixpkgs_channel_revision(url: &Url) -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_send_request(Some(Duration::from_secs(5)))
        .timeout_recv_response(Some(Duration::from_secs(10)))
        .timeout_recv_body(Some(Duration::from_secs(10)))
        .timeout_global(Some(NIXPKGS_CHANNEL_TIMEOUT))
        .max_redirects(0)
        .build()
        .into();
    let response = agent.get(url.as_str()).call().ok()?;
    if response.status().is_success() {
        return read_bounded_nixpkgs_revision(response.into_body().into_reader());
    }
    if !matches!(response.status().as_u16(), 301 | 302 | 307 | 308) {
        return None;
    }
    let location = response.headers().get("location")?.to_str().ok()?;
    let target = safe_nixpkgs_channel_redirect(url, location)?;
    let response = agent.get(target.as_str()).call().ok()?;
    response
        .status()
        .is_success()
        .then(|| read_bounded_nixpkgs_revision(response.into_body().into_reader()))?
}

fn nixpkgs_comparison_from_revision(
    evidence: &NixDeploymentEvidence,
    upstream_revision: &str,
) -> Option<NixpkgsGitComparison> {
    let upstream_revision = exact_revision(upstream_revision)?;
    Some(NixpkgsGitComparison {
        relation: if upstream_revision == evidence.nixpkgs_revision {
            NixpkgsRevisionRelation::Current
        } else {
            NixpkgsRevisionRelation::Different
        },
        upstream_revision,
    })
}

fn is_official_nixpkgs_git_remote(remote: &str) -> bool {
    safe_git_remote(remote).as_deref() == safe_git_remote(OFFICIAL_NIXPKGS_GIT_REMOTE).as_deref()
}

fn nixpkgs_comparison(evidence: &NixDeploymentEvidence) -> Option<NixpkgsGitComparison> {
    if let Some(base_url) = env_value("PHAROS_NIXPKGS_CHANNEL_BASE_URL") {
        let url = nixpkgs_channel_revision_url(&evidence.nixpkgs_channel, &base_url)?;
        let revision = fetch_nixpkgs_channel_revision(&url)?;
        return nixpkgs_comparison_from_revision(evidence, &revision);
    }

    let remote = safe_git_remote(&env_value("PHAROS_NIXPKGS_REMOTE_URL")?)?;
    if is_official_nixpkgs_git_remote(&remote) {
        let url = nixpkgs_channel_revision_url(
            &evidence.nixpkgs_channel,
            DEFAULT_NIXPKGS_CHANNEL_BASE_URL,
        )?;
        let revision = fetch_nixpkgs_channel_revision(&url)?;
        nixpkgs_comparison_from_revision(evidence, &revision)
    } else {
        nixpkgs_git_comparison_from_remote(evidence, &remote)
    }
}

fn nixpkgs_git_comparison_from_remote(
    evidence: &NixDeploymentEvidence,
    remote: &str,
) -> Option<NixpkgsGitComparison> {
    let remote_ref = safe_git_branch_ref(&format!("refs/heads/{}", evidence.nixpkgs_channel))?;
    let output = git_output(&[
        "ls-remote".into(),
        "--exit-code".into(),
        "--refs".into(),
        remote.to_string(),
        remote_ref.clone(),
    ])?;
    let mut fields = output.split_whitespace();
    let upstream_revision = exact_revision(fields.next()?)?;
    (fields.next()? == remote_ref && fields.next().is_none()).then_some(())?;
    Some(NixpkgsGitComparison {
        relation: if upstream_revision == evidence.nixpkgs_revision {
            NixpkgsRevisionRelation::Current
        } else {
            NixpkgsRevisionRelation::Different
        },
        upstream_revision,
    })
}

fn freshness_log_summary(freshness: &NixFreshness) -> String {
    if !freshness.applicable {
        return "nix=n/a".to_string();
    }

    let generation = if freshness.deployment_evidence.is_some() {
        "verified"
    } else {
        "unverified"
    };
    let nixcfg = match freshness
        .nixcfg_comparison
        .as_ref()
        .map(|comparison| comparison.relation)
    {
        Some(GitRevisionRelation::Current) => "current",
        Some(GitRevisionRelation::Behind) => "behind",
        Some(GitRevisionRelation::Ahead) => "ahead",
        Some(GitRevisionRelation::Diverged) => "diverged",
        None => "unknown",
    };
    let nixpkgs = match freshness
        .nixpkgs_comparison
        .as_ref()
        .map(|comparison| comparison.relation)
    {
        Some(NixpkgsRevisionRelation::Current) => "current",
        Some(NixpkgsRevisionRelation::Different) => "different",
        None => "unknown",
    };
    format!("generation={generation}; nixcfg={nixcfg}; nixpkgs={nixpkgs}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocationMode {
    Off,
    Env,
    IpApi,
    Command,
}

impl LocationMode {
    fn from_env_value(value: Option<String>) -> Self {
        match value
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("env") => Self::Env,
            Some("ip") | Some("ip-api") | Some("ipapi") | Some("geoip") => Self::IpApi,
            Some("command") | Some("cmd") | Some("provider-command") => Self::Command,
            _ => Self::Off,
        }
    }
}

const LOCATION_COMMAND_TIMEOUT_MS: u64 = 2_000;

fn env_value(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_f64(value: Option<String>) -> Option<f64> {
    value
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
}

fn parse_location_source(value: Option<String>, default: HostLocationSource) -> HostLocationSource {
    match value
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("wifi") => HostLocationSource::Wifi,
        Some("ip") => HostLocationSource::Ip,
        Some("provider") => HostLocationSource::Provider,
        Some("unknown") => HostLocationSource::Unknown,
        _ => default,
    }
}

fn parse_u64(value: Option<String>) -> Option<u64> {
    value.and_then(|value| value.parse::<u64>().ok())
}

fn location_command_args_from_raw(raw: &str) -> Option<Vec<String>> {
    serde_json::from_str::<Vec<String>>(raw).ok()
}

fn location_command_args() -> Vec<String> {
    let Some(raw) = env_value("PHAROS_LOCATION_COMMAND_ARGS") else {
        return Vec::new();
    };
    match location_command_args_from_raw(&raw) {
        Some(args) => args,
        None => {
            eprintln!("pharos-beacon: location command args invalid");
            Vec::new()
        }
    }
}

fn location_command_timeout() -> Duration {
    let millis = parse_u64(env_value("PHAROS_LOCATION_COMMAND_TIMEOUT_MS"))
        .filter(|millis| (100..=30_000).contains(millis))
        .unwrap_or(LOCATION_COMMAND_TIMEOUT_MS);
    Duration::from_millis(millis)
}

fn location_from_env(now: i64) -> Option<HostLocation> {
    let location = HostLocation {
        latitude: parse_f64(env_value("PHAROS_LOCATION_LATITUDE"))?,
        longitude: parse_f64(env_value("PHAROS_LOCATION_LONGITUDE"))?,
        source: parse_location_source(
            env_value("PHAROS_LOCATION_SOURCE"),
            HostLocationSource::Unknown,
        ),
        accuracy_meters: parse_f64(env_value("PHAROS_LOCATION_ACCURACY_METERS")),
        precision_meters: parse_f64(env_value("PHAROS_LOCATION_PRECISION_METERS"))
            .or(Some(25_000.0)),
        observed_at: Some(now),
        stale: false,
        manual_override: false,
        label: env_value("PHAROS_LOCATION_LABEL"),
    };
    location.validate_contract().ok()?;
    Some(location)
}

fn json_f64(value: &serde_json::Value, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|key| value.get(*key)?.as_f64())
        .filter(|value| value.is_finite())
}

fn json_optional_f64(value: &serde_json::Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(|value| value.as_f64())
        .filter(|value| value.is_finite())
}

fn location_from_command_json(raw: &str, now: i64) -> Option<HostLocation> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let source = parse_location_source(
        value
            .get("source")
            .and_then(|source| source.as_str())
            .map(str::to_string),
        HostLocationSource::Provider,
    );
    let location = HostLocation {
        latitude: json_f64(&value, &["latitude", "lat"])?,
        longitude: json_f64(&value, &["longitude", "lon"])?,
        source,
        accuracy_meters: json_optional_f64(&value, "accuracy_meters"),
        precision_meters: json_optional_f64(&value, "precision_meters").or(Some(25_000.0)),
        observed_at: value
            .get("observed_at")
            .and_then(|observed_at| observed_at.as_i64())
            .or(Some(now)),
        stale: false,
        manual_override: false,
        label: value
            .get("label")
            .and_then(|label| label.as_str())
            .map(str::to_string),
    };
    location.validate_contract().ok()?;
    Some(location)
}

#[derive(Debug)]
struct BoundedOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

fn drain_bounded(
    mut pipe: impl Read + Send + 'static,
    limit: usize,
) -> mpsc::Receiver<Result<BoundedOutput, &'static str>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut retained = Vec::with_capacity(limit.min(8 * 1024));
        let mut truncated = false;
        let mut chunk = [0_u8; 8 * 1024];
        let result = loop {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    break Ok(BoundedOutput {
                        bytes: retained,
                        truncated,
                    });
                }
                Ok(read) => {
                    let remaining = limit.saturating_sub(retained.len());
                    let keep = remaining.min(read);
                    retained.extend_from_slice(&chunk[..keep]);
                    truncated |= keep < read;
                }
                Err(_) => break Err("output_read"),
            }
        };
        let _ = sender.send(result);
    });
    receiver
}

fn collect_bounded(
    receiver: &mpsc::Receiver<Result<BoundedOutput, &'static str>>,
    deadline: Instant,
) -> Result<BoundedOutput, &'static str> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| "output_timeout")?
}

#[cfg(unix)]
fn isolate_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(not(unix))]
fn isolate_process_group(_command: &mut Command) {}

fn terminate_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(group) = i32::try_from(child.id()) {
        // The child is started as its own process group so inherited collector
        // pipes cannot survive in a background descendant past the deadline.
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_for_child(
    child: &mut std::process::Child,
    deadline: Instant,
) -> Result<ExitStatus, &'static str> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                terminate_process_tree(child);
                return Err("timeout");
            }
            Err(_) => {
                terminate_process_tree(child);
                return Err("wait");
            }
        }
    }
}

fn output_string(output: BoundedOutput) -> Result<String, &'static str> {
    if output.truncated {
        return Err("output_limit");
    }
    String::from_utf8(output.bytes).map_err(|_| "output_encoding")
}

fn run_location_command(
    command: &str,
    args: &[String],
    timeout: Duration,
) -> Result<String, &'static str> {
    let mut command = Command::new(command);
    command.args(args);
    run_bounded_command(command, timeout)
}

fn run_bounded_command(mut command: Command, timeout: Duration) -> Result<String, &'static str> {
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    isolate_process_group(&mut command);
    let mut child = command.spawn().map_err(|_| "spawn")?;
    let output = child
        .stdout
        .take()
        .map(|pipe| drain_bounded(pipe, LOCATION_COMMAND_OUTPUT_LIMIT_BYTES))
        .ok_or("stdout")?;
    let deadline = Instant::now() + timeout;
    let status = wait_for_child(&mut child, deadline)?;
    let stdout = match collect_bounded(&output, deadline).and_then(output_string) {
        Ok(stdout) => stdout,
        Err(error) => {
            terminate_process_tree(&mut child);
            return Err(error);
        }
    };
    if status.success() {
        Ok(stdout)
    } else {
        Err("exit")
    }
}

fn location_from_command(now: i64) -> Option<HostLocation> {
    let Some(command) = env_value("PHAROS_LOCATION_COMMAND") else {
        eprintln!("pharos-beacon: location command not configured");
        return None;
    };
    let raw = match run_location_command(
        &command,
        &location_command_args(),
        location_command_timeout(),
    ) {
        Ok(raw) => raw,
        Err(reason) => {
            eprintln!("pharos-beacon: location command failed: {reason}");
            return None;
        }
    };
    match location_from_command_json(&raw, now) {
        Some(location) => Some(location),
        None => {
            eprintln!("pharos-beacon: location command returned invalid location");
            None
        }
    }
}

fn location_label_from_parts(
    city: Option<&str>,
    region: Option<&str>,
    country: Option<&str>,
) -> Option<String> {
    let mut parts = Vec::new();
    for part in [city, region, country].into_iter().flatten() {
        let part = part.trim();
        if !part.is_empty()
            && !parts
                .iter()
                .any(|existing: &&str| existing.eq_ignore_ascii_case(part))
        {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn location_from_ip_api_json(raw: &str, now: i64, precision_meters: f64) -> Option<HostLocation> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    if value
        .get("status")
        .and_then(|status| status.as_str())
        .is_some_and(|status| status != "success")
    {
        return None;
    }
    let location = HostLocation {
        latitude: value.get("lat")?.as_f64()?,
        longitude: value.get("lon")?.as_f64()?,
        source: HostLocationSource::Ip,
        accuracy_meters: None,
        precision_meters: Some(precision_meters),
        observed_at: Some(now),
        stale: false,
        manual_override: false,
        label: location_label_from_parts(
            value.get("city").and_then(|v| v.as_str()),
            value.get("regionName").and_then(|v| v.as_str()),
            value.get("countryCode").and_then(|v| v.as_str()),
        ),
    };
    location.validate_contract().ok()?;
    Some(location)
}

fn location_from_ip_api(now: i64) -> Option<HostLocation> {
    let url = env_value("PHAROS_LOCATION_IP_API_URL").unwrap_or_else(|| {
        "http://ip-api.com/json/?fields=status,lat,lon,city,regionName,countryCode".to_string()
    });
    let precision = parse_f64(env_value("PHAROS_LOCATION_PRECISION_METERS")).unwrap_or(50_000.0);
    let mut response = ureq::get(&url)
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(3)))
        .max_redirects(0)
        .build()
        .call()
        .ok()?;
    let raw = response.body_mut().read_to_string().ok()?;
    location_from_ip_api_json(&raw, now, precision)
}

fn collect_location(now: i64) -> Option<HostLocation> {
    match LocationMode::from_env_value(env_value("PHAROS_LOCATION_MODE")) {
        LocationMode::Off => None,
        LocationMode::Env => location_from_env(now),
        LocationMode::IpApi => location_from_ip_api(now),
        LocationMode::Command => location_from_command(now),
    }
}

fn location_log_summary(location: Option<&HostLocation>) -> String {
    let Some(location) = location else {
        return "location=off".to_string();
    };
    let source = match location.source {
        HostLocationSource::Wifi => "wifi",
        HostLocationSource::Ip => "ip",
        HostLocationSource::Provider => "provider",
        HostLocationSource::Declared
        | HostLocationSource::Fallback
        | HostLocationSource::Unknown => "unknown",
    };
    let accuracy = location
        .accuracy_meters
        .map(|meters| format!("{meters:.0}m"))
        .unwrap_or_else(|| "unknown".to_string());
    let precision = location
        .precision_meters
        .map(|meters| format!("{meters:.0}m"))
        .unwrap_or_else(|| "unknown".to_string());
    format!("location={source}; accuracy={accuracy}; precision={precision}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupMode {
    Off,
    Auto,
    Restic,
    StatusFile,
    Command,
}

impl BackupMode {
    fn from_env_value(value: Option<String>) -> Self {
        match value
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("off") | Some("none") | Some("disabled") => Self::Off,
            Some("restic") => Self::Restic,
            Some("status-file") | Some("file") => Self::StatusFile,
            Some("command") | Some("cmd") => Self::Command,
            _ => Self::Auto,
        }
    }
}

const BACKUP_COMMAND_TIMEOUT_MS: u64 = 5_000;
const BACKUP_COMMAND_OUTPUT_LIMIT_BYTES: usize = 128 * 1024;
const DEFAULT_BACKUP_STALE_AFTER_SECS: i64 = 36 * 60 * 60;

#[derive(Debug)]
struct CommandCapture {
    success: bool,
    stdout: String,
    stderr: String,
}

fn backup_stale_after_secs() -> i64 {
    parse_u64(env_value("PHAROS_BACKUP_STALE_AFTER_SECS"))
        .and_then(|seconds| i64::try_from(seconds).ok())
        .filter(|seconds| (60..=31_536_000).contains(seconds))
        .unwrap_or(DEFAULT_BACKUP_STALE_AFTER_SECS)
}

fn backup_command_timeout() -> Duration {
    let millis = parse_u64(env_value("PHAROS_BACKUP_COMMAND_TIMEOUT_MS"))
        .filter(|millis| (100..=120_000).contains(millis))
        .unwrap_or(BACKUP_COMMAND_TIMEOUT_MS);
    Duration::from_millis(millis)
}

fn backup_command_args() -> Vec<String> {
    let Some(raw) = env_value("PHAROS_BACKUP_COMMAND_ARGS") else {
        return Vec::new();
    };
    match location_command_args_from_raw(&raw) {
        Some(args) => args,
        None => {
            eprintln!("pharos-beacon: backup command args invalid");
            Vec::new()
        }
    }
}

fn safe_backup_text(value: &str) -> bool {
    let value = value.trim();
    let lowered = value.to_ascii_lowercase();
    !value.is_empty()
        && !value.contains('\n')
        && !value.contains('\r')
        && !value.contains("://")
        && !value.contains('?')
        && !value.contains('#')
        && !lowered.contains("password")
        && !lowered.contains("secret=")
        && !lowered.contains("pass=")
}

fn safe_backup_env(key: &str) -> Option<String> {
    env_value(key).filter(|value| safe_backup_text(value))
}

fn validated_backup_observation(observation: BackupObservation) -> Option<BackupObservation> {
    observation.validate_contract().ok()?;
    Some(observation)
}

fn restic_observation_base(state: BackupPostureState, summary: &str) -> BackupObservation {
    BackupObservation {
        id: safe_backup_env("PHAROS_BACKUP_ID").unwrap_or_else(|| "restic-main".to_string()),
        label: safe_backup_env("PHAROS_BACKUP_LABEL")
            .unwrap_or_else(|| "Restic backup".to_string()),
        engine: BackupEngine::Restic,
        state,
        configured: BackupConfiguredState::Enabled,
        summary: summary.to_string(),
        target_label: safe_backup_env("PHAROS_BACKUP_TARGET_LABEL")
            .or_else(|| Some("off-box repository".to_string())),
        repository_id: safe_backup_env("PHAROS_BACKUP_REPOSITORY_ID"),
        schedule: safe_backup_env("PHAROS_BACKUP_SCHEDULE"),
        next_run_at: None,
        last_attempt_at: None,
        last_attempt_state: None,
        last_success_at: None,
        snapshot_count: None,
        total_bytes: None,
        latest_snapshot_bytes: None,
        last_check_at: None,
        last_check_state: None,
        restore_validation: None,
    }
}

fn backup_observations_from_json(raw: &str) -> Result<Vec<BackupObservation>, &'static str> {
    let parsed = serde_json::from_str::<Vec<BackupObservation>>(raw)
        .or_else(|_| serde_json::from_str::<BackupObservation>(raw).map(|one| vec![one]))
        .map_err(|_| "json")?;
    let mut observations = Vec::new();
    for observation in parsed {
        observation.validate_contract().map_err(|_| "contract")?;
        observations.push(observation);
    }
    Ok(observations)
}

fn collect_backup_status_file() -> Vec<BackupObservation> {
    let Some(path) = env_value("PHAROS_BACKUP_STATUS_FILE") else {
        return Vec::new();
    };
    backup_status_file_observations(Path::new(&path))
}

fn backup_status_file_observations(path: &Path) -> Vec<BackupObservation> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        eprintln!("pharos-beacon: backup status file unavailable");
        return vec![restic_observation_base(
            BackupPostureState::Unknown,
            "backup status file unavailable",
        )]
        .into_iter()
        .filter_map(validated_backup_observation)
        .collect();
    };
    match backup_observations_from_json(&raw) {
        Ok(observations) => observations,
        Err(reason) => {
            eprintln!("pharos-beacon: backup status file invalid: {reason}");
            vec![restic_observation_base(
                BackupPostureState::Unknown,
                "backup status file invalid",
            )]
            .into_iter()
            .filter_map(validated_backup_observation)
            .collect()
        }
    }
}

fn run_capture_command(
    command: &str,
    args: &[String],
    timeout: Duration,
) -> Result<CommandCapture, &'static str> {
    let mut command = Command::new(command);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_process_group(&mut command);
    let mut child = command.spawn().map_err(|_| "spawn")?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| drain_bounded(pipe, BACKUP_COMMAND_OUTPUT_LIMIT_BYTES))
        .ok_or("stdout")?;
    let stderr = child
        .stderr
        .take()
        .map(|pipe| drain_bounded(pipe, BACKUP_COMMAND_OUTPUT_LIMIT_BYTES))
        .ok_or("stderr")?;
    let deadline = Instant::now() + timeout;
    let status = wait_for_child(&mut child, deadline)?;
    let stdout = match collect_bounded(&stdout, deadline).and_then(output_string) {
        Ok(stdout) => stdout,
        Err(error) => {
            terminate_process_tree(&mut child);
            return Err(error);
        }
    };
    let stderr = match collect_bounded(&stderr, deadline).and_then(output_string) {
        Ok(stderr) => stderr,
        Err(error) => {
            terminate_process_tree(&mut child);
            return Err(error);
        }
    };
    Ok(CommandCapture {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn collect_backup_command(now: i64) -> Vec<BackupObservation> {
    let Some(command) = env_value("PHAROS_BACKUP_COMMAND") else {
        return Vec::new();
    };
    let result = run_capture_command(&command, &backup_command_args(), backup_command_timeout());
    match result {
        Ok(output) if output.success => match backup_observations_from_json(&output.stdout) {
            Ok(observations) => observations,
            Err(reason) => {
                eprintln!("pharos-beacon: backup command returned invalid JSON: {reason}");
                vec![command_backup_observation(
                    BackupPostureState::Unknown,
                    "backup command returned invalid status",
                    now,
                )]
            }
        },
        Ok(_) => vec![command_backup_observation(
            BackupPostureState::Failed,
            "backup command failed",
            now,
        )],
        Err(reason) => {
            eprintln!("pharos-beacon: backup command failed: {reason}");
            vec![command_backup_observation(
                BackupPostureState::Unknown,
                "backup command unavailable",
                now,
            )]
        }
    }
}

fn command_backup_observation(
    state: BackupPostureState,
    summary: &str,
    now: i64,
) -> BackupObservation {
    BackupObservation {
        id: safe_backup_env("PHAROS_BACKUP_ID").unwrap_or_else(|| "backup-command".to_string()),
        label: safe_backup_env("PHAROS_BACKUP_LABEL")
            .unwrap_or_else(|| "Backup collector".to_string()),
        engine: BackupEngine::Unknown,
        state,
        configured: BackupConfiguredState::Unknown,
        summary: summary.to_string(),
        target_label: safe_backup_env("PHAROS_BACKUP_TARGET_LABEL"),
        repository_id: safe_backup_env("PHAROS_BACKUP_REPOSITORY_ID"),
        schedule: safe_backup_env("PHAROS_BACKUP_SCHEDULE"),
        next_run_at: None,
        last_attempt_at: Some(now),
        last_attempt_state: if state == BackupPostureState::Failed {
            Some(BackupRunState::Failed)
        } else {
            Some(BackupRunState::Unknown)
        },
        last_success_at: None,
        snapshot_count: None,
        total_bytes: None,
        latest_snapshot_bytes: None,
        last_check_at: None,
        last_check_state: None,
        restore_validation: None,
    }
}

fn restic_repository_args_from_backup_options(raw: &str) -> Vec<String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    let mut args = Vec::new();
    let mut idx = 0;
    while idx < parts.len() {
        match parts[idx] {
            "-r" | "--repo" | "--repository" => {
                if let Some(repo) = parts.get(idx + 1) {
                    args.push("-r".to_string());
                    args.push((*repo).to_string());
                    idx += 2;
                    continue;
                }
            }
            "--repository-file" => {
                if let Some(repo) = parts.get(idx + 1) {
                    args.push("--repository-file".to_string());
                    args.push((*repo).to_string());
                    idx += 2;
                    continue;
                }
            }
            value if value.starts_with("-r=") => {
                args.push("-r".to_string());
                args.push(value.trim_start_matches("-r=").to_string());
            }
            value if value.starts_with("--repo=") => {
                args.push("-r".to_string());
                args.push(value.trim_start_matches("--repo=").to_string());
            }
            value if value.starts_with("--repository=") => {
                args.push("-r".to_string());
                args.push(value.trim_start_matches("--repository=").to_string());
            }
            value if value.starts_with("--repository-file=") => {
                args.push("--repository-file".to_string());
                args.push(value.trim_start_matches("--repository-file=").to_string());
            }
            _ => {}
        }
        idx += 1;
    }
    args
}

fn restic_repository_args() -> Vec<String> {
    if let Some(repo) = env_value("RESTIC_REPOSITORY") {
        return vec!["-r".to_string(), repo];
    }
    if let Some(repo_file) = env_value("RESTIC_REPOSITORY_FILE") {
        return vec!["--repository-file".to_string(), repo_file];
    }
    env_value("RESTIC_BACKUP_OPTIONS")
        .map(|raw| restic_repository_args_from_backup_options(&raw))
        .unwrap_or_default()
}

fn collect_restic_repository(now: i64, explicit: bool) -> Vec<BackupObservation> {
    let repository_args = restic_repository_args();
    if repository_args.is_empty() {
        if explicit {
            return vec![BackupObservation {
                configured: BackupConfiguredState::Missing,
                ..restic_observation_base(
                    BackupPostureState::NotConfigured,
                    "restic repository not configured",
                )
            }]
            .into_iter()
            .filter_map(validated_backup_observation)
            .collect();
        }
        return Vec::new();
    }

    let restic = env_value("PHAROS_RESTIC_COMMAND").unwrap_or_else(|| "restic".to_string());
    let mut args = repository_args;
    args.extend([
        "snapshots".to_string(),
        "--json".to_string(),
        "--latest".to_string(),
        "1".to_string(),
    ]);
    match run_capture_command(&restic, &args, backup_command_timeout()) {
        Ok(output) if output.success => {
            vec![restic_snapshot_observation(
                &output.stdout,
                now,
                backup_stale_after_secs(),
            )]
        }
        Ok(output) => vec![restic_error_observation(&output.stderr, now)],
        Err("spawn") if explicit => vec![BackupObservation {
            configured: BackupConfiguredState::Unknown,
            ..restic_observation_base(BackupPostureState::Unknown, "restic command unavailable")
        }]
        .into_iter()
        .filter_map(validated_backup_observation)
        .collect(),
        Err("spawn") => Vec::new(),
        Err(_) => vec![restic_error_observation("timeout", now)],
    }
}

fn restic_error_observation(stderr: &str, now: i64) -> BackupObservation {
    let lower = stderr.to_ascii_lowercase();
    let (state, summary) = if lower.contains("lock") {
        (BackupPostureState::Warning, "restic repository locked")
    } else if lower.contains("no repository")
        || lower.contains("repository does not exist")
        || lower.contains("unable to open config file")
    {
        (BackupPostureState::Missing, "restic repository missing")
    } else if lower.contains("password")
        || lower.contains("authentication")
        || lower.contains("permission denied")
        || lower.contains("wrong password")
    {
        (BackupPostureState::Failed, "restic authentication failed")
    } else {
        (BackupPostureState::Failed, "restic snapshot probe failed")
    };
    BackupObservation {
        last_attempt_at: Some(now),
        last_attempt_state: Some(BackupRunState::Failed),
        ..restic_observation_base(state, summary)
    }
}

fn parse_restic_latest_snapshot(raw: &str) -> Result<(i64, u64), &'static str> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|_| "json")?;
    let snapshots = value.as_array().ok_or("array")?;
    let mut latest = None;
    for snapshot in snapshots {
        let Some(time) = snapshot.get("time").and_then(|time| time.as_str()) else {
            continue;
        };
        let parsed = parse_rfc3339_unix(time).ok_or("time")?;
        latest = Some(latest.map_or(parsed, |existing: i64| existing.max(parsed)));
    }
    let count = u64::try_from(snapshots.len()).unwrap_or(u64::MAX);
    latest.map(|time| (time, count)).ok_or("empty")
}

fn restic_snapshot_observation(raw: &str, now: i64, stale_after_secs: i64) -> BackupObservation {
    match parse_restic_latest_snapshot(raw) {
        Ok((last_success_at, snapshot_count)) => {
            let age = now.saturating_sub(last_success_at);
            let state = if age > stale_after_secs {
                BackupPostureState::Stale
            } else {
                BackupPostureState::Healthy
            };
            let summary = if state == BackupPostureState::Stale {
                "last restic snapshot is stale"
            } else {
                "last restic snapshot is fresh"
            };
            BackupObservation {
                state,
                summary: summary.to_string(),
                last_attempt_at: Some(last_success_at),
                last_attempt_state: Some(BackupRunState::Succeeded),
                last_success_at: Some(last_success_at),
                snapshot_count: Some(snapshot_count),
                ..restic_observation_base(state, summary)
            }
        }
        Err("empty") => BackupObservation {
            configured: BackupConfiguredState::Enabled,
            last_attempt_at: Some(now),
            last_attempt_state: Some(BackupRunState::Unknown),
            snapshot_count: Some(0),
            ..restic_observation_base(BackupPostureState::Missing, "no restic snapshots observed")
        },
        Err(_) => BackupObservation {
            configured: BackupConfiguredState::Unknown,
            last_attempt_at: Some(now),
            last_attempt_state: Some(BackupRunState::Unknown),
            ..restic_observation_base(
                BackupPostureState::Unknown,
                "restic snapshot metadata invalid",
            )
        },
    }
}

fn parse_rfc3339_unix(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.len() < 20 {
        return None;
    }
    let year = raw.get(0..4)?.parse::<i64>().ok()?;
    let month = raw.get(5..7)?.parse::<i64>().ok()?;
    let day = raw.get(8..10)?.parse::<i64>().ok()?;
    let hour = raw.get(11..13)?.parse::<i64>().ok()?;
    let minute = raw.get(14..16)?.parse::<i64>().ok()?;
    let second = raw.get(17..19)?.parse::<i64>().ok()?;
    let after_time = raw.get(19..)?;
    let tz_start = after_time.find(['Z', '+', '-']).map(|index| 19 + index)?;
    let tz = raw.get(tz_start..)?;
    let offset_seconds = if tz == "Z" {
        0
    } else {
        let sign = match tz.as_bytes().first().copied()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let hours = tz.get(1..3)?.parse::<i64>().ok()?;
        let minutes = tz.get(4..6)?.parse::<i64>().ok()?;
        sign * ((hours * 60 + minutes) * 60)
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    Some(
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
            - offset_seconds,
    )
}

fn days_from_civil(mut year: i64, month: i64, day: i64) -> i64 {
    year -= if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn collect_backup_observations(now: i64) -> Vec<BackupObservation> {
    match BackupMode::from_env_value(env_value("PHAROS_BACKUP_MODE")) {
        BackupMode::Off => Vec::new(),
        BackupMode::StatusFile => collect_backup_status_file(),
        BackupMode::Command => collect_backup_command(now),
        BackupMode::Restic => collect_restic_repository(now, true),
        BackupMode::Auto => {
            let mut observations = collect_backup_status_file();
            if observations.is_empty() {
                observations = collect_backup_command(now);
            }
            if observations.is_empty() {
                observations = collect_restic_repository(now, false);
            }
            observations
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceObservationMode {
    Off,
    Auto,
    Compose,
    Invalid,
}

impl ServiceObservationMode {
    fn from_env_value(value: Option<String>) -> Self {
        match value
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("auto") => Self::Auto,
            Some("off") | Some("none") | Some("disabled") => Self::Off,
            Some("compose") | Some("docker-compose") => Self::Compose,
            Some(_) => Self::Invalid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeHealth {
    Healthy,
    Unhealthy,
    Starting,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ComposeContainer {
    project: String,
    service: String,
    running: bool,
    health: ComposeHealth,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ComposeService {
    project: String,
    service: String,
    replicas: usize,
    running: usize,
    healthy: usize,
    unhealthy: usize,
    starting: usize,
    without_healthcheck: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ComposeSnapshot {
    NotApplicable,
    Unavailable(&'static str),
    Services(Vec<ComposeService>),
}

#[derive(Debug)]
struct ServiceObservationCache {
    mode: ServiceObservationMode,
    refresh_interval: Duration,
    last_collected: Option<Instant>,
    snapshot: ComposeSnapshot,
}

impl ServiceObservationCache {
    fn from_env() -> Self {
        let mut mode =
            ServiceObservationMode::from_env_value(env_value("PHAROS_SERVICE_OBSERVATION_MODE"));
        let refresh_interval = match service_observation_interval(env_value(
            "PHAROS_SERVICE_OBSERVATION_INTERVAL_SECS",
        )) {
            Ok(interval) => interval,
            Err(_) => {
                mode = ServiceObservationMode::Invalid;
                Duration::from_secs(DEFAULT_SERVICE_OBSERVATION_INTERVAL_SECS)
            }
        };
        Self {
            mode,
            refresh_interval,
            last_collected: None,
            snapshot: ComposeSnapshot::NotApplicable,
        }
    }

    fn observations(&mut self, limit: usize) -> Vec<ServiceObservation> {
        if self.mode == ServiceObservationMode::Off || limit == 0 {
            return Vec::new();
        }
        let refresh_interval = if matches!(self.snapshot, ComposeSnapshot::Unavailable(_)) {
            self.refresh_interval.min(Duration::from_secs(60))
        } else {
            self.refresh_interval
        };
        if self
            .last_collected
            .is_none_or(|at| at.elapsed() >= refresh_interval)
        {
            self.snapshot = collect_compose_snapshot(self.mode);
            self.last_collected = Some(Instant::now());
        }
        compose_snapshot_observations(&self.snapshot, limit)
    }
}

fn service_observation_interval(value: Option<String>) -> Result<Duration, &'static str> {
    match value {
        None => Ok(Duration::from_secs(
            DEFAULT_SERVICE_OBSERVATION_INTERVAL_SECS,
        )),
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|seconds| (60..=3_600).contains(seconds))
            .map(Duration::from_secs)
            .ok_or("invalid_interval"),
    }
}

fn valid_compose_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.is_ascii()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn parse_compose_health(state: &str, status: &str) -> Result<ComposeHealth, &'static str> {
    if state != "running" {
        return Ok(ComposeHealth::Missing);
    }
    if status.ends_with("(unhealthy)") {
        Ok(ComposeHealth::Unhealthy)
    } else if status.ends_with("(health: starting)") {
        Ok(ComposeHealth::Starting)
    } else if status.ends_with("(healthy)") {
        Ok(ComposeHealth::Healthy)
    } else if status == "Up" || status.starts_with("Up ") {
        Ok(ComposeHealth::Missing)
    } else {
        Err("invalid_output")
    }
}

fn parse_compose_containers(raw: &str) -> Result<Vec<ComposeContainer>, &'static str> {
    let mut containers = Vec::new();
    for line in raw.lines().filter(|line| !line.is_empty()) {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 5
            || !valid_compose_name(fields[0])
            || !valid_compose_name(fields[1])
            || !matches!(fields[2], "" | "False" | "false" | "True" | "true")
            || fields[3].is_empty()
            || fields[3].len() > 32
            || !fields[3].bytes().all(|byte| byte.is_ascii_lowercase())
            || fields[4].len() > 256
            || !fields[4].is_ascii()
            || fields[4].bytes().any(|byte| byte.is_ascii_control())
        {
            return Err("invalid_output");
        }
        if matches!(fields[2], "True" | "true") {
            continue;
        }
        let health = parse_compose_health(fields[3], fields[4])?;
        containers.push(ComposeContainer {
            project: fields[0].to_string(),
            service: fields[1].to_string(),
            running: fields[3] == "running",
            health,
        });
    }
    Ok(containers)
}

fn aggregate_compose_services(containers: Vec<ComposeContainer>) -> Vec<ComposeService> {
    let mut services = BTreeMap::<(String, String), ComposeService>::new();
    for container in containers {
        let key = (container.project.clone(), container.service.clone());
        let service = services.entry(key).or_insert_with(|| ComposeService {
            project: container.project,
            service: container.service,
            ..ComposeService::default()
        });
        service.replicas += 1;
        service.running += usize::from(container.running);
        match container.health {
            ComposeHealth::Healthy => service.healthy += 1,
            ComposeHealth::Unhealthy => service.unhealthy += 1,
            ComposeHealth::Starting => service.starting += 1,
            ComposeHealth::Missing if container.running => service.without_healthcheck += 1,
            ComposeHealth::Missing => {}
        }
    }
    services.into_values().collect()
}

fn compose_service_id(project: &str, service: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(project.as_bytes());
    digest.update([0]);
    digest.update(service.as_bytes());
    let digest = format!("{:x}", digest.finalize());
    format!("compose-{}", &digest[..24])
}

fn compose_service_observation(service: &ComposeService) -> ServiceObservation {
    let (state, summary) = if service.running != service.replicas || service.unhealthy > 0 {
        let failed = service.replicas.saturating_sub(service.running) + service.unhealthy;
        (
            ServiceObservationState::Warning,
            format!(
                "{}/{} replicas running; {failed} not running or unhealthy",
                service.running, service.replicas
            ),
        )
    } else if service.starting > 0 {
        (
            ServiceObservationState::Unknown,
            format!(
                "{}/{} replicas running; {} healthcheck(s) starting",
                service.running, service.replicas, service.starting
            ),
        )
    } else if service.without_healthcheck > 0 {
        (
            ServiceObservationState::Unknown,
            format!(
                "{}/{} replicas running; {}/{} without healthcheck",
                service.running, service.replicas, service.without_healthcheck, service.replicas
            ),
        )
    } else {
        (
            ServiceObservationState::Healthy,
            format!(
                "{}/{} replicas running; healthchecks healthy",
                service.running, service.replicas
            ),
        )
    };
    let id = compose_service_id(&service.project, &service.service);
    let mut observation = ServiceObservation {
        id: id.clone(),
        label: format!("{} / {}", service.project, service.service),
        state,
        summary,
    };
    if observation.validate_contract().is_err() {
        observation.label = format!("Compose service {}", &id[8..20]);
    }
    observation
}

fn compose_snapshot_observations(
    snapshot: &ComposeSnapshot,
    limit: usize,
) -> Vec<ServiceObservation> {
    if limit == 0 {
        return Vec::new();
    }
    match snapshot {
        ComposeSnapshot::NotApplicable => Vec::new(),
        ComposeSnapshot::Unavailable(reason) => vec![ServiceObservation {
            id: "compose-discovery".to_string(),
            label: "Compose discovery".to_string(),
            state: ServiceObservationState::Unknown,
            summary: (*reason).to_string(),
        }],
        ComposeSnapshot::Services(services) if services.len() <= limit => {
            services.iter().map(compose_service_observation).collect()
        }
        ComposeSnapshot::Services(services) => {
            let keep = limit.saturating_sub(1);
            let mut observations = services
                .iter()
                .take(keep)
                .map(compose_service_observation)
                .collect::<Vec<_>>();
            observations.push(ServiceObservation {
                id: "compose-overflow".to_string(),
                label: "Compose services".to_string(),
                state: ServiceObservationState::Warning,
                summary: format!(
                    "{} additional service(s) omitted by the report limit",
                    services.len().saturating_sub(keep)
                ),
            });
            observations
        }
    }
}

fn docker_socket_path() -> Result<PathBuf, &'static str> {
    let path = env_value("PHAROS_DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DOCKER_SOCKET));
    if !path.is_absolute()
        || path.as_os_str().len() > 4_096
        || path.to_str().is_none()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err("Compose discovery configuration is invalid");
    }
    Ok(path)
}

fn run_compose_command(command: &str, socket: &Path) -> Result<String, &'static str> {
    let socket = socket
        .to_str()
        .ok_or("Compose discovery configuration is invalid")?;
    let mut command = Command::new(command);
    command
        .args([
            "--host",
            &format!("unix://{socket}"),
            "container",
            "ls",
            "--all",
            "--filter",
            "label=com.docker.compose.project",
            "--format",
            COMPOSE_DOCKER_FORMAT,
        ])
        .env_remove("DOCKER_HOST")
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_TLS_VERIFY")
        .env_remove("DOCKER_CERT_PATH")
        .env_remove("DOCKER_API_VERSION")
        .env_remove("DOCKER_CUSTOM_HEADERS")
        .env_remove("DOCKER_AUTH_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    isolate_process_group(&mut command);
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "docker_not_found"
        } else {
            "docker_spawn_failed"
        }
    })?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| drain_bounded(pipe, COMPOSE_COMMAND_OUTPUT_LIMIT_BYTES))
        .ok_or("Compose discovery output unavailable")?;
    let deadline = Instant::now() + COMPOSE_COMMAND_TIMEOUT;
    let status = wait_for_child(&mut child, deadline).map_err(|reason| match reason {
        "timeout" => "Compose discovery timed out",
        _ => "Compose discovery process failed",
    })?;
    let stdout = collect_bounded(&stdout, deadline)
        .and_then(output_string)
        .map_err(|reason| match reason {
            "output_limit" => "Compose discovery output exceeded the limit",
            _ => "Compose discovery output unavailable",
        })?;
    if !status.success() {
        return Err("Compose discovery failed");
    }
    Ok(stdout)
}

fn collect_compose_snapshot(mode: ServiceObservationMode) -> ComposeSnapshot {
    if mode == ServiceObservationMode::Invalid {
        return ComposeSnapshot::Unavailable("Compose discovery configuration is invalid");
    }
    let socket = match docker_socket_path() {
        Ok(path) => path,
        Err(reason) => return ComposeSnapshot::Unavailable(reason),
    };
    collect_compose_snapshot_at(mode, &socket, "docker")
}

fn collect_compose_snapshot_at(
    mode: ServiceObservationMode,
    socket: &Path,
    command: &str,
) -> ComposeSnapshot {
    if mode == ServiceObservationMode::Auto && !socket.exists() {
        return ComposeSnapshot::NotApplicable;
    }
    let raw = match run_compose_command(command, socket) {
        Ok(raw) => raw,
        Err("docker_not_found") => {
            return ComposeSnapshot::Unavailable("Docker CLI is unavailable");
        }
        Err(reason) => return ComposeSnapshot::Unavailable(reason),
    };
    match parse_compose_containers(&raw) {
        Ok(containers) => ComposeSnapshot::Services(aggregate_compose_services(containers)),
        Err(_) => ComposeSnapshot::Unavailable("Compose discovery returned invalid status"),
    }
}

fn backup_log_summary(observations: &[BackupObservation]) -> String {
    if observations.is_empty() {
        return "backup=not-observed".to_string();
    }
    let state = if observations
        .iter()
        .any(|observation| observation.state == BackupPostureState::Failed)
    {
        "failed"
    } else if observations
        .iter()
        .any(|observation| observation.state == BackupPostureState::Missing)
    {
        "missing"
    } else if observations
        .iter()
        .any(|observation| observation.state == BackupPostureState::Stale)
    {
        "stale"
    } else if observations
        .iter()
        .any(|observation| observation.state == BackupPostureState::Warning)
    {
        "warning"
    } else if observations
        .iter()
        .any(|observation| observation.state == BackupPostureState::Healthy)
    {
        "healthy"
    } else {
        "unknown"
    };
    format!("backup={state}; backup_observations={}", observations.len())
}

fn success_log_line(
    host: &str,
    endpoint: &str,
    status: u16,
    freshness: &NixFreshness,
    location: Option<&HostLocation>,
    backup_observations: &[BackupObservation],
) -> String {
    format!(
        "pharos-beacon: reported {host} -> {endpoint} (HTTP {status}; {}; {}; {})",
        freshness_log_summary(freshness),
        location_log_summary(location),
        backup_log_summary(backup_observations)
    )
}

fn reporting_interval() -> Result<Option<u64>, &'static str> {
    match std::env::var("PHAROS_INTERVAL") {
        Ok(raw) => {
            let seconds = raw.parse::<u64>().map_err(|_| "invalid_interval")?;
            RequestDeadlines::for_cadence(seconds)?;
            Ok(Some(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("invalid_interval"),
    }
}

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("healthcheck")) {
        // Container probe (PHAROS-203/204): healthy only if this beacon
        // reported successfully within the staleness window; every other
        // verdict prints its reason for `docker inspect`.
        match beacon_container_healthcheck() {
            Ok(detail) => {
                println!("pharos-beacon healthcheck: {detail}");
                std::process::exit(0);
            }
            Err(problem) => {
                eprintln!("pharos-beacon healthcheck: {problem}");
                std::process::exit(1);
            }
        }
    }

    let base = env_value("PHAROS_URL").unwrap_or_else(|| {
        eprintln!("pharos-beacon: PHAROS_URL is required");
        std::process::exit(2);
    });
    let endpoint = report_endpoint(&base).unwrap_or_else(|_| {
        eprintln!("pharos-beacon: PHAROS_URL is invalid or unsafe");
        std::process::exit(2);
    });
    let host = hostname();
    let is_nix = Path::new("/etc/NIXOS").exists();
    let dir = nixcfg_dir();
    let role = std::env::var("PHAROS_ROLE").unwrap_or_else(|_| "server".into());
    let token = bearer_token().unwrap_or_else(|error| {
        eprintln!("pharos-beacon: {error}");
        std::process::exit(2);
    });
    let hostdash_path = env_value("PHAROS_HOSTDASH_FILE").map(PathBuf::from);
    let preferences_path = env_value("PHAROS_PREFERENCES_FILE").map(std::path::PathBuf::from);
    let mut preferences = HostPreferences::default();
    let mut preferences_error_reported = false;

    // PHAROS_INTERVAL (secs) set => loop forever (recurring service);
    // unset => report once and exit (one-shot / timer-driven).
    let interval = reporting_interval().unwrap_or_else(|_| {
        eprintln!(
            "pharos-beacon: PHAROS_INTERVAL must be between {MIN_HEARTBEAT_INTERVAL_SECS} and {MAX_HEARTBEAT_INTERVAL_SECS} seconds"
        );
        std::process::exit(2);
    });
    let beat = interval.unwrap_or(60);
    let deadlines = RequestDeadlines::for_cadence(beat).expect("default cadence is valid");
    let agent = deadlines.agent();
    let mut last_report_rtt_ms: Option<u64> = None;
    let mut last_success_at: Option<i64> = None;
    let mut consecutive_failures = 0_u32;
    let mut service_observation_cache = ServiceObservationCache::from_env();
    let health_path = beacon_health_path();
    let generation = match ProcessGeneration::current() {
        Ok(generation) => Some(generation),
        Err(err) => {
            if interval.is_some() {
                eprintln!(
                    "pharos-beacon: cannot determine this process's generation ({err}); the container healthcheck will stay unhealthy"
                );
            }
            None
        }
    };
    if let (Some(_), Some(generation)) = (interval, generation.as_ref()) {
        if let Err(reason) = initialize_beacon_health(&health_path, generation) {
            eprintln!("pharos-beacon: {reason}; the container healthcheck will stay unhealthy");
        }
    }
    systemd_notify("READY=1\nSTATUS=Waiting for first successful report");

    loop {
        if let Some(path) = preferences_path.as_deref() {
            match read_host_preferences(path, &host) {
                Ok(next) => {
                    preferences = next;
                    preferences_error_reported = false;
                }
                Err(error) if !preferences_error_reported => {
                    eprintln!("pharos-beacon: {error}; keeping last valid host preferences");
                    preferences_error_reported = true;
                }
                Err(_) => {}
            }
        }
        let freshness = if is_nix {
            let evidence = read_deployment_evidence(&deployment_evidence_path());
            let matching_lock = match (dir.as_deref(), evidence.as_ref()) {
                (Some(dir), Some(evidence)) => matching_flake_lock(dir, evidence),
                _ => None,
            };
            let nixpkgs = match (matching_lock.as_ref(), evidence.as_ref()) {
                (Some(lock), Some(evidence)) => nixpkgs_freshness(lock, evidence),
                _ => None,
            };
            let nixcfg_comparison = match (dir.as_deref(), evidence.as_ref()) {
                (Some(dir), Some(evidence)) => {
                    nixcfg_git_comparison(dir, &evidence.source_revision)
                }
                _ => None,
            };
            let channel_comparison = evidence.as_ref().and_then(nixpkgs_comparison);
            NixFreshness {
                applicable: true,
                flake_lock_age_days: matching_lock.as_ref().and_then(flake_lock_age_days),
                commits_behind: nixcfg_comparison
                    .as_ref()
                    .and_then(|comparison| comparison.commits_behind),
                nixpkgs_age_days: evidence
                    .as_ref()
                    .and_then(|evidence| days_since(evidence.nixpkgs_last_modified)),
                nixpkgs_channel: evidence
                    .as_ref()
                    .map(|evidence| evidence.nixpkgs_channel.clone()),
                secondary_nixpkgs: nixpkgs.and_then(|freshness| freshness.secondary),
                deployment_evidence: evidence,
                nixcfg_comparison,
                nixpkgs_comparison: channel_comparison,
            }
        } else {
            NixFreshness::default()
        };
        let mut service_observations = vec![ServiceObservation::nix_freshness(&freshness)];
        let remaining_service_observations =
            MAX_SERVICE_OBSERVATIONS.saturating_sub(service_observations.len());
        service_observations
            .extend(service_observation_cache.observations(remaining_service_observations));
        let observed_at = now_unix();
        let kernel = collect_kernel_posture(is_nix, observed_at);
        let location = collect_location(observed_at);
        let backup_observations = collect_backup_observations(observed_at);
        let deployed_artifact = collect_measured_deployed_artifact(observed_at);
        let mut report = HostReport {
            schema: HOST_REPORT_SCHEMA.to_string(),
            version: HOST_REPORT_VERSION,
            name: host.clone(),
            role: role.clone(),
            is_nix,
            heartbeat_interval_secs: beat,
            freshness,
            kernel: Some(kernel),
            service_observations,
            hostdash: None,
            hostdash_unavailable: false,
            backup_observations,
            inbound_rtt_ms: last_report_rtt_ms,
            location,
            preferences: preferences.clone(),
            deployed_artifact,
        };
        hostdash::attach(&mut report, hostdash_path.as_deref(), now_unix());
        if report.validate_contract().is_err() {
            let failure = ReportFailure::local_contract();
            publish_report_failure(&health_path, generation.as_ref(), last_success_at, failure);
            match interval {
                Some(cadence) => hold_terminal_report_failure(cadence, failure),
                None => std::process::exit(2),
            }
        }
        let body = serde_json::to_string(&report).expect("serialize report");
        let mut request = agent
            .post(&endpoint.request_url)
            .header("Content-Type", "application/json");
        if let Some(token) = &token {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let started = Instant::now();
        let report_failure = match request.send(body.as_str()) {
            Ok(resp) if resp.status().is_success() => {
                let status = resp.status().as_u16();
                last_report_rtt_ms = Some(report_rtt_millis(started.elapsed()));
                let succeeded_at = now_unix();
                last_success_at = Some(succeeded_at);
                consecutive_failures = 0;
                if generation.as_ref().is_some_and(|generation| {
                    write_beacon_health(&health_path, succeeded_at, generation).is_err()
                }) {
                    eprintln!(
                        "pharos-beacon: could not refresh container health state at {}",
                        health_path.display()
                    );
                }
                systemd_notify("WATCHDOG=1\nSTATUS=Last report succeeded");
                println!(
                    "{}",
                    success_log_line(
                        &host,
                        &endpoint.safe_origin,
                        status,
                        &report.freshness,
                        report.location.as_ref(),
                        &report.backup_observations
                    )
                );
                None
            }
            Ok(response) => {
                let failure = ReportFailure::from_http_status(response.status().as_u16());
                last_report_rtt_ms = None;
                consecutive_failures = consecutive_failures.saturating_add(1);
                publish_report_failure(&health_path, generation.as_ref(), last_success_at, failure);
                Some(failure)
            }
            Err(error) => {
                let failure = ReportFailure::from_ureq(&error);
                last_report_rtt_ms = None;
                consecutive_failures = consecutive_failures.saturating_add(1);
                publish_report_failure(&health_path, generation.as_ref(), last_success_at, failure);
                Some(failure)
            }
        };
        let Some(cadence) = interval else {
            if report_failure.is_some() {
                std::process::exit(1);
            }
            break;
        };
        match report_failure {
            None => thread::sleep(Duration::from_secs(cadence)),
            Some(failure) => {
                match report_failure_delay(failure, cadence, consecutive_failures, jitter_seed()) {
                    Some(delay) => thread::sleep(delay),
                    None => hold_terminal_report_failure(cadence, failure),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_core::collect_deployed_artifact_from_metadata_file;

    fn generation() -> ProcessGeneration {
        ProcessGeneration::current().expect("current process generation")
    }

    fn write_marker(path: &Path, last_success_at: i64) -> std::io::Result<()> {
        write_beacon_health(path, last_success_at, &generation())
    }

    /// Locked observe-then-unlink, as startup does after a failed reset.
    fn invalidate_marker(path: &Path) -> Result<&'static str, String> {
        let lock = lock_beacon_health(path)?;
        let observed = observe_beacon_health_marker(path).map_err(|err| err.to_string())?;
        invalidate_beacon_health_locked(path, &observed, &lock)
    }

    /// The marker's last-success field, whoever wrote it.
    fn marker_stamp(path: &Path) -> String {
        std::fs::read_to_string(path)
            .expect("marker readable")
            .split_whitespace()
            .nth(1)
            .expect("marker stamp")
            .to_string()
    }

    pub(super) fn kernel_fixture(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "pharos-kernel-{}-{nonce}-{label}",
            std::process::id()
        ))
    }

    fn write_kernel_fixture(root: &Path, running: &str, expected: &[&str]) -> (PathBuf, PathBuf) {
        let running_path = root.join("osrelease");
        let expected_path = root.join("modules");
        std::fs::create_dir_all(&expected_path).expect("create module fixture");
        std::fs::write(&running_path, running).expect("write running version");
        for version in expected {
            std::fs::create_dir(expected_path.join(version)).expect("create version fixture");
        }
        (running_path, expected_path)
    }

    #[test]
    fn compose_observations_aggregate_replicas_and_keep_unknown_honest() {
        let raw = concat!(
            "alpha\tweb\tFalse\trunning\tUp 2 minutes (healthy)\n",
            "alpha\tweb\tfalse\trunning\tUp 2 minutes (healthy)\n",
            "alpha\tworker\t\trunning\tUp 2 minutes\n",
            "beta\tapi\tFalse\texited\tExited (1) 5 seconds ago\n",
            "beta\tapi\tFalse\trunning\tUp 5 seconds (unhealthy)\n",
            "beta\toneoff\tTrue\texited\tignored-invalid-health\n",
        );
        let services = aggregate_compose_services(
            parse_compose_containers(raw).expect("bounded Docker output parses"),
        );
        assert_eq!(
            services
                .iter()
                .map(|service| format!("{}/{}", service.project, service.service))
                .collect::<Vec<_>>(),
            vec!["alpha/web", "alpha/worker", "beta/api"]
        );

        let observations = compose_snapshot_observations(&ComposeSnapshot::Services(services), 63);
        assert_eq!(observations.len(), 3);
        assert_eq!(observations[0].state, ServiceObservationState::Healthy);
        assert_eq!(
            observations[0].summary,
            "2/2 replicas running; healthchecks healthy"
        );
        assert_eq!(observations[1].state, ServiceObservationState::Unknown);
        assert_eq!(
            observations[1].summary,
            "1/1 replicas running; 1/1 without healthcheck"
        );
        assert_eq!(observations[2].state, ServiceObservationState::Warning);
        assert_eq!(
            observations[2].summary,
            "1/2 replicas running; 2 not running or unhealthy"
        );
        for observation in observations {
            observation
                .validate_contract()
                .expect("Compose observation is contract-safe");
        }
    }

    #[test]
    fn compose_observations_fail_probe_and_malformed_rows_closed() {
        for malformed in [
            "alpha\tweb\tFalse\trunning\n",
            "alpha\tweb\tFalse\trunning\tUp (healthy)\textra\n",
            "alpha\t../../secret\tFalse\trunning\tUp (healthy)\n",
            "alpha\tweb\tMaybe\trunning\tUp (healthy)\n",
            "alpha\tweb\tFalse\trunning\tsecret\n",
        ] {
            assert_eq!(parse_compose_containers(malformed), Err("invalid_output"));
        }
        let unavailable = compose_snapshot_observations(
            &ComposeSnapshot::Unavailable("Compose discovery failed"),
            10,
        );
        assert_eq!(unavailable.len(), 1);
        assert_eq!(unavailable[0].id, "compose-discovery");
        assert_eq!(unavailable[0].state, ServiceObservationState::Unknown);
        assert_eq!(unavailable[0].summary, "Compose discovery failed");
        assert!(compose_snapshot_observations(&ComposeSnapshot::NotApplicable, 10).is_empty());
        assert_eq!(
            parse_compose_health("running", "Up 2 minutes"),
            Ok(ComposeHealth::Missing)
        );
        assert_eq!(
            parse_compose_health("running", "Up 2 seconds (health: starting)"),
            Ok(ComposeHealth::Starting)
        );
    }

    #[test]
    fn compose_observations_reserve_a_deterministic_overflow_slot() {
        let services = (0..70)
            .map(|index| ComposeService {
                project: "fleet".to_string(),
                service: format!("service-{index:02}"),
                replicas: 1,
                running: 1,
                healthy: 1,
                ..ComposeService::default()
            })
            .collect::<Vec<_>>();
        let observations = compose_snapshot_observations(&ComposeSnapshot::Services(services), 5);
        assert_eq!(observations.len(), 5);
        assert_eq!(observations[0].label, "fleet / service-00");
        assert_eq!(observations[3].label, "fleet / service-03");
        assert_eq!(observations[4].id, "compose-overflow");
        assert_eq!(
            observations[4].summary,
            "66 additional service(s) omitted by the report limit"
        );
    }

    #[test]
    fn compose_observations_never_publish_secret_shaped_labels_or_raw_status() {
        let service = ComposeService {
            project: "password-manager".to_string(),
            service: "api".to_string(),
            replicas: 1,
            running: 1,
            healthy: 1,
            ..ComposeService::default()
        };
        let observation = compose_service_observation(&service);
        observation
            .validate_contract()
            .expect("fallback label validates");
        let encoded = serde_json::to_string(&observation).expect("observation serializes");
        assert_eq!(observation.label.len(), "Compose service ".len() + 12);
        assert!(!encoded.contains("password-manager"));
        assert!(!encoded.contains("api"));
    }

    #[cfg(unix)]
    #[test]
    fn compose_probe_uses_only_the_fixed_local_docker_query() {
        let root = kernel_fixture("compose-command");
        std::fs::create_dir_all(&root).expect("create command fixture");
        let command = root.join("docker-fixture");
        write_command_fixture(&command, concat!(
                "#!/bin/sh\n",
                "test \"$#\" -eq 9 || exit 10\n",
                "test \"$1\" = --host || exit 11\n",
                "test \"$2\" = unix:///tmp/pharos-docker.sock || exit 12\n",
                "test \"$3\" = container || exit 13\n",
                "test \"$4\" = ls || exit 14\n",
                "test \"$5\" = --all || exit 15\n",
                "test \"$6\" = --filter || exit 16\n",
                "test \"$7\" = label=com.docker.compose.project || exit 17\n",
                "test \"$8\" = --format || exit 18\n",
                "test \"$9\" = '{{.Label \"com.docker.compose.project\"}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.oneoff\"}}\t{{.State}}\t{{.Status}}' || exit 19\n",
                "printf 'alpha\\tweb\\tFalse\\trunning\\tUp 2 minutes (healthy)\\n'\n",
            ));

        let raw = run_compose_command(
            &command.to_string_lossy(),
            Path::new("/tmp/pharos-docker.sock"),
        )
        .expect("fixed local query succeeds");
        assert_eq!(parse_compose_containers(&raw).unwrap().len(), 1);
        assert_eq!(
            collect_compose_snapshot_at(
                ServiceObservationMode::Auto,
                &root.join("missing.sock"),
                &command.to_string_lossy()
            ),
            ComposeSnapshot::NotApplicable
        );
        assert_eq!(
            collect_compose_snapshot_at(
                ServiceObservationMode::Compose,
                &root.join("missing.sock"),
                &command.to_string_lossy()
            ),
            ComposeSnapshot::Unavailable("Compose discovery failed")
        );

        let failure = root.join("docker-failure");
        write_command_fixture(
            &failure,
            "#!/bin/sh\nprintf 'credential-bearing diagnostic' >&2\nexit 1\n",
        );
        assert_eq!(
            run_compose_command(
                &failure.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock")
            ),
            Err("Compose discovery failed")
        );

        let oversized = root.join("docker-oversized");
        write_command_fixture(&oversized, "#!/bin/sh\nhead -c 140000 /dev/zero\n");
        assert_eq!(
            run_compose_command(
                &oversized.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock")
            ),
            Err("Compose discovery output exceeded the limit")
        );
        std::fs::remove_dir_all(root).expect("remove command fixture");
    }

    #[test]
    fn service_observation_mode_is_explicit_and_fail_closed() {
        assert_eq!(
            ServiceObservationMode::from_env_value(None),
            ServiceObservationMode::Auto
        );
        assert_eq!(
            ServiceObservationMode::from_env_value(Some(" compose ".to_string())),
            ServiceObservationMode::Compose
        );
        assert_eq!(
            ServiceObservationMode::from_env_value(Some("off".to_string())),
            ServiceObservationMode::Off
        );
        assert_eq!(
            ServiceObservationMode::from_env_value(Some("command".to_string())),
            ServiceObservationMode::Invalid
        );
        assert_eq!(
            service_observation_interval(None),
            Ok(Duration::from_secs(300))
        );
        assert_eq!(
            service_observation_interval(Some("60".to_string())),
            Ok(Duration::from_secs(60))
        );
        assert_eq!(
            service_observation_interval(Some("59".to_string())),
            Err("invalid_interval")
        );
        assert_eq!(
            service_observation_interval(Some("not-a-number".to_string())),
            Err("invalid_interval")
        );
    }

    #[test]
    fn beacon_reads_exact_nixcfg_host_preferences_schema() {
        let raw = r##"{
          "schema": "inspr.pharos.host-preferences.v1",
          "version": 1,
          "hosts": {
            "demeter": {
              "accent": "#9868d0",
              "kind": "workstation",
              "alerts": {
                "suppress_backup": false,
                "suppress_down": true,
                "suppress_nix_freshness": true
              }
            }
          }
        }"##;

        let preferences = parse_host_preferences(raw, "demeter").expect("preferences parse");
        assert_eq!(preferences.accent.as_deref(), Some("#9868d0"));
        assert_eq!(preferences.kind, pharos_core::HostKind::Workstation);
        assert!(preferences.alerts.suppress_down);
        assert!(preferences.alerts.suppress_nix_freshness);
        assert_eq!(preferences.alerts.nixpkgs_warn_after_days, None);
        assert_eq!(preferences.alerts.heartbeat_grace_secs, None);
        assert!(!serde_json::to_string(&preferences)
            .expect("preferences serialize")
            .contains("heartbeat_grace_secs"));
        let mut registry: serde_json::Value = serde_json::from_str(raw).unwrap();
        registry["hosts"]["demeter"]["alerts"]["nixpkgs_warn_after_days"] = serde_json::json!(7);
        let overridden = parse_host_preferences(&registry.to_string(), "demeter").unwrap();
        assert_eq!(overridden.alerts.nixpkgs_warn_after_days, Some(7));
        registry["hosts"]["demeter"]["alerts"]["nixpkgs_warn_after_days"] = serde_json::json!(0);
        assert!(parse_host_preferences(&registry.to_string(), "demeter").is_err());
        registry["hosts"]["demeter"]["alerts"]["nixpkgs_warn_after_days"] = serde_json::json!(7);
        registry["hosts"]["demeter"]["alerts"]["heartbeat_grace_secs"] = serde_json::json!(0);
        let grace = parse_host_preferences(&registry.to_string(), "demeter").unwrap();
        assert_eq!(grace.alerts.heartbeat_grace_secs, Some(0));
        registry["hosts"]["demeter"]["alerts"]["heartbeat_grace_secs"] = serde_json::json!(3601);
        assert!(parse_host_preferences(&registry.to_string(), "demeter").is_err());
        registry["hosts"]["demeter"]["alerts"]["heartbeat_grace_secs"] = serde_json::Value::Null;
        let cleared = parse_host_preferences(&registry.to_string(), "demeter").unwrap();
        assert_eq!(cleared.alerts.heartbeat_grace_secs, None);
    }

    #[test]
    fn beacon_rejects_unknown_preferences_and_keeps_previous_state_available() {
        let extended = r##"{
          "schema": "inspr.pharos.host-preferences.v1",
          "version": 1,
          "hosts": {
            "demeter": {
              "accent": "#9868d0",
              "kind": "workstation",
              "alerts": {
                "suppress_backup": false,
                "suppress_down": false,
                "suppress_nix_freshness": false
              },
              "command": "rebuild"
            }
          }
        }"##;
        let previous = HostPreferences::default();

        assert!(parse_host_preferences(extended, "demeter").is_err());
        assert!(parse_host_preferences(
            r#"{"schema":"inspr.pharos.host-preferences.v1","version":1,"hosts":{}}"#,
            "demeter"
        )
        .is_err());
        assert_eq!(previous, HostPreferences::default());
    }

    #[test]
    fn report_rtt_millis_is_protocol_bounded() {
        assert_eq!(report_rtt_millis(Duration::from_nanos(1)), 1);
        assert_eq!(report_rtt_millis(Duration::from_millis(42)), 42);
        assert_eq!(
            report_rtt_millis(Duration::from_millis(MAX_INBOUND_RTT_MS + 1)),
            MAX_INBOUND_RTT_MS
        );
    }

    #[test]
    fn kernel_collector_reports_current_and_staged_versions() {
        let current_root = kernel_fixture("current");
        let (running, expected) =
            write_kernel_fixture(&current_root, "7.0.14-nixos\n", &["7.0.14"]);
        let current = collect_kernel_posture_at(true, 100, &running, &expected);
        assert_eq!(current.state, pharos_core::KernelPostureState::Current);
        assert_eq!(current.running_version.as_deref(), Some("7.0.14-nixos"));
        assert_eq!(current.expected_version.as_deref(), Some("7.0.14"));
        current.validate_contract().expect("current posture valid");
        std::fs::remove_dir_all(current_root).expect("remove current fixture");

        let staged_root = kernel_fixture("staged");
        let (running, expected) = write_kernel_fixture(&staged_root, "6.18.26\n", &["7.0.14"]);
        let staged = collect_kernel_posture_at(true, 200, &running, &expected);
        assert_eq!(
            staged.state,
            pharos_core::KernelPostureState::RebootRequired
        );
        staged.validate_contract().expect("staged posture valid");
        std::fs::remove_dir_all(staged_root).expect("remove staged fixture");
    }

    /// A store path holding a system whose `kernel-modules` links to a second
    /// store path, the way a NixOS generation does.
    fn write_generation(root: &Path, generation: u32, kernel: &str) {
        let store = root.join("store");
        let modules = store.join(format!("modules-{kernel}"));
        std::fs::create_dir_all(modules.join("lib/modules").join(kernel)).expect("modules");
        let system = store.join(format!("system-{generation}"));
        std::fs::create_dir_all(&system).expect("system");
        std::os::unix::fs::symlink(&modules, system.join("kernel-modules")).expect("link modules");
        std::os::unix::fs::symlink(
            &system,
            root.join("profiles")
                .join(format!("system-{generation}-link")),
        )
        .expect("link generation");
    }

    /// Moves the profile the way Nix does: a new name, then a rename over it.
    fn point_system_profile_at(root: &Path, generation: u32) {
        let profiles = root.join("profiles");
        let next = profiles.join("system.next");
        std::os::unix::fs::symlink(format!("system-{generation}-link"), &next).expect("link");
        std::fs::rename(next, profiles.join("system")).expect("move profile");
    }

    #[test]
    fn expected_kernel_follows_the_system_profile_through_a_staged_boot() {
        let root = kernel_fixture("profile");
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).expect("profiles");
        let running = root.join("osrelease");
        std::fs::write(&running, "6.18.26\n").expect("running kernel");
        write_generation(&root, 1, "6.18.26");
        point_system_profile_at(&root, 1);
        let modules = next_boot_modules_dir(&profiles).expect("profile present");

        let before = collect_kernel_posture_at(true, 100, &running, &modules);
        assert_eq!(before.state, pharos_core::KernelPostureState::Current);

        // `nixos-rebuild boot`: only the profile moves, and the path stays valid.
        write_generation(&root, 2, "7.0.14");
        point_system_profile_at(&root, 2);
        let staged = collect_kernel_posture_at(true, 200, &running, &modules);
        assert_eq!(
            staged.state,
            pharos_core::KernelPostureState::RebootRequired
        );
        assert_eq!(staged.running_version.as_deref(), Some("6.18.26"));
        assert_eq!(staged.expected_version.as_deref(), Some("7.0.14"));
        staged.validate_contract().expect("staged posture valid");

        // The reboot.
        std::fs::write(&running, "7.0.14\n").expect("running kernel");
        let after = collect_kernel_posture_at(true, 300, &running, &modules);
        assert_eq!(after.state, pharos_core::KernelPostureState::Current);

        std::fs::remove_dir_all(root).expect("remove profile fixture");
    }

    #[test]
    fn a_profile_that_no_longer_resolves_is_unknown_and_no_profile_falls_back() {
        let root = kernel_fixture("profile-gone");
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).expect("profiles");
        assert_eq!(next_boot_modules_dir(&profiles), None);
        assert_eq!(next_boot_modules_dir(&root.join("no-mount")), None);

        let running = root.join("osrelease");
        std::fs::write(&running, "6.18.26\n").expect("running kernel");
        write_generation(&root, 1, "6.18.26");
        point_system_profile_at(&root, 1);
        // The profiles directory is mounted but the store is not.
        std::fs::remove_dir_all(root.join("store")).expect("remove store");
        let modules = next_boot_modules_dir(&profiles).expect("the link itself is there");
        let posture = collect_kernel_posture_at(true, 100, &running, &modules);
        assert_eq!(posture.state, pharos_core::KernelPostureState::Unknown);
        assert_eq!(posture.expected_version, None);

        std::fs::remove_dir_all(root).expect("remove profile fixture");
    }

    #[test]
    fn kernel_collector_fails_multiple_missing_and_malformed_versions_safe() {
        let root = kernel_fixture("unknown");
        let (running, expected) = write_kernel_fixture(&root, "7.0.14\n", &["7.0.14", "7.1.0"]);
        let multiple = collect_kernel_posture_at(true, 300, &running, &expected);
        assert_eq!(multiple.state, pharos_core::KernelPostureState::Unknown);
        assert!(multiple.expected_version.is_none());

        let missing = collect_kernel_posture_at(true, 301, &running, &root.join("missing"));
        assert_eq!(missing.state, pharos_core::KernelPostureState::Unknown);

        std::fs::write(&running, "/nix/store/not-a-version\n").expect("write malformed version");
        let malformed = collect_kernel_posture_at(true, 302, &running, &expected);
        assert_eq!(malformed.state, pharos_core::KernelPostureState::Unknown);
        assert!(malformed.running_version.is_none());
        std::fs::remove_dir_all(root).expect("remove unknown fixture");
    }

    #[test]
    fn kernel_collector_marks_non_nix_hosts_not_applicable() {
        let posture = collect_kernel_posture_at(
            false,
            400,
            Path::new("/path/that/does/not/exist"),
            Path::new("/another/missing/path"),
        );

        assert_eq!(
            posture.state,
            pharos_core::KernelPostureState::NotApplicable
        );
        assert!(posture.expected_version.is_none());
        posture.validate_contract().expect("non-Nix posture valid");
    }

    #[test]
    fn success_log_line_keeps_operational_context_without_report_body() {
        let line = success_log_line(
            "hermes",
            "http://pharos.example/report",
            204,
            &NixFreshness {
                applicable: true,
                flake_lock_age_days: Some(1),
                commits_behind: Some(0),
                nixpkgs_age_days: None,
                nixpkgs_channel: None,
                secondary_nixpkgs: None,
                deployment_evidence: None,
                nixcfg_comparison: None,
                nixpkgs_comparison: None,
            },
            None,
            &[],
        );

        assert!(line.contains("hermes"));
        assert!(line.contains("http://pharos.example/report"));
        assert!(line.contains("HTTP 204"));
        assert!(line.contains("generation=unverified"));
        assert!(line.contains("nixcfg=unknown"));
        assert!(line.contains("nixpkgs=unknown"));
        assert!(line.contains("location=off"));
        assert!(!line.contains("\"name\""));
        assert!(!line.contains("heartbeat_interval_secs"));
        assert!(!line.contains("freshness"));
    }

    #[test]
    fn success_log_line_handles_non_nix_hosts() {
        let line = success_log_line(
            "hermes",
            "http://pharos.example/report",
            204,
            &NixFreshness::default(),
            None,
            &[],
        );

        assert!(line.contains("nix=n/a"));
        assert!(!line.contains("\"applicable\""));
    }

    #[test]
    fn backup_mode_defaults_to_auto_and_supports_explicit_collectors() {
        assert_eq!(BackupMode::from_env_value(None), BackupMode::Auto);
        assert_eq!(
            BackupMode::from_env_value(Some(" off ".to_string())),
            BackupMode::Off
        );
        assert_eq!(
            BackupMode::from_env_value(Some("restic".to_string())),
            BackupMode::Restic
        );
        assert_eq!(
            BackupMode::from_env_value(Some("status-file".to_string())),
            BackupMode::StatusFile
        );
        assert_eq!(
            BackupMode::from_env_value(Some("command".to_string())),
            BackupMode::Command
        );
    }

    #[test]
    fn restic_backup_options_extract_repository_only() {
        assert_eq!(
            restic_repository_args_from_backup_options(
                "-r sftp:backup.example.invalid:/ --host apollo --verbose"
            ),
            vec![
                "-r".to_string(),
                "sftp:backup.example.invalid:/".to_string()
            ]
        );
        assert_eq!(
            restic_repository_args_from_backup_options(
                "--repository=sftp:backup.example.invalid:/ --password-file /run/secret"
            ),
            vec![
                "-r".to_string(),
                "sftp:backup.example.invalid:/".to_string()
            ]
        );
        assert_eq!(
            restic_repository_args_from_backup_options(
                "--repository-file /run/agenix/restic-repository --password-file /run/agenix/restic-password"
            ),
            vec![
                "--repository-file".to_string(),
                "/run/agenix/restic-repository".to_string()
            ]
        );
        assert_eq!(
            restic_repository_args_from_backup_options(
                "--repository-file=/run/agenix/restic-repository --password-file /run/agenix/restic-password"
            ),
            vec![
                "--repository-file".to_string(),
                "/run/agenix/restic-repository".to_string()
            ]
        );
        assert!(restic_repository_args_from_backup_options("--host apollo").is_empty());
    }

    #[test]
    fn rfc3339_parser_handles_utc_and_offsets() {
        assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_unix("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_rfc3339_unix("1969-12-31T23:00:00-01:00"), Some(0));
        assert!(parse_rfc3339_unix("not a timestamp").is_none());
    }

    #[test]
    fn restic_snapshot_metadata_classifies_healthy_stale_and_missing() {
        let raw = r#"[{
            "time": "2023-11-14T21:13:20Z",
            "hostname": "apollo",
            "paths": ["/backup/home"],
            "id": "abcdef"
        }]"#;

        let healthy = restic_snapshot_observation(raw, 1_700_000_000, 7_200);
        assert_eq!(healthy.state, BackupPostureState::Healthy);
        assert_eq!(healthy.last_success_at, Some(1_699_996_400));
        assert_eq!(healthy.last_attempt_state, Some(BackupRunState::Succeeded));
        assert_eq!(healthy.snapshot_count, Some(1));
        assert!(!serde_json::to_string(&healthy)
            .unwrap()
            .contains("/backup/home"));

        let stale = restic_snapshot_observation(raw, 1_700_000_000, 60);
        assert_eq!(stale.state, BackupPostureState::Stale);

        let missing = restic_snapshot_observation("[]", 1_700_000_000, 7_200);
        assert_eq!(missing.state, BackupPostureState::Missing);
        assert_eq!(missing.snapshot_count, Some(0));
    }

    #[test]
    fn restic_errors_are_coarse_and_do_not_leak_raw_output() {
        let locked = restic_error_observation(
            "repository is already locked by /tmp/restic-lock",
            1_700_000_000,
        );
        assert_eq!(locked.state, BackupPostureState::Warning);
        assert_eq!(locked.summary, "restic repository locked");
        assert!(!serde_json::to_string(&locked)
            .unwrap()
            .contains("/tmp/restic-lock"));

        let missing = restic_error_observation("Fatal: unable to open config file", 1_700_000_000);
        assert_eq!(missing.state, BackupPostureState::Missing);

        let failed = restic_error_observation("wrong password or no key found", 1_700_000_000);
        assert_eq!(failed.state, BackupPostureState::Failed);
        assert_eq!(failed.last_attempt_state, Some(BackupRunState::Failed));
    }

    #[test]
    fn backup_status_json_accepts_sanitized_observations_only() {
        let clean = r#"{
            "id":"restic-main",
            "label":"Restic main",
            "engine":"restic",
            "state":"healthy",
            "configured":"enabled",
            "summary":"last backup succeeded"
        }"#;
        let observations = backup_observations_from_json(clean).expect("clean observation");
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].state, BackupPostureState::Healthy);

        let secret_shaped = r#"{
            "id":"restic-main",
            "label":"Restic main",
            "engine":"restic",
            "state":"healthy",
            "configured":"enabled",
            "summary":"last backup succeeded",
            "repository_id":"s3://user:password@example.invalid/bucket"
        }"#;
        assert_eq!(
            backup_observations_from_json(secret_shaped).expect_err("secret-shaped metadata"),
            "contract"
        );
    }

    #[test]
    fn backup_status_file_mode_reports_the_file_and_never_fails_silently() {
        let path =
            std::env::temp_dir().join(format!("pharos-backup-status-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{
                "id":"restic-main",
                "label":"Restic main",
                "engine":"restic",
                "state":"warning",
                "configured":"enabled",
                "summary":"last backup was late",
                "schedule":"daily",
                "last_success_at":1700000000
            }"#,
        )
        .expect("write status file");
        let observations = backup_status_file_observations(&path);
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].id, "restic-main");
        assert_eq!(observations[0].state, BackupPostureState::Warning);
        assert_eq!(observations[0].schedule.as_deref(), Some("daily"));
        assert_eq!(observations[0].last_success_at, Some(1_700_000_000));

        std::fs::write(&path, "not json").expect("write invalid status file");
        let invalid = backup_status_file_observations(&path);
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].state, BackupPostureState::Unknown);
        assert_eq!(invalid[0].summary, "backup status file invalid");

        std::fs::remove_file(&path).expect("remove status file");
        let missing = backup_status_file_observations(&path);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].state, BackupPostureState::Unknown);
        assert_eq!(missing[0].summary, "backup status file unavailable");
    }

    #[test]
    fn location_mode_is_disabled_by_default_and_explicitly_selected() {
        assert_eq!(LocationMode::from_env_value(None), LocationMode::Off);
        assert_eq!(
            LocationMode::from_env_value(Some(" env ".to_string())),
            LocationMode::Env
        );
        assert_eq!(
            LocationMode::from_env_value(Some("ip-api".to_string())),
            LocationMode::IpApi
        );
        assert_eq!(
            LocationMode::from_env_value(Some("command".to_string())),
            LocationMode::Command
        );
        assert_eq!(
            LocationMode::from_env_value(Some("provider-command".to_string())),
            LocationMode::Command
        );
        assert_eq!(
            LocationMode::from_env_value(Some("wifi".to_string())),
            LocationMode::Off
        );
    }

    #[test]
    fn env_location_reports_quality_without_sensitive_log_details() {
        std::env::set_var("PHAROS_LOCATION_LATITUDE", "48.2082");
        std::env::set_var("PHAROS_LOCATION_LONGITUDE", "16.3738");
        std::env::set_var("PHAROS_LOCATION_SOURCE", "wifi");
        std::env::set_var("PHAROS_LOCATION_ACCURACY_METERS", "1200");
        std::env::set_var("PHAROS_LOCATION_PRECISION_METERS", "2500");
        std::env::set_var("PHAROS_LOCATION_LABEL", "Vienna area");

        let location = location_from_env(1_700_000_000).expect("env location");
        let summary = location_log_summary(Some(&location));

        assert_eq!(location.source, HostLocationSource::Wifi);
        assert_eq!(location.accuracy_meters, Some(1200.0));
        assert_eq!(location.precision_meters, Some(2500.0));
        assert_eq!(location.observed_at, Some(1_700_000_000));
        assert_eq!(location.label.as_deref(), Some("Vienna area"));
        assert!(summary.contains("location=wifi"));
        assert!(summary.contains("accuracy=1200m"));
        assert!(summary.contains("precision=2500m"));
        assert!(!summary.contains("48.2082"));
        assert!(!summary.contains("16.3738"));
        assert!(!summary.contains("Vienna"));

        for key in [
            "PHAROS_LOCATION_LATITUDE",
            "PHAROS_LOCATION_LONGITUDE",
            "PHAROS_LOCATION_SOURCE",
            "PHAROS_LOCATION_ACCURACY_METERS",
            "PHAROS_LOCATION_PRECISION_METERS",
            "PHAROS_LOCATION_LABEL",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn ip_api_location_uses_coarse_precision_and_not_raw_ip() {
        let raw = r#"{
            "status":"success",
            "lat":52.52,
            "lon":13.405,
            "city":"Berlin",
            "regionName":"Berlin",
            "countryCode":"DE",
            "query":"203.0.113.10"
        }"#;

        let location =
            location_from_ip_api_json(raw, 1_700_000_000, 50_000.0).expect("ip api location");
        let body = serde_json::to_string(&location).expect("location serializes");
        let summary = location_log_summary(Some(&location));

        assert_eq!(location.source, HostLocationSource::Ip);
        assert_eq!(location.accuracy_meters, None);
        assert_eq!(location.precision_meters, Some(50_000.0));
        assert_eq!(location.label.as_deref(), Some("Berlin, DE"));
        assert!(!body.contains("203.0.113.10"));
        assert!(summary.contains("location=ip"));
        assert!(summary.contains("precision=50000m"));
        assert!(!summary.contains("52.52"));
        assert!(!summary.contains("13.405"));
    }

    #[test]
    fn command_location_parses_sanitized_payload_only() {
        let raw = r#"{
            "latitude": 48.2082,
            "longitude": 16.3738,
            "source": "wifi",
            "accuracy_meters": 900,
            "precision_meters": 2500,
            "observed_at": 1700000000,
            "label": "Vienna area",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "ssid": "private-network"
        }"#;

        let location = location_from_command_json(raw, 1_700_000_100).expect("command location");
        let body = serde_json::to_string(&location).expect("location serializes");
        let summary = location_log_summary(Some(&location));

        assert_eq!(location.source, HostLocationSource::Wifi);
        assert_eq!(location.accuracy_meters, Some(900.0));
        assert_eq!(location.precision_meters, Some(2500.0));
        assert_eq!(location.observed_at, Some(1_700_000_000));
        assert_eq!(location.label.as_deref(), Some("Vienna area"));
        assert!(!body.contains("aa:bb"));
        assert!(!body.contains("private-network"));
        assert!(summary.contains("location=wifi"));
        assert!(!summary.contains("48.2082"));
        assert!(!summary.contains("16.3738"));
        assert!(!summary.contains("Vienna"));
    }

    #[test]
    fn command_location_rejects_malformed_or_invalid_payload() {
        assert!(location_from_command_json("not json", 1_700_000_000).is_none());
        assert!(
            location_from_command_json(r#"{"latitude":99,"longitude":16}"#, 1_700_000_000)
                .is_none()
        );
        assert!(location_from_command_json(
            r#"{"latitude":48.2,"longitude":"bad"}"#,
            1_700_000_000
        )
        .is_none());
    }

    #[test]
    fn command_location_args_are_json_array_only() {
        assert_eq!(
            location_command_args_from_raw(r#"["--format","json"]"#),
            Some(vec!["--format".to_string(), "json".to_string()])
        );
        assert!(location_command_args_from_raw("--format json").is_none());
    }

    #[test]
    fn command_runner_reports_failure_without_leaking_output() {
        let args = vec![
            "-c".to_string(),
            "printf 'BSSID=aa:bb:cc:dd:ee:ff'; exit 7".to_string(),
        ];
        let error =
            run_location_command("/bin/sh", &args, Duration::from_secs(1)).expect_err("fails");
        assert_eq!(error, "exit");
        assert!(!error.contains("aa:bb"));
        assert!(!error.contains("BSSID"));
    }

    #[test]
    fn command_runner_times_out() {
        let args = vec!["-c".to_string(), "sleep 1".to_string()];
        let error =
            run_location_command("/bin/sh", &args, Duration::from_millis(10)).expect_err("timeout");
        assert_eq!(error, "timeout");
    }

    #[test]
    fn command_collectors_drain_large_stdout_and_stderr_concurrently() {
        let block = "x".repeat(60);
        let location_script =
            format!("i=0; while [ \"$i\" -lt 1000 ]; do printf '%s' '{block}'; i=$((i+1)); done");
        let output = run_location_command(
            "/bin/sh",
            &["-c".to_string(), location_script],
            Duration::from_secs(3),
        )
        .expect("large output below the limit drains without pipe deadlock");
        assert_eq!(output.len(), 60_000);

        let capture_script = format!(
            "i=0; while [ \"$i\" -lt 1500 ]; do printf '%s' '{block}'; i=$((i+1)); done; i=0; while [ \"$i\" -lt 1500 ]; do printf '%s' '{block}' >&2; i=$((i+1)); done"
        );
        let capture = run_capture_command(
            "/bin/sh",
            &["-c".to_string(), capture_script],
            Duration::from_secs(3),
        )
        .expect("both pipes drain concurrently");
        assert!(capture.success);
        assert_eq!(capture.stdout.len(), 90_000);
        assert_eq!(capture.stderr.len(), 90_000);
    }

    #[test]
    fn command_collectors_enforce_output_and_descendant_deadlines() {
        let block = "x".repeat(60);
        let oversized =
            format!("i=0; while [ \"$i\" -lt 1200 ]; do printf '%s' '{block}'; i=$((i+1)); done");
        assert_eq!(
            run_location_command(
                "/bin/sh",
                &["-c".to_string(), oversized],
                Duration::from_secs(3)
            )
            .expect_err("oversized output is rejected"),
            "output_limit"
        );

        let started = Instant::now();
        let inherited_pipe = vec!["-c".to_string(), "(sleep 2) & printf '{}'".to_string()];
        assert_eq!(
            run_location_command("/bin/sh", &inherited_pipe, Duration::from_millis(100))
                .expect_err("background descendants cannot hold the pipe forever"),
            "output_timeout"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn report_endpoint_is_https_capable_and_never_exposes_unsafe_components() {
        let endpoint = report_endpoint("https://pharos.example/base").expect("https endpoint");
        assert_eq!(endpoint.request_url, "https://pharos.example/base/report");
        assert_eq!(endpoint.safe_origin, "https://pharos.example");
        assert!(!endpoint.safe_origin.contains("base"));

        for unsafe_url in [
            "ftp://pharos.example",
            "https://user@pharos.example",
            "https://pharos.example?token=hidden",
            "https://pharos.example/#fragment",
            "not a url",
        ] {
            assert!(report_endpoint(unsafe_url).is_err());
        }
    }

    #[test]
    fn request_deadlines_and_retry_delays_are_bounded_by_cadence() {
        for cadence in [MIN_HEARTBEAT_INTERVAL_SECS, 60, MAX_HEARTBEAT_INTERVAL_SECS] {
            let deadlines = RequestDeadlines::for_cadence(cadence).unwrap();
            for deadline in [
                deadlines.connect,
                deadlines.read,
                deadlines.write,
                deadlines.overall,
            ] {
                assert!(deadline < Duration::from_secs(cadence));
                assert!(!deadline.is_zero());
            }
            for failure in 1..=100 {
                assert!(retry_delay(cadence, failure, u64::MAX) < Duration::from_secs(cadence));
            }
        }
        assert!(RequestDeadlines::for_cadence(MIN_HEARTBEAT_INTERVAL_SECS - 1).is_err());
        assert!(RequestDeadlines::for_cadence(MAX_HEARTBEAT_INTERVAL_SECS + 1).is_err());
        assert!(retry_delay(60, 2, 0) > retry_delay(60, 1, 0));
        assert_ne!(retry_delay(60, 1, 0), retry_delay(60, 1, 499));
    }

    #[test]
    fn report_failures_classify_http_contract_authentication_retirement_and_retry() {
        let classify = |status| ReportFailure::from_ureq(&ureq::Error::StatusCode(status));
        let contract = classify(400);
        assert_eq!(contract.code, ReportFailureCode::HttpContract);
        assert_eq!(contract.disposition, ReportFailureDisposition::Terminal);

        let authentication = classify(401);
        assert_eq!(authentication.code, ReportFailureCode::HttpAuthentication);
        assert_eq!(
            authentication.disposition,
            ReportFailureDisposition::Terminal
        );

        let retired = classify(410);
        assert_eq!(retired.code, ReportFailureCode::HttpRetired);
        assert_eq!(retired.disposition, ReportFailureDisposition::Terminal);
        assert!(retired.diagnostic().contains("HTTP 410"));
        assert!(retired.diagnostic().contains("re-enrolment"));
        assert!(retired.diagnostic().contains("remove"));

        let unavailable = classify(503);
        assert_eq!(unavailable.code, ReportFailureCode::HttpRetryable);
        assert_eq!(unavailable.disposition, ReportFailureDisposition::Retryable);
        assert!(report_failure_delay(unavailable, 60, 1, 0).is_some());
        assert!(report_failure_delay(retired, 60, 1, 0).is_none());
    }

    #[test]
    fn report_failures_classify_transport_without_exposing_error_details() {
        let cases = [
            (
                ureq::Error::HostNotFound,
                ReportFailureCode::Dns,
                "restore control-plane name resolution",
            ),
            (
                ureq::Error::Tls("credential-shaped internal detail"),
                ReportFailureCode::Tls,
                "repair the control-plane TLS trust path",
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                ReportFailureCode::Timeout,
                "restore connectivity to the control plane",
            ),
            (
                ureq::Error::ConnectionFailed,
                ReportFailureCode::Connection,
                "restore connectivity to the control plane",
            ),
        ];

        for (error, expected_code, expected_next_step) in cases {
            let failure = ReportFailure::from_ureq(&error);
            let diagnostic = failure.diagnostic();
            assert_eq!(failure.code, expected_code);
            assert_eq!(failure.disposition, ReportFailureDisposition::Retryable);
            assert!(diagnostic.contains(expected_code.as_str()));
            assert!(diagnostic.contains(expected_next_step));
            assert!(!diagnostic.contains("credential-shaped"));
        }

        let timed_out_io = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "private command output",
        ));
        let failure = ReportFailure::from_ureq(&timed_out_io);
        assert_eq!(failure.code, ReportFailureCode::Timeout);
        assert!(!failure.diagnostic().contains("private command output"));
    }

    #[test]
    fn report_failure_health_uses_the_same_actionable_value_free_diagnostic() {
        let path = kernel_fixture("report-failure-health");
        let failure = ReportFailure::from_http_status(410);
        write_beacon_failure(&path, Some(1_000), &generation(), failure)
            .expect("write failed-report health");

        let problem = beacon_health_verdict(&path, 60, 1_001).unwrap_err();
        assert_eq!(problem, BeaconHealthProblem::ReportFailed(failure));
        let health_diagnostic = problem.to_string();
        assert!(health_diagnostic.contains(&failure.diagnostic()));
        assert!(!health_diagnostic.contains("token"));
        assert!(!health_diagnostic.contains("/report"));

        write_marker(&path, 1_002).expect("a later success clears the failure");
        assert_eq!(beacon_health_verdict(&path, 60, 1_003), Ok(1));
        std::fs::remove_file(path).expect("remove health fixture");
    }

    #[test]
    fn local_report_contract_failure_is_terminal_and_actionable() {
        let failure = ReportFailure::local_contract();
        assert_eq!(failure.code, ReportFailureCode::LocalContract);
        assert_eq!(failure.disposition, ReportFailureDisposition::Terminal);
        assert!(failure.diagnostic().contains("Pharos release owner"));
        assert!(failure
            .diagnostic()
            .contains("repair the beacon report producer"));
    }

    #[test]
    fn beacon_health_tracks_recent_success_and_stalled_reporting() {
        let path = kernel_fixture("container-health");
        write_marker(&path, 1_000).expect("write successful report health");

        assert_eq!(beacon_health_verdict(&path, 60, 1_000), Ok(0));
        assert_eq!(beacon_health_verdict(&path, 60, 1_180), Ok(180));
        let stale = beacon_health_verdict(&path, 60, 1_181).unwrap_err();
        assert_eq!(
            stale,
            BeaconHealthProblem::Stale {
                age_secs: 181,
                limit_secs: 180,
                cadence_secs: 60
            }
        );
        let reason = stale.to_string();
        assert!(reason.contains("181s ago"), "{reason}");
        assert!(reason.contains("beyond 180s"), "{reason}");
        assert!(reason.contains("PHAROS_INTERVAL=60"), "{reason}");

        std::fs::remove_file(path).expect("remove health fixture");
    }

    #[test]
    fn beacon_health_fails_closed_before_success_or_for_invalid_state() {
        let path = kernel_fixture("invalid-container-health");
        let missing = beacon_health_verdict(&path, 60, 1_000).unwrap_err();
        assert_eq!(missing, BeaconHealthProblem::StateMissing(path.clone()));
        let reason = missing.to_string();
        assert!(reason.contains(&path.display().to_string()), "{reason}");
        assert!(reason.contains(BEACON_HEALTH_PATH_ENV), "{reason}");

        write_marker(&path, 0).expect("write startup health state");
        assert_eq!(
            beacon_health_verdict(&path, 60, 1_000),
            Err(BeaconHealthProblem::NoSuccessfulReportYet)
        );
        assert_eq!(
            beacon_health_verdict(&path, MIN_HEARTBEAT_INTERVAL_SECS - 1, 1_000),
            Err(BeaconHealthProblem::InvalidInterval)
        );

        write_marker(&path, 1_000).expect("write successful report health");
        assert_eq!(
            beacon_health_verdict(&path, 60, 999),
            Err(BeaconHealthProblem::ClockSkew {
                last_success_at: 1_000,
                now: 999
            })
        );
        assert_eq!(
            beacon_health_verdict(&path, 60, -1),
            Err(BeaconHealthProblem::ClockSkew {
                last_success_at: 1_000,
                now: -1
            })
        );

        for invalid in [
            "not-health\n",
            "v2\n",
            "v2 1000\n",
            "v2 1000 7\n",
            "v2 abc 7 start\n",
            "v2 1000 pid start\n",
            "v2 -5 7 start\n",
            "v1 1000 7 start\n",
        ] {
            std::fs::write(&path, invalid).expect("write invalid health state");
            assert_eq!(
                beacon_health_verdict(&path, 60, 1_000),
                Err(BeaconHealthProblem::StateInvalid(path.clone())),
                "{invalid:?}"
            );
        }

        std::fs::remove_file(&path).expect("remove health fixture");
        std::fs::create_dir(&path).expect("create directory in place of health state");
        assert_eq!(
            beacon_health_verdict(&path, 60, 1_000),
            Err(BeaconHealthProblem::StateInvalid(path.clone()))
        );
        std::fs::remove_dir(path).expect("remove directory fixture");
    }

    /// Makes `dir` 0500 and returns whether that really stops the current
    /// user from creating files there. Root bypasses permission bits, so a
    /// `false` return tells callers to prove the fail-closed path another,
    /// non-vacuous way instead of asserting on a probe that cannot fail.
    #[cfg(unix)]
    fn make_location_unwritable(dir: &Path) -> bool {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))
            .expect("read-only location");
        let probe = dir.join("writable-probe");
        let writable = std::fs::File::create(&probe).is_ok();
        if writable {
            let _ = std::fs::remove_file(&probe);
        }
        !writable
    }

    #[cfg(unix)]
    fn restore_location(dir: &Path, marker: &Path) {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore location");
        if marker.exists() {
            std::fs::set_permissions(marker, std::fs::Permissions::from_mode(0o600))
                .expect("restore marker");
        }
    }

    #[test]
    fn beacon_health_rejects_recent_marker_when_location_probe_fails() {
        // Fail-closed decision, independent of the test user's privileges: a
        // readable, recent marker is rejected as soon as the atomic-write
        // probe reports that this process could not have written it.
        let path = kernel_fixture("probe-rejected-health");
        write_marker(&path, 1_000).expect("write recent marker");
        assert_eq!(
            beacon_health_verdict_with(&path, 60, 1_010, |_| Ok(())),
            Ok(10)
        );

        let verdict = beacon_health_verdict_with(&path, 60, 1_010, |probed| {
            Err(format!(
                "permission denied while probing {}",
                probed.display()
            ))
        })
        .unwrap_err();
        assert_eq!(
            verdict,
            BeaconHealthProblem::LocationUnwritable {
                path: path.clone(),
                error: format!("permission denied while probing {}", path.display()),
            }
        );
        let reason = verdict.to_string();
        assert!(reason.contains(&path.display().to_string()), "{reason}");
        assert!(reason.contains("cannot be written"), "{reason}");
        assert!(reason.contains("permission denied"), "{reason}");
        assert!(reason.contains(BEACON_HEALTH_PATH_ENV), "{reason}");

        // The probe outranks every marker-content verdict, including "no
        // successful report yet" and a missing marker.
        write_marker(&path, 0).expect("write startup marker");
        assert!(matches!(
            beacon_health_verdict_with(&path, 60, 1_010, |_| Err("read-only".into())),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
        std::fs::remove_file(&path).expect("remove marker");
        assert!(matches!(
            beacon_health_verdict_with(&path, 60, 1_010, |_| Err("read-only".into())),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
    }

    #[test]
    fn beacon_health_location_probe_performs_a_real_write() {
        // Writable location: probe passes and leaves nothing behind.
        let dir = kernel_fixture("probe-location");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert_eq!(entries(&dir).len(), 1, "probe must clean up its temp file");
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));

        // Location that no user, root included, can create files in: the
        // configured parent is a regular file, not a directory.
        let blocker = kernel_fixture("probe-parent-is-a-file");
        std::fs::write(&blocker, "not a directory\n").expect("write blocking file");
        let inside = blocker.join("pharos-beacon-health-v1");
        let error = probe_beacon_health_location(&inside).unwrap_err();
        assert!(!error.is_empty(), "probe error must carry the io reason");
        assert!(matches!(
            beacon_health_verdict(&inside, 60, 1_010),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
        std::fs::remove_file(&blocker).expect("remove blocking file");

        // Permission-denied location (0500 parent, 0400 marker): the recent,
        // readable marker must be rejected. Root bypasses permission bits and
        // can genuinely write there, in which case the probe truthfully passes
        // and the injected-probe test above carries the fail-closed proof.
        #[cfg(unix)]
        {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))
                .expect("read-only marker");
            if make_location_unwritable(&dir) {
                let error = probe_beacon_health_location(&path).unwrap_err();
                assert!(!error.is_empty(), "probe error must carry the io reason");
                let verdict = beacon_health_verdict(&path, 60, 1_010).unwrap_err();
                assert!(
                    matches!(verdict, BeaconHealthProblem::LocationUnwritable { .. }),
                    "{verdict:?}"
                );
                assert!(verdict.to_string().contains(&path.display().to_string()));
            } else {
                assert_eq!(probe_beacon_health_location(&path), Ok(()));
                assert!(
                    write_marker(&path, 1_005).is_ok(),
                    "a user the probe passes for must really be able to write"
                );
            }
            restore_location(&dir, &path);
        }
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    /// Applies the platform's file-level no-change protection to `path`
    /// (`chflags uchg` on Darwin/BSD, `chattr +i` on Linux, which needs
    /// CAP_LINUX_IMMUTABLE and an extN/XFS/Btrfs file). Returns whether the
    /// protection is really in force, verified by a refused atomic replace.
    #[cfg(unix)]
    fn protect_marker(path: &Path) -> bool {
        let applied = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
            Command::new("/usr/bin/chflags")
                .arg("uchg")
                .arg(path)
                .status()
        } else {
            Command::new("chattr").arg("+i").arg(path).status()
        };
        if !applied.map(|status| status.success()).unwrap_or(false) {
            return false;
        }
        if write_marker(path, 1_005).is_ok() {
            unprotect_marker(path);
            return false;
        }
        true
    }

    #[cfg(unix)]
    fn unprotect_marker(path: &Path) {
        let _ = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
            Command::new("/usr/bin/chflags")
                .arg("nouchg")
                .arg(path)
                .status()
        } else {
            Command::new("chattr").arg("-i").arg(path).status()
        };
    }

    /// Directory entries except the persistent marker lock, which is the one
    /// artifact that legitimately stays.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("list location")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| !name.ends_with(".lock"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn beacon_health_rejects_readable_recent_marker_that_cannot_be_replaced() {
        // Real regression: the directory is writable and the marker reads
        // fine, yet a file-level no-change flag refuses replacement,
        // truncation and removal alike. Root is subject to the flag too.
        let dir = kernel_fixture("immutable-marker");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");

        #[cfg(unix)]
        if protect_marker(&path) {
            assert_eq!(marker_stamp(&path), "1000");
            let sibling = dir.join("sibling");
            assert!(
                std::fs::File::create(&sibling).is_ok(),
                "location is writable"
            );
            std::fs::remove_file(&sibling).expect("remove sibling");
            assert!(invalidate_marker(&path).is_err());

            let error = probe_beacon_health_location(&path).unwrap_err();
            assert!(error.contains("cannot be replaced"), "{error}");
            let verdict = beacon_health_verdict(&path, 60, 1_010).unwrap_err();
            assert!(
                matches!(verdict, BeaconHealthProblem::LocationUnwritable { .. }),
                "{verdict:?}"
            );
            assert!(verdict.to_string().contains(&path.display().to_string()));
            let reason = initialize_beacon_health(&path, &generation()).unwrap_err();
            assert!(reason.contains("could not be removed either"), "{reason}");

            // The marker was neither damaged nor moved, and nothing was left
            // behind next to it.
            assert_eq!(marker_stamp(&path), "1000");
            assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);

            unprotect_marker(&path);
            assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
            assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        } else {
            eprintln!(
                "note: no file-level immutability available for this user/filesystem; \
                 the injected-probe test carries the fail-closed proof here"
            );
        }
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[cfg(target_os = "macos")]
    fn set_deny_delete_acl(path: &Path, enable: bool) {
        // The platform chmod at /bin/chmod understands ACL entries; a GNU
        // chmod earlier on PATH would not, so never resolve it by name.
        // Nix builds do not provide USER. Ask the OS for this process's
        // effective account instead of trusting the calling shell's identity.
        let identity = Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .expect("resolve effective user");
        assert!(identity.status.success(), "id -un must succeed");
        let user = std::str::from_utf8(&identity.stdout)
            .expect("effective user is UTF-8")
            .trim();
        assert!(!user.is_empty(), "effective user must not be empty");
        let status = Command::new("/bin/chmod")
            .arg(if enable { "+a" } else { "-a" })
            .arg(format!("{user} deny delete"))
            .arg(path)
            .status()
            .expect("run /bin/chmod");
        assert!(status.success(), "/bin/chmod ACL change must succeed");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn beacon_health_rejects_marker_protected_by_a_deny_delete_acl() {
        // ACL/policy analogue: linking the marker is allowed, replacing any
        // name of it is not. The probe must fail closed, leave the marker
        // intact, and clean up its own leftover once the policy is lifted.
        let dir = kernel_fixture("acl-marker");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        set_deny_delete_acl(&path, true);
        assert!(
            write_marker(&path, 1_005).is_err(),
            "the ACL must really refuse replacing the marker"
        );

        let error = probe_beacon_health_location(&path).unwrap_err();
        assert!(error.contains("renaming over a link"), "{error}");
        assert!(matches!(
            beacon_health_verdict(&path, 60, 1_010),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
        assert_eq!(marker_stamp(&path), "1000");
        // The deny-delete ACL also pins the probe link; a repeated probe
        // reports the leftover instead of piling up more.
        let error = probe_beacon_health_location(&path).unwrap_err();
        assert!(error.contains("previous probe link"), "{error}");
        assert_eq!(entries(&dir).len(), 2, "{:?}", entries(&dir));

        set_deny_delete_acl(&path, false);
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[cfg(unix)]
    #[test]
    fn beacon_health_probe_passes_in_a_sticky_directory_the_beacon_owns() {
        // /tmp-style sticky directory: rename over an own marker is allowed
        // for the marker owner, the directory owner and root, so the kernel
        // rule the probe relies on must not reject the normal case.
        let dir = kernel_fixture("sticky-location");
        std::fs::create_dir(&dir).expect("create location");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1700))
            .expect("sticky location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn failed_startup_reset_cannot_leave_trusted_prior_state() {
        // Reset that can write: marker becomes the startup sentinel.
        let dir = kernel_fixture("startup-reset");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write previous-run marker");
        assert_eq!(initialize_beacon_health(&path, &generation()), Ok(()));
        assert_eq!(
            beacon_health_verdict(&path, 60, 1_010),
            Err(BeaconHealthProblem::NoSuccessfulReportYet)
        );

        // Reset that cannot write but can still unlink: the prior state is
        // removed, never written into.
        write_marker(&path, 1_000).expect("write previous-run marker");
        assert!(invalidate_marker(&path).is_ok());
        assert!(matches!(
            read_beacon_health(&path),
            Err(BeaconHealthProblem::StateMissing(_))
        ));
        assert!(invalidate_marker(&path).is_ok());

        // Reset into a location nobody can write (parent is a file): the
        // error names the path, and the healthcheck fails closed on the
        // location probe rather than on marker contents.
        let blocker = kernel_fixture("startup-reset-parent-is-a-file");
        std::fs::write(&blocker, "not a directory\n").expect("write blocking file");
        let inside = blocker.join("pharos-beacon-health-v1");
        let reason = initialize_beacon_health(&inside, &generation()).unwrap_err();
        assert!(reason.contains(&inside.display().to_string()), "{reason}");
        assert!(
            reason.contains("could not initialize container health state"),
            "{reason}"
        );
        assert!(matches!(
            beacon_health_verdict(&inside, 60, 1_010),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
        std::fs::remove_file(&blocker).expect("remove blocking file");

        // Permission-denied location with a readable recent marker: the reset
        // fails, the marker survives untouched, and the healthcheck still
        // refuses it. Skipped only when the user bypasses permission bits.
        #[cfg(unix)]
        {
            write_marker(&path, 1_000).expect("write previous-run marker");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))
                .expect("read-only marker");
            if make_location_unwritable(&dir) {
                let reason = initialize_beacon_health(&path, &generation()).unwrap_err();
                assert!(reason.contains("could not be removed either"), "{reason}");
                assert_eq!(marker_stamp(&path), "1000");
                assert!(matches!(
                    beacon_health_verdict(&path, 60, 1_010),
                    Err(BeaconHealthProblem::LocationUnwritable { .. })
                ));
            }
            restore_location(&dir, &path);
        }
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[cfg(unix)]
    #[test]
    fn marker_handling_never_follows_a_symlink_or_touches_its_target() {
        use std::os::unix::fs::symlink;

        // An unrelated, valuable file that a symlink at the marker path points
        // to. No read, probe, reset or invalidation may change one byte of it.
        const VALUABLE: &str = "valuable-data-must-survive\n";
        let elsewhere = kernel_fixture("symlink-target-location");
        std::fs::create_dir(&elsewhere).expect("create target location");
        let valuable = elsewhere.join("valuable");
        std::fs::write(&valuable, VALUABLE).expect("write valuable file");
        let dir = kernel_fixture("symlinked-marker");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        symlink(&valuable, &path).expect("plant symlink at marker path");

        // Reading never follows: a symlink is not the beacon's state.
        assert!(matches!(
            read_beacon_health(&path),
            Err(BeaconHealthProblem::StateInvalid(_))
        ));
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert!(matches!(
            beacon_health_verdict(&path, 60, 1_010),
            Err(BeaconHealthProblem::StateInvalid(_))
        ));
        assert_eq!(std::fs::read_to_string(&valuable).unwrap(), VALUABLE);
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);

        // Invalidation unlinks the symlink itself; the target is untouched.
        assert!(invalidate_marker(&path).is_ok());
        assert!(std::fs::symlink_metadata(&path).is_err(), "symlink removed");
        assert_eq!(std::fs::read_to_string(&valuable).unwrap(), VALUABLE);

        // A startup reset in a writable directory replaces the symlink name
        // with a real marker by rename; the target is untouched.
        symlink(&valuable, &path).expect("plant symlink at marker path");
        assert_eq!(initialize_beacon_health(&path, &generation()), Ok(()));
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(marker_stamp(&path), "0");
        assert_eq!(std::fs::read_to_string(&valuable).unwrap(), VALUABLE);

        // The reported defect: symlink at the marker path inside a directory
        // the beacon cannot write. The reset fails, must not follow the link,
        // and the healthcheck fails closed. Root bypasses the directory bits,
        // in which case the rename above already replaced the symlink; the
        // target must be byte-identical either way.
        std::fs::remove_file(&path).expect("remove marker");
        symlink(&valuable, &path).expect("plant symlink at marker path");
        if make_location_unwritable(&dir) {
            let reason = initialize_beacon_health(&path, &generation()).unwrap_err();
            assert!(reason.contains("could not be removed either"), "{reason}");
            assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
            assert!(matches!(
                beacon_health_verdict(&path, 60, 1_010),
                Err(BeaconHealthProblem::LocationUnwritable { .. })
            ));
        } else {
            assert_eq!(initialize_beacon_health(&path, &generation()), Ok(()));
        }
        assert_eq!(std::fs::read_to_string(&valuable).unwrap(), VALUABLE);
        restore_location(&dir, &path);
        std::fs::remove_dir_all(&dir).expect("remove location");
        std::fs::remove_dir_all(&elsewhere).expect("remove target location");
    }

    #[test]
    fn probe_artifacts_are_bounded_and_recovered_after_a_crash() {
        // A probe or write killed midway (healthcheck timeout during sync)
        // leaves its fixed-name artifacts behind. The next run must remove
        // them, never accumulate, and still judge the marker correctly.
        let dir = kernel_fixture("crash-leftovers");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        let old_inode = dir.join("old-inode");
        std::fs::write(&old_inode, "stale\n").expect("write old inode");
        let leftovers = [
            beacon_health_sibling_path(&path, BEACON_HEALTH_WRITE_TEMP).unwrap(),
            beacon_health_sibling_path(&path, BEACON_HEALTH_PROBE_TEMP).unwrap(),
            beacon_health_sibling_path(&path, BEACON_HEALTH_PROBE_LINK).unwrap(),
        ];
        // Names carry no pid or timestamp, so a crash can leave at most one
        // file per name.
        for leftover in &leftovers {
            assert_eq!(
                leftover,
                &beacon_health_sibling_path(&path, leftover.extension().unwrap().to_str().unwrap())
                    .unwrap()
            );
        }
        std::fs::write(&leftovers[0], "partial v1 999\n").expect("stale write temp");
        std::fs::write(&leftovers[1], "pro").expect("stale probe temp");
        std::fs::hard_link(&old_inode, &leftovers[2]).expect("stale probe link");
        std::fs::remove_file(&old_inode).expect("drop old inode name");

        // Under the marker lock no write is in flight, so the probe recovers
        // all three artifacts, the beacon's write temp included.
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        assert!(
            beacon_health_sibling_path(&path, BEACON_HEALTH_LOCK)
                .unwrap()
                .is_file(),
            "the lock is the only artifact that stays"
        );

        // A stale probe link to the current marker is recovered the same way,
        // and the marker itself is not affected.
        std::fs::hard_link(&path, &leftovers[2]).expect("stale probe link");
        std::fs::write(&leftovers[0], "partial").expect("stale write temp");
        write_marker(&path, 1_005).expect("write over leftovers");
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert_eq!(marker_stamp(&path), "1005");
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn link_refusals_carry_a_fail_closed_advisory() {
        let limit = beacon_health_link_refusal(&std::io::Error::from_raw_os_error(libc::EMLINK));
        assert!(limit.contains("hard-link limit"), "{limit}");
        let unsupported =
            beacon_health_link_refusal(&std::io::Error::from_raw_os_error(libc::ENOTSUP));
        assert!(
            unsupported.contains("does not support hard links"),
            "{unsupported}"
        );
        let immutable = beacon_health_link_refusal(&std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(
            immutable.contains("immutable or append-only"),
            "{immutable}"
        );
        assert!(immutable.contains("without hard links"), "{immutable}");
        let other = beacon_health_link_refusal(&std::io::Error::from_raw_os_error(libc::EIO));
        assert!(other.contains("linking it was refused"), "{other}");
        for reason in [&limit, &unsupported, &immutable, &other] {
            assert!(reason.contains("cannot be replaced"), "{reason}");
            assert!(reason.contains(BEACON_HEALTH_PATH_ENV), "{reason}");
        }
    }

    /// Child half of the sticky-directory ownership test: runs the probe as
    /// whatever uid the parent chose and reports the verdict by exit code.
    /// A no-op unless the parent set the environment.
    #[cfg(unix)]
    #[test]
    fn sticky_probe_child() {
        let Some(path) = std::env::var_os("PHAROS_TEST_STICKY_PROBE_PATH") else {
            return;
        };
        let expect_ok = std::env::var("PHAROS_TEST_STICKY_PROBE_EXPECT").as_deref() == Ok("ok");
        let result = probe_beacon_health_location(Path::new(&path));
        match (expect_ok, result) {
            (true, Ok(())) => {}
            (false, Err(reason)) => {
                assert!(reason.contains("cannot be replaced"), "{reason}");
            }
            (true, Err(reason)) => panic!("directory owner must be able to replace: {reason}"),
            (false, Ok(())) => panic!("neither owner nor root must not be able to replace"),
        }
    }

    /// Sticky-directory rule as the kernel applies it to rename: replacing a
    /// marker owned by someone else is allowed for the directory owner (and
    /// root) and refused for anyone else. Needs root to create files owned
    /// by other uids and to run the probe as them.
    #[cfg(unix)]
    #[test]
    fn sticky_directory_owner_may_replace_a_foreign_marker_others_may_not() {
        use std::os::unix::fs::{chown, MetadataExt};
        use std::os::unix::process::CommandExt;

        let probe = kernel_fixture("uid-probe");
        std::fs::write(&probe, "").expect("write uid probe");
        let own_uid = std::fs::metadata(&probe).expect("uid probe").uid();
        std::fs::remove_file(&probe).expect("remove uid probe");
        if own_uid != 0 {
            eprintln!("note: sticky foreign-marker case needs root to create foreign-owned files; skipped");
            return;
        }
        // Two unprivileged uids that exist on any Unix: "nobody" style ids.
        let (dir_owner, marker_owner) = (65534_u32, 65533_u32);
        let exe = std::env::current_exe().expect("test binary");
        let run_as = |uid: u32, path: &Path, expect_ok: bool| -> bool {
            Command::new(&exe)
                .args(["--exact", "tests::sticky_probe_child", "--nocapture"])
                .env("PHAROS_TEST_STICKY_PROBE_PATH", path)
                .env(
                    "PHAROS_TEST_STICKY_PROBE_EXPECT",
                    if expect_ok { "ok" } else { "refused" },
                )
                .uid(uid)
                .gid(uid)
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        };
        // World-writable sticky directory owned by `dir_owner`, marker owned
        // by `marker_owner`, readable and writable by everyone so that Linux
        // protected_hardlinks lets a non-owner link it: the directory owner
        // may replace it, a third uid may not.
        let dir = kernel_fixture("sticky-foreign-marker");
        std::fs::create_dir(&dir).expect("create location");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777))
            .expect("sticky world-writable location");
        chown(&dir, Some(dir_owner), Some(dir_owner)).expect("chown directory");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .expect("world read-write marker");
        chown(&path, Some(marker_owner), Some(marker_owner)).expect("chown marker");
        // Beacon and probe normally share one user; here root created the
        // lock, so let the switched uids open it as they would their own.
        let lock = beacon_health_sibling_path(&path, BEACON_HEALTH_LOCK).unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o666))
            .expect("shared lock");
        chown(&lock, Some(dir_owner), Some(dir_owner)).expect("chown lock");
        // The fixture directory's parent must be traversable by those uids.
        let parent = dir.parent().expect("fixture parent");
        let parent_mode = std::fs::metadata(parent).expect("parent").mode() & 0o7777;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(parent_mode | 0o011))
            .expect("traversable parent");

        assert!(run_as(dir_owner, &path, true), "directory owner must pass");
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        assert!(run_as(marker_owner, &path, true), "marker owner must pass");
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        assert!(run_as(65532, &path, false), "third uid must be refused");
        assert_eq!(marker_stamp(&path), "1000");
        // The refused uid could link the marker but can neither rename over
        // nor unlink that link in the sticky directory: at most the one
        // fixed-name leftover remains, which the next permitted probe removes.
        let after_refusal = entries(&dir);
        assert!(after_refusal.len() <= 2, "{after_refusal:?}");
        assert!(
            run_as(dir_owner, &path, true),
            "directory owner recovers the leftover"
        );
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);

        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(parent_mode))
            .expect("restore parent");
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn markers_are_trusted_only_while_their_writing_process_runs() {
        let dir = kernel_fixture("generation");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");

        // Written by this process: healthy while it runs (it does).
        write_marker(&path, 1_000).expect("write own marker");
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
        assert_eq!(read_beacon_health(&path).unwrap().generation, generation());

        // Written by a beacon from before process generations: never trusted.
        std::fs::write(&path, "v1 1000\n").expect("write v1 marker");
        let old = beacon_health_verdict(&path, 60, 1_010).unwrap_err();
        assert!(
            matches!(
                old,
                BeaconHealthProblem::NotCurrentGeneration { pid: 0, .. }
            ),
            "{old:?}"
        );
        assert!(
            old.to_string().contains("predates process generations"),
            "{old}"
        );

        // Written by another live process: trusted exactly as long as that
        // process lives, and not one probe longer, whatever the timestamp.
        let mut child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper");
        let other = ProcessGeneration::for_pid(child.id()).expect("child generation");
        assert_ne!(other, generation());
        write_beacon_health(&path, 1_000, &other).expect("write marker as child");
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
        child.kill().expect("kill sleeper");
        child.wait().expect("reap sleeper");
        let gone = beacon_health_verdict(&path, 60, 1_010).unwrap_err();
        match &gone {
            BeaconHealthProblem::NotCurrentGeneration { pid, detail, .. } => {
                assert_eq!(*pid, child.id());
                assert!(
                    detail.contains("not running") || detail.contains("different process"),
                    "{detail}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            gone.to_string().contains("only a successful report"),
            "{gone}"
        );
        // Lifting every filesystem obstacle changes nothing: the pid is gone.
        assert_eq!(probe_beacon_health_location(&path), Ok(()));
        assert!(matches!(
            beacon_health_verdict(&path, 60, 1_010),
            Err(BeaconHealthProblem::NotCurrentGeneration { .. })
        ));
        // A successful write by the current process restores health.
        write_marker(&path, 1_005).expect("current process reports");
        assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(5));
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn concurrent_writer_and_probe_never_race_or_report_falsely() {
        // Race one write with one probe in each round. OS file locks need
        // not be fair: an unbounded stream of probes can repeatedly beat a
        // sleeping writer until its intentional two-second deadline expires.
        // Rendezvous between rounds tests concurrent operations without
        // assuming fairness or weakening the production lock deadline.
        let dir = kernel_fixture("concurrent");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write initial marker");
        let writer_path = path.clone();
        let (start_write, starts) = mpsc::sync_channel(0);
        let (finish_write, writes) = mpsc::sync_channel(0);
        let writer = thread::spawn(move || {
            let generation = generation();
            for i in 0..300 {
                // Channel closure also lets the worker exit if the test
                // panics; a barrier would strand it on the next round.
                if starts.recv().is_err() {
                    return;
                }
                let result = write_beacon_health(&writer_path, 1_000 + i, &generation);
                if finish_write.send(result).is_err() {
                    return;
                }
            }
        });
        let mut probes = 0;
        let mut healthy = 0;
        for i in 0..300 {
            start_write.send(()).expect("start concurrent write");
            let verdict = beacon_health_verdict(&path, 120, 1_300);
            writes
                .recv_timeout(Duration::from_secs(10))
                .expect("writer must finish this round")
                .unwrap_or_else(|error| panic!("concurrent write {i} failed: {error}"));
            match verdict {
                Ok(_) => healthy += 1,
                Err(problem) => panic!("probe under concurrent writes failed: {problem}"),
            }
            probes += 1;
        }
        writer.join().expect("writer thread");
        assert_eq!(healthy, probes);
        assert_eq!(
            std::fs::read_to_string(&path)
                .unwrap()
                .split_whitespace()
                .nth(1),
            Some("1299")
        );
        assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[cfg(unix)]
    #[test]
    fn a_blocked_writer_temp_makes_the_check_unhealthy() {
        // The writer's fixed temp is immutable: the beacon can neither reuse
        // nor remove it, so no refresh can ever land. A recent marker must
        // not read as healthy while that is the case.
        let dir = kernel_fixture("immutable-writer-temp");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write recent marker");
        let temp = beacon_health_sibling_path(&path, BEACON_HEALTH_WRITE_TEMP).unwrap();
        std::fs::write(&temp, "partial\n").expect("plant writer temp");
        if protect_marker(&temp) {
            assert!(
                write_marker(&path, 1_005).is_err(),
                "refresh must be blocked"
            );
            let verdict = beacon_health_verdict(&path, 60, 1_010).unwrap_err();
            match &verdict {
                BeaconHealthProblem::LocationUnwritable { error, .. } => {
                    assert!(error.contains(&temp.display().to_string()), "{error}");
                    assert!(error.contains("cannot be refreshed"), "{error}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(
                std::fs::read_to_string(&path)
                    .unwrap()
                    .split_whitespace()
                    .nth(1),
                Some("1000")
            );
            unprotect_marker(&temp);
            assert_eq!(beacon_health_verdict(&path, 60, 1_010), Ok(10));
            assert_eq!(entries(&dir), vec!["pharos-beacon-health-v1".to_string()]);
            assert!(write_marker(&path, 1_005).is_ok());
        } else {
            eprintln!(
                "note: no file-level immutability available for this user/filesystem; \
                 skipping the immutable writer temp case"
            );
        }
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_path_fails_closed_without_following() {
        use std::os::unix::fs::symlink;

        let elsewhere = kernel_fixture("lock-target-location");
        std::fs::create_dir(&elsewhere).expect("create target location");
        let valuable = elsewhere.join("valuable");
        std::fs::write(&valuable, "valuable-data-must-survive\n").expect("write valuable");
        let dir = kernel_fixture("symlinked-lock");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        symlink(
            &valuable,
            beacon_health_sibling_path(&path, BEACON_HEALTH_LOCK).unwrap(),
        )
        .expect("plant symlink at lock path");
        let error = lock_beacon_health(&path).unwrap_err();
        assert!(error.contains("marker lock"), "{error}");
        assert!(write_marker(&path, 1_000).is_err());
        assert!(matches!(
            beacon_health_verdict(&path, 60, 1_010),
            Err(BeaconHealthProblem::LocationUnwritable { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(&valuable).unwrap(),
            "valuable-data-must-survive\n"
        );
        std::fs::remove_dir_all(&dir).expect("remove location");
        std::fs::remove_dir_all(&elsewhere).expect("remove target location");
    }

    #[test]
    fn linux_start_tokens_require_a_boot_id() {
        let stat = "1 (pharos beacon) S 0 1 1 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 424242 1000 200 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        assert_eq!(
            linux_start_token(
                stat,
                Ok("a1b2c3d4-0000-4000-8000-000000000001\n".to_string())
            )
            .unwrap(),
            "a1b2c3d4-0000-4000-8000-000000000001:424242"
        );
        // The exact kernel form also without the trailing newline.
        assert_eq!(
            linux_start_token(stat, Ok("a1b2c3d4-0000-4000-8000-000000000001".to_string()))
                .unwrap(),
            "a1b2c3d4-0000-4000-8000-000000000001:424242"
        );
        // Unreadable boot ids fail closed: pid plus boot-relative ticks alone
        // can repeat after a reboot.
        let unreadable = linux_start_token(
            stat,
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            )),
        )
        .unwrap_err();
        assert_eq!(unreadable.kind(), std::io::ErrorKind::PermissionDenied);
        // Anything but a canonical lowercase UUID fails closed, one case per
        // way of being wrong. Uppercase is rejected on purpose: the kernel
        // prints the boot id with `%pU`, which is always lowercase.
        for (label, bad) in [
            ("empty", ""),
            ("newline only", "\n"),
            ("whitespace only", "   \n"),
            ("garbage", "garbage\n"),
            ("too short", "a1b2c3d4-0000-4000-8000-00000000000\n"),
            ("too long", "a1b2c3d4-0000-4000-8000-0000000000012\n"),
            ("missing hyphens", "a1b2c3d40000400080000000000000001abc\n"),
            ("misplaced hyphen", "a1b2c3d4-0000-4000-80000-00000000001\n"),
            ("non-hex", "g1b2c3d4-0000-4000-8000-000000000001\n"),
            ("uppercase", "A1B2C3D4-0000-4000-8000-000000000001\n"),
            ("embedded space", "a1b2c3d4 0000-4000-8000-000000000001\n"),
            ("leading space", " a1b2c3d4-0000-4000-8000-000000000001\n"),
            ("trailing char", "a1b2c3d4-0000-4000-8000-000000000001x\n"),
            ("two newlines", "a1b2c3d4-0000-4000-8000-000000000001\n\n"),
            ("crlf", "a1b2c3d4-0000-4000-8000-000000000001\r\n"),
        ] {
            let err = linux_start_token(stat, Ok(bad.to_string())).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::InvalidData,
                "{label}: {bad:?}"
            );
            assert!(
                err.to_string().contains("canonical lowercase UUID"),
                "{label}"
            );
        }
        assert!(is_canonical_boot_id("00000000-0000-0000-0000-000000000000"));
        assert!(is_canonical_boot_id("ffffffff-ffff-ffff-ffff-ffffffffffff"));
        assert!(!is_canonical_boot_id(
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
        ));
        // Malformed stat lines fail too.
        let boot = || Ok("a1b2c3d4-0000-4000-8000-000000000001".to_string());
        assert!(linux_start_token("garbage", boot()).is_err());
        assert!(linux_start_token("1 (x) S 0 1", boot()).is_err());
        assert!(linux_start_token(
            "1 (x) S 0 1 1 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 notanumber 1000",
            boot()
        )
        .is_err());
    }

    #[test]
    fn startup_reset_touches_nothing_while_another_party_holds_the_lock() {
        let dir = kernel_fixture("startup-lock-timeout");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write previous-run marker");
        let held = lock_beacon_health(&path).expect("hold the lock as a writer would");
        let reason =
            initialize_beacon_health_within(&path, &generation(), Duration::from_millis(150))
                .unwrap_err();
        assert!(
            reason.contains("held by another beacon write or probe"),
            "{reason}"
        );
        assert!(reason.contains("nothing was removed"), "{reason}");
        assert_eq!(marker_stamp(&path), "1000");
        drop(held);
        assert_eq!(
            initialize_beacon_health_within(&path, &generation(), Duration::from_millis(150)),
            Ok(())
        );
        assert_eq!(marker_stamp(&path), "0");
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn failed_startup_reset_unlinks_only_the_marker_it_observed() {
        // Deterministic reset failure on any platform and user: a directory
        // squats on the writer's fixed temp name, so the temp cannot be
        // created while the marker itself stays removable.
        let dir = kernel_fixture("startup-observed-state");
        std::fs::create_dir(&dir).expect("create location");
        let path = dir.join("pharos-beacon-health-v1");
        write_marker(&path, 1_000).expect("write previous-run marker");
        let temp = beacon_health_sibling_path(&path, BEACON_HEALTH_WRITE_TEMP).unwrap();
        std::fs::create_dir(&temp).expect("block the writer temp");

        // A writer holding the lock publishes while startup waits: startup
        // times out and removes nothing, so the publish stands.
        let publisher = lock_beacon_health(&path).expect("writer takes the lock");
        let startup_path = path.clone();
        let startup = thread::spawn(move || {
            initialize_beacon_health_within(
                &startup_path,
                &generation(),
                Duration::from_millis(200),
            )
        });
        std::fs::remove_dir(&temp).expect("unblock temp for the publisher");
        write_beacon_health_locked(&path, 1_005, &generation(), None, &publisher)
            .expect("publish under the held lock");
        std::fs::create_dir(&temp).expect("block the writer temp again");
        let reason = startup.join().expect("startup thread").unwrap_err();
        assert!(reason.contains("nothing was removed"), "{reason}");
        drop(publisher);
        assert_eq!(marker_stamp(&path), "1005");

        // Under one lock scope the reset fails and the observed marker is the
        // one removed; a publish after the scope stands.
        let reason = initialize_beacon_health(&path, &generation()).unwrap_err();
        assert!(reason.contains("previous state removed"), "{reason}");
        assert!(matches!(
            read_beacon_health(&path),
            Err(BeaconHealthProblem::StateMissing(_))
        ));
        std::fs::remove_dir(&temp).expect("unblock temp");
        write_marker(&path, 1_010).expect("later publish stands");
        assert_eq!(marker_stamp(&path), "1010");

        // The conditional unlink itself: if the marker is no longer the file
        // that was observed, it is left alone.
        let lock = lock_beacon_health(&path).expect("lock");
        let observed = observe_beacon_health_marker(&path).unwrap();
        std::fs::remove_file(&path).expect("swap the marker");
        std::fs::write(&path, "v2 1020 1 x\n").expect("swap the marker");
        assert_eq!(
            invalidate_beacon_health_locked(&path, &observed, &lock),
            Ok("the marker changed during initialization and was left in place")
        );
        assert!(path.exists());
        let observed = observe_beacon_health_marker(&path).unwrap();
        assert_eq!(
            invalidate_beacon_health_locked(&path, &observed, &lock),
            Ok("previous state removed")
        );
        assert_eq!(
            invalidate_beacon_health_locked(&path, &observed, &lock),
            Ok("no previous state present")
        );
        drop(lock);
        std::fs::remove_dir_all(&dir).expect("remove location");
    }

    #[test]
    fn beacon_health_problems_name_the_missing_configuration() {
        let one_shot = BeaconHealthProblem::OneShot.to_string();
        assert!(
            one_shot.contains("PHAROS_INTERVAL is not set"),
            "{one_shot}"
        );
        assert!(one_shot.contains("one-shot"), "{one_shot}");

        let invalid = BeaconHealthProblem::InvalidInterval.to_string();
        assert!(
            invalid.contains("PHAROS_INTERVAL must be between"),
            "{invalid}"
        );

        let never = BeaconHealthProblem::NoSuccessfulReportYet.to_string();
        assert!(never.contains("no successful report"), "{never}");

        let unreadable = BeaconHealthProblem::StateUnreadable {
            path: PathBuf::from("/tmp/pharos-beacon-health-v1"),
            error: "permission denied".to_string(),
        }
        .to_string();
        assert!(
            unreadable.contains("/tmp/pharos-beacon-health-v1"),
            "{unreadable}"
        );
        assert!(
            unreadable.contains("could not be read: permission denied"),
            "{unreadable}"
        );
    }

    #[test]
    fn shared_image_healthcheck_dispatches_beacon_and_server_roles() {
        let dockerfile = include_str!("../../../Dockerfile");

        assert!(dockerfile.contains(r#"if [ -n "${PHAROS_URL:-}" ]; then"#));
        assert!(dockerfile.contains("exec /usr/local/bin/pharos-beacon healthcheck"));
        assert!(dockerfile.contains("exec /usr/local/bin/pharosd healthcheck"));
    }

    #[test]
    fn stalled_report_connection_obeys_the_overall_deadline() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture listener");
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept fixture request");
            thread::sleep(Duration::from_millis(250));
        });
        let deadline = Duration::from_millis(50);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(deadline))
            .timeout_send_request(Some(deadline))
            .timeout_send_body(Some(deadline))
            .timeout_recv_response(Some(deadline))
            .timeout_recv_body(Some(deadline))
            .timeout_global(Some(deadline))
            .max_redirects(0)
            .build()
            .into();
        let started = Instant::now();
        assert!(agent
            .post(&format!("http://{address}/report"))
            .send("{}")
            .is_err());
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }

    #[test]
    fn bearer_token_prefers_file_and_fails_closed() {
        let temp = std::env::temp_dir().join(format!("pharos-token-test-{}", std::process::id()));
        std::fs::write(&temp, "file-token\n").expect("write token fixture");
        std::env::set_var("PHAROS_TOKEN", " env-token ");
        std::env::set_var("PHAROS_TOKEN_FILE", &temp);

        assert_eq!(bearer_token().unwrap(), Some("file-token".to_string()));

        std::fs::remove_file(&temp).expect("remove token fixture");
        let error = bearer_token().expect_err("missing configured file must fail closed");
        assert!(error.to_string().contains("PHAROS_TOKEN_FILE"));
        assert!(!error.to_string().contains("env-token"));

        std::env::remove_var("PHAROS_TOKEN");
        std::env::remove_var("PHAROS_TOKEN_FILE");
    }

    // PHAROS-193 --------------------------------------------------------------

    /// Tests run in parallel and each removes its own directory, so the name
    /// needs a counter: a timestamp alone can collide and one test then deletes
    /// another's lock mid-run.
    static LOCK_FIXTURE_COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    fn write_lock_document(document: serde_json::Value) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pharos-beacon-lock-{}-{}",
            std::process::id(),
            LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp flake dir");
        std::fs::write(
            dir.join("flake.lock"),
            serde_json::to_vec(&document).expect("lock serializes"),
        )
        .expect("write lock");
        dir
    }

    fn write_lock_with_root(
        root_inputs: serde_json::Value,
        nodes: serde_json::Value,
    ) -> std::path::PathBuf {
        let mut all = nodes.as_object().expect("nodes object").clone();
        all.insert(
            "root".to_string(),
            serde_json::json!({ "inputs": root_inputs }),
        );
        write_lock_document(serde_json::json!({
            "root": "root",
            "nodes": serde_json::Value::Object(all)
        }))
    }

    fn days_ago(days: i64) -> i64 {
        now_unix() - days * 86_400
    }

    fn fixture_lock_and_evidence(dir: &Path) -> Option<(serde_json::Value, NixDeploymentEvidence)> {
        let raw = std::fs::read(dir.join("flake.lock")).ok()?;
        let lock: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        let nodes = lock.get("nodes")?.as_object()?;
        let root = lock.get("root")?.as_str()?;
        let target = nodes.get(root)?.get("inputs")?.get("nixpkgs")?;
        let node = nodes.get(input_target_name(target)?)?;
        let evidence = NixDeploymentEvidence {
            schema: pharos_core::NIX_DEPLOYMENT_EVIDENCE_SCHEMA.to_string(),
            version: pharos_core::NIX_DEPLOYMENT_EVIDENCE_VERSION,
            source_revision: "a".repeat(40),
            flake_lock_sha256: sha256_hex(&raw),
            nixpkgs_revision: node.get("locked")?.get("rev")?.as_str()?.to_string(),
            nixpkgs_last_modified: node.get("locked")?.get("lastModified")?.as_i64()?,
            nixpkgs_channel: nixpkgs_channel(node)?,
        };
        Some((matching_flake_lock(dir.to_str()?, &evidence)?, evidence))
    }

    /// The real apollo lock shape. The system tracks nixos-unstable and is 21
    /// days old, while a separate root input sits 218 days stale on an expired
    /// channel and transitive inputs of nixos-hardware are older still.
    /// PHAROS-196: only the system input may drive the reported number.
    fn fleet_shaped_lock() -> std::path::PathBuf {
        write_lock_with_root(
            serde_json::json!({
                "nixpkgs": "nixpkgs_6",
                "nixpkgs-stable": "nixpkgs-stable_2",
                "nixos-hardware": "nixos-hardware"
            }),
            serde_json::json!({
                "nixpkgs_6": {
                    "locked":   { "lastModified": days_ago(21), "rev": "1111111111111111111111111111111111111111" },
                    "original": { "ref": "nixos-unstable" }
                },
                "nixpkgs-stable_2": {
                    "locked":   { "lastModified": days_ago(218) },
                    "original": { "ref": "nixos-25.05" }
                },
                "nixos-hardware": {
                    "inputs": { "nixpkgs": "nixpkgs_3" },
                    "locked": { "lastModified": days_ago(30) }
                },
                "nixpkgs_3": { "locked": { "lastModified": days_ago(211) } },
                "disko":   { "locked": { "lastModified": days_ago(0) } },
                "systems": { "locked": { "lastModified": days_ago(1217) } }
            }),
        )
    }

    #[test]
    fn nixpkgs_freshness_reports_the_system_input_not_the_oldest_lookalike() {
        let dir = fleet_shaped_lock();

        // The original signal reads as completely fresh because disko moved today.
        let (lock, evidence) = fixture_lock_and_evidence(&dir).expect("generation evidence");
        assert_eq!(flake_lock_age_days(&lock), Some(0));

        // PHAROS-193 replaced that with the oldest nixpkgs-family node, which
        // reported 218d on an expired channel and reads as a patching gap the
        // host does not have. The system input is what decides its posture.
        let freshness = nixpkgs_freshness(&lock, &evidence).expect("nixpkgs observed");
        assert_eq!(
            freshness.age_days, 21,
            "must report the flake's own nixpkgs input"
        );
        assert_eq!(freshness.channel.as_deref(), Some("nixos-unstable"));
        assert_eq!(
            freshness.secondary,
            Some(NixpkgsInputFreshness {
                input: "nixpkgs-stable".to_string(),
                age_days: 218,
                channel: Some("nixos-25.05".to_string()),
            }),
            "the stale root side input remains visible as secondary context"
        );

        // An unstable channel is rolling, so it is never flagged end of life.
        assert_eq!(
            pharos_core::nix_channel_state("nixos-unstable", 2026, 8),
            pharos_core::NixChannelState::Rolling
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nixpkgs_freshness_still_flags_a_system_input_on_an_expired_channel() {
        // The case that must keep working: the system itself is on a dead release.
        let dir = write_lock_with_root(
            serde_json::json!({ "nixpkgs": "nixpkgs" }),
            serde_json::json!({
                "nixpkgs": {
                    "locked":   { "lastModified": days_ago(218), "rev": "2222222222222222222222222222222222222222" },
                    "original": { "ref": "nixos-25.05" }
                },
                "disko": { "locked": { "lastModified": days_ago(0) } }
            }),
        );
        let (lock, evidence) = fixture_lock_and_evidence(&dir).expect("generation evidence");
        let freshness = nixpkgs_freshness(&lock, &evidence).expect("observed");
        assert_eq!(freshness.age_days, 218);
        assert_eq!(freshness.channel.as_deref(), Some("nixos-25.05"));
        assert_eq!(freshness.secondary, None);
        assert_eq!(
            pharos_core::nix_channel_state("nixos-25.05", 2026, 8),
            pharos_core::NixChannelState::EndOfLife
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nixpkgs_freshness_resolves_a_follows_target_and_tolerates_odd_locks() {
        // A `follows` entry is a path; only its first element names a node.
        let dir = write_lock_with_root(
            serde_json::json!({ "nixpkgs": ["nixpkgs_2"] }),
            serde_json::json!({
                "nixpkgs_2": {
                    "locked":   { "lastModified": days_ago(9), "rev": "3333333333333333333333333333333333333333" },
                    "original": { "ref": "nixos-26.05" }
                }
            }),
        );
        let (lock, evidence) = fixture_lock_and_evidence(&dir).expect("generation evidence");
        let freshness = nixpkgs_freshness(&lock, &evidence).expect("observed");
        assert_eq!(freshness.age_days, 9);
        assert_eq!(freshness.channel.as_deref(), Some("nixos-26.05"));
        let _ = std::fs::remove_dir_all(dir);

        // No nixpkgs input at all: report nothing rather than guess.
        let dir = write_lock_with_root(
            serde_json::json!({ "disko": "disko" }),
            serde_json::json!({ "disko": { "locked": { "lastModified": days_ago(3) } } }),
        );
        assert_eq!(fixture_lock_and_evidence(&dir), None);
        let _ = std::fs::remove_dir_all(dir);

        // An unsafe ref is dropped rather than propagated into the report.
        let dir = write_lock_with_root(
            serde_json::json!({ "nixpkgs": "nixpkgs" }),
            serde_json::json!({
                "nixpkgs": {
                    "locked":   { "lastModified": days_ago(4), "rev": "4444444444444444444444444444444444444444" },
                    "original": { "ref": "https://example.invalid/x?token=abc" }
                }
            }),
        );
        assert_eq!(fixture_lock_and_evidence(&dir), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nixpkgs_freshness_is_absent_without_a_readable_lock() {
        assert_eq!(
            fixture_lock_and_evidence(Path::new("/nonexistent/pharos-193")),
            None
        );
    }

    fn test_git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run fixture git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("git output utf-8")
            .trim()
            .to_string()
    }

    fn commit_fixture(checkout: &Path, name: &str, body: &str) -> String {
        std::fs::write(checkout.join(name), body).expect("write fixture file");
        test_git(checkout, &["add", name]);
        test_git(
            checkout,
            &[
                "-c",
                "user.name=Pharos Test",
                "-c",
                "user.email=pharos@example.invalid",
                "commit",
                "-m",
                name,
            ],
        );
        test_git(checkout, &["rev-parse", "HEAD"])
    }

    #[test]
    fn exact_git_comparison_proves_current_behind_ahead_and_diverged() {
        let root = std::env::temp_dir().join(format!(
            "pharos-git-proof-{}-{}",
            std::process::id(),
            LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let checkout = root.join("checkout");
        let remote = root.join("remote.git");
        let reference = root.join("reference.git");
        std::fs::create_dir_all(&checkout).expect("create checkout");
        test_git(&checkout, &["init", "--initial-branch=main"]);
        let first = commit_fixture(&checkout, "first", "one");
        std::fs::create_dir_all(&remote).expect("create remote");
        test_git(&remote, &["init", "--bare"]);
        test_git(
            &checkout,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().expect("remote path"),
            ],
        );
        test_git(&checkout, &["push", "-u", "origin", "main"]);

        let current = nixcfg_git_comparison_from_remote(
            checkout.to_str().expect("checkout path"),
            &first,
            remote.to_str().expect("remote path"),
            "refs/heads/main",
            &reference,
        )
        .expect("current comparison");
        assert_eq!(current.relation, GitRevisionRelation::Current);
        assert_eq!(current.commits_behind, Some(0));

        let second = commit_fixture(&checkout, "second", "two");
        test_git(&checkout, &["push", "origin", "main"]);
        let behind = nixcfg_git_comparison_from_remote(
            checkout.to_str().expect("checkout path"),
            &first,
            remote.to_str().expect("remote path"),
            "refs/heads/main",
            &reference,
        )
        .expect("behind comparison");
        assert_eq!(behind.upstream_revision, second);
        assert_eq!(behind.relation, GitRevisionRelation::Behind);
        assert_eq!(behind.commits_behind, Some(1));

        let ahead_revision = commit_fixture(&checkout, "ahead", "three");
        let ahead = nixcfg_git_comparison_from_remote(
            checkout.to_str().expect("checkout path"),
            &ahead_revision,
            remote.to_str().expect("remote path"),
            "refs/heads/main",
            &reference,
        )
        .expect("ahead comparison");
        assert_eq!(ahead.relation, GitRevisionRelation::Ahead);
        assert_eq!(ahead.commits_behind, None);

        test_git(&checkout, &["checkout", "-b", "divergent", &first]);
        let divergent_revision = commit_fixture(&checkout, "divergent", "other");
        let diverged = nixcfg_git_comparison_from_remote(
            checkout.to_str().expect("checkout path"),
            &divergent_revision,
            remote.to_str().expect("remote path"),
            "refs/heads/main",
            &reference,
        )
        .expect("diverged comparison");
        assert_eq!(diverged.relation, GitRevisionRelation::Diverged);
        assert_eq!(diverged.commits_behind, None);

        assert_eq!(
            nixcfg_git_comparison_from_remote(
                checkout.to_str().expect("checkout path"),
                &first,
                root.join("missing.git").to_str().expect("missing path"),
                "refs/heads/main",
                &reference,
            ),
            None,
            "a failed authoritative fetch must never reuse the previous success"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// A remote with a main branch and a side branch, and a host checkout that
    /// only knows the first commit. The host runs the tip of the side branch.
    struct BranchFixture {
        root: PathBuf,
        checkout: PathBuf,
        remote: PathBuf,
        reference: PathBuf,
        main: String,
        branch: String,
    }

    impl BranchFixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "pharos-git-{label}-{}-{}",
                std::process::id(),
                LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let work = root.join("work");
            let remote = root.join("remote.git");
            let checkout = root.join("checkout");
            std::fs::create_dir(&root).expect("create a root of its own");
            std::fs::create_dir_all(&work).expect("create work tree");
            std::fs::create_dir_all(&remote).expect("create remote");
            test_git(&remote, &["init", "--bare", "--initial-branch=main"]);
            test_git(&remote, &["config", "uploadpack.allowFilter", "true"]);
            test_git(&work, &["init", "--initial-branch=main"]);
            commit_fixture(&work, "first", "one");
            let remote_path = remote.to_str().expect("remote path").to_string();
            test_git(&work, &["push", &remote_path, "main"]);
            test_git(
                &root,
                &[
                    "clone",
                    "--no-local",
                    &remote_path,
                    checkout.to_str().expect("checkout path"),
                ],
            );
            commit_fixture(&work, "second", "two");
            let main = commit_fixture(&work, "third", "three");
            test_git(&work, &["checkout", "-b", "branch"]);
            commit_fixture(&work, "branch-one", "four");
            let branch = commit_fixture(&work, "branch-two", "five");
            test_git(&work, &["push", &remote_path, "main", "branch"]);
            Self {
                reference: root.join("reference.git"),
                root,
                checkout,
                remote,
                main,
                branch,
            }
        }

        fn compare(&self, deployed: &str) -> Option<NixcfgGitComparison> {
            nixcfg_git_comparison_from_remote(
                self.checkout.to_str().expect("checkout path"),
                deployed,
                // A URL, as in production: git keeps no filter for a bare path.
                &format!("file://{}", self.remote.display()),
                "refs/heads/main",
                &self.reference,
            )
        }

        fn own_object_kinds(&self) -> Vec<String> {
            test_git(
                &self.reference,
                &[
                    "cat-file",
                    "--batch-all-objects",
                    "--batch-check=%(objecttype)",
                ],
            )
            .lines()
            .map(str::to_string)
            .collect()
        }

        fn set_time(&self, name: &str, time: SystemTime) {
            File::options()
                .write(true)
                .open(self.reference.join(name))
                .and_then(|file| {
                    file.set_times(
                        std::fs::FileTimes::new()
                            .set_accessed(time)
                            .set_modified(time),
                    )
                })
                .expect("set times of clone file");
        }

        /// Makes a file of the clone look one pause older than it is.
        fn age(&self, name: &str) {
            self.set_time(name, SystemTime::now() - REFERENCE_REPO_PAUSE);
        }

        fn files(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(&self.reference)
                .expect("read clone")
                .map(|entry| entry.expect("entry").file_name().into_string())
                .map(|name| name.expect("utf-8 name"))
                .collect();
            names.sort();
            names
        }

        fn fill(&self, bytes: u64) -> PathBuf {
            let filler = self.reference.join("objects/pack/tmp_pack_filler");
            File::create(&filler)
                .and_then(|file| file.set_len(bytes))
                .expect("write filler");
            filler
        }
    }

    impl Drop for BranchFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn branch_commit_outside_the_checkout_is_compared_with_commits_only() {
        let fixture = BranchFixture::new("branch");
        let ahead = fixture.compare(&fixture.branch).expect("branch comparison");
        assert_eq!(ahead.relation, GitRevisionRelation::Ahead);
        assert_eq!(ahead.upstream_revision, fixture.main);
        assert_eq!(
            fixture.own_object_kinds(),
            vec!["commit"; 5],
            "three commits of main and two of the branch, no trees and no files"
        );

        let again = fixture.compare(&fixture.branch).expect("second comparison");
        assert_eq!(again, ahead);
        assert_eq!(fixture.own_object_kinds().len(), 5);

        assert_eq!(
            fixture.compare(&"1".repeat(40)),
            None,
            "a commit the remote does not have stays unknown"
        );
        assert_eq!(fixture.own_object_kinds().len(), 5);
        assert_eq!(fixture.compare(&fixture.branch), Some(ahead));
    }

    #[test]
    fn oversized_reference_clone_is_started_afresh() {
        let fixture = BranchFixture::new("limit");
        let first = fixture.compare(&fixture.branch).expect("comparison");

        let filler = fixture.fill(MAX_REFERENCE_REPO_BYTES / 2);
        fixture.age(REFERENCE_REPO_MARK);
        assert_eq!(fixture.compare(&fixture.branch), Some(first.clone()));
        assert!(filler.exists(), "a clone below the limit is kept");
        let mark = std::fs::metadata(fixture.reference.join(REFERENCE_REPO_MARK)).expect("mark");
        let changed = mark.modified().expect("time of change");
        assert!(
            mark.accessed().expect("time of use") > changed + REFERENCE_REPO_PAUSE / 2,
            "a mark in use is not tidied away"
        );

        // The time of change still tells that the clone is an old one.
        fixture.fill(MAX_REFERENCE_REPO_BYTES + 1);
        assert_eq!(fixture.compare(&fixture.branch), Some(first));
        assert!(!filler.exists(), "a clone above the limit is replaced");
    }

    #[test]
    fn history_that_does_not_fit_is_not_downloaded_every_minute() {
        let fixture = BranchFixture::new("pause");
        let first = fixture.compare(&fixture.branch).expect("comparison");

        fixture.fill(MAX_REFERENCE_REPO_BYTES + 1);
        for _ in 0..2 {
            assert_eq!(fixture.compare(&fixture.branch), None);
            assert_eq!(
                fixture.files(),
                [REFERENCE_REPO_PAUSE_MARK, REFERENCE_REPO_MARK]
            );
        }

        fixture.age(REFERENCE_REPO_PAUSE_MARK);
        assert_eq!(fixture.compare(&fixture.branch), Some(first.clone()));

        fixture.fill(MAX_REFERENCE_REPO_BYTES + 1);
        assert_eq!(fixture.compare(&fixture.branch), None);
        fixture.set_time(
            REFERENCE_REPO_PAUSE_MARK,
            SystemTime::now() + REFERENCE_REPO_PAUSE,
        );
        assert_eq!(
            fixture.compare(&fixture.branch),
            Some(first),
            "a clock that was set back does not prolong the pause"
        );
    }

    #[test]
    fn offline_phase_keeps_a_complete_clone() {
        let fixture = BranchFixture::new("offline");
        let first = fixture.compare(&fixture.branch).expect("comparison");
        let away = fixture.root.join("away.git");
        std::fs::rename(&fixture.remote, &away).expect("move remote");
        let partial = fixture.fill(1_000);
        assert_eq!(fixture.compare(&fixture.branch), None);
        assert!(!partial.exists(), "an interrupted download is removed");
        assert_eq!(fixture.own_object_kinds().len(), 5);

        // The branch is gone from the remote when it comes back.
        std::fs::rename(&away, &fixture.remote).expect("move remote back");
        test_git(&fixture.remote, &["update-ref", "-d", "refs/heads/branch"]);
        test_git(
            &fixture.remote,
            &["reflog", "expire", "--expire=now", "--all"],
        );
        test_git(&fixture.remote, &["gc", "--quiet", "--prune=now"]);
        assert_eq!(fixture.compare(&fixture.branch), Some(first));
    }

    #[test]
    fn large_download_that_breaks_off_rests_and_keeps_the_clone() {
        let fixture = BranchFixture::new("broken");
        let away = fixture.root.join("away.git");
        std::fs::rename(&fixture.remote, &away).expect("move remote");
        assert_eq!(fixture.compare(&fixture.branch), None);
        assert_eq!(fixture.compare(&fixture.branch), None);
        let resting = || fixture.reference.join(REFERENCE_REPO_PAUSE_MARK).exists();
        assert!(!resting(), "a missing network is tried again at once");
        let small = fixture.fill(MAX_REPEATED_DOWNLOAD_BYTES);
        assert_eq!(fixture.compare(&fixture.branch), None);
        assert!(!small.exists() && !resting(), "so is a small download");

        // First the download of main, then the one of the running commit.
        fixture.fill(MAX_REPEATED_DOWNLOAD_BYTES + 1);
        assert_eq!(fixture.compare(&fixture.branch), None);
        assert!(resting());
        std::fs::rename(&away, &fixture.remote).expect("move remote back");
        assert_eq!(fixture.compare(&fixture.branch), None, "still resting");
        fixture.age(REFERENCE_REPO_PAUSE_MARK);
        let first = fixture.compare(&fixture.branch);
        assert!(first.is_some() && !resting());

        fixture.fill(MAX_REPEATED_DOWNLOAD_BYTES + 1);
        assert_eq!(fixture.compare(&"1".repeat(40)), None);
        assert!(resting());
        assert_eq!(fixture.own_object_kinds().len(), 5, "the clone is kept");
        fixture.age(REFERENCE_REPO_PAUSE_MARK);
        assert_eq!(fixture.compare(&fixture.branch), first);
    }

    #[test]
    fn unfinished_reference_clone_is_started_afresh() {
        let fixture = BranchFixture::new("unfinished");
        std::fs::create_dir(&fixture.reference).expect("only the directory");
        assert!(fixture.compare(&fixture.branch).is_some());
        std::fs::remove_file(fixture.reference.join("HEAD")).expect("initialisation broke off");
        assert!(fixture.compare(&fixture.branch).is_some());
    }

    #[test]
    fn health_write_takes_the_space_of_the_reference_clone() {
        let root = std::env::temp_dir().join(format!(
            "pharos-health-space-{}-{}",
            std::process::id(),
            LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let reference = root.join("reference.git");
        let health = root.join("health");
        let clone = reference.join("objects");
        std::fs::create_dir(&root).expect("create a root of its own");
        create_reference_dir(&reference).expect("create clone");
        std::fs::write(reference.join("HEAD"), "ref: refs/heads/main\n").expect("create HEAD");
        std::fs::create_dir(&clone).expect("fill clone");

        let attempt = |health: &Path, kind: std::io::ErrorKind, recovers: bool| {
            let mut writes = 0;
            let result = write_health_reclaiming_space(health, &reference, || {
                writes += 1;
                if recovers && !clone.exists() {
                    Ok(())
                } else {
                    Err(kind.into())
                }
            });
            (writes, result.map_err(|error| error.kind()))
        };

        let mut writes = 0;
        write_health_reclaiming_space(&health, &reference, || {
            writes += 1;
            Ok(())
        })
        .expect("first write succeeds");
        assert_eq!(writes, 1);
        assert!(clone.is_dir(), "a working write leaves the clone alone");

        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            assert_eq!(attempt(&health, kind, true), (1, Err(kind)));
            assert!(clone.is_dir(), "{kind} has nothing to do with the clone");
        }

        let full = std::io::ErrorKind::StorageFull;
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                attempt(Path::new("/proc/health"), full, true),
                (1, Err(full))
            );
            assert!(clone.is_dir(), "another filesystem gains nothing");
        }

        assert_eq!(attempt(&health, full, true), (2, Ok(())));
        assert!(
            reference.join(REFERENCE_REPO_PAUSE_MARK).is_file(),
            "the clone does not take the space back at once"
        );
        assert_eq!(attempt(&health, full, false), (1, Err(full)));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn reference_clone_is_never_removed_outside_its_own_temporary_place() {
        let root = std::env::temp_dir().join(format!(
            "pharos-reference-guard-{}-{}",
            std::process::id(),
            LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let other = root.join("other");
        std::fs::create_dir(&root).expect("create a root of its own");
        std::fs::create_dir(&other).expect("create other directory");
        std::fs::write(other.join("HEAD"), "theirs").expect("create other file");
        let linked = root.join("linked");
        std::os::unix::fs::symlink(&other, &linked).expect("link");

        for place in [
            &std::env::temp_dir(),
            Path::new("relative"),
            Path::new("/"),
            &other,
            &linked,
            &root.join("linked/../other"),
            &root.join("missing"),
        ] {
            assert!(!discard_reference_repo(place), "{}", place.display());
        }
        assert_eq!(prepare_reference_repo(&other), None);
        assert_eq!(prepare_reference_repo(&linked), None);
        create_mark(&other, REFERENCE_REPO_MARK).expect("mark");
        assert!(!discard_reference_repo(&linked), "a link is never followed");
        assert!(create_mark(&other, REFERENCE_REPO_MARK).is_err());
        assert!(other.join("HEAD").is_file());

        use std::os::unix::fs::PermissionsExt;
        let access = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("access");
        };
        // Many of them, so one comes before HEAD in any directory order.
        let locked: Vec<PathBuf> = (0..32).map(|n| other.join(format!("{n}"))).collect();
        for directory in &locked {
            std::fs::create_dir(directory).expect("create locked directory");
            std::fs::write(directory.join("file"), "").expect("fill locked directory");
            access(directory, 0o500);
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            assert!(!discard_reference_repo(&other), "the removal breaks off");
            assert!(!other.join("HEAD").exists(), "no half clone looks whole");
            assert!(owns_reference_repo(&other), "and it stays the beacon's own");
        }
        locked.iter().for_each(|directory| access(directory, 0o700));
        assert!(discard_reference_repo(&other));
        assert!(!other.exists());

        create_reference_dir(&other).expect("create clone");
        let mode = std::fs::metadata(&other)
            .expect("clone")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "closed to every other user");
        assert!(create_reference_dir(&other).is_err(), "never taken over");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn nixpkgs_comparison_is_exact_or_unknown_never_inferred() {
        let root = std::env::temp_dir().join(format!(
            "pharos-nixpkgs-proof-{}-{}",
            std::process::id(),
            LOCK_FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let checkout = root.join("checkout");
        let remote = root.join("remote.git");
        std::fs::create_dir_all(&checkout).expect("create checkout");
        test_git(&checkout, &["init", "--initial-branch=main"]);
        let revision = commit_fixture(&checkout, "nixpkgs", "locked");
        std::fs::create_dir_all(&remote).expect("create remote");
        test_git(&remote, &["init", "--bare"]);
        test_git(
            &checkout,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().expect("remote path"),
            ],
        );
        test_git(&checkout, &["push", "origin", "main"]);

        let mut evidence = NixDeploymentEvidence {
            schema: pharos_core::NIX_DEPLOYMENT_EVIDENCE_SCHEMA.to_string(),
            version: pharos_core::NIX_DEPLOYMENT_EVIDENCE_VERSION,
            source_revision: "1".repeat(40),
            flake_lock_sha256: "2".repeat(64),
            nixpkgs_revision: revision,
            nixpkgs_last_modified: 1_700_000_000,
            nixpkgs_channel: "main".to_string(),
        };
        let current =
            nixpkgs_git_comparison_from_remote(&evidence, remote.to_str().expect("remote path"))
                .expect("exact comparison");
        assert_eq!(current.relation, NixpkgsRevisionRelation::Current);

        evidence.nixpkgs_revision = "9".repeat(40);
        let different =
            nixpkgs_git_comparison_from_remote(&evidence, remote.to_str().expect("remote path"))
                .expect("different comparison");
        assert_eq!(different.relation, NixpkgsRevisionRelation::Different);
        assert_eq!(
            nixpkgs_git_comparison_from_remote(
                &evidence,
                root.join("missing.git").to_str().expect("missing path")
            ),
            None
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn official_nixpkgs_channel_revision_is_bounded_exact_and_fail_closed() {
        let evidence = NixDeploymentEvidence {
            schema: pharos_core::NIX_DEPLOYMENT_EVIDENCE_SCHEMA.to_string(),
            version: pharos_core::NIX_DEPLOYMENT_EVIDENCE_VERSION,
            source_revision: "1".repeat(40),
            flake_lock_sha256: "2".repeat(64),
            nixpkgs_revision: "3".repeat(40),
            nixpkgs_last_modified: 1_700_000_000,
            nixpkgs_channel: "nixos-unstable".to_string(),
        };
        let current = nixpkgs_comparison_from_revision(&evidence, &format!("{}\n", "3".repeat(40)))
            .expect("exact channel revision");
        assert_eq!(current.relation, NixpkgsRevisionRelation::Current);
        let different = nixpkgs_comparison_from_revision(&evidence, &"4".repeat(40))
            .expect("different channel revision");
        assert_eq!(different.relation, NixpkgsRevisionRelation::Different);
        for malformed in ["", "3", &"G".repeat(40), &"3".repeat(129)] {
            assert_eq!(nixpkgs_comparison_from_revision(&evidence, malformed), None);
        }
        assert_eq!(
            read_bounded_nixpkgs_revision(format!("{}\n", "3".repeat(40)).as_bytes()),
            Some("3".repeat(40))
        );
        assert_eq!(
            read_bounded_nixpkgs_revision("3".repeat(129).as_bytes()),
            None
        );
    }

    #[test]
    fn official_nixpkgs_channel_urls_reject_unsafe_authorities_and_redirects() {
        let source =
            nixpkgs_channel_revision_url("nixos-unstable", DEFAULT_NIXPKGS_CHANNEL_BASE_URL)
                .expect("official channel URL");
        assert_eq!(
            source.as_str(),
            "https://channels.nixos.org/nixos-unstable/git-revision"
        );
        for base in [
            "http://channels.nixos.org/",
            "https://user:secret@channels.nixos.org/",
            "https://channels.nixos.org/?token=value",
            "file:///tmp/channels/",
        ] {
            assert!(nixpkgs_channel_revision_url("nixos-unstable", base).is_none());
        }
        for channel in ["", "../unstable", "nixos unstable", "nixos/unstable"] {
            assert!(
                nixpkgs_channel_revision_url(channel, DEFAULT_NIXPKGS_CHANNEL_BASE_URL).is_none()
            );
        }

        let release = safe_nixpkgs_channel_redirect(
            &source,
            "https://releases.nixos.org/nixos/unstable/nixos-test/git-revision",
        )
        .expect("official release redirect");
        assert_eq!(release.host_str(), Some("releases.nixos.org"));
        for location in [
            "http://releases.nixos.org/nixos/unstable/nixos-test/git-revision",
            "https://example.com/nixos/unstable/nixos-test/git-revision",
            "https://releases.nixos.org/other/git-revision",
            "https://releases.nixos.org/nixos/unstable/nixos-test/archive.tar.xz",
            "https://user:secret@releases.nixos.org/nixos/unstable/nixos-test/git-revision",
        ] {
            assert!(safe_nixpkgs_channel_redirect(&source, location).is_none());
        }
        assert!(is_official_nixpkgs_git_remote(OFFICIAL_NIXPKGS_GIT_REMOTE));
        assert!(!is_official_nixpkgs_git_remote(
            "https://github.com/example/nixpkgs.git"
        ));
    }

    #[test]
    fn generation_lock_and_remote_configuration_fail_closed() {
        assert!(safe_git_remote("https://github.com/markus-barta/nixcfg.git").is_some());
        for unsafe_remote in [
            "http://github.com/markus-barta/nixcfg.git",
            "https://user:secret@github.com/repo.git",
            "https://github.com/repo.git?token=value",
            "file:///tmp/repo.git",
        ] {
            assert!(safe_git_remote(unsafe_remote).is_none(), "{unsafe_remote}");
        }
        assert!(safe_git_branch_ref("refs/heads/main").is_some());
        for unsafe_ref in [
            "main",
            "refs/tags/main",
            "refs/heads/../main",
            "refs/heads/x@{1}",
        ] {
            assert!(safe_git_branch_ref(unsafe_ref).is_none(), "{unsafe_ref}");
        }

        let dir = fleet_shaped_lock();
        let (_, evidence) = fixture_lock_and_evidence(&dir).expect("fixture evidence");
        std::fs::write(dir.join("flake.lock"), b"{}").expect("replace mutable checkout lock");
        assert_eq!(
            matching_flake_lock(dir.to_str().expect("path"), &evidence),
            None,
            "a checkout lock that differs from the generation digest is not evidence"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn approved_release_envelope(config: &str) -> pharos_core::ApprovedReleaseEnvelope {
        pharos_core::ApprovedReleaseEnvelope {
            schema: pharos_core::APPROVED_RELEASE_ENVELOPE_SCHEMA.to_string(),
            version: pharos_core::APPROVED_RELEASE_ENVELOPE_VERSION,
            environment: "production-eu1".to_string(),
            version_scheme: pharos_core::ArtifactVersionScheme::InsprCalendarV1,
            artifact_version: "26.09.05.09.00.00".to_string(),
            release_channel: "stable".to_string(),
            release_sequence: 260_905_090_000,
            commit_digest: "b".repeat(40),
            release_manifest_coordinate: "ghcr:inspr-at/pharos/releases/26.09.05.09.00.00"
                .to_string(),
            release_manifest_digest: format!("sha256:{}", "4".repeat(64)),
            oci_config_digest: config.to_string(),
        }
    }

    fn filtered_container_stdout(image: &str) -> String {
        let mut fields = vec![
            "true".to_string(),
            format!("sha256:{}", "a".repeat(64)),
            image.to_string(),
        ];
        fields.resize(11, String::new());
        format!("{}\n", fields.join("\t"))
    }

    #[cfg(unix)]
    /// Writes an executable fixture and returns once it can run. A child forked by
    /// a parallel test can hold an inherited write handle on a new file for a moment,
    /// and Linux refuses to run a file open for writing. Nothing opens this file for
    /// writing again, so one run that starts means every later one can.
    fn write_command_fixture(path: &Path, script: &str) {
        std::fs::write(path, script).expect("write command fixture");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("make command fixture executable");
        wait_until_runnable(path);
    }

    fn wait_until_runnable(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Err(error) = run_with_no_arguments(path) {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::ExecutableFileBusy,
                "command fixture did not start"
            );
            assert!(Instant::now() < deadline, "command fixture stayed busy");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_with_no_arguments(path: &Path) -> std::io::Result<std::process::ExitStatus> {
        Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    }

    #[test]
    fn a_command_fixture_waits_out_a_write_handle_someone_else_holds() {
        let root = kernel_fixture("command-fixture-busy");
        std::fs::create_dir_all(&root).expect("create fixture directory");
        let path = root.join("busy");
        let mut held = std::fs::File::create(&path).expect("create fixture");
        held.write_all(b"#!/bin/sh\nexit 0\n")
            .expect("write fixture");
        held.flush().expect("flush fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("make fixture executable");

        #[cfg(target_os = "linux")]
        assert_eq!(
            run_with_no_arguments(&path).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ExecutableFileBusy)
        );

        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        wait_until_runnable(&path);
        // Before the join, so returning early from the wait fails here on Linux.
        assert!(run_with_no_arguments(&path)
            .expect("fixture runs")
            .success());
        release.join().expect("handle released");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn allowlisted_running_container_measures_config_id_not_metadata_file() {
        let root = kernel_fixture("deployed-artifact-command");
        std::fs::create_dir_all(&root).expect("create command fixture");
        let config = format!("sha256:{}", "3".repeat(64));
        let envelope = approved_release_envelope(&config);
        let envelope_path = root.join("envelope.json");
        std::fs::write(&envelope_path, serde_json::to_vec(&envelope).unwrap()).expect("envelope");
        std::fs::set_permissions(&envelope_path, std::fs::Permissions::from_mode(0o600))
            .expect("secure envelope");
        let loaded = read_approved_release_envelope(&envelope_path).expect("envelope loads");
        let command = root.join("docker-fixture");
        let stdout = filtered_container_stdout(&config);
        std::fs::write(command.with_extension("out"), stdout).expect("write filtered stdout");
        write_command_fixture(
            &command,
            concat!(
                "#!/bin/sh\n",
                "test \"$1\" = --host || exit 11\n",
                "test \"$2\" = unix:///tmp/pharos-docker.sock || exit 12\n",
                "case \"$3\" in\n",
                "  inspect)\n",
                "    test \"$#\" -eq 8 || exit 10\n",
                "    test \"$4\" = --type || exit 14\n",
                "    test \"$6\" = --format || exit 16\n",
                "    if [ \"$5\" = container ]; then\n",
                "      test \"$8\" = pharos-prod || exit 18\n",
                "      case \"$7\" in\n",
                "        *'{{.State.Running}}'*'{{.Id}}'*'{{.Image}}'*) ;;\n",
                "        *) exit 17 ;;\n",
                "      esac\n",
                "      cat \"$0.out\"\n",
                "    elif [ \"$5\" = image ]; then\n",
                "      case \"$7\" in\n",
                "        *'{{.Id}}'*'.Descriptor'*) ;;\n",
                "        *) exit 19 ;;\n",
                "      esac\n",
                "      printf '%s\\t\\t\\n' \"$8\"\n",
                "    else\n",
                "      exit 15\n",
                "    fi\n",
                "    ;;\n",
                "  save) exit 30 ;;\n",
                "  *) exit 13 ;;\n",
                "esac\n"
            ),
        );

        let cache = Mutex::new(ImageConfigDigestCache::new(8));
        let evidence = collect_measured_deployed_artifact_at(
            &command.to_string_lossy(),
            Path::new("/tmp/pharos-docker.sock"),
            "pharos-prod",
            Some(&loaded),
            1_700_000_100,
            &cache,
        )
        .expect("running container measurement");
        assert_eq!(
            evidence.digest_class,
            pharos_core::ArtifactDigestClass::OciConfig
        );
        assert_eq!(evidence.digest, config);
        assert_eq!(evidence.observed_at, 1_700_000_100);
        assert!(evidence.oci_index_digest.is_none());
        assert!(evidence.oci_manifest_digest.is_none());

        let mismatch = root.join("docker-mismatch");
        let other = format!("sha256:{}", "9".repeat(64));
        std::fs::write(
            mismatch.with_extension("out"),
            filtered_container_stdout(&other),
        )
        .expect("write mismatch stdout");
        write_command_fixture(&mismatch, "#!/bin/sh\ncat \"$0.out\"\n");
        assert!(
            collect_measured_deployed_artifact_at(
                &mismatch.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod",
                Some(&loaded),
                1_700_000_100,
                &Mutex::new(ImageConfigDigestCache::new(8)),
            )
            .is_none(),
            "unchanged envelope must not prove a replaced image"
        );
        assert_eq!(
            parse_approved_release_envelope(&std::fs::read(&envelope_path).unwrap())
                .unwrap()
                .oci_config_digest,
            config
        );

        let stopped = root.join("docker-stopped");
        let mut stopped_fields = vec![
            "false".to_string(),
            format!("sha256:{}", "a".repeat(64)),
            config.clone(),
        ];
        stopped_fields.resize(11, String::new());
        std::fs::write(
            stopped.with_extension("out"),
            format!("{}\n", stopped_fields.join("\t")),
        )
        .expect("write stopped stdout");
        write_command_fixture(&stopped, "#!/bin/sh\ncat \"$0.out\"\n");
        assert!(collect_measured_deployed_artifact_at(
            &stopped.to_string_lossy(),
            Path::new("/tmp/pharos-docker.sock"),
            "pharos-prod",
            Some(&loaded),
            1_700_000_100,
            &Mutex::new(ImageConfigDigestCache::new(8)),
        )
        .is_none());

        let failure = root.join("docker-failure");
        write_command_fixture(
            &failure,
            "#!/bin/sh\nprintf 'credential-bearing diagnostic' >&2\nexit 1\n",
        );
        assert_eq!(
            run_running_container_command(
                &failure.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod"
            ),
            Err("deployed artifact command failed")
        );

        let oversized = root.join("docker-oversized");
        write_command_fixture(&oversized, "#!/bin/sh\nhead -c 5000 /dev/zero\n");
        assert_eq!(
            run_running_container_command(
                &oversized.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod"
            ),
            Err("deployed artifact output exceeded the limit")
        );

        let linked = root.join("envelope.link");
        std::os::unix::fs::symlink(&envelope_path, &linked).expect("plant envelope symlink");
        assert!(read_approved_release_envelope(&linked).is_err());
        assert!(collect_deployed_artifact_from_metadata_file(b"{}").is_err());
        std::fs::remove_dir_all(root).expect("remove command fixture");
    }

    fn sha256_prefixed(raw: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(raw))
    }

    fn oci_config_bytes() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": []}
        }))
        .unwrap()
    }

    fn oci_manifest_bytes(config_digest: &str, config_size: usize) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": pharos_core::OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": pharos_core::OCI_CONFIG_MEDIA_TYPE,
                "digest": config_digest,
                "size": config_size
            },
            "layers": []
        }))
        .unwrap()
    }

    fn tar_files(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            for (name, data) in files {
                let mut header = tar::Header::new_gnu();
                header.set_path(name).unwrap();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append(&header, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        buf
    }

    #[cfg(unix)]
    #[test]
    fn docker29_manifest_image_id_resolves_config_and_cache_invalidates() {
        let root = kernel_fixture("deployed-artifact-docker29");
        std::fs::create_dir_all(&root).expect("create docker29 fixture");
        let config_blob = oci_config_bytes();
        let config_digest = sha256_prefixed(&config_blob);
        let manifest_blob = oci_manifest_bytes(&config_digest, config_blob.len());
        let manifest_digest = sha256_prefixed(&manifest_blob);
        assert_ne!(manifest_digest, config_digest);
        let archive = tar_files(&[
            (
                &format!("blobs/sha256/{}", &manifest_digest[7..]),
                manifest_blob.as_slice(),
            ),
            (
                &format!("blobs/sha256/{}", &config_digest[7..]),
                config_blob.as_slice(),
            ),
        ]);
        let envelope = approved_release_envelope(&config_digest);
        let envelope_path = root.join("envelope.json");
        std::fs::write(&envelope_path, serde_json::to_vec(&envelope).unwrap()).expect("envelope");
        std::fs::set_permissions(&envelope_path, std::fs::Permissions::from_mode(0o600))
            .expect("secure envelope");
        let loaded = read_approved_release_envelope(&envelope_path).expect("envelope loads");

        let command = root.join("docker-docker29");
        std::fs::write(
            command.with_extension("out"),
            filtered_container_stdout(&manifest_digest),
        )
        .expect("container inspect");
        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{manifest_digest}\t{}\n",
                serde_json::json!({
                    "mediaType": pharos_core::DOCKER_MANIFEST_MEDIA_TYPE,
                    "digest": manifest_digest,
                    "size": manifest_blob.len(),
                })
            ),
        )
        .expect("image descriptor");
        std::fs::write(command.with_extension("tar"), &archive).expect("image archive");
        write_command_fixture(
            &command,
            concat!(
                "#!/bin/sh\n",
                "test \"$1\" = --host || exit 11\n",
                "test \"$2\" = unix:///tmp/pharos-docker.sock || exit 12\n",
                "case \"$3\" in\n",
                "  inspect)\n",
                "    test \"$5\" = container && cat \"$0.out\" && exit 0\n",
                "    test \"$5\" = image || exit 15\n",
                "    case \"$7\" in\n",
                "      *'{{.Id}}'*'{{if .Descriptor}}'*'{{json .Descriptor}}'*'{{else}}'*) ;;\n",
                "      *) exit 19 ;;\n",
                "    esac\n",
                "    cat \"$0.descriptor\"\n",
                "    ;;\n",
                "  save)\n",
                "    echo save >> \"$0.saves\"\n",
                "    if test -f \"$0.replace\"; then cat \"$0.replace\" > \"$0.out\"; fi\n",
                "    cat \"$0.tar\"\n",
                "    ;;\n",
                "  *) exit 13 ;;\n",
                "esac\n"
            ),
        );

        let cache = Mutex::new(ImageConfigDigestCache::new(8));
        let evidence = collect_measured_deployed_artifact_at(
            &command.to_string_lossy(),
            Path::new("/tmp/pharos-docker.sock"),
            "pharos-prod",
            Some(&loaded),
            1_700_000_100,
            &cache,
        )
        .expect("docker29 config-class measurement");
        assert!(evidence.is_config_class_measurement());
        assert_eq!(evidence.digest, config_digest);
        assert_ne!(evidence.digest, manifest_digest);
        assert_eq!(evidence.observed_at, 1_700_000_100);
        assert!(evidence.oci_manifest_digest.is_none());

        let again = collect_measured_deployed_artifact_at(
            &command.to_string_lossy(),
            Path::new("/tmp/pharos-docker.sock"),
            "pharos-prod",
            Some(&loaded),
            1_700_000_200,
            &cache,
        )
        .expect("cached docker29 measurement");
        assert_eq!(again.digest, config_digest);
        assert_eq!(again.observed_at, 1_700_000_200);
        let saves = std::fs::read_to_string(command.with_extension("saves")).unwrap();
        assert_eq!(
            saves.lines().count(),
            1,
            "a cached identity must not export the image again"
        );

        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{manifest_digest}\t{}\t{manifest_digest}\n",
                pharos_core::OCI_CONFIG_MEDIA_TYPE
            ),
        )
        .expect("contradictory image descriptor");
        assert!(
            collect_measured_deployed_artifact_at(
                &command.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod",
                Some(&loaded),
                1_700_000_250,
                &cache,
            )
            .is_none(),
            "a fresh descriptor class that contradicts the cached mapping must not use the cache"
        );
        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{manifest_digest}\t{}\t{manifest_digest}\n",
                pharos_core::OCI_MANIFEST_MEDIA_TYPE
            ),
        )
        .expect("restore image descriptor");

        let other_config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {"User": "nobody"},
            "rootfs": {"type": "layers", "diff_ids": []}
        }))
        .unwrap();
        let other_config_digest = sha256_prefixed(&other_config);
        let other_manifest = oci_manifest_bytes(&other_config_digest, other_config.len());
        let other_manifest_digest = sha256_prefixed(&other_manifest);
        let other_archive = tar_files(&[
            (
                &format!("blobs/sha256/{}", &other_manifest_digest[7..]),
                other_manifest.as_slice(),
            ),
            (
                &format!("blobs/sha256/{}", &other_config_digest[7..]),
                other_config.as_slice(),
            ),
        ]);
        std::fs::write(
            command.with_extension("out"),
            filtered_container_stdout(&other_manifest_digest),
        )
        .expect("replaced container image");
        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{other_manifest_digest}\t{}\t{other_manifest_digest}\n",
                pharos_core::OCI_MANIFEST_MEDIA_TYPE
            ),
        )
        .expect("replaced image descriptor");
        std::fs::write(command.with_extension("tar"), &other_archive).expect("replaced archive");
        assert!(
            collect_measured_deployed_artifact_at(
                &command.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod",
                Some(&loaded),
                1_700_000_300,
                &cache,
            )
            .is_none(),
            "stale cache must not keep the previous config after the image identity changes"
        );
        let saves = std::fs::read_to_string(command.with_extension("saves")).unwrap();
        assert_eq!(saves.lines().count(), 2);

        let tampered = tar_files(&[(
            &format!("blobs/sha256/{}", &manifest_digest[7..]),
            b"not-a-manifest",
        )]);
        std::fs::write(
            command.with_extension("out"),
            filtered_container_stdout(&manifest_digest),
        )
        .expect("restore identity");
        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{manifest_digest}\t{}\t{manifest_digest}\n",
                pharos_core::OCI_MANIFEST_MEDIA_TYPE
            ),
        )
        .expect("restore image descriptor");
        std::fs::write(command.with_extension("tar"), &tampered).expect("tampered archive");
        assert!(
            collect_measured_deployed_artifact_at(
                &command.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod",
                Some(&loaded),
                1_700_000_400,
                &Mutex::new(ImageConfigDigestCache::new(8)),
            )
            .is_none(),
            "a tampered descriptor chain must fail closed"
        );

        std::fs::write(
            command.with_extension("out"),
            filtered_container_stdout(&manifest_digest),
        )
        .expect("restore container before export race");
        std::fs::write(command.with_extension("tar"), &archive).expect("restore image archive");
        std::fs::write(
            command.with_extension("descriptor"),
            format!(
                "{manifest_digest}\t{}\t{manifest_digest}\n",
                pharos_core::OCI_MANIFEST_MEDIA_TYPE
            ),
        )
        .expect("restore image descriptor before export race");
        std::fs::write(
            command.with_extension("replace"),
            filtered_container_stdout(&other_manifest_digest),
        )
        .expect("container replacement during export");
        assert!(
            collect_measured_deployed_artifact_at(
                &command.to_string_lossy(),
                Path::new("/tmp/pharos-docker.sock"),
                "pharos-prod",
                Some(&loaded),
                1_700_000_500,
                &Mutex::new(ImageConfigDigestCache::new(8)),
            )
            .is_none(),
            "a container replacement during image export must be rejected"
        );
        std::fs::remove_dir_all(root).expect("remove docker29 fixture");
    }
}
