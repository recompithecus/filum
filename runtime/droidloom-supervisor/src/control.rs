//! Local lifecycle protocol shared by `droidloomd` and `droidloomctl`.
//!
//! The daemon owns the privileged Android cell. Its public socket may be
//! connectable by local users, but Linux `SO_PEERCRED` binds every mutating
//! request to root or to the exact host UID named by the cell specification.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use droidloom_task_control::framework as framework_wire;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::CellSpec;

#[path = "control_daemon.rs"]
mod daemon;
pub use daemon::serve;

#[path = "diagnostics.rs"]
mod diagnostics;

#[path = "apk.rs"]
mod apk;

#[path = "framework_control.rs"]
mod framework_control;
pub use framework_control::subscribe_applications;

#[path = "control_progress.rs"]
mod progress;

#[path = "lifecycle_wait.rs"]
mod lifecycle_wait;
pub use lifecycle_wait::Shutdown;

#[path = "cell_watch.rs"]
mod cell_watch;
pub use cell_watch::supervise_cell;

#[path = "media_scan.rs"]
mod media_scan;

#[path = "host_lock.rs"]
mod host_lock;

#[path = "fprintd_relay.rs"]
mod fprintd_relay;
#[path = "keymint_relay.rs"]
mod keymint_relay;
#[path = "power_relay.rs"]
mod power_relay;

#[path = "credential_prompt.rs"]
mod credential_prompt;

#[path = "ui_mode.rs"]
mod ui_mode;

#[path = "cpu_floor.rs"]
mod cpu_floor;

#[path = "games_driver.rs"]
mod games_driver;

use progress::{LOG_HINT, Reporter};

/// Default root-owned lifecycle socket.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/droidloom/control.sock";
/// Default package-installed cell specification.
pub const DEFAULT_CELL_SPEC: &str = "/etc/droidloom/cell.json";
/// Root-owned directory from which non-root users may select specifications.
pub const DEFAULT_SPEC_DIRECTORY: &str = "/etc/droidloom";
/// Default small namespace-entry executable.
pub const DEFAULT_SUPERVISOR: &str = "/usr/bin/droidloom-supervisor";

const MAX_MESSAGE_BYTES: u64 = 64 * 1024;
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SPEC_BYTES: u64 = 1024 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const ANDROID_READY_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a booted Android may still unlock its user before it counts as
/// ready. One with a credential Droidloom did not set stays locked for good.
const USER_UNLOCK_TIMEOUT: Duration = Duration::from_secs(20);
const USER_LOCKED: &str = "Android boot completed; waiting for Android to unlock its user";
const MIN_ICON_SIZE: u32 = 16;
const MAX_ICON_SIZE: u32 = 512;
const MAX_APPLICATIONS: usize = 1024;
const ANDROID_PER_USER_UID_RANGE: u32 = 100_000;
/// Paired direct framework launch/catalog transport.
pub const FRAMEWORK_CONTROL_ABI: &str = framework_wire::BUILD_ABI;

/// One control request. The externally tagged encoding is stable and easy to
/// inspect in traces without a bespoke binary parser.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    /// Delegate a direct, read-only framework catalog event subscription.
    WatchApplications,
    /// Render a bounded batch of launcher PNGs without starting ART processes.
    ApplicationIcons {
        /// Exact launcher components (at most 32).
        components: Vec<String>,
        /// Android user (currently zero).
        user: u32,
        /// Square PNG extent.
        size: u32,
    },
    /// Install a standalone APK supplied as a file descriptor on this connection.
    Install {
        /// Android user identifier.
        user: u32,
    },
    /// Write the cell's whole storage to the file descriptor supplied on this
    /// connection. Android stops while it runs and starts again after.
    Backup {
        /// Cell specification whose storage is written.
        spec: PathBuf,
    },
    /// Replace the cell's storage with the archive read from the file
    /// descriptor supplied on this connection. Root only.
    Restore {
        /// Cell specification whose storage is replaced.
        spec: PathBuf,
    },
    /// Start the cell if it is not already running.
    Start {
        /// Cell specification to validate and activate.
        spec: PathBuf,
    },
    /// Stop the current cell. Already-stopped is success.
    Stop,
    /// Stop and start the specified cell.
    Restart {
        /// Cell specification to validate and activate.
        spec: PathBuf,
    },
    /// Report daemon and cell state.
    Status,
    /// Wait for Android boot and Droidloom's input/task services to be ready.
    WaitReady,
    /// Read bounded Android logs or a crash report from the caller's cell.
    Diagnostics {
        /// Optional installed package; filters logs or selects exit history.
        package: Option<String>,
        /// Android user for package log UID lookup.
        user: u32,
        /// Maximum recent logcat entries (1 through 2000).
        lines: u32,
        /// Include the global crash buffer and recorded process exit reasons.
        crashes: bool,
    },
    /// Launch one Android package in the boot-managed cell.
    Launch {
        /// Expected boot-managed cell specification.
        spec: PathBuf,
        /// Android package name.
        package: String,
        /// Optional flattened `PACKAGE/ACTIVITY` component.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        component: Option<String>,
        /// Initial Android task extent as WIDTHxHEIGHT pixels; restarts this app.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolution: Option<String>,
        /// A link to open in the package, in place of its launcher activity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        /// Android user identifier.
        user: u32,
    },
    /// List enabled Android MAIN/LAUNCHER activities.
    ListApplications {
        /// Android user identifier.
        user: u32,
    },
    /// Render one exact launcher's adaptive icon as PNG.
    ApplicationIcon {
        /// Flattened `PACKAGE/ACTIVITY` component.
        component: String,
        /// Android user identifier.
        user: u32,
        /// Square output extent in pixels.
        size: u32,
    },
    /// Report cheap runtime figures without spawning anything in the cell.
    Stats,
    /// Give one package's threads the CPU floor Denial asks for the window
    /// they draw.
    CpuFloor {
        /// Android package name.
        package: String,
        /// Android user identifier.
        user: u32,
        /// Linux utilization floor, 0 to 1024; zero for none.
        utilization: u32,
    },
    /// Name one package's busy threads, and hand over cycle counters of
    /// those the caller does not hold yet, for Denial to count a game's
    /// frames by. The counters follow the JSON response as descriptors.
    ContentCounters {
        /// Android package name.
        package: String,
        /// Android user identifier.
        user: u32,
        /// Threads whose counters the caller already holds.
        #[serde(default)]
        known: Vec<u32>,
    },
    /// Give threads that `content_counters` named the CPU floor and ceiling
    /// Denial asks for each, or, with `clear`, take every one back.
    ThreadFloors {
        /// Android package name.
        package: String,
        /// Android user identifier.
        user: u32,
        /// (thread, Linux utilization floor and ceiling, 0 to 1024).
        #[serde(default)]
        floors: Vec<(u32, u32, u32)>,
        /// Take every thread floor back first.
        #[serde(default)]
        clear: bool,
    },
    /// Read one installed package's version and storage.
    ApplicationDetails {
        /// Android package name.
        package: String,
        /// Android user identifier.
        user: u32,
    },
    /// Act on one installed package.
    ApplicationAction {
        /// Android package name.
        package: String,
        /// Android user identifier.
        user: u32,
        /// What to do.
        action: ApplicationAction,
    },
    /// Read the density of Android's built-in display, while it runs.
    Display,
    /// Persist the density of Android's single built-in display.
    SetDpi {
        /// Cell specification used when the runtime is cold.
        spec: PathBuf,
        /// Android density in dots per inch.
        dpi: u32,
    },
    /// Turn Android's night mode on or off, to follow the host's theme.
    SetNightMode {
        /// Dark when true, light otherwise.
        night: bool,
    },
    /// Read the OpenGL driver games start with.
    GamesDriver,
    /// Keep an OpenGL driver for games; each takes it when it next starts.
    SetGamesDriver {
        /// The driver.
        driver: GlDriver,
    },
}

/// An OpenGL driver for Android apps.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlDriver {
    /// ANGLE, over the Vulkan driver.
    Angle,
    /// Mesa's own OpenGL driver.
    Mesa,
}

/// Coarse lifecycle state exposed to users and session integration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellState {
    /// No cell is owned by the daemon.
    Stopped,
    /// The namespace owner is alive. Android services may still be booting.
    Running,
}

/// One enabled Android launcher activity exposed to the host application menu.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidApplication {
    /// Localized Android label.
    pub name: String,
    /// Owning Android package.
    pub package: String,
    /// Exact flattened launcher component.
    pub component: String,
    /// Stable version/resource identity used to cache its rendered icon.
    pub icon_key: String,
    /// The URI schemes of links it opens, as Android declares them.
    #[serde(default)]
    pub schemes: Vec<String>,
}

/// What `ApplicationAction` does to a package.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationAction {
    /// Stop all of its processes, as Android's Force stop does.
    Stop,
    /// Remove it. System packages cannot be removed.
    Uninstall,
    /// Delete its cache.
    ClearCache,
    /// Delete all of its data, as if newly installed.
    ClearData,
    /// Open Android's own settings screen for it.
    Settings,
    /// Let it run in the background, as Android's "Optimized".
    AllowBackground,
    /// Keep it from running in the background, as Android's "Restricted".
    RestrictBackground,
}

impl ApplicationAction {
    fn wire(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Uninstall => "uninstall",
            Self::ClearCache => "clear_cache",
            Self::ClearData => "clear_data",
            Self::Settings => "settings",
            Self::AllowBackground => "allow_background",
            Self::RestrictBackground => "restrict_background",
        }
    }
}

/// Cheap figures about the running cell.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellStats {
    /// Droidloom's framework endpoints answer: apps can be opened.
    pub ready: bool,
    /// Time since the cell started.
    pub uptime_ms: u64,
    /// Memory charged to the cell's control group, without the file cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// Processor time used by the cell's control group since it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usec: Option<u64>,
    /// Android's release version, such as "17".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_version: Option<String>,
    /// Time from the cell's start until apps could be opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_ms: Option<u64>,
    /// Memory swapped out of the cell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_bytes: Option<u64>,
    /// Processes in the cell's control group, droidloomd left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u32>,
    /// Their threads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
    /// The processes Android runs for apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_processes: Option<u32>,
    /// The model Android reports to apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The device name Android shows, as on Bluetooth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// The density of Android's built-in display.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayDensity {
    /// What Android draws at now, in dots per inch.
    pub dpi: u32,
    /// What it started with, before any change.
    pub initial_dpi: u32,
}

/// One installed Android package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationDetails {
    /// Localized Android label.
    pub name: String,
    /// Android package name.
    pub package: String,
    /// The version name the package declares.
    pub version: String,
    /// Part of the system image: it can be stopped and cleared, not removed.
    pub system: bool,
    /// Android's installer of record, absent for system apps and sideloads.
    #[serde(default)]
    pub installer: Option<String>,
    /// First install, in milliseconds since the epoch.
    pub installed_ms: i64,
    /// Last update, in milliseconds since the epoch.
    pub updated_ms: i64,
    /// Bytes of code.
    pub app_bytes: u64,
    /// Bytes of data, without the cache.
    pub data_bytes: u64,
    /// Bytes of cache.
    pub cache_bytes: u64,
    /// It may run in the background.
    pub background: bool,
    /// Android keeps it running in the background; it cannot be restricted.
    pub background_fixed: bool,
}

/// A package's busy threads, as the host numbers them, and the cycle
/// counters a `content_counters` response hands over: for each thread, how
/// many descriptors follow, in this order.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContentThreads {
    /// The busy threads, busiest first.
    pub busy: Vec<u32>,
    /// (thread, descriptors that follow for it).
    pub counters: Vec<(u32, u32)>,
}

/// One bounded control response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    /// Whether the requested operation completed successfully.
    pub ok: bool,
    /// Cell state after the operation.
    pub state: CellState,
    /// Human-readable result or error.
    pub message: String,
    /// Exact host PID owned by the daemon when running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pid: Option<u32>,
    /// Successful task-launcher output, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
    /// Enabled MAIN/LAUNCHER activities, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applications: Option<Vec<AndroidApplication>>,
    /// Base64-encoded PNG for one exact launcher component, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_icon: Option<String>,
    /// Component-to-base64 PNG batch, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_icons: Option<std::collections::BTreeMap<String, String>>,
    /// Android log snapshot or crash report, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<String>,
    /// Runtime figures, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<CellStats>,
    /// A package's busy threads and the counters that follow, when
    /// requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentThreads>,
    /// One package's details, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<ApplicationDetails>,
    /// The display's density, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DisplayDensity>,
    /// The OpenGL driver games start with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub games_driver: Option<GlDriver>,
}

impl ControlResponse {
    /// A successful response; a cell runs when its owner has a PID.
    fn new(host_pid: Option<u32>, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            state: if host_pid.is_some() {
                CellState::Running
            } else {
                CellState::Stopped
            },
            message: message.into(),
            host_pid,
            launch: None,
            applications: None,
            application_icon: None,
            application_icons: None,
            diagnostics: None,
            stats: None,
            content: None,
            application: None,
            display: None,
            games_driver: None,
        }
    }
}

/// Daemon filesystem and executable configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonConfig {
    /// Unix lifecycle socket.
    pub socket: PathBuf,
    /// Executable exposing `development-enter`.
    pub supervisor: PathBuf,
    /// Root-owned specification directory available to non-root clients.
    pub spec_directory: PathBuf,
}

/// Control transport or daemon failure.
#[derive(Debug, Error)]
pub enum ControlError {
    /// Filesystem, socket, or process operation failed.
    #[error("{context}: {source}")]
    Io {
        /// Operation being attempted.
        context: String,
        /// Underlying failure.
        source: io::Error,
    },
    /// JSON protocol data was malformed or incompatible.
    #[error("invalid lifecycle protocol message: {0}")]
    Protocol(#[from] serde_json::Error),
    /// A bounded local contract was violated.
    #[error("{0}")]
    Invalid(String),
}

/// Send one request and wait for its bounded response.
///
/// # Errors
///
/// Returns connection, I/O, size-bound, or JSON failures.
pub fn request(socket: &Path, request: &ControlRequest) -> Result<ControlResponse, ControlError> {
    progress::request(socket, request, None, None)
}

/// Send a lifecycle request, reporting boot stages and elapsed waiting time.
///
/// # Errors
/// Returns bounded transport or protocol failures. Requires a progress-capable daemon.
pub fn request_with_progress(
    socket: &Path,
    request: &ControlRequest,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    progress::request(socket, request, None, Some(report))
}

/// Whether a request failed because Droidloom is stopped: no daemon answers,
/// or it has no Android yet.
#[must_use]
pub fn found_stopped(answer: &Result<ControlResponse, ControlError>) -> bool {
    match answer {
        Ok(response) => !response.ok && response.state == CellState::Stopped,
        Err(ControlError::Io { context, source }) => {
            context == progress::CONNECT
                && matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
        }
        Err(_) => false,
    }
}

/// Install a standalone APK opened with the calling user's permissions.
///
/// # Errors
/// Returns invalid-file, transport, or protocol failures. Android failures are
/// returned in the control response.
pub fn install_apk(socket: &Path, path: &Path, user: u32) -> Result<ControlResponse, ControlError> {
    install_apk_reporting(socket, path, user, None)
}

/// Install an APK with boot and installation progress and a bounded wait.
///
/// # Errors
/// Returns invalid-file, transport, or protocol failures.
pub fn install_apk_with_progress(
    socket: &Path,
    path: &Path,
    user: u32,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    install_apk_reporting(socket, path, user, Some(report))
}

fn install_apk_reporting(
    socket: &Path,
    path: &Path,
    user: u32,
    report: Option<&mut dyn FnMut(&str)>,
) -> Result<ControlResponse, ControlError> {
    use std::os::unix::fs::OpenOptionsExt;
    validate_android_user(user)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|source| io_error(&format!("open APK {}", path.display()), source))?;
    apk::validate(&file)?;
    progress::request(
        socket,
        &ControlRequest::Install { user },
        Some(&file),
        report,
    )
}

/// Back up or restore the cell's storage through `file`, which the caller
/// opened: an archive to write for `Backup`, one to read for `Restore`.
///
/// # Errors
/// Returns transport or protocol failures. Job failures are returned in the
/// control response.
pub fn storage_with_progress(
    socket: &Path,
    request: &ControlRequest,
    file: &fs::File,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    progress::request(socket, request, Some(file), Some(report))
}

fn bind_listener(socket: &Path) -> Result<UnixListener, ControlError> {
    let parent = socket.parent().ok_or_else(|| {
        ControlError::Invalid("lifecycle socket must have a parent directory".into())
    })?;
    fs::create_dir_all(parent)
        .map_err(|source| io_error("create lifecycle runtime directory", source))?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
        .map_err(|source| io_error("set lifecycle runtime directory mode", source))?;

    match fs::symlink_metadata(socket) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(ControlError::Invalid(format!(
                    "refusing to replace non-socket lifecycle path {}",
                    socket.display()
                )));
            }
            if UnixStream::connect(socket).is_ok() {
                return Err(ControlError::Invalid(format!(
                    "another droidloomd is listening on {}",
                    socket.display()
                )));
            }
            remove_socket(socket)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_error("inspect lifecycle socket", source)),
    }

    let listener =
        UnixListener::bind(socket).map_err(|source| io_error("bind lifecycle socket", source))?;
    // Authorization is enforced with unforgeable SO_PEERCRED. World-connect
    // avoids forcing a distribution-specific group or polkit policy merely to
    // let the owning interactive UID control its own cell.
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))
        .map_err(|source| io_error("set lifecycle socket mode", source))?;
    Ok(listener)
}

fn receive_request(
    stream: &mut UnixStream,
) -> Result<(u32, ControlRequest, Option<fs::File>, bool), ControlError> {
    stream
        .set_read_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|source| io_error("set lifecycle request timeout", source))?;
    stream
        .set_write_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|source| io_error("set lifecycle response write timeout", source))?;
    let peer_uid = peer_uid(stream)?;
    let (first, file) = apk::receive_file(stream)?;
    let mut encoded = vec![first];
    stream
        .take(MAX_MESSAGE_BYTES + 1)
        .read_to_end(&mut encoded)
        .map_err(|source| io_error("read lifecycle request", source))?;
    if encoded.len() as u64 > MAX_MESSAGE_BYTES {
        return Err(ControlError::Invalid(
            "lifecycle request is too large".into(),
        ));
    }
    let (request, streaming) = match serde_json::from_slice(&encoded)? {
        progress::IncomingRequest::Progress(envelope) => (envelope.request, true),
        progress::IncomingRequest::Legacy(request) => (request, false),
    };
    if file.is_some()
        && !matches!(
            request,
            ControlRequest::Install { .. }
                | ControlRequest::Backup { .. }
                | ControlRequest::Restore { .. }
        )
    {
        return Err(ControlError::Invalid(
            "only install, backup and restore accept a file descriptor".into(),
        ));
    }
    Ok((peer_uid, request, file, streaming))
}

/// A response whose first bytes carry `descriptors` (SCM_RIGHTS).
fn send_response_with(
    stream: &mut UnixStream,
    response: &ControlResponse,
    descriptors: &[std::os::fd::OwnedFd],
) -> Result<(), ControlError> {
    if descriptors.is_empty() {
        return send_response(stream, response);
    }
    let mut encoded = serde_json::to_vec(response)?;
    encoded.push(b'\n');
    let fds: Vec<libc::c_int> = descriptors.iter().map(AsRawFd::as_raw_fd).collect();
    let payload = std::mem::size_of_val(fds.as_slice()) as u32;
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(payload) } as usize;
    // u64 words keep the control buffer aligned for cmsghdr.
    let mut control = vec![0u64; space.div_ceil(8)];
    // SAFETY: zero is a valid initial representation for msghdr.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut vector = libc::iovec {
        iov_base: encoded.as_mut_ptr().cast(),
        iov_len: encoded.len(),
    };
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space;
    // SAFETY: the control buffer is aligned and CMSG_SPACE(payload) long;
    // every referenced object outlives the synchronous sendmsg.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(payload) as usize;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr(),
            libc::CMSG_DATA(header).cast::<libc::c_int>(),
            fds.len(),
        );
        libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(io_error(
            "send content counters",
            io::Error::last_os_error(),
        ));
    }
    stream
        .write_all(&encoded[sent as usize..])
        .map_err(|source| io_error("send lifecycle response", source))
}

fn send_response(stream: &mut UnixStream, response: &ControlResponse) -> Result<(), ControlError> {
    let mut encoded = serde_json::to_vec(response)?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .map_err(|source| io_error("send lifecycle response", source))
}

fn peer_uid(stream: &UnixStream) -> Result<u32, ControlError> {
    peer_credentials(stream).map(|credentials| credentials.uid)
}

fn peer_credentials(stream: &UnixStream) -> Result<libc::ucred, ControlError> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .expect("ucred size fits socklen_t");
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            std::ptr::from_mut(&mut length),
        )
    };
    if result != 0 {
        return Err(io_error(
            "read lifecycle peer credentials",
            io::Error::last_os_error(),
        ));
    }
    Ok(credentials)
}

fn load_spec(path: &Path) -> Result<CellSpec, ControlError> {
    let metadata =
        fs::metadata(path).map_err(|source| io_error("stat cell specification", source))?;
    if metadata.len() > MAX_SPEC_BYTES {
        return Err(ControlError::Invalid(format!(
            "cell specification is {} bytes; maximum is {MAX_SPEC_BYTES}",
            metadata.len()
        )));
    }
    let spec: CellSpec = serde_json::from_slice(
        &fs::read(path).map_err(|source| io_error("read cell specification", source))?,
    )?;
    spec.validate()
        .map_err(|error| ControlError::Invalid(error.to_string()))?;
    Ok(spec)
}

fn load_authorized_spec(
    peer_uid: u32,
    path: &Path,
    spec_directory: &Path,
) -> Result<CellSpec, ControlError> {
    if peer_uid != 0 {
        let metadata = fs::symlink_metadata(path)
            .map_err(|source| io_error("inspect cell specification", source))?;
        let canonical = fs::canonicalize(path)
            .map_err(|source| io_error("resolve cell specification", source))?;
        let canonical_directory = fs::canonicalize(spec_directory)
            .map_err(|source| io_error("resolve trusted specification directory", source))?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || !canonical.starts_with(&canonical_directory)
        {
            return Err(ControlError::Invalid(format!(
                "non-root clients may use only root-owned, non-writable specifications below {}",
                spec_directory.display()
            )));
        }
    }
    let spec = load_spec(path)?;
    authorize_spec(peer_uid, &spec)?;
    Ok(spec)
}

fn authorize_spec(peer_uid: u32, spec: &CellSpec) -> Result<(), ControlError> {
    authorize_uid(peer_uid, spec.host_uid)
}

fn authorize_uid(peer_uid: u32, owner_uid: u32) -> Result<(), ControlError> {
    if peer_uid == 0 || peer_uid == owner_uid {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "host UID {peer_uid} is not authorized for host UID {owner_uid}'s cell"
        )))
    }
}

fn validate_package(package: &str) -> Result<(), ControlError> {
    let valid = !package.is_empty()
        && package.len() <= 255
        && package.split('.').count() >= 2
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "invalid Android package name {package:?}"
        )))
    }
}

/// An app's own link (`tg://resolve?domain=x`). Web addresses go to a browser,
/// and nothing else names host or app files to Android.
fn validate_link(uri: &str) -> Result<(), ControlError> {
    let scheme = uri.split_once(':').map_or("", |(scheme, _)| scheme);
    if uri.len() <= 8192 && link_scheme(scheme) && !uri.contains(char::is_control) {
        Ok(())
    } else {
        Err(ControlError::Invalid("not an app link".into()))
    }
}

/// Whether the host may hand links of this URI scheme to an Android app.
#[must_use]
pub fn link_scheme(scheme: &str) -> bool {
    const BROWSER: [&str; 12] = [
        "about",
        "android-app",
        "android.resource",
        "blob",
        "content",
        "data",
        "file",
        "ftp",
        "http",
        "https",
        "intent",
        "javascript",
    ];
    scheme.len() <= 64
        && scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
        && !BROWSER.contains(&scheme)
}

fn validate_component(component: &str) -> Result<(), ControlError> {
    if component.len() <= 511
        && component
            .split_once('/')
            .is_some_and(|(package, activity)| {
                validate_package(package).is_ok()
                    && !activity.is_empty()
                    && activity.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$')
                    })
            })
    {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "invalid flattened Android component {component:?}"
        )))
    }
}

fn validate_android_user(user: u32) -> Result<(), ControlError> {
    if user <= i32::MAX as u32 / ANDROID_PER_USER_UID_RANGE {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "Android user ID {user} exceeds the framework range"
        )))
    }
}

fn validate_application_catalog(applications: &[AndroidApplication]) -> Result<(), ControlError> {
    if applications.len() > MAX_APPLICATIONS {
        return Err(ControlError::Invalid(format!(
            "Android returned {} launchable activities; maximum is {MAX_APPLICATIONS}",
            applications.len()
        )));
    }
    let mut components = std::collections::BTreeSet::new();
    for application in applications {
        validate_package(&application.package)?;
        validate_component(&application.component)?;
        if application
            .component
            .split_once('/')
            .is_none_or(|(package, _)| package != application.package)
        {
            return Err(ControlError::Invalid(format!(
                "launcher component {} does not belong to package {}",
                application.component, application.package
            )));
        }
        if application.name.is_empty()
            || application.name.len() > 1024
            || application.name.contains('\0')
        {
            return Err(ControlError::Invalid(format!(
                "launcher {} has an invalid label",
                application.component
            )));
        }
        if application.icon_key.is_empty()
            || application.icon_key.len() > 128
            || !application.icon_key.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':')
            })
        {
            return Err(ControlError::Invalid(format!(
                "launcher {} has an invalid icon identity",
                application.component
            )));
        }
        if !components.insert(&application.component) {
            return Err(ControlError::Invalid(format!(
                "Android returned duplicate launcher {}",
                application.component
            )));
        }
    }
    Ok(())
}

fn wait_for_android_init(
    spec: &CellSpec,
    owner: u32,
    progress: &Reporter,
) -> Result<u32, ControlError> {
    let mut locked_since = None;
    wait_for_boot(
        ANDROID_READY_TIMEOUT,
        Duration::from_millis(100),
        || {
            progress
                .check_cancelled()
                .map_err(|e| io_error("cancel Android readiness wait", e))?;
            if owner_exited(owner) {
                return Err(ControlError::Invalid(format!(
                    "Android stopped before it was ready.\n{LOG_HINT}"
                )));
            }
            let (pid, phase) = android_boot_snapshot(spec)?;
            let given_up = phase.as_deref() == Some(USER_LOCKED)
                && locked_since.get_or_insert_with(Instant::now).elapsed() >= USER_UNLOCK_TIMEOUT;
            Ok((pid, phase.filter(|_| !given_up)))
        },
        |message| progress.report(message),
    )
    .map_err(
        |error| match crate::host_storage::shortage(&spec.data_dir) {
            Some(shortage) => ControlError::Invalid(format!("{shortage}.\n{error}")),
            None => error,
        },
    )
}

/// Whether the cell's owner has exited. The daemon reaps it only between
/// requests, so during a wait it stays a zombie and its PID is not reused.
fn owner_exited(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| Some(stat.rsplit_once(") ")?.1.starts_with(['Z', 'X'])))
        .unwrap_or(true)
}

fn wait_for_boot(
    timeout: Duration,
    interval: Duration,
    mut observe: impl FnMut() -> Result<(Option<u32>, Option<String>), ControlError>,
    mut report: impl FnMut(&str),
) -> Result<u32, ControlError> {
    let deadline = Instant::now() + timeout;
    let mut last_phase = String::new();
    report(&format!(
        "Waiting for Android to complete boot (up to {} seconds)...",
        timeout.as_secs()
    ));
    while Instant::now() < deadline {
        let (pid, phase) = observe()?;
        let Some(phase) = phase else {
            return pid.ok_or_else(|| {
                ControlError::Invalid(
                    "Android readiness probe did not return its init process".into(),
                )
            });
        };
        if phase != last_phase {
            report(&format!("Android boot phase: {phase}."));
            last_phase = phase;
        }
        thread::sleep(interval.min(deadline.saturating_duration_since(Instant::now())));
    }
    Err(ControlError::Invalid(format!(
        "Android looks stuck: it did not become ready within {} seconds.\nLast boot phase: {last_phase}. First boot can take longer while Android initializes its data.\n{LOG_HINT}\nUse `droidloomctl wait` to check readiness again without restarting Android.",
        timeout.as_secs()
    )))
}

fn android_boot_snapshot(spec: &CellSpec) -> Result<(Option<u32>, Option<String>), ControlError> {
    let Some(pid) = android_init_pid(spec)? else {
        return Ok((None, Some("waiting for Android init".into())));
    };
    let launcher = PathBuf::from(format!(
        "/proc/{pid}/root/dev/socket/droidloom-framework/control"
    ));
    let task_control = PathBuf::from(format!(
        "/proc/{pid}/root/dev/socket/droidloom-task-control"
    ));
    let control_ready =
        fs::symlink_metadata(task_control).is_ok_and(|metadata| metadata.file_type().is_socket());
    let properties = android_properties(pid)?;
    Ok((
        Some(pid),
        properties.map_or_else(
            || Some("waiting for Android's property service to respond".into()),
            |properties| android_boot_phase(&properties, launcher.exists(), control_ready),
        ),
    ))
}

fn android_properties(init_pid: u32) -> Result<Option<Vec<u8>>, ControlError> {
    let pid = init_pid.to_string();
    let output = droidloom_cpu_placement::command("timeout")
        .args(["--kill-after=1s", "5s", "nsenter"])
        .args([
            "--target",
            &pid,
            "--mount",
            "--uts",
            "--ipc",
            "--net",
            "--pid",
            "--cgroup",
            "--root",
            "--wd",
            "--",
            "/system/bin/getprop",
        ])
        .output()
        .map_err(|source| io_error("read Android readiness properties", source))?;
    Ok(output.status.success().then_some(output.stdout))
}

fn android_boot_phase(properties: &[u8], launcher: bool, task_control: bool) -> Option<String> {
    let properties = String::from_utf8_lossy(properties);
    let property = |name: &str| {
        let prefix = format!("[{name}]: [");
        properties
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix(']'))
    };
    // Show observed service states, not invented percentages or framework phases.
    let service = |name| {
        property(name)
            .filter(|value| matches!(*value, "running" | "stopped" | "restarting" | "stopping"))
            .unwrap_or("not reported")
    };
    if property("sys.boot_completed") != Some("1") {
        Some(format!(
            "waiting for Android to complete boot (Android runtime: {}; boot animation: {})",
            service("init.svc.zygote"),
            service("init.svc.bootanim")
        ))
    } else if property("sys.droidloom.framework_ready") != Some("1") {
        Some(format!(
            "Android boot completed; waiting for Droidloom framework input/channels ({})",
            property("sys.droidloom.framework_ready").unwrap_or("not reported")
        ))
    } else if !launcher {
        Some("Android boot completed; waiting for Droidloom native framework endpoint".into())
    } else if !task_control {
        Some("Android boot completed; waiting for Droidloom task control".into())
    } else if property("sys.droidloom.credential") != Some("verified") {
        // Until then Android finds only the few apps that run before the unlock.
        Some(USER_LOCKED.into())
    } else {
        None
    }
}

/// Reads files only: Settings asks for these every few seconds.
fn cell_stats(host_pid: u32, init: Option<u32>, started: Instant) -> CellStats {
    let socket = |init: u32, path: &str| {
        fs::symlink_metadata(format!("/proc/{init}/root/dev/socket/{path}"))
            .ok()
            .filter(|metadata| metadata.file_type().is_socket())
    };
    let group = fs::read_to_string(format!("/proc/{host_pid}/cgroup"))
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
        })
        .map(|path| PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/')));
    let read = |name: &str| {
        group
            .as_ref()
            .and_then(|group| fs::read_to_string(group.join(name)).ok())
    };
    let number = |name: &str| read(name).and_then(|text| text.trim().parse::<u64>().ok());
    // Apps can be opened once both endpoints exist; the later one's
    // creation is when that happened.
    let endpoints = init.and_then(|init| {
        let framework = socket(init, "droidloom-framework/control")?;
        let tasks = socket(init, "droidloom-task-control")?;
        Some(framework.ctime().max(tasks.ctime()))
    });
    let uptime = started.elapsed();
    let started_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|now| now.saturating_sub(uptime).as_secs_f64());
    let (own, own_threads) = (std::process::id(), own_threads());
    let processes = group.as_deref().map(|group| count_processes(group, own));
    let property = |file: &str, key: &str| {
        let properties = fs::read_to_string(format!("/proc/{}/root{file}", init?)).ok()?;
        properties.lines().find_map(|line| {
            line.strip_prefix(key)?
                .strip_prefix('=')
                .map(|value| value.trim().to_owned())
        })
    };
    CellStats {
        ready: endpoints.is_some(),
        uptime_ms: uptime.as_millis() as u64,
        // The page cache of Android's images is the kernel's to drop;
        // shared memory is counted in it but is not.
        memory_bytes: number("memory.current").map(|current| {
            let stat = read("memory.stat").unwrap_or_default();
            let field = |name: &str| {
                stat.lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
                    .unwrap_or(0u64)
            };
            current.saturating_sub(field("file")) + field("shmem")
        }),
        cpu_usec: read("cpu.stat").and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("usage_usec ")?.trim().parse().ok())
        }),
        android_version: property("/system/build.prop", "ro.build.version.release"),
        ready_ms: endpoints
            .zip(started_s)
            .map(|(ready, started)| ((ready as f64 - started).max(0.0) * 1000.0) as u64),
        swap_bytes: number("memory.swap.current"),
        processes: processes.map(|(all, _)| all),
        threads: number("pids.current")
            .map(|threads| threads.saturating_sub(u64::from(own_threads)) as u32),
        app_processes: processes.map(|(_, apps)| apps),
        model: property("/product/etc/build.prop", "ro.product.model"),
        device_name: property("/product/etc/build.prop", "ro.droidloom.device_name"),
    }
}

/// The processes in `group` and the groups under it, but `own`; and those
/// under Android's `apps` group.
fn count_processes(group: &Path, own: u32) -> (u32, u32) {
    let mut all = 0;
    let mut apps = 0;
    let mut pending = vec![(group.to_path_buf(), false)];
    while let Some((group, in_apps)) = pending.pop() {
        if let Ok(procs) = fs::read_to_string(group.join("cgroup.procs")) {
            let count = procs
                .lines()
                .filter(|pid| pid.trim().parse::<u32>().is_ok_and(|pid| pid != own))
                .count() as u32;
            all += count;
            if in_apps {
                apps += count;
            }
        }
        let Ok(entries) = fs::read_dir(&group) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let in_apps = in_apps || entry.file_name() == "apps";
                pending.push((entry.path(), in_apps));
            }
        }
    }
    (all, apps)
}

fn own_threads() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Threads:")?.trim().parse().ok())
        })
        .unwrap_or(0)
}

fn android_init_pid(spec: &CellSpec) -> Result<Option<u32>, ControlError> {
    for pid in android_namespace_pids(spec)? {
        let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => status,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io_error("read cell process namespace IDs", source)),
        };
        let is_init = status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))
            .and_then(|ids| ids.split_whitespace().last())
            == Some("1");
        if is_init {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

fn android_namespace_pids(spec: &CellSpec) -> Result<Vec<u32>, ControlError> {
    let namespace = format!("droidloom-u{}", spec.host_uid);
    let output = droidloom_cpu_placement::command("timeout")
        .args(["--kill-after=1s", "5s", "ip", "netns", "pids", &namespace])
        .output()
        .map_err(|source| io_error("list exact cell namespace processes", source))?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse::<u32>().ok())
        .collect())
}

/// Validate a launch extent in Android pixels, with no shell metacharacters.
///
/// # Errors
/// Rejects malformed, zero, or oversized dimensions.
pub fn parse_launch_resolution(value: &str) -> Result<String, ControlError> {
    let valid = value.split_once('x').is_some_and(|(width, height)| {
        [width, height].iter().all(|dimension| {
            !dimension.is_empty()
                && dimension.len() <= 5
                && dimension.bytes().all(|byte| byte.is_ascii_digit())
                && dimension
                    .parse::<u32>()
                    .is_ok_and(|size| (1..=16_384).contains(&size))
        })
    });
    if !valid {
        return Err(ControlError::Invalid(
            "resolution must be WIDTHxHEIGHT with each dimension in 1..=16384".into(),
        ));
    }
    Ok(value.to_owned())
}

fn android_operation_timeout(operation: &str) -> ControlError {
    ControlError::Invalid(format!(
        "Android looks stuck: {operation} did not finish before its deadline.\n{LOG_HINT}"
    ))
}

/// The display takes the densities a task may be given: any value Android
/// accepts above them shrinks the display to nothing and crashes the next app.
fn validate_display_density(dpi: u32) -> Result<(), ControlError> {
    let range = droidloom_task_control::TASK_DENSITY_DPI;
    if !range.contains(&dpi) {
        return Err(ControlError::Invalid(format!(
            "display density must be between {} and {} dpi; 160 is Android's baseline",
            range.start(),
            range.end()
        )));
    }
    Ok(())
}

fn remove_socket(socket: &Path) -> Result<(), ControlError> {
    match fs::remove_file(socket) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("remove lifecycle socket", source)),
    }
}

fn development_error(error: impl std::fmt::Display) -> ControlError {
    ControlError::Invalid(error.to_string())
}

fn io_error(context: &str, source: io::Error) -> ControlError {
    ControlError::Io {
        context: context.into(),
        source,
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
