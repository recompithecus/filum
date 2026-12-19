//! Lifecycle request handling and ownership of the running Android cell.

use std::fs;
use std::io::{self, Read};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use super::framework_control::{self, framework_request, launch_in_cell, set_dpi_in_cell};
use super::lifecycle_wait::WaitSources;
use super::{
    AndroidApplication, ApplicationAction, ApplicationDetails, CellState, ContentThreads,
    ControlError, ControlRequest, ControlResponse, DaemonConfig, DisplayDensity, GlDriver,
    MAX_ICON_SIZE, MAX_RESPONSE_BYTES, MIN_ICON_SIZE, Reporter, Shutdown, android_boot_snapshot,
    android_init_pid, apk, authorize_uid, bind_listener, cell_stats, cpu_floor, credential_prompt,
    development_error, diagnostics, fprintd_relay, framework_wire, games_driver, host_lock,
    io_error, keymint_relay, load_authorized_spec, media_scan, parse_launch_resolution,
    power_relay, receive_request, remove_socket, send_response, send_response_with, ui_mode,
    validate_android_user, validate_application_catalog, validate_component,
    validate_display_density, validate_link, validate_package, wait_for_android_init,
};
use crate::CellSpec;
use crate::development::{DevelopmentCell, recover_development_cell, start_development_cell};

struct ActiveCell {
    spec_path: PathBuf,
    spec: CellSpec,
    cell: DevelopmentCell,
    ready_init: std::cell::Cell<Option<u32>>,
    started: Instant,
    /// Tells `MediaProvider` about host changes in the shared folders.
    _media: Option<media_scan::MediaWatch>,
    /// Tells Android's keyguard whether the host session is locked.
    _host_lock: Option<host_lock::Watch>,
    _fprintd_relay: Option<host_lock::Watch>,
    /// Relays KeyMint CBOR frames to the host TEE proxy when present.
    _keymint_relay: Option<host_lock::Watch>,
    /// Gives the floors of Android's power HAL with Denial's.
    _power_relay: Option<host_lock::Watch>,
    /// Answers Android's credential prompts with the host's screen lock.
    _credential_prompts: Option<host_lock::Watch>,
    /// Answers log requests while the daemon waits for Android.
    _diagnostics: Option<host_lock::Watch>,
}
impl ActiveCell {
    fn ready_init(&self, progress: &Reporter) -> Result<u32, ControlError> {
        if let Some(pid) = self.ready_init.get() {
            return Ok(pid);
        }
        let pid = wait_for_android_init(&self.spec, self.cell.host_pid(), progress)?;
        self.ready_init.set(Some(pid));
        Ok(pid)
    }
}

struct Daemon {
    config: DaemonConfig,
    active: Option<ActiveCell>,
    last_exit: Option<String>,
    progress: Reporter,
    /// CPU floors by package and Android user.
    floors: std::collections::HashMap<(String, u32), PackageFloors>,
}

/// What droidloomd knows of one package's game threads. Their floors are in
/// `cpu_floor`'s table, with the package floor and the power HAL's.
#[derive(Default)]
struct PackageFloors {
    /// Threads with a floor of their own from Denial.
    threads: std::collections::HashSet<u32>,
    /// The threads `content_counters` named busy last: the only ones that
    /// take a thread floor.
    busy: std::collections::HashSet<u32>,
    /// Each thread's runtime when `content_counters` last looked.
    runtimes: Option<(Instant, std::collections::HashMap<u32, u64>)>,
}

/// A thread busy for this share of the time gets a counter.
const CONTENT_BUSY: f64 = 0.03;
/// Threads counted at most for one package.
const CONTENT_THREADS: usize = 16;

impl Daemon {
    fn new(config: DaemonConfig) -> Self {
        Self {
            config,
            active: None,
            last_exit: None,
            progress: Reporter::default(),
            floors: std::collections::HashMap::new(),
        }
    }

    fn poll(&mut self) -> Result<(), ControlError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        match active.cell.try_wait().map_err(development_error) {
            Ok(Some(status)) => {
                self.last_exit = Some(format!("Android cell exited with {status}"));
                self.active = None;
            }
            Ok(None) => {}
            Err(error) => {
                self.last_exit = Some(format!("Android cell teardown failed: {error}"));
                self.active = None;
                return Err(error);
            }
        }
        Ok(())
    }

    fn handle(
        &mut self,
        peer_uid: u32,
        request: ControlRequest,
        file: Option<fs::File>,
    ) -> ControlResponse {
        if let Err(error) = self.poll() {
            return self.failure(error.to_string());
        }
        let result = match request {
            ControlRequest::WatchApplications => Err(ControlError::Invalid(
                "subscription requires descriptor transport".into(),
            )),
            ControlRequest::ApplicationIcons {
                components,
                user,
                size,
            } => self.application_icons(peer_uid, &components, user, size),
            ControlRequest::Install { user } => self.install(peer_uid, user, file),
            ControlRequest::Backup { spec } => self.storage(peer_uid, &spec, file, false),
            ControlRequest::Restore { spec } => self.storage(peer_uid, &spec, file, true),
            ControlRequest::Start { spec } => self.start(peer_uid, &spec),
            ControlRequest::Stop => self.stop(peer_uid),
            ControlRequest::Restart { spec } => self.restart(peer_uid, &spec),
            ControlRequest::Status => self.status(peer_uid),
            ControlRequest::WaitReady => {
                self.require_active_cell(peer_uid, None).and_then(|active| {
                    // Explicit readiness requests recheck a possible system_server restart.
                    active.ready_init.set(None);
                    active.ready_init(&self.progress)?;
                    Ok(self.success("Droidloom is running; Android is ready"))
                })
            }
            ControlRequest::Diagnostics {
                package,
                user,
                lines,
                crashes,
            } => self.diagnostics(peer_uid, package.as_deref(), user, lines, crashes),
            ControlRequest::Launch {
                spec,
                package,
                component,
                resolution,
                uri,
                user,
            } => self.launch(
                peer_uid,
                &spec,
                &package,
                component.as_deref(),
                resolution.as_deref(),
                uri.as_deref(),
                user,
            ),
            ControlRequest::ListApplications { user } => self.list_applications(peer_uid, user),
            ControlRequest::ApplicationIcon {
                component,
                user,
                size,
            } => self.application_icon(peer_uid, &component, user, size),
            ControlRequest::Display => self.display(peer_uid),
            ControlRequest::SetDpi { spec, dpi } => self.set_dpi(peer_uid, &spec, dpi),
            ControlRequest::SetNightMode { night } => self.set_night_mode(peer_uid, night),
            ControlRequest::GamesDriver => self.games_driver(peer_uid),
            ControlRequest::SetGamesDriver { driver } => self.set_games_driver(peer_uid, driver),
            ControlRequest::Stats => self.stats(peer_uid),
            ControlRequest::CpuFloor {
                package,
                user,
                utilization,
            } => self.cpu_floor(peer_uid, &package, user, utilization),
            ControlRequest::ContentCounters { .. } => Err(ControlError::Invalid(
                "content counters require descriptor transport".into(),
            )),
            ControlRequest::ThreadFloors {
                package,
                user,
                floors,
                clear,
            } => self.thread_floors(peer_uid, &package, user, &floors, clear),
            ControlRequest::ApplicationDetails { package, user } => {
                self.application_details(peer_uid, &package, user)
            }
            ControlRequest::ApplicationAction {
                package,
                user,
                action,
            } => self.application_action(peer_uid, &package, user, action),
        };
        result.unwrap_or_else(|error| self.failure(error.to_string()))
    }

    fn start(&mut self, peer_uid: u32, spec_path: &Path) -> Result<ControlResponse, ControlError> {
        let spec = load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if let Some(active) = &self.active {
            if active.spec == spec {
                return Ok(self.success(format!("cell {} is already running", spec.id())));
            }
            return Err(ControlError::Invalid(format!(
                "cell {} is already running from {}",
                active.spec.id(),
                active.spec_path.display()
            )));
        }

        recover_development_cell(&spec).map_err(development_error)?;
        let keymint_relay = keymint_relay::start(&spec);
        let cell = start_development_cell(spec_path, &spec, &self.config.supervisor)
            .map_err(development_error)?;
        let diagnostics = diagnostics::serve(&spec, cell.host_pid(), &self.config.socket);
        self.active = Some(ActiveCell {
            spec_path: spec_path.to_owned(),
            spec: spec.clone(),
            cell,
            ready_init: std::cell::Cell::new(None),
            started: Instant::now(),
            _media: media_scan::start(&spec, spec_path, &self.config.supervisor),
            _host_lock: host_lock::start(&spec),
            _fprintd_relay: fprintd_relay::start(&spec),
            _keymint_relay: keymint_relay,
            _power_relay: power_relay::start(&spec),
            _credential_prompts: credential_prompt::start(&spec),
            _diagnostics: diagnostics,
        });
        self.last_exit = None;
        Ok(self.success(format!("started cell {}", spec.id())))
    }

    fn stop(&mut self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        let Some(active) = self.active.as_ref() else {
            return Ok(self.success("cell is already stopped"));
        };
        authorize_uid(peer_uid, active.spec.host_uid)?;
        let mut active = self.active.take().expect("active cell was just checked");
        active.cell.stop().map_err(development_error)?;
        self.last_exit = None;
        Ok(self.success(format!("stopped cell {}", active.spec.id())))
    }

    fn restart(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
    ) -> Result<ControlResponse, ControlError> {
        load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if self.active.is_some() {
            self.stop(peer_uid)?;
        }
        self.start(peer_uid, spec_path)
    }

    /// A backup or restore runs on stopped storage, so it stops the cell
    /// first and starts it again once done, whatever the outcome.
    fn storage(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
        file: Option<fs::File>,
        restore: bool,
    ) -> Result<ControlResponse, ControlError> {
        let spec = load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        let job = if restore { "restore" } else { "backup" };
        if restore && peer_uid != 0 {
            return Err(ControlError::Invalid(
                "only root may restore Android storage".into(),
            ));
        }
        let file = file.ok_or_else(|| {
            ControlError::Invalid(format!(
                "{job} requires a file descriptor; update both droidloomctl and droidloomd"
            ))
        })?;
        let was_running = match &self.active {
            Some(active) if active.spec == spec => true,
            Some(active) => {
                return Err(ControlError::Invalid(format!(
                    "cell {} is running from {}",
                    active.spec.id(),
                    active.spec_path.display()
                )));
            }
            None => false,
        };
        if was_running {
            self.progress.report("Stopping Android...");
            self.stop(peer_uid)?;
        }
        self.progress.report(if restore {
            "Android is stopped. Unpacking and checking the backup..."
        } else {
            "Android is stopped. Writing the backup..."
        });
        let result = self.run_storage_job(spec_path, file, restore);
        if !was_running || self.progress.shutting_down() {
            return result.map(|message| self.success(message));
        }
        self.progress.report("Starting Android again...");
        match (result, self.start(peer_uid, spec_path)) {
            // A restore's warning about another release stays on its own line.
            (Ok(message), Ok(_)) => Ok(self.success(match message.split_once('\n') {
                Some((done, warning)) => format!("{done}; Android started again\n{warning}"),
                None => format!("{message}; Android started again"),
            })),
            (Err(error), Ok(_)) => Err(ControlError::Invalid(format!(
                "{job} failed: {error}; Android started again on the storage it had"
            ))),
            (Ok(message), Err(error)) => Err(ControlError::Invalid(format!(
                "{message}, but Android did not start again: {error}"
            ))),
            (Err(error), Err(start)) => Err(ControlError::Invalid(format!(
                "{job} failed: {error}; Android did not start again: {start}"
            ))),
        }
    }

    fn run_storage_job(
        &self,
        spec_path: &Path,
        file: fs::File,
        restore: bool,
    ) -> Result<String, ControlError> {
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        // droidloomd runs on the little cores; hashing and compressing the
        // whole storage gets every CPU.
        let mut command = droidloom_cpu_placement::command(&self.config.supervisor);
        command
            .arg(if restore {
                "storage-restore"
            } else {
                "storage-backup"
            })
            .arg("--spec")
            .arg(spec_path)
            .stderr(Stdio::inherit())
            // One group, so a cancelled job takes its tar and zstd with it.
            .process_group(0);
        if restore {
            command.stdin(file).stdout(Stdio::piped());
        } else {
            command.stdin(Stdio::null()).stdout(file);
        }
        let mut child = command
            .spawn()
            .map_err(|source| io_error("start the storage job", source))?;
        // The archive's end reaches the reader only once no copy stays open here.
        drop(command);
        let pid = libc::pid_t::try_from(child.id()).expect("child PIDs fit pid_t");
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|source| io_error("wait for the storage job", source))?
            {
                break status;
            }
            if let Err(error) = self.progress.check_cancelled() {
                // SAFETY: kill only signals the job's own process group.
                unsafe { libc::kill(-pid, libc::SIGKILL) };
                let _ = child.wait();
                return Err(io_error("storage job cancelled", error));
            }
            thread::sleep(Duration::from_millis(200));
        };
        let mut output = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout
                .read_to_string(&mut output)
                .map_err(|source| io_error("read the storage job's result", source))?;
        }
        if !status.success() {
            return Err(ControlError::Invalid(format!(
                "the storage job failed ({status}); the reason is in the droidloomd journal"
            )));
        }
        let output = output.trim();
        Ok(if output.is_empty() {
            "backup written".to_owned()
        } else {
            output.to_owned()
        })
    }

    fn status(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        if let Some(active) = &self.active {
            authorize_uid(peer_uid, active.spec.host_uid)?;
            let (_, phase) = android_boot_snapshot(&active.spec)?;
            Ok(self.success(format!(
                "cell {} is running from {}; {}",
                active.spec.id(),
                active.spec_path.display(),
                phase.map_or_else(
                    || "Android is ready".to_owned(),
                    |phase| format!("Android boot phase: {phase}")
                )
            )))
        } else {
            Ok(self.success(self.last_exit.as_deref().unwrap_or("cell is stopped")))
        }
    }

    fn launch(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
        package: &str,
        component: Option<&str>,
        resolution: Option<&str>,
        uri: Option<&str>,
        user: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        if let Some(resolution) = resolution {
            parse_launch_resolution(resolution)?;
        }
        if let Some(component) = component {
            validate_component(component)?;
            if component
                .split_once('/')
                .is_none_or(|(owner, _)| owner != package)
            {
                return Err(ControlError::Invalid(format!(
                    "launcher component {component} does not belong to package {package}"
                )));
            }
        }
        if let Some(uri) = uri {
            validate_link(uri)?;
        }
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, Some(spec_path))?;
        let started = Instant::now();
        let init_pid = active.ready_init(&self.progress)?;
        let ready_us = started.elapsed().as_micros();
        self.progress
            .report("Android is ready. Launching the application (up to 120 seconds)...");
        let output = launch_in_cell(
            init_pid,
            package,
            component,
            resolution,
            uri,
            user,
            &self.progress,
        )?;
        eprintln!(
            "droidloom-launch-host-timing package={package} user={user} ready_us={ready_us} total_us={}",
            started.elapsed().as_micros(),
        );
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("launched {package}"),
            host_pid: Some(active.cell.host_pid()),
            launch: Some(output),
            applications: None,
            application_icon: None,
            application_icons: None,
            diagnostics: None,
            stats: None,
            content: None,
            application: None,
            display: None,
            games_driver: None,
        })
    }

    fn list_applications(&self, peer_uid: u32, user: u32) -> Result<ControlResponse, ControlError> {
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        self.progress
            .report("Android is ready. Reading the application list (up to 115 seconds)...");
        let init = active.ready_init(&self.progress)?;
        let output = framework_request(
            init,
            framework_wire::CATALOG,
            &self.progress,
            &serde_json::json!({"user":user}),
        )?;
        let applications: Vec<AndroidApplication> =
            serde_json::from_str(&output).map_err(|error| {
                ControlError::Invalid(format!(
                    "Android application catalog returned invalid JSON: {error}"
                ))
            })?;
        validate_application_catalog(&applications)?;
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("listed {} Android applications", applications.len()),
            host_pid: Some(active.cell.host_pid()),
            launch: None,
            applications: Some(applications),
            application_icon: None,
            application_icons: None,
            diagnostics: None,
            stats: None,
            content: None,
            application: None,
            display: None,
            games_driver: None,
        })
    }

    fn install(
        &self,
        peer_uid: u32,
        user: u32,
        file: Option<fs::File>,
    ) -> Result<ControlResponse, ControlError> {
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let file = file.ok_or_else(|| {
            ControlError::Invalid(
                "install requires an APK file descriptor; update both droidloomctl and droidloomd"
                    .into(),
            )
        })?;
        apk::validate(&file)?;
        let pid = active.ready_init(&self.progress)?;
        self.progress
            .report("Android is ready. Installing the APK (up to 115 seconds)...");
        apk::install(pid, user, file)?;
        Ok(self.success(
            "APK installed successfully; the application catalog will refresh automatically",
        ))
    }

    fn application_icon(
        &self,
        peer_uid: u32,
        component: &str,
        user: u32,
        size: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_component(component)?;
        validate_android_user(user)?;
        if !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(&size) {
            return Err(ControlError::Invalid(format!(
                "application icon size must be between {MIN_ICON_SIZE} and {MAX_ICON_SIZE} pixels"
            )));
        }
        let active = self.require_active_cell(peer_uid, None)?;
        self.progress
            .report("Android is ready. Loading the application icon (up to 115 seconds)...");
        let init = active.ready_init(&self.progress)?;
        let output = framework_request(
            init,
            framework_wire::ICONS,
            &self.progress,
            &serde_json::json!({"user":user,"components":[component],"size":size}),
        )?;
        let icons: std::collections::BTreeMap<String, String> = serde_json::from_str(&output)?;
        let icon = icons
            .get(component)
            .ok_or_else(|| ControlError::Invalid("launcher icon unavailable".into()))?
            .clone();
        if icon.is_empty() || icon.len() as u64 > MAX_RESPONSE_BYTES / 2 {
            return Err(ControlError::Invalid(
                "Android application icon output has an invalid size".into(),
            ));
        }
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("rendered Android application icon for {component}"),
            host_pid: Some(active.cell.host_pid()),
            launch: None,
            applications: None,
            application_icon: Some(icon),
            application_icons: None,
            diagnostics: None,
            stats: None,
            content: None,
            application: None,
            display: None,
            games_driver: None,
        })
    }

    fn application_icons(
        &self,
        peer_uid: u32,
        components: &[String],
        user: u32,
        size: u32,
    ) -> Result<ControlResponse, ControlError> {
        if user != 0
            || components.is_empty()
            || components.len() > 32
            || !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(&size)
        {
            return Err(ControlError::Invalid(
                "invalid icon batch scope or size".into(),
            ));
        }
        for component in components {
            validate_component(component)?;
        }
        let active = self.require_active_cell(peer_uid, None)?;
        let init = active.ready_init(&self.progress)?;
        let result = framework_request(
            init,
            framework_wire::ICONS,
            &self.progress,
            &serde_json::json!({"user":user,"components":components,"size":size}),
        )?;
        let icons: std::collections::BTreeMap<String, String> = serde_json::from_str(&result)?;
        if icons.iter().any(|(name, png)| {
            !components.contains(name) || png.is_empty() || png.len() > 2 * 1024 * 1024
        }) {
            return Err(ControlError::Invalid(
                "framework returned invalid icon batch".into(),
            ));
        }
        let mut response = self.success("rendered Android launcher icon batch");
        response.application_icons = Some(icons);
        Ok(response)
    }

    fn watch_applications(&self, peer_uid: u32) -> Result<UnixStream, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        let init = match active.ready_init.get() {
            Some(pid) => pid,
            None => android_init_pid(&active.spec)?
                .ok_or_else(|| ControlError::Invalid("Android init unavailable".into()))?,
        };
        framework_control::connect(init, "catalog-events")
    }

    fn stats(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        let Some(active) = &self.active else {
            return Ok(self.success(self.last_exit.as_deref().unwrap_or("cell is stopped")));
        };
        authorize_uid(peer_uid, active.spec.host_uid)?;
        let init = match active.ready_init.get() {
            Some(pid) => Some(pid),
            None => android_init_pid(&active.spec)?,
        };
        let mut response = self.success(format!("cell {} is running", active.spec.id()));
        response.stats = Some(cell_stats(active.cell.host_pid(), init, active.started));
        Ok(response)
    }

    fn floor_init(&self, peer_uid: u32) -> Result<u32, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        match active.ready_init.get() {
            Some(pid) => Some(pid),
            None => android_init_pid(&active.spec)?,
        }
        .ok_or_else(|| ControlError::Invalid("Android is not running".into()))
    }

    fn cpu_floor(
        &mut self,
        peer_uid: u32,
        package: &str,
        user: u32,
        utilization: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        if utilization > cpu_floor::UTIL_MAX {
            return Err(ControlError::Invalid("utilization exceeds 1024".into()));
        }
        let init = self.floor_init(peer_uid)?;
        let tids = cpu_floor::package_threads(init, package, user)
            .map_err(|source| io_error("find a package's threads", source))?;
        let mut threads = 0;
        for tid in tids {
            // A thread that exited meanwhile, or a realtime one, keeps what
            // its owner chose.
            if cpu_floor::ask(tid, cpu_floor::Asker::Package, utilization).unwrap_or(false) {
                threads += 1;
            }
        }
        Ok(self.success(format!(
            "{package}: CPU floor {utilization} on {threads} threads"
        )))
    }

    /// Names `package`'s busy threads and opens cycle counters of those
    /// not in `known`.
    fn content_counters(
        &mut self,
        peer_uid: u32,
        package: &str,
        user: u32,
        known: &[u32],
    ) -> Result<(ControlResponse, Vec<std::os::fd::OwnedFd>), ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        let init = self.floor_init(peer_uid)?;
        let now = Instant::now();
        let runtimes: std::collections::HashMap<u32, u64> =
            cpu_floor::package_threads(init, package, user)
                .map_err(|source| io_error("find a package's threads", source))?
                .into_iter()
                .filter_map(|tid| Some((tid, cpu_floor::runtime(tid)?)))
                .collect();
        let floors = self.floors.entry((package.to_owned(), user)).or_default();
        // Threads seen for the first time may carry a floor their creator
        // handed down.
        let new = runtimes.keys().copied().filter(|tid| {
            floors
                .runtimes
                .as_ref()
                .is_none_or(|(_, before)| !before.contains_key(tid))
        });
        let released = cpu_floor::release_unasked(new);
        if released > 0 {
            eprintln!("droidloomd: took back {released} inherited CPU floors of {package}");
        }
        let mut busy: Vec<(u32, f64)> = Vec::new();
        if let Some((at, before)) = &floors.runtimes {
            let span = now.duration_since(*at).as_nanos().max(1) as f64;
            busy = runtimes
                .iter()
                .filter_map(|(tid, ran)| {
                    let share = ran.saturating_sub(*before.get(tid)?) as f64 / span;
                    (share >= CONTENT_BUSY).then_some((*tid, share))
                })
                .collect();
            busy.sort_unstable_by(|a, b| b.1.total_cmp(&a.1));
            busy.truncate(CONTENT_THREADS);
        }
        floors.runtimes = Some((now, runtimes));
        floors.busy = busy.iter().map(|(tid, _)| *tid).collect();
        // A thread no longer busy gives its own floor back.
        let busy_now = &floors.busy;
        floors.threads.retain(|tid| {
            let keep = busy_now.contains(tid);
            if !keep {
                let _ = cpu_floor::ask(*tid, cpu_floor::Asker::Content, 0);
            }
            keep
        });
        let pmus = cpu_floor::core_pmus();
        let mut content = ContentThreads::default();
        let mut descriptors = Vec::new();
        for (tid, _) in &busy {
            content.busy.push(*tid);
            if known.contains(tid) {
                continue;
            }
            match cpu_floor::cycle_counters(*tid, &pmus) {
                Ok(counters) => {
                    content.counters.push((*tid, counters.len() as u32));
                    descriptors.extend(counters);
                }
                Err(error) => {
                    eprintln!("droidloomd: no cycle counter for {package} thread {tid}: {error}");
                }
            }
        }
        let mut response = self.success(format!(
            "{package}: {} busy threads, {} new counters",
            content.busy.len(),
            descriptors.len()
        ));
        response.content = Some(content);
        Ok((response, descriptors))
    }

    fn thread_floors(
        &mut self,
        peer_uid: u32,
        package: &str,
        user: u32,
        requested: &[(u32, u32, u32)],
        clear: bool,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        self.require_active_cell(peer_uid, None)?;
        if requested
            .iter()
            .any(|(_, floor, ceiling)| *floor.max(ceiling) > cpu_floor::UTIL_MAX)
        {
            return Err(ControlError::Invalid("utilization exceeds 1024".into()));
        }
        let floors = self.floors.entry((package.to_owned(), user)).or_default();
        let mut applied = 0;
        if clear {
            for tid in std::mem::take(&mut floors.threads) {
                let _ = cpu_floor::ask(tid, cpu_floor::Asker::Content, 0);
            }
            floors.busy.clear();
            floors.runtimes = None;
        }
        for &(tid, floor, ceiling) in requested {
            // Only threads droidloomd named for this package take a floor;
            // one that has a floor may always change it.
            if !floors.busy.contains(&tid) && !floors.threads.contains(&tid) {
                continue;
            }
            if floor == 0 {
                floors.threads.remove(&tid);
            } else {
                floors.threads.insert(tid);
            }
            if cpu_floor::ask_clamps(tid, cpu_floor::Asker::Content, floor, ceiling)
                .unwrap_or(false)
            {
                applied += 1;
            }
        }
        Ok(self.success(format!("{package}: {applied} thread floors")))
    }

    fn application_details(
        &self,
        peer_uid: u32,
        package: &str,
        user: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let init = active.ready_init(&self.progress)?;
        let output = framework_request(
            init,
            framework_wire::PACKAGE,
            &self.progress,
            &serde_json::json!({"user":user,"package":package}),
        )?;
        let details: ApplicationDetails = serde_json::from_str(&output).map_err(|error| {
            ControlError::Invalid(format!("Android package details are invalid: {error}"))
        })?;
        if details.package != package {
            return Err(ControlError::Invalid(
                "Android described a different package".into(),
            ));
        }
        let mut response = self.success(format!("read {package}"));
        response.application = Some(details);
        Ok(response)
    }

    fn application_action(
        &self,
        peer_uid: u32,
        package: &str,
        user: u32,
        action: ApplicationAction,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let init = active.ready_init(&self.progress)?;
        let output = framework_request(
            init,
            framework_wire::PACKAGE_ACTION,
            &self.progress,
            &serde_json::json!({"user":user,"package":package,"action":action.wire()}),
        )?;
        Ok(self.success(output))
    }

    fn display(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        let init = active.ready_init(&self.progress)?;
        let output = framework_request(
            init,
            framework_wire::DISPLAY,
            &self.progress,
            &serde_json::json!({"user": 0}),
        )?;
        let display: DisplayDensity = serde_json::from_str(&output).map_err(|error| {
            ControlError::Invalid(format!("Android display density is invalid: {error}"))
        })?;
        let mut response = self.success(format!("display density is {} dpi", display.dpi));
        response.display = Some(display);
        Ok(response)
    }

    fn set_dpi(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
        dpi: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_display_density(dpi)?;
        self.ensure_active_cell(peer_uid, spec_path)?;
        let active = self
            .active
            .as_ref()
            .expect("density configuration ensured an active cell");
        let init_pid = active.ready_init(&self.progress)?;
        self.progress
            .report("Android is ready. Resetting its font scale (up to 120 seconds)...");
        set_dpi_in_cell(init_pid, dpi, &self.progress)?;
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: "reset Android's font scale".to_owned(),
            host_pid: Some(active.cell.host_pid()),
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
        })
    }

    fn set_night_mode(&self, peer_uid: u32, night: bool) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        ui_mode::set_night(active.ready_init(&self.progress)?, night)?;
        Ok(self.success(if night {
            "Android night mode is on"
        } else {
            "Android night mode is off"
        }))
    }

    fn games_driver(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        let driver = games_driver::read(active.ready_init(&self.progress)?)?;
        let mut response = self.success(format!("games start on {driver:?}"));
        response.games_driver = Some(driver);
        Ok(response)
    }

    fn set_games_driver(
        &self,
        peer_uid: u32,
        driver: GlDriver,
    ) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        games_driver::set(active.ready_init(&self.progress)?, driver)?;
        let mut response = self.success(format!("games start on {driver:?} from now on"));
        response.games_driver = Some(driver);
        Ok(response)
    }

    fn ensure_active_cell(&mut self, peer_uid: u32, spec_path: &Path) -> Result<(), ControlError> {
        if self.active.is_none() {
            self.start(peer_uid, spec_path)?;
            return Ok(());
        }
        let requested = load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.spec != requested)
        {
            return Err(ControlError::Invalid(
                "the running cell does not match the requested specification".into(),
            ));
        }
        Ok(())
    }

    fn require_active_cell(
        &self,
        peer_uid: u32,
        expected_spec: Option<&Path>,
    ) -> Result<&ActiveCell, ControlError> {
        let active = self.active.as_ref().ok_or_else(|| {
            ControlError::Invalid("Droidloom's boot-managed Android cell is not running".into())
        })?;
        authorize_uid(peer_uid, active.spec.host_uid)?;
        if let Some(expected_spec) = expected_spec {
            let requested =
                load_authorized_spec(peer_uid, expected_spec, &self.config.spec_directory)?;
            if active.spec != requested {
                return Err(ControlError::Invalid(
                    "the running cell does not match the requested specification".into(),
                ));
            }
        }
        Ok(active)
    }

    fn diagnostics(
        &self,
        peer_uid: u32,
        package: Option<&str>,
        user: u32,
        lines: u32,
        crashes: bool,
    ) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        diagnostics::respond(
            &active.spec,
            active.cell.host_pid(),
            package,
            user,
            lines,
            crashes,
        )
    }

    fn success(&self, message: impl Into<String>) -> ControlResponse {
        ControlResponse::new(
            self.active.as_ref().map(|active| active.cell.host_pid()),
            message,
        )
    }

    fn failure(&self, message: impl Into<String>) -> ControlResponse {
        let mut response = self.success(message);
        response.ok = false;
        response
    }

    fn shutdown(&mut self) -> Result<(), ControlError> {
        if let Some(mut active) = self.active.take() {
            active.cell.stop().map_err(development_error)?;
        }
        Ok(())
    }
}

/// Run the lifecycle daemon until `shutdown` is requested by a signal handler.
///
/// # Errors
///
/// Returns socket setup, protocol I/O, cell lifecycle, or final cleanup
/// failures.
pub fn serve(config: &DaemonConfig, shutdown: &Shutdown) -> Result<(), ControlError> {
    let listener = bind_listener(&config.socket)?;
    listener
        .set_nonblocking(true)
        .map_err(|source| io_error("make lifecycle listener nonblocking", source))?;
    let mut daemon = Daemon::new(config.clone());
    let loop_result = run_loop(&listener, &mut daemon, shutdown);
    let shutdown_result = daemon.shutdown();
    drop(listener);
    let socket_result = remove_socket(&config.socket);
    loop_result.and(shutdown_result).and(socket_result)
}

fn run_loop(
    listener: &UnixListener,
    daemon: &mut Daemon,
    shutdown: &Shutdown,
) -> Result<(), ControlError> {
    let mut sources = WaitSources::default();
    loop {
        daemon.poll()?;
        sources
            .child(daemon.active.as_ref().map(|active| active.cell.host_pid()))
            .map_err(|source| io_error("watch lifecycle child", source))?;
        if !sources
            .wait(listener, shutdown)
            .map_err(|source| io_error("wait for lifecycle readiness", source))?
        {
            return Ok(());
        }
        daemon.poll()?;
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut delegated = None;
                let mut counted = None;
                let response = match receive_request(&mut stream) {
                    Ok((peer_uid, request, file, streaming)) => {
                        daemon.progress =
                            Reporter::new(&stream, streaming)?.with_shutdown(shutdown)?;
                        if let ControlRequest::ContentCounters {
                            package,
                            user,
                            known,
                        } = &request
                        {
                            match daemon.content_counters(peer_uid, package, *user, known) {
                                Ok((response, counters)) => {
                                    counted = Some(counters);
                                    response
                                }
                                Err(error) => daemon.failure(error.to_string()),
                            }
                        } else if matches!(request, ControlRequest::WatchApplications) {
                            match daemon.watch_applications(peer_uid) {
                                Ok(events) => {
                                    delegated =
                                        Some(fs::File::from(std::os::fd::OwnedFd::from(events)));
                                    daemon.success("subscribed to framework catalog events")
                                }
                                Err(error) => daemon.failure(error.to_string()),
                            }
                        } else {
                            daemon.handle(peer_uid, request, file)
                        }
                    }
                    Err(error) => daemon.failure(error.to_string()),
                };
                // Closing a diagnostic client must not tear down Android.
                let delivered = if let Some(file) = delegated {
                    apk::send_file(&stream, 1, &file)
                } else if let Some(counters) = counted {
                    send_response_with(&mut stream, &response, &counters)
                } else {
                    send_response(&mut stream, &response)
                };
                if let Err(error) = delivered {
                    eprintln!("could not deliver lifecycle response: {error}");
                }
                daemon.progress = Reporter::default();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                continue;
            }
            Err(source) => return Err(io_error("accept lifecycle client", source)),
        }
    }
}
