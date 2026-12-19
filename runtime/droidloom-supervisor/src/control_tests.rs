use super::*;
use std::sync::Arc;

#[test]
fn install_transport_delivers_open_file_and_preserves_android_failure() {
    for use_progress in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("install.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let path = directory.path().join("app with spaces.apk");
        fs::write(&path, b"PK\x03\x04test payload").unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (_, request, file, streaming) = receive_request(&mut stream).unwrap();
            assert_eq!(streaming, use_progress);
            assert_eq!(request, ControlRequest::Install { user: 10 });
            assert_eq!(apk::validate(&file.unwrap()).unwrap(), 16);
            Reporter::new(&stream, streaming)
                .unwrap()
                .report("Android is ready. Installing the APK...");
            send_response(
                &mut stream,
                &ControlResponse {
                    ok: false,
                    state: CellState::Running,
                    message: "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]".into(),
                    host_pid: None,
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
                },
            )
            .unwrap();
        });
        let mut messages = Vec::new();
        let response = if use_progress {
            install_apk_with_progress(&socket, &path, 10, &mut |message| {
                messages.push(message.to_owned());
            })
        } else {
            install_apk(&socket, &path, 10)
        }
        .unwrap();
        assert_eq!(
            messages
                .iter()
                .any(|message| message.contains("Installing the APK")),
            use_progress
        );
        assert!(!response.ok);
        assert!(response.message.contains("INSTALL_FAILED_NO_MATCHING_ABIS"));
        server.join().unwrap();
    }
}

#[test]
fn install_missing_file_fails_before_connecting() {
    let directory = tempfile::tempdir().unwrap();
    let error = install_apk(
        &directory.path().join("absent.sock"),
        &directory.path().join("absent.apk"),
        0,
    )
    .unwrap_err();
    assert!(error.to_string().contains("open APK"));
}

#[test]
fn protocol_round_trip_is_explicit() {
    let request = ControlRequest::Launch {
        spec: "/etc/droidloom/cell.json".into(),
        package: "org.mozilla.firefox".into(),
        component: Some("org.mozilla.firefox/.App".into()),
        resolution: Some("2560x1440".into()),
        uri: Some("tg://resolve?domain=x".into()),
        user: 0,
    };
    let encoded = serde_json::to_vec(&request).unwrap();
    assert_eq!(
        serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
        request
    );
}

#[test]
fn only_app_links_reach_android() {
    assert!(validate_link("tg://resolve?domain=x").is_ok());
    assert!(validate_link("com.example.app:/oauth?code=1").is_ok());
    for link in [
        "",
        "plain",
        "https://example.com",
        "file:///etc/passwd",
        "intent://x#Intent;end",
        "TG://x",
        "tg://a\nb",
    ] {
        assert!(validate_link(link).is_err(), "{link}");
    }
}

#[test]
fn settings_requests_parse() {
    let parse = |text: &str| serde_json::from_str::<ControlRequest>(text).unwrap();
    assert_eq!(parse(r#"{"command":"stats"}"#), ControlRequest::Stats);
    assert_eq!(
        parse(r#"{"command":"cpu_floor","package":"com.example.game","user":0,"utilization":512}"#),
        ControlRequest::CpuFloor {
            package: "com.example.game".into(),
            user: 0,
            utilization: 512,
        }
    );
    assert_eq!(
        parse(r#"{"command":"content_counters","package":"com.example.game","user":0}"#),
        ControlRequest::ContentCounters {
            package: "com.example.game".into(),
            user: 0,
            known: Vec::new(),
        }
    );
    assert_eq!(
        parse(
            r#"{"command":"thread_floors","package":"com.example.game","user":0,"floors":[[41,384,448]]}"#
        ),
        ControlRequest::ThreadFloors {
            package: "com.example.game".into(),
            user: 0,
            floors: vec![(41, 384, 448)],
            clear: false,
        }
    );
    assert_eq!(
        parse(r#"{"command":"application_details","package":"org.example","user":0}"#),
        ControlRequest::ApplicationDetails {
            package: "org.example".into(),
            user: 0
        }
    );
    assert_eq!(
        parse(
            r#"{"command":"application_action","package":"org.example","user":0,"action":"clear_cache"}"#
        ),
        ControlRequest::ApplicationAction {
            package: "org.example".into(),
            user: 0,
            action: ApplicationAction::ClearCache,
        }
    );
    for action in [
        ApplicationAction::AllowBackground,
        ApplicationAction::RestrictBackground,
    ] {
        assert_eq!(
            parse(&format!(
                r#"{{"command":"application_action","package":"org.example","user":0,"action":"{}"}}"#,
                action.wire()
            )),
            ControlRequest::ApplicationAction {
                package: "org.example".into(),
                user: 0,
                action,
            }
        );
    }
    assert_eq!(parse(r#"{"command":"display"}"#), ControlRequest::Display);
    let display = DisplayDensity {
        dpi: 360,
        initial_dpi: 408,
    };
    assert_eq!(
        serde_json::to_value(display).unwrap(),
        serde_json::json!({"dpi":360,"initial_dpi":408})
    );
    let stats = CellStats {
        ready: true,
        uptime_ms: 5,
        memory_bytes: Some(1),
        cpu_usec: None,
        android_version: Some("17".into()),
        processes: Some(3),
        ..CellStats::default()
    };
    let encoded = serde_json::to_value(&stats).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({"ready":true,"uptime_ms":5,"memory_bytes":1,"android_version":"17","processes":3})
    );
}

#[test]
fn cell_processes_are_counted_through_android_groups() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let app = root.join("apps/uid_10050");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(root.join("system")).unwrap();
    fs::write(root.join("cgroup.procs"), "7\n8\n").unwrap();
    fs::write(root.join("system/cgroup.procs"), "9\n").unwrap();
    fs::write(root.join("apps/cgroup.procs"), "").unwrap();
    fs::write(app.join("cgroup.procs"), "10\n11\n").unwrap();
    assert_eq!(count_processes(root, 7), (4, 2));
}

#[test]
fn launch_resolution_validation_and_old_clients() {
    assert_eq!(parse_launch_resolution("2560x1440").unwrap(), "2560x1440");
    for invalid in [
        "0x1440",
        "2560",
        "-1x1440",
        "2560x1440x2",
        "16385x1080",
        "1x+2",
        "1x2;id",
    ] {
        assert!(parse_launch_resolution(invalid).is_err(), "{invalid}");
    }
    let old = br#"{"command":"launch","spec":"/etc/droidloom/cell.json","package":"org.example.game","component":null,"user":0}"#;
    // Older clients omit the new optional field.
    let request: ControlRequest = serde_json::from_slice(old).unwrap();
    assert!(matches!(
        request,
        ControlRequest::Launch {
            resolution: None,
            ..
        }
    ));
}

#[test]
fn persistent_density_protocol_round_trip_is_explicit() {
    let request = ControlRequest::SetDpi {
        spec: "/etc/droidloom/cell.json".into(),
        dpi: 175,
    };
    let encoded = serde_json::to_vec(&request).unwrap();
    assert_eq!(
        serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
        request
    );
    assert!(validate_display_density(175).is_ok());
    assert!(validate_display_density(71).is_err());
    assert!(validate_display_density(1280).is_ok());
    assert!(validate_display_density(1281).is_err());
    assert!(validate_display_density(999_999_999).is_err());
}

#[test]
fn boot_complete_does_not_hide_a_failed_input_service() {
    assert!(android_boot_phase(b"[sys.boot_completed]: [1]\n", true, true).is_some());
    assert!(
        android_boot_phase(
            b"[sys.boot_completed]: [1]\n[sys.droidloom.framework_ready]: [0]\n",
            true,
            true
        )
        .unwrap()
        .contains("framework input/channels (0)")
    );
    assert!(
        android_boot_phase(
            b"[sys.boot_completed]: [1]\n[sys.droidloom.framework_ready]: [1]\n[sys.droidloom.credential]: [verified]\n",
            true,
            true
        )
        .is_none()
    );
}

#[test]
fn boot_progress_uses_observed_services_and_checks_every_readiness_gate() {
    let booting = b"[init.svc.zygote]: [restarting]\n[init.svc.bootanim]: [running]\n";
    let phase = android_boot_phase(booting, true, true).unwrap();
    assert!(phase.contains("complete boot"));
    assert!(phase.contains("Android runtime: restarting"));
    assert!(phase.contains("boot animation: running"));
    let ready = b"[sys.boot_completed]: [1]\n[sys.droidloom.framework_ready]: [1]\n";
    assert!(
        android_boot_phase(ready, false, true)
            .unwrap()
            .contains("native framework endpoint")
    );
    assert!(
        android_boot_phase(ready, true, false)
            .unwrap()
            .contains("task control")
    );
    assert_eq!(
        android_boot_phase(ready, true, true).as_deref(),
        Some(USER_LOCKED)
    );
    let unlocked = [
        ready.as_slice(),
        b"[sys.droidloom.credential]: [verified]\n",
    ]
    .concat();
    assert!(android_boot_phase(&unlocked, true, true).is_none());
}

#[test]
fn boot_wait_reports_changes_and_a_stall_has_the_last_phase_and_log_commands() {
    let mut observations = [
        (None, Some("waiting for Android init".into())),
        (
            Some(42),
            Some("waiting for Android to complete boot".into()),
        ),
        (
            Some(42),
            Some("waiting for Android to complete boot".into()),
        ),
        (Some(42), None),
    ]
    .into_iter();
    let mut messages = Vec::new();
    assert_eq!(
        wait_for_boot(
            Duration::from_secs(1),
            Duration::ZERO,
            || Ok(observations.next().unwrap()),
            |message| messages.push(message.to_owned())
        )
        .unwrap(),
        42
    );
    assert_eq!(
        messages.len(),
        3,
        "unchanged phases must not flood the terminal"
    );
    let error = wait_for_boot(
        Duration::from_millis(20),
        Duration::from_millis(1),
        || {
            Ok((
                Some(42),
                Some("waiting for Droidloom input service (restarting)".into()),
            ))
        },
        |_| {},
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("Android looks stuck"));
    assert!(error.contains("Last boot phase: waiting for Droidloom input service (restarting)"));
    assert!(error.contains("journalctl -b -u droidloomd.service"));
    assert!(error.contains("droidloomctl wait"));
}
#[test]
fn application_catalog_protocol_round_trip_is_explicit() {
    let request = ControlRequest::ApplicationIcon {
        component: "org.mozilla.firefox/.App".into(),
        user: 0,
        size: 128,
    };
    let encoded = serde_json::to_vec(&request).unwrap();
    assert_eq!(
        serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
        request
    );
    assert!(
        validate_application_catalog(&[AndroidApplication {
            name: "Firefox".into(),
            package: "org.mozilla.firefox".into(),
            component: "org.mozilla.firefox/.App".into(),
            icon_key: "125:42:17301504".into(),
            schemes: vec!["firefox".into()],
        }])
        .is_ok()
    );
}

#[test]
fn package_and_component_validation_reject_shell_syntax() {
    assert!(validate_package("org.mozilla.firefox").is_ok());
    assert!(validate_package("org.mozilla.firefox;reboot").is_err());
    assert!(validate_component("org.mozilla.firefox/.App").is_ok());
    assert!(validate_component("org.mozilla.firefox/.App --user 10").is_err());
}

#[test]
fn only_root_or_the_exact_cell_owner_is_authorized() {
    assert!(authorize_uid(0, 1000).is_ok());
    assert!(authorize_uid(1000, 1000).is_ok());
    assert!(authorize_uid(1001, 1000).is_err());
}

#[test]
fn local_daemon_status_and_stopped_teardown_are_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("control.sock");
    let config = DaemonConfig {
        socket: socket.clone(),
        supervisor: directory.path().join("unused-supervisor"),
        spec_directory: directory.path().join("unused-specifications"),
    };
    let shutdown = Arc::new(Shutdown::new().unwrap());
    let daemon_shutdown = Arc::clone(&shutdown);
    let thread = std::thread::spawn(move || serve(&config, &daemon_shutdown));

    let deadline = Instant::now() + Duration::from_secs(2);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !socket.exists() {
        shutdown.request().unwrap();
        let result = thread.join().unwrap();
        if matches!(
            result,
            Err(ControlError::Io {
                ref source,
                ..
            }) if source.kind() == io::ErrorKind::PermissionDenied
        ) {
            // Some build sandboxes deny AF_UNIX bind entirely. The same
            // test exercises the full exchange on ordinary Linux hosts.
            return;
        }
        panic!("daemon did not publish its socket: {result:?}");
    }

    let status = request(&socket, &ControlRequest::Status).unwrap();
    assert!(status.ok);
    assert!(!found_stopped(&Ok(status.clone())));
    assert_eq!(status.state, CellState::Stopped);
    let apk_path = directory.path().join("app.apk");
    fs::write(&apk_path, b"PK\x03\x04test payload").unwrap();
    let install = install_apk(&socket, &apk_path, 0).unwrap();
    assert!(!install.ok);
    assert!(install.message.contains("not running"));
    assert!(found_stopped(&Ok(install)));
    // A cancelled report does not stop the daemon, nor start a cold cell.
    let diagnostics = ControlRequest::Diagnostics {
        package: None,
        user: 0,
        lines: 200,
        crashes: true,
    };
    let mut cancelled = UnixStream::connect(&socket).unwrap();
    cancelled
        .write_all(&serde_json::to_vec(&diagnostics).unwrap())
        .unwrap();
    cancelled.shutdown(std::net::Shutdown::Both).unwrap();
    drop(cancelled);
    let report = request(&socket, &diagnostics).unwrap();
    assert!(!report.ok);
    assert_eq!(report.state, CellState::Stopped);
    assert!(report.message.contains("not running"));
    for _ in 0..2 {
        let stopped = request(&socket, &ControlRequest::Stop).unwrap();
        assert!(stopped.ok);
        assert_eq!(stopped.state, CellState::Stopped);
    }

    shutdown.request().unwrap();
    thread.join().unwrap().unwrap();
    assert!(!socket.exists());
    assert!(found_stopped(&install_apk(&socket, &apk_path, 0)));
    let missing = directory.path().join("none.apk");
    assert!(!found_stopped(&install_apk(&socket, &missing, 0)));
}

fn package_details() -> serde_json::Value {
    serde_json::json!({
        "name": "Example", "package": "org.example", "version": "1.0", "system": false,
        "installed_ms": 1, "updated_ms": 2, "app_bytes": 3, "data_bytes": 4, "cache_bytes": 5,
        "background": true, "background_fixed": false
    })
}

#[test]
fn application_details_relay_the_recorded_installer_or_explicit_null() {
    for installer in [None, Some("com.android.vending"), Some("com.aurora.store")] {
        let mut details = package_details();
        details["installer"] = serde_json::json!(installer);
        let mut response = ControlResponse::new(Some(42), "read org.example");
        response.application = Some(serde_json::from_value(details.clone()).unwrap());
        let reply = serde_json::to_value(&response).unwrap();
        assert_eq!(reply["application"], details);
        let received: ControlResponse = serde_json::from_value(reply).unwrap();
        assert_eq!(
            received.application.unwrap().installer.as_deref(),
            installer
        );
    }
}

#[test]
fn application_details_accept_older_frameworks_but_not_unexpected_fields_or_types() {
    let mut details = package_details();
    let legacy: ApplicationDetails = serde_json::from_value(details.clone()).unwrap();
    assert_eq!(legacy.installer, None);
    details["installing_package"] = serde_json::json!("org.example.store");
    assert!(serde_json::from_value::<ApplicationDetails>(details).is_err());
    let mut invalid = package_details();
    invalid["installer"] = serde_json::json!(42);
    assert!(serde_json::from_value::<ApplicationDetails>(invalid).is_err());
}
