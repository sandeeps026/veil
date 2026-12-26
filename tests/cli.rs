//! Exercise the shipped binary using throwaway homes, local files and synthetic values.
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};
const ENV: &str = "VEIL_FIXTURE_API_KEY=fixture-secret-123456\r\nPORT=5555\r\n";
struct Project(PathBuf);
impl Project {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("veil-fixture-{:032x}", rand::random::<u128>()));
        fs::create_dir_all(root.join("state")).unwrap();
        fs::create_dir_all(root.join("work")).unwrap();
        let p = Self(root);
        p.write(".env", ENV);
        p
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join("work").join(name)
    }
    fn write(&self, name: &str, s: &str) {
        fs::write(self.file(name), s).unwrap()
    }
    fn text(&self, name: &str) -> String {
        fs::read_to_string(self.file(name)).unwrap()
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_veil"));
        c.current_dir(self.0.join("work"))
            .env_clear()
            .env("VEIL_HOME", self.0.join("state"))
            .env("APPDATA", &self.0)
            .env("USERPROFILE", &self.0)
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .stdin(Stdio::null());
        for name in [
            "SystemRoot",
            "WINDIR",
            "PATH",
            "TEMP",
            "TMP",
            "ComSpec",
            "PATHEXT",
        ] {
            if let Some(value) = std::env::var_os(name) {
                c.env(name, value);
            }
        }
        c
    }
    fn run(&self, args: &[&str]) -> String {
        let out = self.cmd().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    fn preview(&self) -> String {
        self.run(&["run", "--dry-run", "--no-auto-blind", "--", "fixture"])
    }
    fn start(&self, n: &str) -> Child {
        self.cmd()
            .stderr(Stdio::piped())
            .args(["run", "--sandbox", "none", "--no-auto-blind", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "fixture_child"])
            .env("FIXTURE_INDEX", n)
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }
    fn ready(&self, n: &str) -> String {
        let start = Instant::now();
        loop {
            if let Ok(token) = fs::read_to_string(self.file(n)) {
                if token.starts_with("__VEIL_") {
                    return token;
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "child {n} failed to start"
            );
            sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn fixture_child() {
    let Ok(index) = std::env::var("FIXTURE_INDEX") else {
        return;
    };
    let token = std::env::var("VEIL_FIXTURE_API_KEY").unwrap();
    assert!(token.starts_with("__VEIL_"));
    assert!(fs::read_to_string(".env").unwrap().contains(&token));
    fs::write(&index, token).unwrap();
    let start = Instant::now();
    while !std::path::Path::new(&format!("release-{index}")).exists() {
        assert!(start.elapsed() < Duration::from_secs(18));
        sleep(Duration::from_millis(20));
    }
}
#[test]
fn concurrent_processes_share_one_backup() {
    let p = Project::new();
    let mut children: Vec<_> = (0..5).map(|i| p.start(&i.to_string())).collect();
    let first = p.ready("0");
    for i in 1..5 {
        assert_eq!(p.ready(&i.to_string()), first);
    }
    let list = p.run(&["sessions", "--json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&list)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert!(!list.contains("fixture-secret") && !list.contains("fixture_child"));
    assert!(p
        .run(&["recover", "--export", "no-active"])
        .contains("Exported 0"));
    assert!(!p.file("no-active").exists());
    for i in [1, 3, 0, 4, 2] {
        assert!(p.text(".env").contains(&first));
        p.write(&format!("release-{i}"), "");
        assert!(children[i].wait().unwrap().success());
    }
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn crash_preview_and_recovery() {
    let p = Project::new();
    let mut child = p.start("x");
    let masked = p.ready("x");
    // Simulate unexpected wrapper termination.
    child.kill().unwrap();
    p.write("release-x", "");
    child.wait().unwrap();
    assert!(p.run(&["recover", "--dry-run"]).contains("would restore"));
    assert!(p.text(".env").contains(&masked));
    p.run(&["recover"]);
    assert_eq!(p.text(".env"), ENV);
    assert!(p.run(&["recover"]).contains("No orphaned"));
}
#[test]
fn user_edits_are_preserved_on_conflict() {
    let p = Project::new();
    let child = p.start("edit");
    p.ready("edit");
    let current = p.text(".env");
    p.write(".env", "PORT=1234\n");
    p.write("release-edit", "");
    let failure = child.wait_with_output().unwrap();
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("changed outside Veil"));
    assert_eq!(p.text(".env"), "PORT=1234\n");
    assert!(!p.cmd().arg("recover").output().unwrap().status.success());
    let output = p.run(&["recover", "--export", "saved"]);
    assert!(!output.contains("fixture-secret"));
    let copy = fs::read_dir(p.file("saved"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(fs::read_to_string(&copy).unwrap(), ENV);
    assert!(!p
        .cmd()
        .args(["recover", "--export", "saved"])
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(p.text(".env"), "PORT=1234\n");
    p.write(".env", &current);
    p.run(&["recover"]);
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn starter_config_and_legacy_paths() {
    let p = Project::new();
    p.write(".env", "");
    p.run(&["init"]);
    p.write(".env", ENV);
    assert!(
        p.text("veil.toml").find("env_files").unwrap()
            < p.text("veil.toml").find("[sandbox]").unwrap()
    );
    for config in [
        p.text("veil.toml"),
        "[sandbox]\nenv_files=['.env']".into(),
        "[sandbox]".into(),
    ] {
        p.write("veil.toml", &config);
        p.run(&["config", "validate"]);
        let result = p.preview();
        assert!(result.contains("VEIL_FIXTURE_API_KEY"));
        assert!(!result.contains("fixture-secret"));
    }
    p.write("veil.toml", "env_files=[]");
    assert!(!p.preview().contains("VEIL_FIXTURE_API_KEY"));
}
#[test]
fn global_config_uses_project_files() {
    let p = Project::new();
    fs::write(p.0.join("state/veil.toml"), "env_files=['.env']").unwrap();
    assert!(p.preview().contains("VEIL_FIXTURE_API_KEY"));
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn rejects_invalid_config_without_modifying_files() {
    let p = Project::new();
    for invalid in [
        "[sandbox]\nmode='oops'",
        "env_files=[]\n[sandbox]\nenv_files=[]",
        "[egress]\nmax_body_bytes=0",
    ] {
        p.write("veil.toml", invalid);
        assert!(!p
            .cmd()
            .args(["config", "validate"])
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(p.text(".env"), ENV);
    }
}
#[test]
fn gui_preserves_custom_proxy_comments_and_new_edits() {
    let p = Project::new();
    let base = if cfg!(target_os = "macos") {
        p.0.join("Library/Application Support")
    } else {
        p.0.clone()
    };
    let settings = base.join("Code/User/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original="{\r\n // original\r\n \"http.proxy\": \"http://example.invalid:90\", \"theme\":\"old\", \r\n}";
    fs::write(&settings, original).unwrap();
    p.run(&["gui", "restore", "vscode"]);
    assert_eq!(fs::read_to_string(&settings).unwrap(), original);
    p.run(&["gui", "configure", "vscode"]);
    let edited = fs::read_to_string(&settings).unwrap().replace("old", "new");
    assert!(edited.contains("\"http.proxyStrictSSL\": true"));
    fs::write(&settings, edited).unwrap();
    p.run(&["gui", "restore", "vscode"]);
    let restored = fs::read_to_string(settings).unwrap();
    for field in ["// original", "http://example.invalid:90", "new"] {
        assert!(restored.contains(field));
    }
    assert!(!restored.contains("proxyStrictSSL"));
}
#[test]
fn mcp_leaves_existing_registration_alone() {
    let p = Project::new();
    let path = p.0.join(".cursor/mcp.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let raw = r#"{"mcpServers":{"veil":{"command":"my-program"}}}"#;
    fs::write(&path, raw).unwrap();
    assert!(!p
        .cmd()
        .args(["mcp", "install"])
        .output()
        .unwrap()
        .status
        .success());
    p.run(&["mcp", "uninstall"]);
    assert_eq!(fs::read_to_string(path).unwrap(), raw);
}
#[test]
fn stale_state_never_controls_an_unrelated_process() {
    let p = Project::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    fs::write(
        p.0.join("state/proxy.json"),
        format!(
            r#"{{"pid":0,"started_at_ms":1,"port":{port},"instance":1,"allow_all_hosts":false}}"#
        ),
    )
    .unwrap();
    let status: serde_json::Value = serde_json::from_str(&p.run(&["status", "--json"])).unwrap();
    assert!(status["proxy"].is_null());
    assert!(!p
        .cmd()
        .args(["proxy", "start", "--port", &port.to_string()])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn setup_is_repeatable_and_never_overwrites_a_project() {
    let p = Project::new();
    p.run(&["setup"]);
    let cfg = p.text("veil.toml");
    assert!(cfg.contains("VEIL_FIXTURE_API_KEY"));
    assert!(!cfg.contains("fixture-secret"));
    p.run(&["config", "validate"]);
    p.run(&["setup"]);
    assert_eq!(p.text("veil.toml"), cfg);
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn unsupported_text_fails_before_masking() {
    let p = Project::new();
    for bytes in [
        b"SERVICE_TOKEN=\"first\nsecond\"\n".as_slice(),
        b"SERVICE_TOKEN=\xff\xfe\n",
    ] {
        fs::write(p.file(".env"), bytes).unwrap();
        assert!(!p
            .cmd()
            .args(["run", "--dry-run", "--", "fixture"])
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(fs::read(p.file(".env")).unwrap(), bytes);
    }
}
#[test]
fn cli_audit_reads_configured_path_and_ignores_partial_lines() {
    let p = Project::new();
    p.write("veil.toml", "[audit]\npath='events.jsonl'");
    p.write(
        "events.jsonl",
        "{\"ts_ms\":1,\"session_id\":\"test\",\"event\":\"example\",\"blocked\":true}\n{",
    );
    assert!(p.run(&["audit", "--json"]).contains("example"));
}
#[test]
fn mcp_install_round_trip_with_comments() {
    let p = Project::new();
    let path = p.0.join(".cursor/mcp.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        "{ // note\n \"mcpServers\":{\"existing\":{\"command\":\"foo\"},},}",
    )
    .unwrap();
    p.run(&["mcp", "install"]);
    p.run(&["mcp", "install"]);
    assert!(fs::read_to_string(&path).unwrap().contains("\"veil\""));
    p.run(&["mcp", "uninstall"]);
    let text = fs::read_to_string(path).unwrap();
    assert!(text.contains("// note") && text.contains("existing") && !text.contains("\"veil\""));
}
#[test]
fn invalid_editor_target_has_no_system_setup_side_effects() {
    let p = Project::new();
    assert!(!p
        .cmd()
        .args(["gui", "enable", "unknown-editor"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!p.0.join("state/ca").exists());
    assert!(!p.0.join("state/proxy.json").exists());
}

#[test]
fn config_validation_reports_unknown_options() {
    let p = Project::new();
    p.write("veil.toml", "[sandbox]\nmask_en=true");
    let out = p.cmd().args(["config", "validate"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("mask_en"));
}
#[test]
fn reconfiguring_preserves_edits_after_restore() {
    let p = Project::new();
    let base = if cfg!(target_os = "macos") {
        p.0.join("Library/Application Support")
    } else {
        p.0.clone()
    };
    let settings = base.join("Code/User/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, "{\"editor.fontSize\": 12}").unwrap();
    p.run(&["gui", "configure", "vscode"]);
    let edited = fs::read_to_string(&settings)
        .unwrap()
        .replace(": 12}", ": 17}");
    fs::write(&settings, edited).unwrap();
    p.run(&["gui", "configure", "vscode"]);
    p.run(&["gui", "restore", "vscode"]);
    assert!(fs::read_to_string(settings).unwrap().contains(": 17}"));
}

#[test]
fn profiles_and_agent_rules() {
    let p = Project::new();
    p.write(
        "veil.toml",
        "[agents.fixture]\nmode='none'\noffline=true\n[sandbox]\nsensitive_prefixes=['PRIVATE_']",
    );
    p.write(".env", "PRIVATE_FOO=example-value\nPUBLIC_ITEM=unrelated");
    let preview = p.preview();
    assert!(
        preview.contains("offline (proxy only)")
            && preview.contains("PRIVATE_FOO")
            && !preview.contains("example-value")
    );
    assert!(preview
        .lines()
        .any(|line| line.contains("Sandbox mode") && line.contains("none")));
    let standard = p.run(&["run", "--profile", "standard", "--dry-run", "--", "fixture"]);
    assert!(standard
        .lines()
        .any(|line| line.contains("Sandbox mode") && line.contains("job")));
    assert!(!p
        .cmd()
        .args([
            "run",
            "--profile",
            "strict",
            "--no-mask-env",
            "--dry-run",
            "--",
            "fixture"
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!p.run(&["config", "show"]).contains("example-value"));
}
#[test]
fn grants_and_portable_state() {
    let p = Project::new();
    p.run(&[
        "--portable",
        "custom state",
        "allow",
        "example.test",
        "--minutes",
        "1",
    ]);
    let path = p.file("custom state/grants.json");
    assert!(fs::read_to_string(&path).unwrap().contains("example.test"));
    assert!(!p.0.join("state/grants.json").exists());
    p.run(&["--portable", "custom state", "revoke", "example.test"]);
    assert_eq!(fs::read_to_string(&path).unwrap(), "{}");
}
#[test]
fn invalid_limits_and_team_policy_fail_before_launch() {
    let p = Project::new();
    for line in [
        "timeout_secs=0",
        "timeout_secs=3601",
        "max_connections=0",
        "max_connections=4097",
        "vault_refresh_secs=86401",
    ] {
        p.write("veil.toml", &format!("[egress]\n{line}"));
        assert!(!p
            .cmd()
            .args(["config", "validate"])
            .output()
            .unwrap()
            .status
            .success());
    }
    p.write("veil.toml", "");
    fs::write(p.0.join("state/policy.toml"), "unsupported = true").unwrap();
    assert!(!p
        .cmd()
        .args(["run", "--dry-run", "--", "fixture"])
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn report_and_uninstall_preview_hide_identifiers() {
    let p = Project::new();
    fs::write(p.0.join("state/audit.jsonl"),r#"{"ts_ms":2,"session_id":"id","event":"request_blocked","host":"private.test","blocked":true,"secret_name":"NAME","detail":"sensitive"}"#).unwrap();
    let report = p.run(&["report", "--json"]);
    assert!(
        !report.contains("private.test")
            && !report.contains("NAME")
            && !report.contains("sensitive")
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&report).unwrap()["blocked"],
        1
    );
    assert!(p.run(&["uninstall"]).contains("Preview only"));
    assert_eq!(p.text(".env"), ENV);
}
#[test]
fn ca_key_sealed_and_stable() {
    let p = Project::new();
    p.run(&["ca", "init"]);
    let path = p.0.join("state/ca/veil-root-ca.key");
    let key = fs::read(&path).unwrap();
    assert!(key.starts_with(b"VEIL\0SEALED"));
    p.run(&["ca", "init"]);
    assert_eq!(key, fs::read(path).unwrap());
}

#[test]
fn active_session_prevents_ca_changes() {
    let p = Project::new();
    p.run(&["ca", "init"]);
    let cert = p.0.join("state/ca/veil-root-ca.pem");
    let original = fs::read(&cert).unwrap();
    let mut child = p.start("ca");
    p.ready("ca");
    // Only exercise the local staging check, never install or request trust.
    let result = p.cmd().args(["ca", "renew"]).output().unwrap();
    p.write("release-ca", "");
    assert!(child.wait().unwrap().success());
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("close sessions"));
    assert_eq!(fs::read(cert).unwrap(), original);
}
