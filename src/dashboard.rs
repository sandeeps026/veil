//! Token-protected loopback UI. Static assets carry no state or credentials.
use crate::control;
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, header, service::service_fn, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{convert::Infallible, io::Write, process::Stdio, sync::Arc, time::Duration};
use tokio::net::TcpListener;

struct State {
    host: String,
    token: String,
    busy: tokio::sync::Mutex<()>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    name: String,
    host: Option<String>,
    minutes: Option<u32>,
    target: Option<String>,
    login: Option<bool>,
    agents: Option<Vec<String>>,
}
fn respond(code: u16, kind: &str, data: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder().status(code).header(header::CONTENT_TYPE,kind)
    .header("Cache-Control","no-store").header("Referrer-Policy","no-referrer")
    .header("X-Content-Type-Options","nosniff")
    .header("Content-Security-Policy","default-src 'none'; connect-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
    .body(Full::new(data.into())).expect("static dashboard response")
}
fn error(status: StatusCode) -> Response<Full<Bytes>> {
    respond(
        status.as_u16(),
        "text/plain",
        status.canonical_reason().unwrap_or("Error"),
    )
}
async fn action(a: Action) -> Result<()> {
    let target = a.target.as_deref().unwrap_or("");
    let args: &[&str] = match a.name.as_str() {
        "allow" => {
            return control::grant(&a.host.unwrap_or_default(), Some(a.minutes.unwrap_or(15)))
        }
        "revoke" => return control::grant(&a.host.unwrap_or_default(), None),
        "finish" => {
            return crate::storage::replace(
                &crate::config::default_veil_home().join("welcome-v1.done"),
                b"1\n",
            )
        }
        "shell_on" => {
            let agents = a.agents.unwrap_or_default();
            return tokio::task::spawn_blocking(move || {
                crate::protect::enable_desktop_agents(&agents)
            })
            .await?;
        }
        "shell_off" => &["unprotect"],
        "editor_on" | "editor_off" => {
            ensure!(
                matches!(target, "cursor" | "vscode" | "windsurf"),
                "unknown editor"
            );
            let ed = crate::gui::parse_targets(target)?[0];
            if a.name == "editor_off" {
                ensure!(ed.backup_path().is_file(), "no backup found");
                &["gui", "disable", target]
            } else {
                ensure!(crate::gui::editor_status(ed).0, "editor unavailable");
                if a.login.unwrap_or(false) {
                    &["gui", "enable", target]
                } else {
                    &["gui", "enable", target, "--no-autostart"]
                }
            }
        }
        "start" => &["proxy", "start"],
        "stop" => &["proxy", "stop"],
        "verify" => &["verify"],
        "preview" => &["recover", "--dry-run"],
        "restore" => &["recover"],
        "ca" => &["ca", "init"],
        "trust" => &["ca", "install"],
        "renew" => &["ca", "renew"],
        "untrust" => &["ca", "uninstall"],
        "enable" => &["gui", "enable", "all"],
        "disable" => &["gui", "disable", "all"],
        _ => anyhow::bail!("unknown action"),
    };
    let result = tokio::process::Command::new(std::env::current_exe()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await?;
    ensure!(result.success(), "command failed");
    if a.name == "editor_on" {
        let ed = crate::gui::parse_targets(target)?[0];
        let proxy = crate::daemon::status()
            .context("service not running")?
            .url();
        ensure!(
            ed.backup_path().is_file() && crate::gui::editor_status(ed).1 == Some(proxy),
            "editor setup incomplete"
        );
        if a.login.unwrap_or(false) {
            ensure!(
                crate::daemon::is_autostart_enabled(),
                "login setup incomplete"
            )
        }
    }
    Ok(())
}
async fn handle(r: Request<Incoming>, s: Arc<State>) -> Response<Full<Bytes>> {
    let deny = || error(StatusCode::FORBIDDEN);
    if r.headers().get(header::HOST).and_then(|h| h.to_str().ok()) != Some(&s.host) {
        return deny();
    }
    if r.method() == "GET" {
        match r.uri().path() {
            "/" => {
                return respond(
                    200,
                    "text/html; charset=utf-8",
                    include_str!("../dashboard/index.html"),
                )
            }
            "/style.css" => {
                return respond(200, "text/css", include_str!("../dashboard/style.css"))
            }
            "/app.js" => {
                return respond(200, "text/javascript", include_str!("../dashboard/app.js"))
            }
            _ => {}
        }
    }
    if r.headers().get("x-veil-key").and_then(|h| h.to_str().ok()) != Some(&s.token) {
        return deny();
    }
    match (r.method().as_str(), r.uri().path()) {
        ("GET", "/api") => match tokio::task::spawn_blocking(control::snapshot).await {
            Ok(Ok(value)) => respond(200, "application/json", value.to_string()),
            _ => error(StatusCode::INTERNAL_SERVER_ERROR),
        },
        ("POST", "/action") => {
            if r.headers()
                .get(header::ORIGIN)
                .and_then(|h| h.to_str().ok())
                != Some(format!("http://{}", s.host).as_str())
                || r.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|h| h.to_str().ok())
                    != Some("application/json")
            {
                return deny();
            }
            let Ok(bytes) = Limited::new(r.into_body(), 2048).collect().await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE);
            };
            let Ok(a) = serde_json::from_slice::<Action>(&bytes.to_bytes()) else {
                return error(StatusCode::BAD_REQUEST);
            };
            let Ok(guard) = s.busy.try_lock() else {
                return error(StatusCode::CONFLICT);
            };
            let result = action(a).await;
            drop(guard);
            if result.is_ok() {
                respond(200, "application/json", "{}")
            } else {
                error(StatusCode::UNPROCESSABLE_ENTITY)
            }
        }
        _ => error(StatusCode::NOT_FOUND),
    }
}
fn open(url: &str) -> Result<()> {
    #[cfg(windows)]
    let mut app = std::process::Command::new("rundll32.exe");
    #[cfg(windows)]
    app.arg("url.dll,FileProtocolHandler");
    #[cfg(target_os = "macos")]
    let mut app = std::process::Command::new("open");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut app = std::process::Command::new("xdg-open");
    let mut child = app.arg(url).spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
#[cfg(windows)]
fn tray_icon(url: &str) -> Result<tokio::process::Child> {
    Ok(tokio::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-WindowStyle",
            "Hidden",
            "-Command",
            include_str!("../dashboard/tray.ps1"),
        ])
        .env("VEIL_UI_URL", url)
        .env("VEIL_UI_PID", std::process::id().to_string())
        .kill_on_drop(true)
        .spawn()?)
}
pub async fn run(port: u16, no_open: bool, tray: bool) -> Result<i32> {
    ensure!(cfg!(windows) || !tray, "--tray is available on Windows");
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let state = Arc::new(State {
        host: listener.local_addr()?.to_string(),
        token: format!(
            "{:032x}{:032x}",
            rand::random::<u128>(),
            rand::random::<u128>()
        ),
        busy: tokio::sync::Mutex::new(()),
    });
    let url = format!("http://{}/#{}", state.host, state.token);
    println!("{url}");
    println!("Keep this private link local. Press Ctrl+C to close the dashboard.");
    std::io::stdout().flush()?;
    if !no_open {
        if let Err(e) = open(&url) {
            eprintln!("Cannot open browser ({e}). Use the local link above.")
        }
    }
    #[cfg(windows)]
    let mut icon = if tray { Some(tray_icon(&url)?) } else { None };
    let close = async {
        #[cfg(windows)]
        if let Some(child) = &mut icon {
            return child.wait().await.map(|s| s.success());
        }
        std::future::pending::<std::io::Result<bool>>().await
    };
    tokio::pin!(close);
    let permits = Arc::new(tokio::sync::Semaphore::new(24));
    loop {
        tokio::select! {
        _=tokio::signal::ctrl_c()=>break,
        exit=&mut close=>{ensure!(exit?,"tray process failed");break}
        result=listener.accept()=>{
        let (stream,_)=result?;
        let Ok(permit)=permits.clone().try_acquire_owned() else{continue};
        let s=state.clone();
        tokio::spawn(async move{
        let _permit=permit;
        let service=service_fn(move|r|{let s=s.clone();async move{ Ok::<_,Infallible>(handle(r,s).await) }});
        let mut builder=hyper::server::conn::http1::Builder::new();
        builder.keep_alive(false).max_buf_size(16384).timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
        let _=tokio::time::timeout(Duration::from_secs(120),builder.serve_connection(TokioIo::new(stream),service)).await;
        });
        }
        }
    }
    Ok(0)
}
