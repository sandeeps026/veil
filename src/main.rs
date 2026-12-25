mod audit;
mod blind;
mod ca;
mod config;
mod daemon;
mod demo;
mod env_mask;
mod gui;
mod mcp;
mod protect;
mod proxy;
mod sandbox;
mod ui;
mod vault;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use crate::audit::{now_ms, read_recent, AuditLogger};
use crate::blind::{BlindEngine, SecretEntry};
use crate::ca::VeilCa;
use crate::config::{
    agent_preset_for_command, default_veil_home, generate_starter_toml, guess_domains_for_key,
    looks_sensitive_env_name, merge_no_proxy, parse_dotenv, VeilConfig,
};
use crate::proxy::{ProxyOptions, VeilProxy};
use crate::sandbox::{
    probe_capabilities, scan_sensitive_paths, spawn_and_wait, SandboxMode, SpawnSpec,
};

#[derive(Parser)]
#[command(
    name = "veil",
    version,
    about = "Zero-Docker credential-blinding sandbox & domain-locked egress proxy for AI coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command (e.g. claude, codex, gemini) inside veil's sandbox & blinding proxy
    Run {
        /// Path to veil.toml (auto-discovered if omitted)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Sandbox mode: job (default) | low-il | appcontainer | none
        #[arg(long)]
        sandbox: Option<String>,
        /// Allow outbound connections to any host (still enforces secret-domain bindings & scrubbing!)
        #[arg(long)]
        allow_all_hosts: bool,
        /// Add extra allowed egress host (repeatable)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Disable blinding of detected sensitive host env vars not in veil.toml
        #[arg(long)]
        no_auto_blind: bool,
        /// Disable virtual masking of on-disk `.env` files during the session
        #[arg(long)]
        no_mask_env: bool,
        /// Disable automatic API host presets for known agents (claude, codex, gemini, ...)
        #[arg(long)]
        no_preset: bool,
        /// Preview blinded secret names, masked .env files, sandbox mode, and egress hosts without executing the command
        #[arg(long)]
        dry_run: bool,
        /// Print a brief session summary after exit
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Command and arguments to execute (after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Create a starter veil.toml in the current directory (detects .env key names only)
    Init {
        /// Overwrite existing veil.toml
        #[arg(long)]
        force: bool,
    },
    /// Run a self-contained live demo (0 real secrets, 0 internet required)
    Demo,
    /// Inspect host sandbox capabilities and exposed credential files
    Check,
    /// Restore any orphaned `.env` backups left behind after a hard crash
    Recover,
    /// View recent veil audit events
    Audit {
        /// Number of recent events to show
        #[arg(long, short = 'n', default_value_t = 25)]
        tail: usize,
        /// Only show blocked / exfiltration events
        #[arg(long)]
        blocked_only: bool,
        /// Emit raw JSONL
        #[arg(long)]
        json: bool,
    },
    /// Manage secrets securely in the OS credential store (Credential Manager / Keychain / Secret Service)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Automatically wrap installed agents (claude, codex, gemini, ...) in your shell profile
    Protect {
        /// Specific agent names to wrap (auto-detects installed agents if omitted)
        agents: Vec<String>,
    },
    /// Remove auto-protect wrappers installed by `veil protect`
    Unprotect,
    /// Manage the persistent local Root CA (lets Electron/GUI apps trust veil seamlessly)
    Ca {
        #[command(subcommand)]
        action: CaCommands,
    },
    /// Run a shared background loopback proxy for desktop-icon GUI apps (Cursor, Windsurf, VS Code)
    Proxy {
        #[command(subcommand)]
        action: ProxyCommands,
    },
    /// Configure or restore GUI editors (Cursor, Windsurf, VS Code) to route through veil
    Gui {
        #[command(subcommand)]
        action: GuiCommands,
    },
    /// Run a read-only stdio MCP server (exposes status, audit & key names — never secrets)
    Mcp,
    /// Shorthand: run any command directly (e.g. `veil claude`, `veil codex`, `veil npm test`)
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand)]
enum CaCommands {
    /// Generate the persistent Root CA at ~/.veil/ca/ without modifying the OS trust store
    Init,
    /// Generate (if needed) and install the Root CA into your user OS trust store
    Install,
    /// Remove the Root CA from your OS trust store and delete ~/.veil/ca/
    Uninstall,
    /// Show whether the persistent Root CA exists and is trusted
    Status,
    /// Print the path to the persistent Root CA PEM file
    Path,
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Start the background loopback proxy daemon (default 127.0.0.1:41990)
    Start {
        #[arg(long, default_value_t = daemon::DEFAULT_PROXY_PORT)]
        port: u16,
        #[arg(long)]
        allow_all_hosts: bool,
    },
    /// Stop the running background proxy daemon
    Stop,
    /// Show background proxy daemon status
    Status,
    /// Internal foreground server mode (used by `veil proxy start`)
    #[command(hide = true)]
    Serve {
        #[arg(long, default_value_t = daemon::DEFAULT_PROXY_PORT)]
        port: u16,
        #[arg(long)]
        allow_all_hosts: bool,
    },
}

#[derive(Subcommand)]
enum GuiCommands {
    /// Point Cursor, Windsurf, or VS Code settings.json at veil's local proxy (creates backup)
    Configure {
        /// Target editor: cursor | windsurf | vscode | all
        #[arg(default_value = "all")]
        target: String,
        #[arg(long, default_value_t = daemon::DEFAULT_PROXY_PORT)]
        port: u16,
    },
    /// Restore original settings.json for Cursor, Windsurf, or VS Code
    Restore {
        /// Target editor: cursor | windsurf | vscode | all
        #[arg(default_value = "all")]
        target: String,
    },
    /// Show installation and veil proxy status for GUI editors
    Status,
}

#[derive(Subcommand)]
enum SecretCommands {
    /// Store a secret in the OS vault (reads from stdin if --value is omitted)
    Set {
        key: String,
        #[arg(long)]
        value: Option<String>,
    },
    /// List stored veil secret names (never prints values)
    List,
    /// Delete a secret from the OS vault
    Delete { key: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("{} {e:#}", ui::red("veil error:"));
            ExitCode::from(1)
        }
    }
}

async fn real_main() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run {
            config,
            sandbox,
            allow_all_hosts,
            allow_hosts,
            no_auto_blind,
            no_mask_env,
            no_preset,
            dry_run,
            verbose,
            cmd,
        } => {
            cmd_run(RunOptions {
                config_path: config,
                sandbox_override: sandbox,
                allow_all_hosts,
                allow_hosts,
                no_auto_blind,
                no_mask_env,
                no_preset,
                dry_run,
                verbose,
                cmd,
            })
            .await
        }
        Commands::Init { force } => cmd_init(force),
        Commands::Demo => demo::run_demo().await,
        Commands::Check => cmd_check(),
        Commands::Recover => cmd_recover(),
        Commands::Audit {
            tail,
            blocked_only,
            json,
        } => cmd_audit(tail, blocked_only, json),
        Commands::Secret { action } => cmd_secret(action),
        Commands::Protect { agents } => cmd_protect(agents),
        Commands::Unprotect => cmd_unprotect(),
        Commands::Ca { action } => cmd_ca(action),
        Commands::Proxy { action } => cmd_proxy(action).await,
        Commands::Gui { action } => cmd_gui(action),
        Commands::Mcp => {
            mcp::run_stdio_server()?;
            Ok(0)
        }
        Commands::External(cmd) => {
            cmd_run(RunOptions {
                config_path: None,
                sandbox_override: None,
                allow_all_hosts: false,
                allow_hosts: Vec::new(),
                no_auto_blind: false,
                no_mask_env: false,
                no_preset: false,
                dry_run: false,
                verbose: false,
                cmd,
            })
            .await
        }
    }
}

struct RunOptions {
    config_path: Option<PathBuf>,
    sandbox_override: Option<String>,
    allow_all_hosts: bool,
    allow_hosts: Vec<String>,
    no_auto_blind: bool,
    no_mask_env: bool,
    no_preset: bool,
    dry_run: bool,
    verbose: bool,
    cmd: Vec<String>,
}

async fn cmd_run(opts: RunOptions) -> Result<i32> {
    let RunOptions {
        config_path,
        sandbox_override,
        allow_all_hosts,
        allow_hosts,
        no_auto_blind,
        no_mask_env,
        no_preset,
        dry_run,
        verbose,
        cmd,
    } = opts;
    let cwd = std::env::current_dir().context("failed to determine cwd")?;
    let orphans = env_mask::count_orphans();
    if orphans > 0 {
        eprintln!(
            "{} found {orphans} orphaned .env backup(s) from a previous crash; run `veil recover` to restore them.",
            ui::yellow("veil warning:")
        );
    }
    let (mut cfg, discovered_from) = match config_path {
        Some(p) => (VeilConfig::load_file(&p)?, Some(p)),
        None => VeilConfig::discover(&cwd)?,
    };

    if allow_all_hosts {
        cfg.egress.allow_all = true;
    }
    let active_preset = if !no_preset {
        cmd.first().and_then(|p| agent_preset_for_command(p))
    } else {
        None
    };
    if let Some(ref preset) = active_preset {
        for h in preset.allow_hosts {
            if !cfg.egress.allow.iter().any(|x| x.eq_ignore_ascii_case(h)) {
                cfg.egress.allow.push((*h).to_string());
            }
        }
        for h in preset.passthrough_hosts {
            if !cfg
                .egress
                .passthrough
                .iter()
                .any(|x| x.eq_ignore_ascii_case(h))
            {
                cfg.egress.passthrough.push((*h).to_string());
            }
        }
    }
    for h in allow_hosts {
        if !cfg.egress.allow.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
            cfg.egress.allow.push(h);
        }
    }

    let mode_str = sandbox_override.as_deref().unwrap_or(&cfg.sandbox.mode);
    let mode = SandboxMode::parse(mode_str)?;
    let session_id = format!("s-{}", now_ms());
    let audit = if dry_run {
        AuditLogger::in_memory(session_id.clone())
    } else {
        AuditLogger::open(cfg.audit.path.as_deref(), session_id.clone())?
    };

    // Build blinded secrets map from: (1) config rules + OS vault + dotenv + host env,
    // (2) all dotenv entries, and (3) auto-detected sensitive host env vars.
    let base_dir = discovered_from
        .as_deref()
        .and_then(|p| p.parent())
        .unwrap_or(&cwd);

    let mut dotenv_map: BTreeMap<String, String> = BTreeMap::new();
    let mut resolved_env_files: Vec<PathBuf> = Vec::new();
    for env_file in &cfg.env_files {
        let p = if env_file.is_absolute() {
            env_file.clone()
        } else {
            base_dir.join(env_file)
        };
        if p.is_file() {
            resolved_env_files.push(p.clone());
            if let Ok(content) = fs::read_to_string(&p) {
                for (k, v) in parse_dotenv(&content) {
                    dotenv_map.insert(k, v);
                }
            }
        }
    }

    let mut entries: Vec<SecretEntry> = Vec::new();
    let mut child_env: BTreeMap<String, String> = std::env::vars().collect();
    let mut blinded_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // 1. Explicitly configured secrets in veil.toml
    for (key, rule) in &cfg.secrets {
        let resolved = match rule.source.as_deref() {
            Some("vault") => vault::get(key)?.map(|v| (v, "vault")),
            Some("dotenv") => dotenv_map.get(key).cloned().map(|v| (v, "dotenv")),
            Some("env") => std::env::var(key).ok().map(|v| (v, "env")),
            _ => {
                if let Some(v) = vault::get(key)? {
                    Some((v, "vault"))
                } else if let Some(v) = dotenv_map.get(key).cloned() {
                    Some((v, "dotenv"))
                } else {
                    std::env::var(key).ok().map(|v| (v, "env"))
                }
            }
        };

        if let Some((real_val, source)) = resolved {
            if real_val.is_empty() {
                continue;
            }
            let placeholder = BlindEngine::generate_placeholder();
            let domains = if rule.domains.is_empty() {
                guess_domains_for_key(key)
            } else {
                rule.domains.clone()
            };
            child_env.insert(key.clone(), placeholder.clone());
            audit.record("secret_blinded", None, Some(key), Some(source), false);
            blinded_names.insert(key.clone());
            entries.push(SecretEntry {
                env_name: key.clone(),
                placeholder,
                real_value: real_val,
                allowed_domains: domains,
                source: source.to_string(),
            });
        }
    }

    // 2. Remaining dotenv entries (only secret-looking names/values unless mask_all_env_keys=true).
    for (key, val) in dotenv_map {
        if blinded_names.contains(&key) || !cfg.should_blind_dotenv_entry(&key, &val) {
            continue;
        }
        let placeholder = BlindEngine::generate_placeholder();
        let domains = guess_domains_for_key(&key);
        child_env.insert(key.clone(), placeholder.clone());
        audit.record("secret_blinded", None, Some(&key), Some("dotenv"), false);
        blinded_names.insert(key.clone());
        entries.push(SecretEntry {
            env_name: key,
            placeholder,
            real_value: val,
            allowed_domains: domains,
            source: "dotenv".to_string(),
        });
    }

    // 3. Auto-blind sensitive host environment variables unless disabled.
    if !no_auto_blind {
        let host_keys: Vec<String> = child_env.keys().cloned().collect();
        for key in host_keys {
            if blinded_names.contains(&key) || !looks_sensitive_env_name(&key) {
                continue;
            }
            if let Some(val) = child_env.get(&key).cloned() {
                if val.len() < 6 {
                    continue;
                }
                let placeholder = BlindEngine::generate_placeholder();
                let domains = guess_domains_for_key(&key);
                child_env.insert(key.clone(), placeholder.clone());
                audit.record("secret_blinded", None, Some(&key), Some("host_env"), false);
                blinded_names.insert(key.clone());
                entries.push(SecretEntry {
                    env_name: key,
                    placeholder,
                    real_value: val,
                    allowed_domains: domains,
                    source: "host_env".to_string(),
                });
            }
        }
    }

    let mask_enabled = cfg.sandbox.mask_env && !no_mask_env;
    if dry_run {
        println!(
            "{}",
            ui::bold("veil dry-run (no files modified, command not executed)")
        );
        println!("  Sandbox mode        : {}", mode.as_str());
        println!(
            "  Agent preset        : {}",
            active_preset.as_ref().map(|p| p.name).unwrap_or("none")
        );
        println!(
            "  Mask .env on disk   : {}",
            if mask_enabled { "yes" } else { "no" }
        );
        println!(
            "  Egress policy       : {}",
            if cfg.egress.allow_all {
                "allow-all (secret-locked)".to_string()
            } else {
                format!("deny-by-default ({} hosts)", cfg.all_allowed_hosts().len())
            }
        );
        println!("  Command             : {}", cmd.join(" "));
        println!("  Blinded secret(s)   : {}", entries.len());
        for e in &entries {
            let doms = if e.allowed_domains.is_empty() {
                "NONE (blocked everywhere)".to_string()
            } else {
                e.allowed_domains.join(", ")
            };
            println!(
                "    - {:<24} src={:<8} domains=[{doms}]",
                e.env_name, e.source
            );
        }
        return Ok(0);
    }

    // Virtual `.env` masking: temporarily swap secret values on disk with placeholders
    // (backed up atomically to ~/.veil/backups/<session-id>/ with crash-recovery manifest).
    let placeholder_map: BTreeMap<String, String> = entries
        .iter()
        .map(|e| (e.env_name.clone(), e.placeholder.clone()))
        .collect();
    let mask_guard = if mask_enabled {
        env_mask::EnvMaskGuard::apply(&session_id, &resolved_env_files, &placeholder_map)?
    } else {
        None
    };
    let masked_files = mask_guard
        .as_ref()
        .map(|g| g.masked_file_count())
        .unwrap_or(0);
    let masked_keys = mask_guard
        .as_ref()
        .map(|g| g.masked_key_count())
        .unwrap_or(0);
    if masked_files > 0 {
        audit.record(
            "env_masked",
            None,
            None,
            Some(&format!("{masked_files} file(s), {masked_keys} key(s)")),
            false,
        );
    }

    // Use persistent trusted Root CA if installed (`veil ca install`), else ephemeral.
    let ca = Arc::new(VeilCa::load_persistent_or_ephemeral()?);
    let ca_dir = default_veil_home().join("sessions").join(&session_id);
    let ca_path = ca_dir.join("veil-ca.pem");
    let existing_bundle = std::env::var_os("SSL_CERT_FILE")
        .or_else(|| std::env::var_os("CURL_CA_BUNDLE"))
        .map(PathBuf::from);
    ca.write_combined_bundle(&ca_path, existing_bundle.as_deref())?;

    let blind = BlindEngine::from_entries(entries);
    let proxy = VeilProxy::start(ProxyOptions {
        config: cfg.clone(),
        blind: blind.clone(),
        audit: audit.clone(),
        ca: Arc::clone(&ca),
        host_overrides: HashMap::new(),
        extra_roots: Vec::new(),
        bind_addr: None,
    })
    .await?;

    let proxy_url = proxy.url();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let no_proxy = merge_no_proxy(
        child_env
            .get("NO_PROXY")
            .or_else(|| child_env.get("no_proxy"))
            .map(String::as_str),
    );
    child_env.insert("VEIL_ACTIVE".into(), "1".into());
    child_env.insert("VEIL_SESSION_ID".into(), session_id.clone());
    child_env.insert("VEIL_SANDBOX_MODE".into(), mode.as_str().into());
    child_env.insert("HTTP_PROXY".into(), proxy_url.clone());
    child_env.insert("HTTPS_PROXY".into(), proxy_url.clone());
    child_env.insert("ALL_PROXY".into(), proxy_url.clone());
    child_env.insert("http_proxy".into(), proxy_url.clone());
    child_env.insert("https_proxy".into(), proxy_url.clone());
    child_env.insert("NO_PROXY".into(), no_proxy.clone());
    child_env.insert("no_proxy".into(), no_proxy);
    child_env.insert("SSL_CERT_FILE".into(), ca_str.clone());
    child_env.insert("NODE_EXTRA_CA_CERTS".into(), ca_str.clone());
    child_env.insert("REQUESTS_CA_BUNDLE".into(), ca_str.clone());
    child_env.insert("CURL_CA_BUNDLE".into(), ca_str.clone());
    child_env.insert("GIT_SSL_CAINFO".into(), ca_str);

    audit.record(
        "session_start",
        None,
        None,
        Some(&format!(
            "sandbox={} blinded={} proxy={proxy_url}",
            mode.as_str(),
            blind.secrets().len()
        )),
        false,
    );

    if verbose {
        eprintln!(
            "{} sandbox={} · blinded={} secret(s) · masked={} .env file(s) · proxy={} · egress={}",
            ui::cyan("veil:"),
            ui::bold(mode.as_str()),
            blind.secrets().len(),
            masked_files,
            proxy_url,
            if cfg.egress.allow_all {
                "allow-all (secret-locked)".to_string()
            } else {
                format!(
                    "deny-by-default ({} hosts allowed)",
                    cfg.all_allowed_hosts().len()
                )
            }
        );
    }

    let program = cmd[0].clone();
    let args = cmd[1..].to_vec();
    let spec = SpawnSpec {
        mode,
        cwd,
        program,
        args,
        env: child_env,
        max_memory_mb: cfg.sandbox.max_memory_mb,
        max_processes: cfg.sandbox.max_processes,
        deny_paths: cfg.sandbox.deny_paths.clone(),
        extra_read_paths: vec![ca_dir.clone()],
    };

    #[cfg(windows)]
    let exit_code = spawn_and_wait(&spec);
    #[cfg(not(windows))]
    let exit_code = {
        let mut child_task = tokio::task::spawn_blocking(move || spawn_and_wait(&spec));
        tokio::select! {
            res = &mut child_task => res.map_err(|e| anyhow!("sandbox task failed: {e}"))?,
            _ = tokio::signal::ctrl_c() => {
                // Restores masked .env files immediately even on SIGINT.
                Ok(130)
            }
        }
    };
    if let Some(guard) = mask_guard {
        if let Err(e) = guard.restore() {
            eprintln!(
                "{} failed to restore masked .env file(s): {e:#} (run `veil recover`)",
                ui::red("veil error:")
            );
        }
    }
    proxy.shutdown();
    let _ = fs::remove_dir_all(&ca_dir);

    let counters = audit.counters();
    audit.record(
        "session_end",
        None,
        None,
        Some(&format!(
            "allowed={} blocked={} injected={} exfil_blocked={} scrubbed={}",
            counters.requests_allowed,
            counters.requests_blocked,
            counters.secrets_injected,
            counters.exfil_blocked,
            counters.responses_scrubbed
        )),
        false,
    );

    if verbose || counters.requests_blocked > 0 || counters.exfil_blocked > 0 {
        eprintln!(
            "{} session ended · {} allowed · {} blocked · {} injected · {} scrubbed",
            ui::cyan("veil:"),
            counters.requests_allowed,
            if counters.requests_blocked > 0 {
                ui::red(&counters.requests_blocked.to_string())
            } else {
                counters.requests_blocked.to_string()
            },
            counters.secrets_injected,
            counters.responses_scrubbed
        );
    }

    exit_code
}

fn cmd_init(force: bool) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let target = cwd.join("veil.toml");
    if target.exists() && !force {
        return Err(anyhow!(
            "veil.toml already exists (use --force to overwrite)"
        ));
    }

    let mut detected_keys = Vec::new();
    let dotenv = cwd.join(".env");
    if dotenv.is_file() {
        let content = fs::read_to_string(&dotenv)?;
        for (k, v) in parse_dotenv(&content) {
            if looks_sensitive_env_name(&k)
                || !guess_domains_for_key(&k).is_empty()
                || crate::config::looks_sensitive_value(&v)
            {
                detected_keys.push(k);
            }
        }
    }

    let toml_text = generate_starter_toml(&detected_keys);
    fs::write(&target, toml_text)?;
    println!(
        "{} wrote {} ({} secret key binding(s) detected; no values copied)",
        ui::green("veil:"),
        target.display(),
        detected_keys.len()
    );
    Ok(0)
}

fn cmd_protect(agents: Vec<String>) -> Result<i32> {
    let report = protect::install_wrappers(&agents)?;
    println!(
        "{} auto-protect enabled for: {}",
        ui::green("veil:"),
        ui::bold(&report.agents.join(", "))
    );
    for p in &report.profiles_updated {
        println!("  updated {}", p.display());
    }
    println!();
    println!(
        "  {}",
        ui::dim("Restart your terminal — now plain `claude`, `codex`, etc. run through veil automatically.")
    );
    println!("  {}", ui::dim("Undo anytime with: veil unprotect"));
    Ok(0)
}

fn cmd_unprotect() -> Result<i32> {
    let removed = protect::remove_wrappers()?;
    if removed.is_empty() {
        println!("{}", ui::dim("No veil auto-protect wrappers found."));
    } else {
        for p in &removed {
            println!(
                "{} removed wrappers from {}",
                ui::green("veil:"),
                p.display()
            );
        }
    }
    Ok(0)
}

fn cmd_ca(action: CaCommands) -> Result<i32> {
    match action {
        CaCommands::Init => {
            let (_ca, path) = VeilCa::load_or_create_persistent()?;
            println!(
                "{} persistent Root CA ready at {}",
                ui::green("veil:"),
                path.display()
            );
            Ok(0)
        }
        CaCommands::Install => {
            let (_ca, path) = VeilCa::load_or_create_persistent()?;
            let msg = ca::install_ca_in_trust_store(&path)?;
            println!("{} {msg}", ui::green("veil:"));
            println!("  {}", ui::dim("GUI apps (Cursor, Windsurf, VS Code, Antigravity) will now trust veil's proxy."));
            Ok(0)
        }
        CaCommands::Uninstall => {
            let msg = ca::uninstall_ca()?;
            println!("{} {msg}", ui::green("veil:"));
            Ok(0)
        }
        CaCommands::Status => {
            let cert = ca::persistent_ca_cert_path();
            println!(
                "  Persistent CA file  : {}",
                if cert.is_file() {
                    ui::green(&cert.display().to_string())
                } else {
                    ui::dim("not created (using ephemeral CA; run `veil ca install`)")
                }
            );
            println!(
                "  OS trust store      : {}",
                if ca::is_ca_trusted() {
                    ui::green("trusted")
                } else {
                    ui::yellow("not installed")
                }
            );
            Ok(0)
        }
        CaCommands::Path => {
            println!("{}", ca::persistent_ca_cert_path().display());
            Ok(0)
        }
    }
}

async fn cmd_proxy(action: ProxyCommands) -> Result<i32> {
    match action {
        ProxyCommands::Start {
            port,
            allow_all_hosts,
        } => {
            let st = daemon::start_background(port, allow_all_hosts)?;
            println!(
                "{} background proxy running at {} (pid {})",
                ui::green("veil:"),
                st.url(),
                st.pid
            );
            Ok(0)
        }
        ProxyCommands::Stop => {
            if daemon::stop()? {
                println!("{} background proxy stopped", ui::green("veil:"));
            } else {
                println!("{}", ui::dim("Background proxy is not running."));
            }
            Ok(0)
        }
        ProxyCommands::Status => {
            if let Some(st) = daemon::status() {
                println!(
                    "{} running at {} (pid {})",
                    ui::green("veil proxy:"),
                    st.url(),
                    st.pid
                );
            } else {
                println!("{}", ui::dim("veil proxy: stopped"));
            }
            Ok(0)
        }
        ProxyCommands::Serve {
            port,
            allow_all_hosts,
        } => {
            daemon::serve_foreground(port, allow_all_hosts).await?;
            Ok(0)
        }
    }
}

fn cmd_gui(action: GuiCommands) -> Result<i32> {
    match action {
        GuiCommands::Configure { target, port } => {
            let proxy_url = format!("http://127.0.0.1:{port}");
            let editors = gui::parse_targets(&target)?;
            let mut updated = 0usize;
            for ed in editors {
                if let Some(path) = gui::configure_editor(ed, &proxy_url)? {
                    println!(
                        "{} configured {} -> {proxy_url} ({})",
                        ui::green("veil:"),
                        ed.name(),
                        path.display()
                    );
                    updated += 1;
                }
            }
            if updated == 0 {
                println!("{}", ui::dim("No matching installed GUI editors found."));
            } else if daemon::status().is_none() {
                println!(
                    "  {}",
                    ui::yellow("Next: run `veil ca install` and `veil proxy start` (then restart the editor).")
                );
            } else {
                println!("  {}", ui::dim("Restart your editor to apply proxy settings. Undo anytime with `veil gui restore`."));
            }
            Ok(0)
        }
        GuiCommands::Restore { target } => {
            let editors = gui::parse_targets(&target)?;
            let mut restored = 0usize;
            for ed in editors {
                if let Some(path) = gui::restore_editor(ed)? {
                    println!(
                        "{} restored {} ({})",
                        ui::green("veil:"),
                        ed.name(),
                        path.display()
                    );
                    restored += 1;
                }
            }
            if restored == 0 {
                println!("{}", ui::dim("No GUI editor settings needed restoring."));
            }
            Ok(0)
        }
        GuiCommands::Status => {
            for ed in [
                gui::GuiEditor::Cursor,
                gui::GuiEditor::Windsurf,
                gui::GuiEditor::VsCode,
            ] {
                let (installed, proxy) = gui::editor_status(ed);
                let state = if !installed {
                    ui::dim("not installed")
                } else if let Some(p) = proxy {
                    ui::green(&format!("proxy={p}"))
                } else {
                    ui::yellow("not configured")
                };
                println!("  {:<12}: {state}", ed.name());
            }
            Ok(0)
        }
    }
}

fn cmd_recover() -> Result<i32> {
    let restored = env_mask::recover_orphans()?;
    if restored.is_empty() {
        println!("{}", ui::dim("No orphaned .env backups found."));
    } else {
        for p in &restored {
            println!("{} restored {}", ui::green("veil:"), p.display());
        }
    }
    Ok(0)
}

fn cmd_check() -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let caps = probe_capabilities();
    println!();
    println!("{}", ui::bold("veil system check"));
    println!("  OS                  : {}", caps.os_name);
    println!("  Job Objects         : {}", status_badge(caps.job_objects));
    println!("  Low-IL Token        : {}", status_badge(caps.low_il));
    println!(
        "  AppContainer        : {}",
        status_badge(caps.appcontainer)
    );
    println!("  Notes               : {}", ui::dim(&caps.note));
    println!();

    let (cfg, found) = VeilConfig::discover(&cwd)?;
    println!(
        "  Config              : {}",
        found
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none (using safe defaults; run `veil init`)".to_string())
    );
    println!("  Default sandbox     : {}", cfg.sandbox.mode);
    println!(
        "  Default egress      : {}",
        if cfg.egress.allow_all {
            "allow-all".to_string()
        } else {
            format!("deny-by-default ({} hosts)", cfg.all_allowed_hosts().len())
        }
    );

    println!(
        "  Persistent Root CA  : {}",
        if ca::is_ca_trusted() {
            ui::green("trusted")
        } else {
            ui::dim("not installed (ephemeral; run `veil ca install` for GUI apps)")
        }
    );
    println!(
        "  Background Proxy    : {}",
        match daemon::status() {
            Some(st) => ui::green(&format!("running ({})", st.url())),
            None => ui::dim("stopped (start with `veil proxy start` for GUI apps)"),
        }
    );
    let orphans = env_mask::count_orphans();
    if orphans > 0 {
        println!(
            "  {} {orphans} orphaned .env backup(s) found — run `veil recover`",
            ui::yellow("!")
        );
    }
    println!();
    println!("{}", ui::bold("Sensitive files detected on this machine:"));
    let findings = scan_sensitive_paths(&cwd);
    let mut found_any = 0usize;
    for f in findings {
        if f.exists {
            found_any += 1;
            println!(
                "  {} {:<26} {}",
                ui::yellow("!"),
                f.label,
                ui::dim(&f.path.to_string_lossy())
            );
        }
    }
    if found_any == 0 {
        println!("  {}", ui::green("None detected."));
    } else {
        println!();
        println!(
            "  {}",
            ui::dim(
                "Tip: use `--sandbox appcontainer` to block agent read/write to all paths above."
            )
        );
    }
    println!();
    Ok(0)
}

fn status_badge(ok: bool) -> String {
    if ok {
        ui::green("available")
    } else {
        ui::yellow("unavailable")
    }
}

fn cmd_audit(tail: usize, blocked_only: bool, json: bool) -> Result<i32> {
    let events = read_recent(None, tail, blocked_only)?;
    if events.is_empty() {
        println!("{}", ui::dim("No audit events recorded yet."));
        return Ok(0);
    }
    for e in events {
        if json {
            println!("{}", serde_json::to_string(&e)?);
        } else {
            let tag = if e.blocked {
                ui::red(&format!("[BLOCKED] {:<18}", e.event))
            } else {
                ui::cyan(&format!("[OK]      {:<18}", e.event))
            };
            let host = e.host.as_deref().unwrap_or("-");
            let secret = e.secret_name.as_deref().unwrap_or("-");
            let detail = e.detail.as_deref().unwrap_or("");
            println!("{tag} host={host:<24} secret={secret:<20} {detail}");
        }
    }
    Ok(0)
}

fn cmd_secret(action: SecretCommands) -> Result<i32> {
    match action {
        SecretCommands::Set { key, value } => {
            let val = match value {
                Some(v) => v,
                None => {
                    eprint!("Enter secret value for '{key}' (input will be stored in OS vault): ");
                    io::stderr().flush()?;
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    buf.trim_end_matches(&['\r', '\n'][..]).to_string()
                }
            };
            if val.is_empty() {
                return Err(anyhow!("refusing to store empty secret value"));
            }
            vault::set(&key, &val)?;
            println!(
                "{} stored '{}' in OS credential store (value never written to veil.toml)",
                ui::green("veil:"),
                key
            );
            Ok(0)
        }
        SecretCommands::List => {
            let keys = vault::list()?;
            if keys.is_empty() {
                println!("{}", ui::dim("No veil secrets stored in OS vault."));
            } else {
                for k in keys {
                    println!("{k}");
                }
            }
            Ok(0)
        }
        SecretCommands::Delete { key } => {
            let deleted = vault::delete(&key)?;
            if deleted {
                println!("{} deleted '{}'", ui::green("veil:"), key);
            } else {
                println!("{} '{}' was not found", ui::yellow("veil:"), key);
            }
            Ok(0)
        }
    }
}
