mod audit;
mod blind;
mod ca;
mod config;
mod control;
mod daemon;
mod dashboard;
mod demo;
mod env_mask;
mod gui;
mod jsonc;
mod mcp;
mod protect;
mod proxy;
mod sandbox;
mod sealed;
mod storage;
mod ui;
mod update;
mod vault;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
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
    /// Store Veil state in this private directory for this invocation
    #[arg(long, value_name = "DIR")]
    portable: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command (e.g. claude, codex, gemini) inside veil's sandbox & blinding proxy
    Run {
        /// Standard uses job mode, custom uses the project settings, strict requires network isolation
        #[arg(long, value_enum, default_value = "custom")]
        profile: Profile,
        /// Deny all traffic through this session's proxy
        #[arg(long)]
        offline: bool,
        /// Permit temporary host grants in this session
        #[arg(long)]
        live_grants: bool,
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
    /// Safely initialize or validate the project and preview agent protection
    Setup,
    /// Create a starter veil.toml in the current directory (detects .env key names only)
    Init {
        /// Overwrite existing veil.toml
        #[arg(long)]
        force: bool,
    },
    /// Run a self-contained live demo (0 real secrets, 0 internet required)
    #[command(visible_alias = "verify")]
    Demo,
    /// Inspect host sandbox capabilities and exposed credential files
    #[command(visible_alias = "doctor")]
    Check,
    /// Show the selected configuration, active locks and proxy
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Validate a configuration or the discovered defaults
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Restore any orphaned `.env` backups left behind after a hard crash
    Recover {
        /// Export pending shared backups in plaintext into a new directory without restoring
        #[arg(long, conflicts_with = "dry_run")]
        export: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// View recent veil audit events
    #[command(visible_alias = "logs")]
    Audit {
        /// Watch newly appended records until Ctrl+C
        #[arg(long, short = 'f')]
        follow: bool,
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
    /// Read-only stdio MCP server, or `install` / `uninstall` / `status` for GUI clients
    Mcp {
        #[command(subcommand)]
        action: Option<McpCommands>,
    },
    /// Check/show Windows AppContainer loopback exemption setup for strict mode + proxy
    AppcontainerSetup,
    /// Open the authenticated local browser dashboard
    Dashboard {
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        no_open: bool,
        /// Windows notification area icon
        #[arg(long)]
        tray: bool,
    },
    /// List live command sessions without arguments or secret values
    Sessions {
        #[arg(long)]
        json: bool,
    },
    /// Summarize recent audit records locally, omitting names and hosts
    #[command(visible_alias = "diagnostics")]
    Report {
        #[arg(long, default_value_t = 1000)]
        tail: usize,
        #[arg(long)]
        json: bool,
    },
    /// Grant one exact host temporarily to opted-in proxies
    Allow {
        host: String,
        #[arg(long, default_value_t = 15)]
        minutes: u32,
    },
    /// Withdraw a temporary grant
    Revoke { host: String },
    /// Preview integration removal. Leaves the executable, vault and backups in place
    Uninstall {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        remove_ca: bool,
    },
    /// Verify and install a newer GitHub release
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long)]
        version: Option<String>,
    },
    /// Restore the previous verified local binary
    Rollback,
    /// Shorthand: run any command directly (e.g. `veil claude`, `veil codex`, `veil npm test`)
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand)]
enum CaCommands {
    /// Replace an existing CA and remove its previous trust entry. Reinstall trust separately
    Renew,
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
enum McpCommands {
    /// Register `veil mcp` in detected Cursor, Claude Code, and Claude Desktop configs
    Install,
    /// Remove `veil` from MCP client configs
    Uninstall,
    /// Show which MCP client configs include `veil`
    Status,
}

#[derive(Subcommand)]
enum GuiCommands {
    /// One-command GUI setup: install CA, start proxy daemon, enable login autostart, patch editors
    Enable {
        /// Target editor: cursor | windsurf | vscode | all
        #[arg(default_value = "all")]
        target: String,
        #[arg(long, default_value_t = daemon::DEFAULT_PROXY_PORT)]
        port: u16,
        /// Skip registering proxy autostart on login
        #[arg(long)]
        no_autostart: bool,
    },
    /// Undo `veil gui enable`: restore editors, remove autostart, and stop the proxy daemon
    Disable {
        /// Target editor: cursor | windsurf | vscode | all
        #[arg(default_value = "all")]
        target: String,
        /// Also uninstall the persistent Root CA from the OS trust store
        #[arg(long)]
        remove_ca: bool,
    },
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
enum ConfigCommand {
    /// Show configuration without resolving any secret values
    Show,
    Validate {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SecretCommands {
    /// Store a secret in the OS vault (reads from stdin if --value is omitted)
    #[command(visible_alias = "rotate")]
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(path) = &cli.portable {
        let Ok(path) = std::path::absolute(path) else {
            eprintln!("Cannot resolve portable directory");
            return ExitCode::FAILURE;
        };
        std::env::set_var("VEIL_HOME", path);
    }
    match run_cli(cli) {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("{} {e:#}", ui::red("veil error:"));
            ExitCode::from(1)
        }
    }
}

#[tokio::main]
async fn run_cli(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Run {
            profile,
            offline,
            live_grants,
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
                profile,
                offline,
                live_grants,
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
        Commands::Setup => {
            let cwd = std::env::current_dir()?;
            let (_, project) = VeilConfig::discover(&cwd)?;
            if project.is_none() && !default_veil_home().join("veil.toml").try_exists()? {
                cmd_init(false)?;
            }
            let (cfg, _) = VeilConfig::discover(&cwd)?;
            println!("Project ready. Configured mode is {}.", cfg.sandbox.mode);
            println!("Preview with veil run --dry-run -- <agent>. Start with veil <agent>.");
            println!(
                "Use veil doctor for OS capabilities and veil verify for an offline proxy test."
            );
            Ok(0)
        }
        Commands::Demo => demo::run_demo().await,
        Commands::Dashboard {
            port,
            no_open,
            tray,
        } => dashboard::run(port, no_open, tray).await,
        Commands::Check => cmd_check(),
        Commands::Config {
            action: ConfigCommand::Show,
        } => {
            let cfg = VeilConfig::discover(&std::env::current_dir()?)?.0;
            println!("{}", toml::to_string_pretty(&cfg)?);
            Ok(0)
        }
        Commands::Sessions { json } => {
            let list = control::sessions()?;
            if json {
                println!("{}", serde_json::to_string(&list)?)
            } else {
                if list.is_empty() {
                    println!("No active command sessions.")
                }
                for s in list {
                    println!(
                        "{}  pid={}  {}  {} file(s)  {} key(s)",
                        s.agent,
                        s.pid,
                        s.mode,
                        s.files,
                        s.keys.len()
                    )
                }
            }
            Ok(0)
        }
        Commands::Allow { host, minutes } => {
            control::grant(&host, Some(minutes))?;
            println!(
                "Granted {host} for {minutes} minutes on opted-in proxies. Deny rules still apply."
            );
            Ok(0)
        }
        Commands::Revoke { host } => {
            control::grant(&host, None)?;
            println!("Temporary grant removed for {host}.");
            Ok(0)
        }
        Commands::Uninstall { apply, remove_ca } => {
            println!("Restore managed editors, remove login and shell integration, stop the proxy and remove Veil MCP entries. Remove CA = {remove_ca}. Keep the vault, backups, configuration and executable.");
            if !apply {
                println!("Preview only. Pass --apply to proceed.");
                return Ok(0);
            }
            anyhow::ensure!(
                control::sessions()?.is_empty()
                    && env_mask::count_orphans() == 0
                    && env_mask::count_active_shared_locks() == 0,
                "close sessions and recover pending backups first"
            );
            cmd_gui(GuiCommands::Disable {
                target: "all".into(),
                remove_ca,
            })?;
            cmd_unprotect()?;
            cmd_mcp(Some(McpCommands::Uninstall))
        }
        Commands::Report { tail, json } => {
            let cfg = VeilConfig::discover(&std::env::current_dir()?)?.0;
            let stats = control::report(&read_recent(cfg.audit.path.as_deref(), tail, false)?);
            if json {
                println!("{stats}")
            } else {
                println!("{}", serde_json::to_string_pretty(&stats)?)
            }
            Ok(0)
        }
        Commands::Config {
            action: ConfigCommand::Validate { config },
        } => {
            control::team()?;
            let cfg = if let Some(p) = config {
                VeilConfig::load_file(&p)?
            } else {
                VeilConfig::discover(&std::env::current_dir()?)?.0
            };
            println!(
                "Configuration valid. {} environment file(s), {} secret rule(s).",
                cfg.env_files.len(),
                cfg.secrets.len()
            );
            Ok(0)
        }
        Commands::Status { json } => {
            let (cfg, path) = VeilConfig::discover(&std::env::current_dir()?)?;
            let global = default_veil_home().join("veil.toml");
            let source = path.or_else(|| global.is_file().then_some(global));
            let proxy = daemon::status().map(|s| s.url());
            let locks = env_mask::count_active_shared_locks();
            let orphans = env_mask::count_orphans();
            let trusted = ca::is_ca_trusted();
            if json {
                println!(
                    "{}",
                    serde_json::json!({"config":source,"mode":cfg.sandbox.mode,"proxy":proxy,"ca_trusted":trusted,"active_files":locks,"recovery_pending":orphans})
                );
            } else {
                println!("Config    {}\nMode      {} (configured)\nProxy     {}\nCA trusted  {}\nActive files  {}\nRecovery pending  {}",source.map(|p|p.display().to_string()).unwrap_or("defaults".into()),cfg.sandbox.mode,proxy.as_deref().unwrap_or("stopped"),trusted,locks,orphans);
            }
            Ok(0)
        }
        Commands::Recover { dry_run, export } => {
            if let Some(dir) = export {
                let count = env_mask::export_pending(&dir)?;
                println!("Exported {count} plaintext file(s). Recovery records retained.");
                Ok(0)
            } else {
                cmd_recover(dry_run)
            }
        }
        Commands::Audit {
            follow,
            tail,
            blocked_only,
            json,
        } => cmd_audit(tail, blocked_only, json, follow).await,
        Commands::Secret { action } => cmd_secret(action),
        Commands::Protect { agents } => cmd_protect(agents),
        Commands::Unprotect => cmd_unprotect(),
        Commands::Ca { action } => cmd_ca(action),
        Commands::Proxy { action } => cmd_proxy(action).await,
        Commands::Gui { action } => cmd_gui(action),
        Commands::Mcp { action } => cmd_mcp(action),
        Commands::AppcontainerSetup => cmd_appcontainer_setup(),
        Commands::Update { check, version } => {
            update::run(check, version)?;
            Ok(0)
        }
        Commands::Rollback => {
            update::rollback()?;
            Ok(0)
        }
        Commands::External(cmd) => {
            cmd_run(RunOptions {
                config_path: None,
                profile: Profile::Custom,
                offline: false,
                live_grants: false,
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

#[derive(Clone, Copy, clap::ValueEnum, PartialEq)]
enum Profile {
    Standard,
    Strict,
    Custom,
}
struct RunOptions {
    profile: Profile,
    offline: bool,
    live_grants: bool,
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
        profile,
        offline,
        live_grants,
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

    let strict = profile == Profile::Strict;
    anyhow::ensure!(
        !strict
            || !(allow_all_hosts
                || no_mask_env
                || no_auto_blind
                || live_grants
                || sandbox_override.is_some()),
        "strict profile conflicts with overrides that weaken protection"
    );
    anyhow::ensure!(!strict||cfg!(any(windows,target_os="macos")),"strict requires system network isolation. Use --sandbox appcontainer for Linux filesystem isolation only");
    cfg.egress.temporary_grants |= live_grants;
    control::apply(&mut cfg, &cmd[0], strict, offline)?;
    if profile == Profile::Standard {
        cfg.sandbox.mode = "job".into();
    }
    let mode_str = sandbox_override.as_deref().unwrap_or(&cfg.sandbox.mode);
    let mode = SandboxMode::parse(mode_str)?;
    if mode == SandboxMode::AppContainer && !dry_run {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
        let canonical = fs::canonicalize(&cwd)?;
        let broad = canonical.parent().is_none()
            || home
                .and_then(|h| fs::canonicalize(h).ok())
                .is_some_and(|p| p.starts_with(&canonical));
        anyhow::ensure!(
            !broad,
            "strict mode requires a project directory below the home or filesystem root"
        );
    }
    let session_id = format!("s-{}-{:016x}", now_ms(), rand::random::<u64>());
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
    let mut snapshots = Vec::new();
    let mut sensitive_keys = std::collections::BTreeSet::new();
    let mut resolved_env_files: Vec<PathBuf> = Vec::new();
    for env_file in &cfg.env_files {
        let p = if env_file.is_absolute() {
            env_file.clone()
        } else {
            base_dir.join(env_file)
        };
        if p.try_exists()? {
            anyhow::ensure!(p.is_file(), "{} is not a regular file", p.display());
            let path = fs::canonicalize(&p)?;
            if !resolved_env_files.contains(&path) {
                resolved_env_files.push(path);
            }
        }
    }
    let tx = if resolved_env_files.is_empty()
        || (dry_run && !env_mask::shared_backups_root().exists())
    {
        None
    } else {
        Some(storage::lock("env.lock")?)
    };
    for p in &resolved_env_files {
        let text = env_mask::original_text(p)?;
        for (k, v) in parse_dotenv(&text) {
            if cfg.should_blind_dotenv_entry(&k, &v) {
                sensitive_keys.insert(k.clone());
            }
            dotenv_map.insert(k, v);
        }
        snapshots.push(text);
    }

    let mut entries: Vec<SecretEntry> = Vec::new();
    let mut child_env: BTreeMap<String, String> = std::env::vars_os()
        .map(|(k, v)| {
            let key = k
                .into_string()
                .map_err(|_| anyhow!("environment contains a non-UTF-8 name"))?;
            let value = v
                .into_string()
                .map_err(|_| anyhow!("environment contains a non-UTF-8 value for {key}"))?;
            Ok((key, value))
        })
        .collect::<Result<_>>()?;
    let mut blinded_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // 1. Explicitly configured secrets in veil.toml
    for (key, rule) in &cfg.secrets {
        let resolved = match rule.source.as_deref() {
            Some("vault") => vault::get(key)?.map(|v| (v, "vault")),
            Some("dotenv") => dotenv_map.get(key).cloned().map(|v| (v, "dotenv")),
            Some("env") => std::env::var(key).ok().map(|v| (v, "env")),
            _ => {
                let stored = match vault::get(key) {
                    Ok(stored) => stored,
                    Err(_) if dotenv_map.contains_key(key) || std::env::var_os(key).is_some() => {
                        eprintln!(
                            "veil: vault unavailable for {key}, using a configured local source"
                        );
                        None
                    }
                    Err(e) => return Err(e),
                };
                if let Some(v) = stored {
                    Some((v, "vault"))
                } else if let Some(v) = dotenv_map.get(key).cloned() {
                    Some((v, "dotenv"))
                } else {
                    std::env::var(key).ok().map(|v| (v, "env"))
                }
            }
        };

        if let Some(source) = rule.source.as_deref() {
            anyhow::ensure!(
                resolved.as_ref().is_some_and(|(v, _)| !v.is_empty()),
                "secret {key} missing or empty in selected source {source}"
            );
        }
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
        if blinded_names.contains(&key) || !sensitive_keys.contains(&key) {
            continue;
        }
        let placeholder = BlindEngine::generate_placeholder();
        anyhow::ensure!(
            !val.is_empty(),
            "conflicting dotenv entries for {key}: final value is empty"
        );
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
            if blinded_names.contains(&key)
                || (!looks_sensitive_env_name(&key) && !cfg.custom_sensitive(&key))
            {
                continue;
            }
            if let Some(val) = child_env.get(&key).cloned() {
                if val.is_empty() || (val.len() < 6 && !cfg.custom_sensitive(&key)) {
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
    if mask_enabled {
        for e in &entries {
            if e.source == "dotenv"
                && e.real_value.starts_with("__VEIL_")
                && e.real_value.ends_with("__")
            {
                anyhow::bail!("{} already contains an untracked Veil placeholder. Check veil recover --dry-run and your original .env before retrying",e.env_name);
            }
        }
    }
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
            if cfg.egress.offline {
                "offline (proxy only)".into()
            } else if cfg.egress.allow_all {
                "allow-all (secret-locked)".to_string()
            } else {
                format!("deny-by-default ({} hosts)", cfg.all_allowed_hosts().len())
            }
        );
        println!("  Program             : {}", cmd[0]);
        for path in &resolved_env_files {
            println!("  Environment file    : {}", path.display());
        }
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
        for (path, snapshot) in resolved_env_files.iter().zip(&snapshots) {
            anyhow::ensure!(
                env_mask::original_text(path)? == *snapshot,
                "{} changed during setup, retry",
                path.display()
            );
        }
        env_mask::EnvMaskGuard::apply(&session_id, &resolved_env_files, &placeholder_map)?
    } else {
        None
    };
    drop(tx);
    drop(snapshots);
    // If we joined a live parallel session's `.env` lock, adopt its placeholders so our
    // child env AND proxy wire-injection match the masked `.env` file on disk.
    if let Some(ref guard) = mask_guard {
        for (k, shared_ph) in guard.adopted_placeholders() {
            if let Some(entry) = entries.iter_mut().find(|e| e.env_name == *k) {
                entry.placeholder = shared_ph.clone();
            }
            child_env.insert(k.clone(), shared_ph.clone());
        }
    }
    #[cfg(windows)]
    {
        // Windows environment names are case insensitive. Keep only the masked spelling.
        let keys: std::collections::BTreeSet<_> = entries
            .iter()
            .map(|entry| entry.env_name.to_ascii_uppercase())
            .collect();
        child_env.retain(|key, _| {
            !keys.contains(&key.to_ascii_uppercase()) || blinded_names.contains(key)
        });
    }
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
    struct SessionBundle(PathBuf);
    impl Drop for SessionBundle {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("veil-ca.pem"));
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _bundle = SessionBundle(ca_dir.clone());
    let ca_path = ca_dir.join("veil-ca.pem");
    let existing_bundle = std::env::var_os("SSL_CERT_FILE")
        .or_else(|| std::env::var_os("CURL_CA_BUNDLE"))
        .map(PathBuf::from);
    ca.write_combined_bundle(&ca_path, existing_bundle.as_deref())?;

    let blind = BlindEngine::try_from_entries(entries)?;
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
    let no_proxy = if strict
        || cfg.egress.offline
        || cfg.egress.ceiling.is_some()
        || !cfg.egress.deny.is_empty()
    {
        String::new()
    } else {
        merge_no_proxy(
            child_env
                .get("NO_PROXY")
                .or_else(|| child_env.get("no_proxy"))
                .map(String::as_str),
        )
    };
    #[cfg(windows)]
    child_env.retain(|k, _| {
        !matches!(
            k.to_ascii_uppercase().as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
        )
    });
    child_env.insert("VEIL_ACTIVE".into(), "1".into());
    child_env.insert("VEIL_SESSION_ID".into(), session_id.clone());
    child_env.insert("VEIL_SANDBOX_MODE".into(), mode.as_str().into());
    child_env.insert("HTTP_PROXY".into(), proxy_url.clone());
    child_env.insert("HTTPS_PROXY".into(), proxy_url.clone());
    child_env.insert("ALL_PROXY".into(), proxy_url.clone());
    #[cfg(not(windows))]
    child_env.insert("http_proxy".into(), proxy_url.clone());
    #[cfg(not(windows))]
    child_env.insert("https_proxy".into(), proxy_url.clone());
    child_env.insert("NO_PROXY".into(), no_proxy.clone());
    #[cfg(not(windows))]
    child_env.insert("no_proxy".into(), no_proxy);
    #[cfg(not(windows))]
    child_env.insert("all_proxy".into(), proxy_url.clone());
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
            if cfg.egress.offline {
                "offline (proxy only)".into()
            } else if cfg.egress.allow_all {
                "allow-all (secret-locked)".to_string()
            } else {
                format!(
                    "deny-by-default ({} hosts allowed)",
                    cfg.all_allowed_hosts().len()
                )
            }
        );
    }

    let _session = control::register(
        &ca_dir,
        control::Session {
            agent: control::agent_name(&cmd[0]),
            started: now_ms(),
            pid: std::process::id(),
            mode: mode.as_str().into(),
            files: masked_files,
            keys: blinded_names.into_iter().collect(),
        },
    )?;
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

    // Console interrupts also reach the foreground child. Keep the mask until it exits.
    #[cfg(windows)]
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    #[cfg(windows)]
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let interrupted = async {
        #[cfg(windows)]
        tokio::select! {_=ctrl_break.recv()=>(),_=ctrl_c.recv()=>()}
        #[cfg(unix)]
        {
            sigint.recv().await;
        }
    };
    let mut worker = tokio::task::spawn_blocking(move || spawn_and_wait(&spec));
    let exit_code = tokio::select! {
        result=&mut worker=>result,
        _=interrupted=>worker.await,
    }
    .context("sandbox worker failed")?;
    let restore = mask_guard.map(|g| g.restore()).transpose();
    proxy.shutdown();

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

    restore.context("could not restore environment files. Run veil recover --dry-run")?;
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

    detected_keys.sort();
    detected_keys.dedup();
    let toml_text = generate_starter_toml(&detected_keys);
    toml::from_str::<VeilConfig>(&toml_text)?;
    storage::replace(&target, toml_text.as_bytes())?;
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
        CaCommands::Renew => {
            ca::renew()?;
            println!("New CA created. Use veil ca install to trust it.");
            Ok(0)
        }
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
            anyhow::ensure!(ca::is_ca_trusted(), "could not verify local CA trust");
            println!("{} {msg}", ui::green("veil:"));
            println!("  {}", ui::dim("GUI apps (Cursor, Windsurf, VS Code, Antigravity) will now trust veil's proxy."));
            Ok(0)
        }
        CaCommands::Uninstall => {
            anyhow::ensure!(
                !gui::any_managed_editor()
                    && daemon::status().is_none()
                    && control::sessions()?.is_empty(),
                "close sessions, disable managed editors and stop the proxy before removing the CA"
            );
            let msg = ca::uninstall_ca()?;
            println!("{} {msg}", ui::green("veil:"));
            Ok(0)
        }
        CaCommands::Status => {
            if let Ok(days) = ca::days_remaining() {
                println!("  CA days remaining   : {days}");
                if days <= 30 {
                    println!("  Renewal due. Disable GUI integration before replacing the CA.")
                }
            }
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

fn cmd_mcp(action: Option<McpCommands>) -> Result<i32> {
    match action {
        None => {
            mcp::run_stdio_server()?;
            Ok(0)
        }
        Some(McpCommands::Install) => {
            let updated = mcp::install_mcp_clients()?;
            if updated.is_empty() {
                println!("{}", ui::dim("No supported MCP client configs found."));
            } else {
                for (name, path) in updated {
                    println!(
                        "{} added veil MCP server to {name} ({})",
                        ui::green("veil:"),
                        path.display()
                    );
                }
            }
            Ok(0)
        }
        Some(McpCommands::Uninstall) => {
            let removed = mcp::uninstall_mcp_clients()?;
            if removed.is_empty() {
                println!("{}", ui::dim("No veil MCP entries found."));
            } else {
                for (name, path) in removed {
                    println!(
                        "{} removed veil MCP server from {name} ({})",
                        ui::green("veil:"),
                        path.display()
                    );
                }
            }
            Ok(0)
        }
        Some(McpCommands::Status) => {
            let items = mcp::mcp_clients_status();
            if items.is_empty() {
                println!("{}", ui::dim("No MCP client config files detected."));
            } else {
                for (name, path, configured) in items {
                    let st = if configured {
                        ui::green("configured")
                    } else {
                        ui::dim("not configured")
                    };
                    println!("  {name:<16}: {st} ({})", path.display());
                }
            }
            Ok(0)
        }
    }
}

fn cmd_appcontainer_setup() -> Result<i32> {
    #[cfg(windows)]
    {
        let check = std::process::Command::new("CheckNetIsolation")
            .args(["LoopbackExempt", "-s"])
            .output();
        let active = check.is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .to_ascii_lowercase()
                .contains("veil.sandbox.v1")
        });
        if active {
            println!(
                "{} Windows AppContainer loopback exemption for 'veil.sandbox.v1' is already active.",
                ui::green("veil:")
            );
            return Ok(0);
        }
        println!(
            "{}",
            ui::bold("To allow strict --sandbox appcontainer to reach veil's local proxy:")
        );
        println!("  Run this once in an Administrator PowerShell:");
        println!("    CheckNetIsolation LoopbackExempt -a -n=veil.sandbox.v1");
        println!();
        println!(
            "  {}",
            ui::dim("Remove anytime with: CheckNetIsolation LoopbackExempt -d -n=veil.sandbox.v1")
        );
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        println!(
            "{}",
            ui::dim("appcontainer-setup is only needed on Windows. macOS Seatbelt and Linux Landlock allow localhost proxy access natively.")
        );
        Ok(0)
    }
}

fn cmd_gui(action: GuiCommands) -> Result<i32> {
    let _tx = crate::storage::lock("gui.lock")?;
    match action {
        GuiCommands::Enable {
            target,
            port,
            no_autostart,
        } => {
            let editors = gui::parse_targets(&target)?;
            anyhow::ensure!(port != 0, "choose a nonzero proxy port");
            if !gui::preflight(&editors)? {
                println!("No matching installed GUI editors found.");
                return Ok(0);
            }
            let (_ca, path) = VeilCa::load_or_create_persistent()?;
            if !ca::is_ca_trusted() {
                match ca::install_ca_in_trust_store(&path) {
                    Ok(msg) => println!("{} CA: {msg}", ui::green("veil:")),
                    Err(e) => {
                        return Err(e.context("CA trust required. Editor settings left unchanged"))
                    }
                }
            } else {
                println!("{} CA: already trusted", ui::green("veil:"));
            }

            anyhow::ensure!(ca::is_ca_trusted(), "could not verify CA trust");
            let st = daemon::start_background(port, false)?;
            println!(
                "{} proxy: running at {} (pid {})",
                ui::green("veil:"),
                st.url(),
                st.pid
            );

            if !no_autostart {
                match daemon::install_autostart(st.port) {
                    Ok(msg) => println!("{} autostart: {msg}", ui::green("veil:")),
                    Err(e) => println!("{} autostart skipped: {e:#}", ui::yellow("veil:")),
                }
            }

            let proxy_url = st.url();

            let mut updated = 0usize;
            for ed in editors {
                if let Some(p) = gui::configure_editor(ed, &proxy_url)? {
                    println!(
                        "{} configured {} -> {proxy_url} ({})",
                        ui::green("veil:"),
                        ed.name(),
                        p.display()
                    );
                    updated += 1;
                }
            }
            if updated == 0 {
                println!("{}", ui::dim("No matching installed GUI editors found."));
            } else {
                println!();
                println!(
                    "  {}",
                    ui::dim(
                        "Restart your editor once. Undo everything anytime with: veil gui disable"
                    )
                );
            }
            Ok(0)
        }
        GuiCommands::Disable { target, remove_ca } => {
            let editors = gui::parse_targets(&target)?;
            if remove_ca {
                anyhow::ensure!(
                    control::sessions()?.is_empty(),
                    "close command sessions before removing the CA"
                );
            }
            for ed in editors {
                if let Some(p) = gui::restore_editor(ed)? {
                    println!(
                        "{} restored {} ({})",
                        ui::green("veil:"),
                        ed.name(),
                        p.display()
                    );
                }
            }
            if gui::any_managed_editor() {
                println!(
                    "Other editors still use Veil. Shared proxy, login and CA settings retained."
                );
                return Ok(0);
            }
            if let Some(msg) = daemon::remove_autostart()? {
                println!("{} autostart: {msg}", ui::green("veil:"));
            }
            if daemon::stop()? {
                println!("{} proxy: stopped", ui::green("veil:"));
            }
            if remove_ca {
                let msg = ca::uninstall_ca()?;
                println!("{} CA: {msg}", ui::green("veil:"));
            }
            Ok(0)
        }
        GuiCommands::Configure { target, port } => {
            anyhow::ensure!(port != 0, "choose a nonzero proxy port");
            let proxy_url = format!("http://127.0.0.1:{port}");
            let editors = gui::parse_targets(&target)?;
            gui::preflight(&editors)?;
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

fn cmd_recover(dry_run: bool) -> Result<i32> {
    let restored = env_mask::recover_orphans(dry_run)?;
    if restored.is_empty() {
        println!("{}", ui::dim("No orphaned .env backups found."));
    } else {
        for p in &restored {
            println!(
                "{} {} {}",
                ui::green("veil:"),
                if dry_run { "would restore" } else { "restored" },
                p.display()
            );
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
    println!("  Process controls    : {}", status_badge(caps.job_objects));
    println!("  Low-IL mode         : {}", status_badge(caps.low_il));
    println!(
        "  Strict file mode    : {}",
        status_badge(caps.appcontainer)
    );
    println!("  Notes               : {}", ui::dim(&caps.note));
    println!();

    let (cfg, found) = VeilConfig::discover(&cwd)?;
    println!(
        "  Config              : {}",
        found
            .or_else(|| {
                let g = default_veil_home().join("veil.toml");
                g.is_file().then_some(g)
            })
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none (using safe defaults; run `veil init`)".to_string())
    );
    println!("  Default sandbox     : {}", cfg.sandbox.mode);
    println!(
        "  Default egress      : {}",
        if cfg.egress.offline {
            "offline (proxy only)".into()
        } else if cfg.egress.allow_all {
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
            None => ui::dim("stopped (start with `veil proxy start` or `veil gui enable`)"),
        }
    );
    println!(
        "  Proxy Autostart     : {}",
        if daemon::is_autostart_enabled() {
            ui::green("enabled")
        } else {
            ui::dim("disabled")
        }
    );
    let active_locks = env_mask::count_active_shared_locks();
    if active_locks > 0 {
        println!(
            "  Active .env Locks   : {}",
            ui::cyan(&format!("{active_locks} parallel session lock(s)"))
        );
    }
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
                "Check the effective policy before running. Workspace files can remain accessible even in strict mode."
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

async fn cmd_audit(tail: usize, blocked_only: bool, json: bool, follow: bool) -> Result<i32> {
    use std::io::{BufRead, Seek, SeekFrom};
    let cfg = VeilConfig::discover(&std::env::current_dir()?)?.0;
    let path = cfg
        .audit
        .path
        .unwrap_or_else(|| default_veil_home().join("audit.jsonl"));
    let mut offset = if follow {
        audit::complete_end(&path)?
    } else {
        u64::MAX
    };
    let events = audit::read_until(&path, tail, blocked_only, offset)?;
    if events.is_empty() && !json {
        println!("No audit events recorded yet.")
    }
    for event in events {
        print_event(event, json)?;
    }
    if !follow {
        return Ok(0);
    }
    loop {
        io::stdout().flush()?;
        tokio::select! {_=tokio::signal::ctrl_c()=>break,_=tokio::time::sleep(std::time::Duration::from_millis(400))=>{}}
        if !path.try_exists()? {
            offset = 0;
            continue;
        }
        let mut f = std::io::BufReader::new(fs::File::open(&path)?);
        if f.get_ref().metadata()?.len() < offset {
            offset = 0;
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut line = vec![];
        while f.read_until(b'\n', &mut line)? > 0 {
            if !line.ends_with(b"\n") {
                break;
            }
            offset += line.len() as u64;
            if let Ok(event) = serde_json::from_slice::<audit::AuditEvent>(&line) {
                if !blocked_only || event.blocked {
                    print_event(event, json)?;
                }
            }
            line.clear();
        }
    }
    Ok(0)
}
fn print_event(e: audit::AuditEvent, json: bool) -> Result<()> {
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
    Ok(())
}

fn read_secret(key: &str) -> Result<String> {
    let mut text = String::new();
    if io::stdin().is_terminal() {
        eprint!("Enter secret value for {key} (hidden): ");
        io::stderr().flush()?;
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::*;
            let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode = 0;
            unsafe {
                anyhow::ensure!(
                    GetConsoleMode(input, &mut mode) != 0
                        && SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) != 0,
                    "cannot disable console echo"
                );
            }
            let read = io::stdin().read_line(&mut text);
            unsafe {
                anyhow::ensure!(
                    SetConsoleMode(input, mode) != 0,
                    "cannot restore console echo"
                );
            }
            read?;
        }
        #[cfg(unix)]
        {
            let mut mode = unsafe { std::mem::zeroed::<libc::termios>() };
            anyhow::ensure!(
                unsafe { libc::tcgetattr(0, &mut mode) } == 0,
                "cannot read terminal settings"
            );
            let mut hidden = mode;
            hidden.c_lflag &= !libc::ECHO;
            anyhow::ensure!(
                unsafe { libc::tcsetattr(0, libc::TCSANOW, &hidden) } == 0,
                "cannot hide input"
            );
            let read = io::stdin().read_line(&mut text);
            anyhow::ensure!(
                unsafe { libc::tcsetattr(0, libc::TCSANOW, &mode) } == 0,
                "cannot restore terminal"
            );
            read?;
        }
        eprintln!();
    } else {
        io::stdin().read_to_string(&mut text)?;
    }
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

fn cmd_secret(action: SecretCommands) -> Result<i32> {
    match action {
        SecretCommands::Set { key, value } => {
            let val = match value {
                Some(v) => {
                    eprintln!("veil: --value may appear in command history. Prefer hidden input or stdin.");
                    v
                }
                None => read_secret(&key)?,
            };
            let val = zeroize::Zeroizing::new(val);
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
