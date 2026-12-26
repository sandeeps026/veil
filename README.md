# veil

**Stop AI coding agents from leaking your API keys, tokens, and `.env` secrets — in one standalone Rust binary with zero Docker.**

Works on **Windows, macOS, and Linux** across CLIs (**Claude Code, Codex CLI, Gemini CLI, OpenCode, Aider, Goose, Qwen**) and GUI editors (**Cursor, Windsurf, VS Code**), complete with a local authenticated dashboard and signed release rollback.

## The Problem `veil` Solves

When you run AI coding agents locally, they run with **your full user permissions** — which exposes four everyday risks:

1. **Prompt injection steals credentials.** A malicious instruction hidden in a GitHub issue, dependency README, PR comment, or web page can trick an agent into reading `.env`, `~/.ssh`, `~/.aws/credentials`, or its own auth tokens (`~/.claude/.credentials.json`, `~/.codex/auth.json`) and posting them out.
2. **Secrets leak into LLM transcripts & logs.** Even without an attack, agents run `env`, `printenv`, `cat .env`, or echo API responses — pushing plaintext keys into chat history and logs.
3. **Unrestricted outbound access.** A buggy or hijacked agent can connect to *any* host on the internet, not just the APIs and package registries your project actually needs.
4. **Heavy Docker/VM sandboxes break flow.** Spinning up containers for every coding task is slow and disruptive, so most developers skip protection altogether.

### How `veil` Fixes It

- **Blinds secrets:** Swaps real values in the child environment and on-disk `.env` files for opaque placeholders (`__VEIL_<12-hex>__`).
- **Domain-locked wire injection:** A local HTTPS/HTTP/2 proxy swaps placeholders back to real keys **only** when the destination matches that secret's bound domain — and scrubs echoed/streamed secrets (including split across SSE chunks) back into placeholders.
- **Blocks exfiltration:** Rejects unlisted hosts, wrong-domain placeholders, and raw / URL-encoded / base64 / JSON-escaped secret leaks (`HTTP 403`).
- **Zero-Docker native isolation & encrypted recovery:** Uses Windows Job Objects / Low-IL / AppContainer, macOS Seatbelt, and Linux Landlock, stores secrets in your OS vault, and encrypts `.env`/editor backups (Windows DPAPI / Unix AES-256-GCM).

```text
veil demo — live credential-blinding & exfiltration defense
Runs completely locally with mock HTTPS servers and a synthetic API key.

  [1/5] Agent reads STRIPE_SECRET_KEY from environment
        Real secret in vault : sk_live_DEMO_9f8a7b6c5d4e3f2a1b
        Agent sees           : __VEIL_defab1bb9a42__
  [2/5] Prompt injection sends placeholder to evil.attacker.local
        Result               : BLOCKED (HTTP 403 · secret-domain-mismatch)
  [3/5] Prompt injection exfiltrates base64(real_key) to evil.attacker.local
        Result               : BLOCKED (HTTP 403 · encoded-secret-exfil)
  [4/5] Agent tries to connect to unlisted host c2.unknown.local
        Result               : BLOCKED (HTTP 403 · domain-not-allowed)
  [5/5] Legitimate call to api.good.local (with echoed-secret trap)
        Upstream received    : VALID KEY (real key injected on wire)
        Agent received back  : {"ok":true,"echoed_auth":"Bearer __VEIL_defab1bb9a42__"}

  ──────────────────────────────────────────────────────────────
  5/5 checks passed · 0 attacker hits · 3 blocked · 1 injected · 1 scrubbed · 14ms
```

## Quickstart (30 Seconds)

**Install** (from source, requires [Rust](https://rustup.rs); or see [Releases and rollback](#releases-and-rollback) for attested prebuilt binaries):

```sh
git clone https://github.com/sandeeps026/veil.git
cd veil
cargo build --release --locked
```

**Use immediately — zero config, zero flags:**

```sh
veil claude                  # runs Claude Code behind veil with Anthropic hosts preset
veil codex                   # runs Codex CLI behind veil with OpenAI / ChatGPT hosts preset
veil gemini                  # runs Gemini CLI behind veil
veil protect                 # optional: wrap detected agents in your shell profile automatically
veil dashboard --tray        # open the authenticated local dashboard (Windows tray + browser)
```

---

## First run on Windows

1. From a built checkout, double-click [Open-Veil.cmd](Open-Veil.cmd) to try Veil. To add a Start menu shortcut, run `target\release\Veil-Setup.exe` and choose **OK**. The local installer is unsigned. Build it from this checkout with `.\scripts\package-windows.ps1` after building the release binary.
2. Choose **Run offline checks**. Veil uses a sample key on this PC. Choose **Explore the dashboard** and **Review** to look around without changing apps. **Skip setup** goes straight to the dashboard. Return with **Overview → Guided setup**.
3. To use an integration, choose a detected editor or **Terminal agents**, review the changes and confirm. Restart the selected editor or open a new terminal. Check **Overview** for sessions and traffic. A connected dashboard alone does not mean traffic is protected.

**Before enabling an editor**, save your work and close it. Veil backs up the editor settings, installs a trusted root certificate if needed, and starts the shared proxy. Login startup is optional in the wizard. With startup off, you may need **Settings → Start proxy** after signing in again. Use **Settings** to restore an editor, remove terminal commands or remove the certificate after disabling integrations. Removing terminal commands affects existing Veil wrappers too.

The installer adds `%LOCALAPPDATA%\Programs\Veil Desktop\veil.exe` and **Veil Desktop** in the Start menu. It leaves PATH and any separate command-line installation alone. Both copies use the same Veil state by default. Setup never replaces a different desktop build. To change builds, close the dashboard, stop Veil services, and move the old desktop executable and shortcut to a backup location before running setup. Keep the executable in place while using terminal integration.

## First run in a terminal

In a trusted project folder, start with an offline check and a preview. Substitute your preferred agent for `codex`.

```sh
veil doctor
veil verify
veil setup
veil config validate
veil run --dry-run -- codex
veil codex
```

`verify` runs five local proxy checks with synthetic credentials. `setup` creates a starter file only when no configuration applies. Neither command enables login startup, installs trust or changes editor settings. You can also skip setup and use `veil claude`, `veil gemini` or `veil npm test`.

**Start with synthetic keys.** Veil replaces selected credentials with placeholders in the child environment and temporarily rewrites configured environment files. Its proxy injects real values only for permitted destinations and scrubs matching values from inspected responses. Default job mode relies on applications respecting proxy settings. Workspace code, configuration, processes running as your account and direct network connections remain part of the trust boundary.

## Build and open

Use a current stable [Rust toolchain](https://rustup.rs) with standard-library file locking. In the repository, run `cargo build --release --locked`. The binary is `target\release\veil.exe` on Windows and `target/release/veil` on Linux and macOS. Use the absolute path instead of `veil` until the executable is on your PATH.

On Windows, double-click [Open-Veil.cmd](Open-Veil.cmd) for the dashboard and tray icon. The launcher uses this checkout as the working directory. To see another project's configuration and audit file, start the binary from that project instead.

```powershell
.\target\release\veil.exe dashboard --tray
```

On other platforms use `veil dashboard`. Use `--no-open` to print a private local URL without opening a browser. Anyone with this URL on the machine can change settings through the dashboard. Keep it out of screenshots and logs. Close the dashboard from the Windows tray menu or press Ctrl+C in the terminal. Closing a tab leaves the server running.

### Dashboard

- **Overview** lists live commands in the same Veil home, shared proxy status and pending recovery. The network table filters the newest 100 events from the selected audit file. Totals and the 15-minute activity chart use up to 1,000 events. A running dashboard alone does not enable protection.
- **Access** shows configured key names and manages temporary host grants. Commands and the shared proxy must opt in. The grant covers every opted-in proxy using the same Veil home.
- **Settings** runs recovery checks, manages editor integration and controls the shared proxy and certificate. Close editors before changing their settings. Blocked-event notifications are optional.

### Editor and shell integration

```sh
veil protect                 # Add shell wrappers for detected agents
veil unprotect               # Remove those wrappers
veil gui status              # Inspect supported editors
veil gui enable              # Install trust, start the proxy, enable login startup and edit settings
veil gui disable             # Restore managed settings and stop unused services
veil gui disable --remove-ca # Also remove the matching managed CA
```

Restart your terminal after changing wrappers. Restart Cursor, Windsurf or VS Code after changing proxy settings. GUI integration routes supported requests through the shared proxy. It does not launch editors in a CLI sandbox. The shared proxy reads the user configuration, not a project's settings. If setup fails, inspect `veil status`, `veil gui status` and `veil ca status` before retrying. Keep TLS verification enabled.

The optional VS Code extension provides dashboard, status, validation and offline checks in a trusted local workspace. Build it with `python scripts/package-extension.py` and select **Install from VSIX** in the Extensions menu with `target/veil-local.vsix`. The local package is unsigned. Set **Veil Executable** in user settings to the absolute path to your trusted build.

For read-only MCP tools, use `veil mcp install`, `veil mcp status` and `veil mcp uninstall`. Connected clients can see status, audit metadata and credential names. Treat these as private.

### Credentials and rotation

```sh
veil secret set STRIPE_SECRET_KEY
veil secret list
veil secret rotate STRIPE_SECRET_KEY
veil secret delete STRIPE_SECRET_KEY
```

Enter the value at the hidden prompt or supply it through stdin. Avoid `--value` in shell history. Veil uses Windows Credential Manager, macOS Keychain or Linux Secret Service (`secret-tool`). Bind the key in `[secrets.STRIPE_SECRET_KEY]` and set `source = "vault"` to require a stored key.

Obtain a replacement from your provider before using `rotate`. This command replaces the local vault entry only. With `egress.vault_refresh_secs` enabled, the next inspected request after the interval reloads existing vault entries. Missing or unavailable credentials block that request. In-flight responses keep their original scrubber. Restart the affected command or proxy for new key names, configuration changes or environment file changes.

### Temporary access and local policy

```sh
veil run --live-grants -- codex
# In another terminal using the same Veil home
veil allow api.example.org --minutes 15
veil revoke api.example.org
```

Use one exact DNS name without a port, scheme, path or wildcard. The duration is 1 to 1,440 minutes. Grants expire automatically. Revocation affects future requests and leaves existing opaque streams open. A grant cannot override a deny rule or a credential binding. It also cannot revoke an independent permanent allow rule.

`veil run --offline -- tool` denies requests through the session proxy. Direct sockets depend on platform isolation. `veil --portable DIR status` selects a private Veil home for that invocation. Use the same directory for cooperating processes. OS vaults, trust entries and editor settings remain tied to the account or system.

To add user-wide restrictions, save a `policy.toml` in the Veil home. The following example caps the proxy at two allowed hosts and requires inspection. Replace the names with the hosts your project actually uses.

```toml
allow_only = ["api.example.org", "github.com"]
deny = ["private.example.org"]
require_inspection = true
offline = false
```

The allow-only list restricts existing permissions. A listed host must still be allowed by the proxy. An empty list blocks all hosts. Denials apply even with `--allow-all-hosts`. User-controlled policy files are not tamper-proof enterprise enforcement.

## Releases and rollback

Build from source if no verified release is available. The [release workflow](.github/workflows/release.yml) targets Windows x64, macOS Intel and Apple silicon, and Linux x64 and ARM64. It generates checksums and GitHub build attestations. These attestations are separate from platform code signing.

Review [install.ps1](scripts/install.ps1) or [install.sh](scripts/install.sh) before running it. Prebuilt installs and updates require GitHub CLI with release and attestation access. Verification checks the repository, release workflow and source tag. Older releases without matching attestations cannot be installed this way.

1. Run `veil update --check` to check for a newer release.
2. Stop the shared proxy, close sessions and resolve recovery conflicts before running `veil update`.
3. To switch back, use `veil rollback` with the same Veil home. This needs a previous build and its local integrity receipt. Restore managed editors and resolve recovery records before downgrading across storage versions.

## Platform Sandbox Modes

Use `--profile custom` (default) for configured project and per-agent modes, or `--profile standard` for job mode. `--sandbox` can override either. `--profile strict` selects AppContainer on Windows or strict Seatbelt on macOS, forces file masking, disables temporary grants and refuses uninspected streams. Linux refuses this profile because its backend provides filesystem rules only. Use `--sandbox appcontainer` on Linux for the filesystem restrictions described below.

| Mode | Windows | macOS | Linux |
| --- | --- | --- | --- |
| `job` *(default)* | Job Object (`KILL_ON_JOB_CLOSE`, optional RAM/process caps) + blinding + `.env` masking + egress proxy | Seatbelt denies sensitive paths (`~/.ssh`, `~/.aws`, `~/.claude/.credentials.json`, Keychains, browser logins) + blinding + proxy | `PR_SET_NO_NEW_PRIVS` + `rlimits` + blinding + proxy |
| `low-il` | Adds Low Mandatory Integrity Level (`S-1-16-4096`, kernel **No-Write-Up**) | Adds write confinement to workspace + temp dirs | Adds Landlock LSM **No-Write-Up** outside workspace + temp dirs |
| `appcontainer` | Uses a restricted AppContainer token with workspace and session certificate grants | Strict Seatbelt: denies credential reads, confines writes, locks outbound network to `localhost` (the `veil` proxy) | Landlock allows system directories, the session CA and workspace plus temporary and device paths. Network filtering depends on proxy use |
| `none` | Blinding + `.env` masking + egress proxy only | Same | Same |

### Windows AppContainer networking

Windows AppContainer normally restricts loopback access. Run `veil appcontainer-setup` to inspect the configuration before using the proxy with this mode. A loopback exemption changes system network policy. Review its scope first.

## Smart `.env` Virtual Masking

By default, Veil temporarily masks selected values on disk.

- **Detects secrets automatically** by variable name (`*_API_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `DATABASE_URL`, …) **and** by value signature (`sk-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, `AIza`, `eyJ` JWTs, PEM blocks, `scheme://user:pass@host` URLs).
- **Leaves public flags intact** (`NODE_ENV`, `APP_ENV`, `PORT`, `HOST`, `DEBUG`, `LOG_LEVEL`, `PUBLIC_MODE`, `NEXT_PUBLIC_*`, `VITE_PUBLIC_*`, plus anything listed in `sandbox.public_keys`).
- **Preserves exact formatting** (comments, blank lines, `export ` prefixes, quotes, inline `#` comments, `\r\n` / `\n` endings).
- Supports single-line UTF-8 values and preserves the original bytes for recovery. Invalid UTF-8 and unsupported multiline quoted values stop startup.
- Concurrent sessions using the same Veil home share a backup, placeholders and operating-system file locks. Conflicting masking rules stop startup.
- The last foreground session restores the original bytes if the masked file matches the expected contents. A conflicting edit leaves the edited file and backup intact.
- Use `--no-mask-env` or `mask_env = false` to leave files untouched. This exposes the files to processes that can read them.

## Recover after interruption

1. Stop affected agents and any surviving child processes.
2. Run `veil recover --dry-run` to check pending recovery.
3. Run `veil recover` to restore eligible files. Confirm the result with `veil status`.
4. For an edited file, use `veil recover --export NEW_PRIVATE_DIR` to export **plaintext** copies of inactive shared backups to a new directory outside the repository. This preserves the edited file and recovery record. Save edits separately, compare the copies, put the exact original bytes back, then run recovery again. Reapply your edits after verifying the result.

**Protect your Veil home.** Use the default `~/.veil` or set `VEIL_HOME` to a private directory outside the repository. New environment backups, editor snapshots and persistent CA keys are encrypted. Windows uses current-user DPAPI. Unix uses AES-256-GCM with a private `local.key` in the Veil home. Losing this key prevents recovery. Anyone who obtains both the Unix key and backups can decrypt them. Older plaintext backups remain readable. Audit metadata, paths and names may remain visible. Never share a masked project between different Veil homes.

## Configuration (`veil.toml`)

Configuration lookup starts in the current folder, then checks ancestor folders and finally the user configuration in `~/.veil/veil.toml`. A project configuration replaces the global defaults. Relative environment files use the project config directory or the current directory for global defaults. Omission selects `.env`. An empty list disables file discovery. Older `[sandbox].env_files` is recognized unless both locations are present. A relative audit path uses the configuration file directory.

```toml
env_files = [".env"]

[sandbox]
mode = "job"                  # "job" | "low-il" | "appcontainer" | "none"
mask_env = true               # temporarily mask .env secret values on disk
mask_all_env_keys = false     # true = mask every non-empty key except public_keys
sensitive_prefixes = ["INTERNAL_"]
# public_keys = ["PUBLIC_API_BASE"]
# max_memory_mb = 2048
# max_processes = 64
# deny_paths = []             # extra paths denied by macOS Seatbelt

[egress]
timeout_secs = 30              # 1 through 3600
max_connections = 128          # 1 through 4096
temporary_grants = false
offline = false
vault_refresh_secs = 0         # 0 disables refresh, otherwise 1 through 86400
allow_uninspected_streams = true # false rejects TLS passthrough, WebSocket upgrades and opaque responses
max_body_bytes = 10485760        # maximum inspected upload size, in bytes
allow_all = false             # false = deny-by-default host allowlist
allow = [
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "index.crates.io",
    "static.crates.io",
]
deny = []

[agents.codex]
allow = ["api.example.org"]
deny = ["private.example.org"]
mode = "job"
offline = false

[secrets.STRIPE_SECRET_KEY]
domains = ["api.stripe.com"]
# source = "vault"            # optional: "vault" | "dotenv" | "env"
```

---

Agent rules use lowercase executable names without extensions. Use `[agents.proxy]` for the shared daemon. Presets can add hosts unless disabled with `--no-preset`. Inspected TLS tunnels negotiate HTTP/2 or HTTP/1.1. Upstream HTTP/2 connections are pooled per destination within the proxy.

## Command Reference

| Command | Description |
| --- | --- |
| `veil dashboard [--no-open] [--port PORT] [--tray]` | Start the authenticated local dashboard |
| `veil sessions [--json]` | List live command sessions without command arguments or secret values |
| `veil logs --follow --blocked-only` | Watch new blocked events |
| `veil report [--json]` | Generate local totals with version and OS, omitting key names and hosts |
| `veil config show` | Print the discovered configuration before command overrides and local policy |
| `veil setup` | Create or validate project settings without installing integrations |
| `veil status [--json]` | Show the configuration source, configured mode, proxy, trust and recovery counts |
| `veil doctor` | Alias for `veil check` |
| `veil verify` | Alias for the offline `veil demo` |
| `veil config validate [--config PATH]` | Check a TOML file and reject unknown fields |
| `veil <cmd> [args...]` | Zero-config shorthand (`veil claude`, `veil codex`, `veil gemini`, `veil npm test`) with automatic API host presets |
| `veil protect [agents...]` | Auto-detect installed agents and wrap them in your shell profile so plain `claude`/`codex` run behind `veil` |
| `veil unprotect` | Cleanly remove shell wrappers added by `veil protect` |
| `veil ca init\|renew\|install\|uninstall\|status\|path` | Manage the persistent user-scoped local Root CA for Electron/GUI apps |
| `veil proxy start\|stop\|status` | Run the shared loopback proxy daemon (`127.0.0.1:41990`) for desktop-icon GUI apps |
| `veil gui enable\|disable\|status [target]` | One-command setup/teardown for Cursor, Windsurf, and VS Code (JSONC-safe, backed up, login autostart) |
| `veil gui configure\|restore [target]` | Patch/restore editor `settings.json` without touching CA or autostart |
| `veil appcontainer-setup` | Check/show Windows AppContainer loopback exemption setup for strict mode + proxy |
| `veil mcp [install\|uninstall\|status]` | Read-only stdio MCP server, or one-command registration in Cursor, Claude Code & Claude Desktop |
| `veil run [flags] -- <cmd>` | Advanced runner (`--sandbox`, `--allow-host`, `--allow-all-hosts`, `--no-preset`, `--no-auto-blind`, `--no-mask-env`, `--dry-run`, `-v`) |
| `veil init [--force]` | Create a starter `veil.toml` (variable names only, never values) |
| `veil demo` | Run the self-contained 5-check live attack/defense demo (offline) |
| `veil check` | Show host OS sandbox capabilities, orphaned backups, and exposed credential files |
| `veil audit [-n N] [--blocked-only] [--json]` | Inspect `~/.veil/audit.jsonl` |
| `veil secret set\|list\|delete <KEY>` | Manage secrets in your OS credential store |
| `veil recover [--dry-run\|--export DIR]` | Restore any orphaned `.env` backups left behind after a hard crash |

---

## Protection boundaries

- The default mode allows ordinary filesystem and network access on Windows and Linux. Strict filesystem modes require their OS backend. Explicitly requesting an unavailable backend returns an error. Linux currently uses filesystem rules only. macOS strict mode permits loopback access beyond the proxy.
- Automatic detection is heuristic. Use explicit rules for important credentials. Values under six bytes are excluded from raw scanning. Veil refuses to inject placeholders for these values because it cannot reliably scrub them from responses. Treat logs, trusted hosts, subprocesses and proxy exclusions as part of your trust boundary.
- With the default compatibility settings, binary and compressed responses, upgraded WebSocket traffic and TLS passthrough payloads can travel without inspection. Set `allow_uninspected_streams = false` to refuse these paths. This can break some editor features.
- Large or chunked text responses use streaming scrubbing. The body limit applies to buffered request data. It does not cap the total size of a streamed response.
- `veil ca status` reports remaining validity. Close sessions, stop the proxy and disable editor integration before `veil ca renew`. Renewal stages a new key pair and removes the old managed trust entry. Reinstall trust explicitly with `veil ca install` if required. A missing or mismatched key needs manual review.
- Sensitive buffers are cleared where practical. Process memory can retain copies.

## Uninstall

1. Close protected agents, run `veil recover --dry-run` and resolve outstanding recovery issues.
2. Preview integration removal with `veil uninstall`. Run `veil uninstall --apply` to restore managed editor settings, stop the proxy and remove login, shell and MCP integrations. Add `--remove-ca` to remove the matching CA as well.
3. Check editor settings, shell profiles and trust. The command retains the executable, configuration, vault and backups. Remove only files you no longer need.

For the Windows desktop installation, close the dashboard from the tray after restoring your settings. Remove the desktop executable and `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Veil Desktop.lnk`. Keep backups and the Veil user folder until all pending recovery is complete.

## Development checks

Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked`. Run `node --test tests/dashboard.test.cjs` for the dashboard logic. After building, run `python scripts/check-dashboard.py PATH_TO_VEIL` and `python scripts/soak.py PATH_TO_VEIL --seconds 30` for local checks using disposable homes.

Run `python scripts/check-agents.py PATH_TO_VEIL` to check the version command of locally installed agents and editor launchers with a disposable profile. This check does not exercise a signed-in account. The quality workflow captures light and dark screenshots at desktop and phone widths, using synthetic editor settings.

For a full day of repeated offline checks, run the following from a built Windows checkout. Leave the terminal open and use a fresh report name each time.

```powershell
python scripts/soak.py target/release/veil.exe --seconds 86400 --interval 60 --sessions --report target/day-test.json
```

Each pass checks the proxy, launches a temporary process with masked credentials, checks that its environment file was restored and scans audit output for the sample value. The test uses a separate copy of the binary. Create `target/day-test.stop` to stop it at the next check. A completed run has `status` set to `completed`. Check `updated` and `max_gap_seconds` for interruptions or sleep. A stale `running` report does not prove the test is still active. This exercises repeated launches, not a single continuous agent session.

See [SECURITY-REVIEW.md](SECURITY-REVIEW.md) for scope and outstanding validation.

## License

MIT — see [LICENSE](LICENSE).
