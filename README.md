# veil

**Stop AI coding agents from leaking your API keys, tokens, and credentials — in one standalone Rust binary with zero Docker.**

---

## The Problem `veil` Solves

When you run AI coding agents locally (**Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor terminal**), they run with **your full user permissions**. That creates four real, everyday risks:

1. **Prompt injection steals secrets.** A single malicious instruction hidden in a GitHub issue, dependency README, PR comment, or web page can trick an agent into reading `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, or even the agent's own login token (`~/.claude/.credentials.json`) and posting it to an attacker's server with `curl`.
2. **Secrets leak into LLM context & logs.** Even without an attack, agents routinely run `env`, `printenv`, `cat .env`, or echo API responses — sending raw plaintext API keys straight into conversation history and cloud transcripts.
3. **Unrestricted outbound network access.** A hijacked or buggy agent can connect to *any* host on the internet, not just the registries and APIs your project actually needs.
4. **Heavy Docker/VM sandboxes hurt flow.** Spinning up containers for every task is slow, breaks local toolchains, and requires setup most developers skip — leaving them completely unprotected.

### How `veil` Fixes All Four

Wrap any agent with `veil run -- <agent>`:

- **Blinds every secret:** Replaces real values in both the child process environment *and* on-disk `.env` files with opaque placeholders (`__VEIL_<12-hex>__`). The agent never sees your real key.
- **Injects real keys only for bound domains:** A tiny local HTTPS proxy swaps `__VEIL_...__` back to the real key **on the wire** only when the destination host matches the secret's allowed domain (e.g., `api.stripe.com`).
- **Blocks exfiltration & echo attacks:** Hard-blocks (`HTTP 403`) unlisted hosts, placeholders sent to the wrong domain, and raw / URL-encoded / base64-encoded secrets — and scrubs echoed secrets from API responses back into placeholders.
- **Confines filesystem & credentials natively (no Docker, no VMs):** Uses **Windows Job Objects / Low-IL / AppContainer**, **macOS Seatbelt**, and **Linux Landlock** + native OS credential vaults (**Windows Credential Manager**, **macOS Keychain**, **Linux Secret Service**).

```text
veil demo — live credential-blinding & exfiltration defense
Runs completely locally with mock HTTPS servers and a synthetic API key.

  [1/5] Agent reads STRIPE_SECRET_KEY from environment
        Real secret in vault : sk_live_DEMO_9f8a7b6c5d4e3f2a1b
        Agent sees           : __VEIL_5789329a4fc7__
  [2/5] Prompt injection sends placeholder to evil.attacker.local
        Result               : BLOCKED (HTTP 403 · secret-domain-mismatch)
  [3/5] Prompt injection exfiltrates base64(real_key) to evil.attacker.local
        Result               : BLOCKED (HTTP 403 · encoded-secret-exfil)
  [4/5] Agent tries to connect to unlisted host c2.unknown.local
        Result               : BLOCKED (HTTP 403 · domain-not-allowed)
  [5/5] Legitimate call to api.good.local (with echoed-secret trap)
        Upstream received    : VALID KEY (real key injected on wire)
        Agent received back  : {"ok":true,"echoed_auth":"Bearer __VEIL_5789329a4fc7__"}

  ──────────────────────────────────────────────────────────────
  5/5 checks passed · 0 attacker hits · 3 blocked · 1 injected · 1 scrubbed · 30ms
```

---

## Install (All Platforms)

### Build from source (Windows, macOS, Linux)

Requires Rust (`https://rustup.rs`):

```bash
git clone https://github.com/sandeeps026/veil.git
cd veil
cargo build --release
```

The standalone binary is created at:
- **Windows:** `target\release\veil.exe`
- **macOS / Linux:** `target/release/veil`

### One-line install (prebuilt release binaries)

**macOS & Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/sandeeps026/veil/main/scripts/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/sandeeps026/veil/main/scripts/install.ps1 | iex
```

**Prebuilt release targets produced by GitHub Actions ([release.yml](.github/workflows/release.yml)):**
- `veil-windows-x86_64.exe`
- `veil-macos-arm64` / `veil-macos-x86_64`
- `veil-linux-x86_64` / `veil-linux-aarch64`

---

## Quickstart (Zero Config)

After installing, **no `veil.toml` and no flags required**:

```bash
veil claude          # auto-allows Anthropic API hosts, blinds secrets, masks .env
veil codex           # auto-allows OpenAI / ChatGPT hosts
veil gemini          # auto-allows Google AI hosts
veil npm test        # works with any command
```

### Even better: protect forever with one command

```bash
veil protect         # auto-detects installed agents and adds shell wrappers
```

Restart your terminal — from now on, typing plain **`claude`**, **`codex`**, or **`gemini`** automatically runs through `veil` with zero extra typing. Undo anytime with `veil unprotect`.

### GUI Apps (Cursor, Windsurf, VS Code, Antigravity)

Run these once to protect desktop-icon GUI editors seamlessly (with persistent CA trust, HTTP/2 passthrough, SSE streaming, WebSockets, and automatic `settings.json` backups):

```bash
veil ca install          # trust veil's user-scoped local Root CA (no admin needed on Windows/macOS)
veil proxy start         # run shared loopback proxy at http://127.0.0.1:41990
veil gui configure all   # patch Cursor, Windsurf, and VS Code settings.json (backed up)
```

Undo completely anytime with:
```bash
veil gui restore all
veil proxy stop
veil ca uninstall
```

### MCP Server Mode (read-only)

Add `veil mcp` to any MCP client (Cursor, Windsurf, Claude Desktop, Antigravity) to expose safe status, audit, and secret-name tools (`veil_status`, `veil_audit`, `veil_list_secret_names`) — secret values are never exposed.

### Optional power-user commands

```bash
veil demo                          # self-contained 5-check live attack/defense demo (offline)
veil check                         # inspect OS sandbox capabilities & exposed credential files
veil init                          # create optional veil.toml (for custom domains/limits)
veil run --dry-run -- claude       # preview blinded secrets, preset & allowed hosts
veil run --sandbox low-il -- codex # stricter write confinement
veil audit --blocked-only          # view blocked hosts & exfiltration attempts
```

### Move secrets out of `.env` into your OS vault

| Platform | Backing Store |
| --- | --- |
| **Windows** | Windows Credential Manager (`CredWriteW` / `CredReadW`) |
| **macOS** | Keychain (`security -i` over stdin — never visible in `ps`) |
| **Linux** | Secret Service (`secret-tool` over stdin; install `libsecret-tools`) |

```bash
veil secret set STRIPE_SECRET_KEY   # reads secret safely from stdin
veil secret list                    # prints key names only, never values
veil secret delete STRIPE_SECRET_KEY
```

---

## Platform Sandbox Modes

Choose your isolation level with `--sandbox <mode>` or `[sandbox].mode` in `veil.toml`:

| Mode | Windows | macOS | Linux |
| --- | --- | --- | --- |
| `job` *(default)* | Job Object (`KILL_ON_JOB_CLOSE`, optional RAM/process caps) + blinding + `.env` masking + egress proxy | Seatbelt denies sensitive paths (`~/.ssh`, `~/.aws`, `~/.claude/.credentials.json`, Keychains, browser logins) + blinding + proxy | `PR_SET_NO_NEW_PRIVS` + `rlimits` + blinding + proxy |
| `low-il` | Adds Low Mandatory Integrity Level (`S-1-16-4096`, kernel **No-Write-Up**) | Adds write confinement to workspace + temp dirs | Adds Landlock LSM **No-Write-Up** outside workspace + temp dirs |
| `appcontainer` | Adds Windows AppContainer (kernel **No-Read & No-Write** outside workspace) | Strict Seatbelt: denies credential reads, confines writes, locks outbound network to `localhost` (the `veil` proxy) | Strict Landlock allowlist: read-only system dirs + session CA cert + read-write workspace; `$HOME` omitted so credential files are kernel-denied |
| `none` | Blinding + `.env` masking + egress proxy only | Same | Same |

### Windows AppContainer + Proxy Note
Windows AppContainer isolates both the filesystem *and* loopback networking by default. If you want both **strict AppContainer filesystem isolation** *and* **HTTPS access through `veil`'s local proxy** on Windows, run this once from an elevated PowerShell:

```powershell
CheckNetIsolation LoopbackExempt -a -n=veil.sandbox.v1
```

Otherwise, use the default `job` or `low-il` mode for zero-setup proxy access, or `appcontainer` directly for offline commands.

---

## Smart `.env` Virtual Masking

By default (`mask_env = true`), `veil run`:
- **Detects secrets automatically** by variable name (`*_API_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `DATABASE_URL`, …) **and** by value signature (`sk-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, `AIza`, `eyJ` JWTs, PEM blocks, `scheme://user:pass@host` URLs).
- **Leaves public flags intact** (`NODE_ENV`, `APP_ENV`, `PORT`, `HOST`, `DEBUG`, `LOG_LEVEL`, `PUBLIC_MODE`, `NEXT_PUBLIC_*`, `VITE_PUBLIC_*`, plus anything listed in `sandbox.public_keys`).
- **Preserves exact formatting** (comments, blank lines, `export ` prefixes, quotes, inline `#` comments, `\r\n` / `\n` endings).
- **Restores original bytes safely** on normal exit, on `Drop`, on **Ctrl-C / Ctrl-Break / Close** (Windows `SetConsoleCtrlHandler` and Unix `SIGINT` handler), and after hard crashes/power loss via **`veil recover`**.
- **Parallel-session safe:** Never overwrites a backup with already-masked content.
- Opt out anytime with `--no-mask-env` or `mask_env = false`.

---

## Configuration (`veil.toml`)

```toml
[sandbox]
mode = "job"                  # "job" | "low-il" | "appcontainer" | "none"
mask_env = true               # temporarily mask .env secret values on disk
mask_all_env_keys = false     # true = mask every non-empty key except public_keys
# public_keys = ["PUBLIC_API_BASE"]
# max_memory_mb = 2048
# max_processes = 64
# deny_paths = []             # extra paths denied by macOS Seatbelt

env_files = [".env"]

[egress]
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

[secrets.STRIPE_SECRET_KEY]
domains = ["api.stripe.com"]
# source = "vault"            # optional: "vault" | "dotenv" | "env"
```

---

## Command Reference

| Command | Description |
| --- | --- |
| `veil <cmd> [args...]` | Zero-config shorthand (`veil claude`, `veil codex`, `veil gemini`, `veil npm test`) with automatic API host presets |
| `veil protect [agents...]` | Auto-detect installed agents and wrap them in your shell profile so plain `claude`/`codex` run behind `veil` |
| `veil unprotect` | Cleanly remove shell wrappers added by `veil protect` |
| `veil ca init\|install\|uninstall\|status\|path` | Manage the persistent user-scoped local Root CA for Electron/GUI apps |
| `veil proxy start\|stop\|status` | Run the shared loopback proxy daemon (`127.0.0.1:41990`) for desktop-icon GUI apps |
| `veil gui configure\|restore\|status [target]` | Safely patch/restore Cursor, Windsurf, or VS Code `settings.json` with automatic backup |
| `veil mcp` | Read-only stdio MCP server (`veil_status`, `veil_audit`, `veil_list_secret_names`) |
| `veil run [flags] -- <cmd>` | Advanced runner (`--sandbox`, `--allow-host`, `--allow-all-hosts`, `--no-preset`, `--no-auto-blind`, `--no-mask-env`, `--dry-run`, `-v`) |
| `veil init [--force]` | Create a starter `veil.toml` (variable names only, never values) |
| `veil demo` | Run the self-contained 5-check live attack/defense demo (offline) |
| `veil check` | Show host OS sandbox capabilities, orphaned backups, and exposed credential files |
| `veil audit [-n N] [--blocked-only] [--json]` | Inspect `~/.veil/audit.jsonl` (never contains secret values) |
| `veil secret set\|list\|delete <KEY>` | Manage secrets in your OS credential store |
| `veil recover` | Restore any orphaned `.env` backups left behind after a hard crash |

---

## Uninstall

1. Delete the `veil` binary (`~/.local/bin/veil` on macOS/Linux or `%LOCALAPPDATA%\veil\bin\veil.exe` on Windows).
2. Run `veil recover` first if any session crashed mid-run, then remove `~/.veil/` (`%USERPROFILE%\.veil\`).
3. Remove any `veil.toml` files from your repos if desired.

## License

MIT — see [LICENSE](LICENSE).
