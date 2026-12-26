# Veil independent review scope

This document is a handoff for a reviewer. An independent audit is still outstanding.

## Build and environment

Record the source revision, local changes, OS, architecture, Rust version, dependency lockfile and SHA-256 of the binary under review. Use the development checks in README.md. Work with disposable accounts, mock services, synthetic credentials and temporary editor profiles. Keep production certificates, accounts and API keys out of the fixtures.

## Acceptance checks

| Area | Expected behavior |
| --- | --- |
| Desktop install | Cancel leaves settings unchanged. A repeat install recognizes the same build. Conflicting executables and unrelated shortcuts remain intact. |
| Guided setup | An offline check or skip leaves integrations unchanged. A selected editor requires review. Startup stays opt-in. Terminal selection preserves existing Veil wrappers. |
| Authorization | Only the current local dashboard session can change settings. Wrong host, missing keys, foreign origins and malformed input fail safely. |
| App lifecycle | Closing the tray stops the dashboard. Restoring one editor preserves other active integrations. Users can identify when the proxy is down and restore ordinary connectivity. |
| Credentials | Synthetic values remain out of agent output, dashboard responses, logs and reports. Review OS-specific key storage, file permissions, trust removal and rotation. |
| Proxy | Verify permitted destinations and response handling against policy. Document the coverage of binary, streaming, compressed, WebSocket and passthrough traffic. |
| Recovery | Interrupt a synthetic session. Confirm recovery restores unchanged files exactly, preserves conflicting edits and handles simultaneous sessions. |
| Releases | Review source provenance, verification before replacement, upgrade failure behavior and rollback. Distinguish build attestations from Windows code signing. |

## Evidence still needed before broad rollout

- Review desktop and narrow-screen screenshots from the dashboard quality job. Check keyboard focus and screen reader announcements on Windows.
- Collect successful Windows, macOS and Linux CI results for the same revision.
- Use dedicated test accounts for an end-to-end agent request and editor restart. Compare the observed destination and event with the project policy. Check restoration after a reboot.
- Record completed stability reports and the longest sampling gap. Also run a sustained session to measure memory, open handles, responsiveness and recovery on sleep and resume.
- Have an independent reviewer document findings, impact, affected versions and retest results. Share redacted evidence only. Exclude local dashboard links and private configuration.
