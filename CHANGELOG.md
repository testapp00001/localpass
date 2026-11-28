# Changelog

All notable changes to LocalPass. Generated from commit messages (Conventional Commits) by git-cliff.

## 0.4.0 - 2026-11-28

### Added
- **recovery:** Commands, app reactions and CLI (9.2 task 3c-1)
- **recovery:** Vault recovery screens (9.2 task 3c-2)


### Documentation
- Record v0.3.0 release and artifact verification
- Clarify the v0.4.0 release decision


### Fixed
- **app:** Lock on screen lock and sleep, clear own clipboard, atomic forget (9.3a)


### Maintenance
- **deps:** Update extension dev tooling for advisories
- **e2e:** Vault recovery in the running app (9.2 task 3d)
- **e2e:** Close the panel reliably in run.ts 5b; handoff for a new session
- **e2e:** Wait for the closed panel in passkeys.ts step 2
- Verify passkey sign-ins before and after vault replacement (9.8)
- **e2e:** Update harnesses for protocol 2 and save the real browser keys (9.8)
- Prepare v0.4.0 (9.8)
- **e2e:** Fix the Windows browser disconnect check
- **windows:** Compare canonical ACL descriptors


### Other
- Merge pull request #3 from testapp00001/phase9/audit-remediation

Phase 9 audit remediation and LocalPass 0.4.0


### Security
- Checkpoint initial audit fixes and Windows handoff
- Vault format 2, authenticated sync and lossless backup v2
- Vault recovery on the initiating device (9.2 task 3a)
- Survivor review and import after a recovery (9.2 task 3b)
- Bind broker approvals to their request and session (9.3b)
- Broker protocol v2 with Noise transport, Rust side (9.3c-1)
- Extension and pairing screens on broker protocol v2 (9.3c-2)
- Bind the popup's fill to the page's own document (9.4a)
- Remembered fills per site, no save check before consent (9.4b-1)
- Keep waiting saves in a queue, capture real submits only (9.4b-2)
- No early passkey fallback, hosts keep their right end (9.4c)
- Isolate Android autofill forms (9.5a)
- Harden Android clipboard, screen lock and backup (9.5)
- Bound imports and protect sensitive file writes (9.6)
- Redact routine logs (9.6)
- Bound LAN discovery and outbound sync (9.6)
- Minimize app secret exposure and bind file selections (9.7)
- Count the genesis record in pairing proofs (9.8)
- **deps:** Update cookie and url to patched releases


## 0.3.0 - 2026-11-15

### Added
- **extension:** Firefox decision window closes with Esc and on a click outside
- **app:** Secure notes stay hidden until shown
- **app:** Read a 2FA setup QR from a picture on desktop
- Find duplicate logins and move the extra copies to trash
- Use Firefox toolbar picker and retire file storage
- Unify browser panels and improve Linux integration


### Documentation
- Phase 7 plan, handoff and the agent and plan-history rules
- Record the Windows checks of 7.1 and 7.4 and set up passkeys at the PC itself


### Fixed
- **ci:** Locate broker helper with newer Cargo layouts
- **ci:** Isolate extension test files
- **ci:** Support Windows helper paths and deadline assertions


### Maintenance
- Faster Rust builds, no debug info for dependencies and only the shipped Android ABIs
- Link with rust-lld.exe on Windows


### Other
- Merge pull request #1 from testapp00001/phase7

Bring Phase 7 vault tools and Phase 8 browser experience into main


## 0.2.2 - 2026-10-31

### Added
- Run LocalPass on Fedora Linux
- **extension:** Firefox build, CI and release jobs for Fedora


### Documentation
- Note the v0.2.1 draft release in the Phase 6 handoff


### Fixed
- **app:** Keep the master-password check code off Windows and Android where unused
- **app:** Follow the app theme in native controls, so dark selects are readable on Linux


### Maintenance
- Use the sdkmanager name of the Android 37 platform


## 0.2.0 - 2026-10-25

### Maintenance
- Release 0.2.0 builds, uninstall cleanup and installer smoke test (Phase 5.4-5.5)
- GitHub Actions CI and release workflow, changelog and Releases link
- Check files out with LF line endings
- Run every test binary and print the runner OS version
- Run the passkey-plugin tests only where Windows implements the API
- Put each changelog entry on its own line


### Other
- Shared core, sync, extension, passkeys, Android and Windows providers, Phase 5 hardening


