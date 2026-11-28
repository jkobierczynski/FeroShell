# FeroShell — Project Brief for Hermes

> **Name:** FeroShell.
> **Licence:** Apache License 2.0 (both `feroshell` and `fero-core`).
> **Owner / reviewer:** Jurgen (`jkobierczynski` on GitHub).
> **Builder:** Hermes Agent, running as user `hermes` on the VPS.

---

## 1. What to build

FeroShell is a **cross-platform SSH client written in Rust** for **Windows, Linux and macOS**, with **one UI codebase** for all three platforms.

It is a sibling of **FeroSSH**. FeroSSH is a separate, Windows-only app with a native Win32 GUI that runs inside an AppContainer sandbox. Jurgen builds and maintains FeroSSH himself. **FeroShell does not replace FeroSSH.** Both apps share a common core library, `fero-core`.

Tagline family: *"Secure connections. Forged in Rust."*

---

## 2. Repositories and scope

| Repo | Purpose | Your access |
|---|---|---|
| `jkobierczynski/feroshell` | The FeroShell application | Write (branches + PRs) |
| `jkobierczynski/fero-core` | Shared core library used by FeroShell **and** FeroSSH | Write (branches + PRs only, `main` is protected) |
| `jkobierczynski/FeroSSH` | The Win32 sibling | **Do not modify.** You may read it for reference only. |

**Rules:**

- Work only inside these repos and `/home/hermes/projects/`. Do not touch anything else on the system.
- Never push to `main`. Work on branches named `hermes/<topic>` and open a pull request for every change.
- Changes to `fero-core` need extra care: they must not break FeroSSH's requirements (see §4). Explain in the PR description how a change affects FeroSSH.
- Keep commits small, with clear messages.

---

## 3. Goals and non-goals

### Goals

- **Smallest and most secure** multi-terminal SSH client on all three platforms.
- **Single binary per platform. No runtime to install** (no .NET, JVM, Electron, Python or WebView).
- **Minimalist UI:** a menu bar on top as the only fixed chrome. Optional draggable icon/tool bars and an optional side pane (settings, session manager, SFTP browser), all hidden by default.
- Multiple terminals in **tabs** (splits later).
- **tmux awareness** through tmux control mode (`tmux -CC`), with tmux panes mapped to native tabs and splits.
- **SFTP file transfer** with a browser in the side pane and drag-and-drop upload.
- A good terminal: correct VT/xterm emulation, 256 colours and truecolour, scrollback, mouse reporting, bracketed paste, Unicode and wide characters.

### Non-goals (for now)

- No RDP or VNC viewer.
- No web or Electron frontend.
- No custom transport (FeroStream / SSH3) in this phase. Keep the core's transport layer pluggable so it can be added later.
- No telemetry of any kind.

---

## 4. Architecture

A Cargo workspace in `feroshell`, depending on `fero-core`:

```
fero-core/                     (separate repo, shared with FeroSSH)
  ├─ ssh        russh-based connections, auth, channels, port forwarding
  ├─ sftp       russh-sftp, transfers with resume and progress
  ├─ term       VT parsing + screen grid (alacritty_terminal)
  ├─ tmux       tmux control-mode client
  ├─ hostkeys   known_hosts handling, strict verification
  ├─ config     session/profile model (serde)
  └─ traits     storage, secrets, agent and clock abstractions

feroshell/
  ├─ crates/app        the UI (toolkit chosen in phase 2)
  ├─ crates/platform   per-OS implementations of fero-core traits
  └─ docs/
```

### Hard requirements for `fero-core`

`fero-core` must stay usable from FeroSSH, which runs inside a **Windows AppContainer**:

1. **No UI dependencies** and no dependency on any GUI toolkit.
2. **No hard-coded filesystem paths.** Config, `known_hosts`, keys and logs go through traits that the app implements. FeroSSH maps these to AppContainer storage, and FeroShell maps them to `~/.ssh`, XDG directories, `%APPDATA%` or `~/Library`.
3. **No spawning of processes or external binaries** (no `ssh`, `ssh-agent`, `sh`).
4. **SSH agent access through an abstraction:** a Windows OpenSSH named pipe or Pageant, and `SSH_AUTH_SOCK` on Unix. Implementations live in the app or platform crate, not in the core.
5. **Networking only through what the caller provides** (a connector trait), so FeroSSH can keep its AppContainer network capabilities tight.
6. **Pure-Rust crypto backend. No C or C++ build dependencies** unless Jurgen approves.
7. **No `unsafe`** without a written justification in the code and the PR.

---

## 5. Security requirements

- **Modern cryptography only:** ed25519 or ECDSA host and user keys, chacha20-poly1305 or AES-GCM, curve25519 key exchange, and post-quantum hybrid key exchange where russh supports it. Legacy algorithms (ssh-rsa with SHA-1, CBC ciphers, DH group1) are off by default.
- **Strict host key verification.** If the key is unknown, show its fingerprint and ask. If the key has changed, block the connection with a clear warning and offer no "just connect" shortcut.
- **No stored passwords.** Prefer the agent, key files and hardware keys (FIDO2 `sk-` keys). If a secret has to be remembered, use the OS keychain (Windows Credential Manager, macOS Keychain, Secret Service on Linux) through the secrets trait.
- Zero secrets in memory after use where practical (`zeroize`).
- **Sanitise untrusted terminal output.** Treat OSC sequences, hyperlinks, clipboard writes (OSC 52) and window-title changes from the server as untrusted. Clipboard writes are off by default.
- **Sanitise strings from the server** before they reach dialogs, including Unicode bidi and control characters.
- Run `cargo audit` and `cargo deny` in CI. `cargo deny` must enforce a licence allowlist compatible with Apache-2.0 (Apache-2.0, MIT, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, MPL-2.0 for unmodified dependencies). **No GPL, LGPL or AGPL dependencies.** Keep the dependency count low and justify every new crate in its PR.

---

## 6. UI toolkit decision (phase 2)

Two candidates are to be compared:

- **egui**: consistency with Jurgen's FeroTRX project, pure Rust, mature.
- **gpui** (from Zed): strongest terminal text rendering, since Zed's terminal is built on gpui plus alacritty_terminal.

Build a small prototype for **each** that shows one working SSH terminal with:

- connect with key or agent and host key prompt
- window resize (PTY resize sent to the server)
- scrollback
- colours (256 and truecolour)
- copy and paste
- typing `htop`, `vim` and `tmux` works correctly

Then write `docs/ui-decision.md` comparing:

| Criterion | egui | gpui |
|---|---|---|
| Text rendering quality (hinting, subpixel, DPI scaling) | | |
| Input latency and smoothness under heavy output (`cat` of a large file) | | |
| Windows / macOS / Linux maturity (IME, accessibility, HiDPI, multi-monitor) | | |
| Binary size and memory use | | |
| API stability and licence | | |
| Effort to implement menu bar, dockable bars, side pane | | |

Include Linux screenshots made with Xvfb, and the CI release artifacts for all three platforms.

**STOP after phase 2 and wait for Jurgen's decision.** Do not continue with either toolkit until he has chosen.

---

## 7. Phases and definition of done

### Phase 0: Setup
- Workspace layout in both repos, README, `CONTRIBUTING.md`, `SECURITY.md`.
- Licence: **Apache License 2.0** for both `feroshell` and `fero-core`. Add `LICENSE` (full Apache-2.0 text) and `NOTICE`, set `license = "Apache-2.0"` in every `Cargo.toml`, and add an SPDX header (`// SPDX-License-Identifier: Apache-2.0`) to source files.
- GitHub Actions CI on **ubuntu-latest, macos-latest and windows-latest**: build, `cargo fmt --check`, `cargo clippy -D warnings`, tests, `cargo audit`, `cargo deny`.
- **Done when:** CI is green on all three platforms for an empty workspace.

### Phase 1: `fero-core`
- SSH connect with password, key, agent and keyboard-interactive auth; host key verification; PTY shell channel; window-change; exec channel.
- Terminal grid via alacritty_terminal, fed by the SSH channel.
- `known_hosts` read and write through the storage trait.
- **Tests:** unit tests, plus integration tests against a real OpenSSH server (run a user-level `sshd` on a high port, or a container in CI).
- **Done when:** a headless example binary connects to a test server, runs `uname -a` and prints the rendered screen grid. All tests pass on all three CI runners.

### Phase 2: UI spike
- As described in §6.
- **Done when:** `docs/ui-decision.md` exists with screenshots and artifacts, and a PR is open. **Then stop.**

### Phase 3: MVP (after the toolkit decision)
- Menu bar, tabs, session manager in the side pane, settings, host key dialogs, keychain integration.
- **Done when:** Jurgen can install a release build on Windows, Linux and macOS and do a full day of normal SSH work with it.

### Phase 4: SFTP
- Side-pane browser, upload and download with progress and resume, drag-and-drop.

### Phase 5: tmux control mode
- `tmux -CC` integration with panes as native tabs and splits, and reattach after reconnect.

### Later
- Port forwarding UI, jump hosts (ProxyJump), session logging for audit trails, broadcast input to multiple sessions, serial console.

---

## 8. Environment and constraints

- You run as Linux user **`hermes`**, **without sudo**. Install toolchains in your home directory (rustup, cargo). If something needs root (system packages), **stop and ask Jurgen**. Do not try to work around it.
- The VPS is **headless**. Test Linux UI with **Xvfb** (`xvfb-run`) and screenshots. macOS and Windows are verified only through GitHub Actions and Jurgen's own testing.
- GitHub access is through **deploy keys**, one per repo, with SSH host aliases `github-feroshell` and `github-fero-core`.
- Clone URLs:
  - `git@github-feroshell:jkobierczynski/feroshell.git`
  - `git@github-fero-core:jkobierczynski/fero-core.git`

---

## 9. Working agreements

- **Ask before:**
  - adding a dependency that needs a C or C++ toolchain, or pulls in a large dependency tree
  - any change to `fero-core`'s public API that FeroSSH would have to adapt to
  - anything outside the two repos
- **Report** at the end of each phase: what was built, what was tested, what is still open, and any risks. Keep it short.
- When stuck for more than about 30 minutes on the same problem, stop and write down what you tried, rather than going around in circles.
- Prefer boring, well-maintained crates over clever ones.
- Every PR has a description of what changed, why, how it was tested, and what it means for FeroSSH (if it touches `fero-core`).

---

## 10. Open questions for Jurgen

1. Should `fero-core` be seeded from code that already exists in FeroSSH, or start fresh and have FeroSSH migrate to it later?
2. Minimum supported OS versions (for example Windows 10 22H2+, macOS 13+, Ubuntu 22.04+)?

### Answers (from Jurgen, 2026-11-28)

1. **Start `fero-core` fresh.** FeroSSH will migrate to it later. FeroSSH may be
   read for reference, but no code is copied from it.
2. **Minimum supported OS versions:** Windows 10 22H2+, macOS 13+, Ubuntu 22.04+.
