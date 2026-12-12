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
- Multiple terminals in **tabs** and **split panes**.
- **tmux awareness** through tmux control mode (`tmux -CC`), with tmux panes mapped to native tabs and splits.
- **SFTP file transfer** with a browser in the side pane and drag-and-drop upload.
- A good terminal: correct VT/xterm emulation, 256 colours and truecolour, scrollback, mouse reporting, bracketed paste, Unicode and wide characters.

### Non-goals (for now)

- No RDP or VNC viewer. *(Changed 2026-12-04: Jurgen asked for FeroSSH's, phase 24.)*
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

### Phases 6 to 12
Done: 6 jump hosts, 7 port forwarding, 8 hosts from `~/.ssh/config`,
9 automatic reconnect, 10 split panes and broadcast input. In progress:
11 session logging. Next: 12 scrollback search and command palette.
After that, the plan in §11.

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

---

## 11. Feature status and plan

Compared with FeroSSH's feature list (read for reference, nothing
copied). FeroSSH-only items that rest on Windows (AppContainer sandbox,
WinRM, Credential Manager, Windows Hello, imports from Windows-only
clients) are listed under *Not planned* with the reason.

### 11.1 Implemented (phases 0 to 10, merged)

**Connections and sign-in**
- SSH with key files, agent (`SSH_AUTH_SOCK`, Windows OpenSSH pipe, Pageant), password and keyboard-interactive (one-time codes).
- Strict host keys: fingerprint prompt for new hosts, a changed key blocks the connection with no bypass; `known_hosts` shared with OpenSSH, hashed entries, `@revoked` honoured.
- Modern crypto only (ring backend, no aws-lc); RSA keys opt-in per session with SHA-2 only, never `ssh-rsa`/SHA-1.
- Key passphrases optionally in the OS keychain; passwords never stored; secrets zeroized.
- Saved sessions (TOML), quick connect, session editor with an Advanced section.
- Hosts from `~/.ssh/config` (Include, Match-free subset, ProxyJump), live reload, "Save as session", `feroshell <host>` on the command line.
- Jump hosts (ProxyJump), each hop with its own host key check and login; ProxyCommand refused with an explanation.
- Port forwarding: local, remote and dynamic (SOCKS), from the profile, `~/.ssh/config` or added live in the side pane.
- Automatic reconnect: backoff 1/2/4/8/15/30 s for 15 min, keepalive drop detection, connect timeout, LOST bar with Reconnect now / Stop; tmux reattach and forwards restarted.

**Terminal**
- alacritty_terminal grid: 256 colours and truecolour, Unicode and wide characters, mouse reporting, bracketed paste, scrollback.
- Copy/paste, copy-on-select (option), select all; OSC 52 clipboard writes and title changes off unless allowed.
- Font family and size in the settings; a font size per terminal (Ctrl+Shift+Plus/Minus/0, Ctrl+wheel, "Use this font size everywhere").

**Tabs, panes, tools**
- Tabs; split panes (right/below), divider drag, focus with Ctrl+Shift+arrows, drag panes and tabs to move, swap or merge; right-click menus (move to new tab / into tab / split into tabs).
- Broadcast input to the tab or all tabs, with a banner, per-pane opt-out.
- Side pane with Sessions, Files, Port forwards and Settings; tools rail along the left edge with a pin (on branch `hermes/tool-rail`).
- tmux control mode (`tmux -CC`): windows as tabs, panes as splits, reattach after reconnect.
- SFTP browser: upload/download with progress and resume, drag-and-drop upload.

**Project**
- CI on Linux, macOS and Windows (fmt, clippy, tests, audit, deny), release artifacts, Apache-2.0 with SPDX headers.

### 11.2 Phases 11 and 12

**Phase 11, session logging (merged)**
- Start/stop per terminal (Session menu, Ctrl+Shift+L, REC mark), "Log this session" per saved session, "Log every session".
- Text logs (escape sequences removed, line edits applied, full-screen programs left out) or raw logs; optional timestamps; one log across reconnects; files 0600 in a 0700 folder.
- Saving a terminal's scrollback after the fact; a SHA-256 hash chain next to each log and a chained index, with "Check a log"; asciicast v2 recordings and a player tab.

**Phase 12, find and act (on `hermes/phase12-find-act`)**
- Find in scrollback: Ctrl+Shift+F, a bar per terminal, older/newer (Enter, Shift+Enter, buttons), all matches highlighted and the current one marked, a count, smart case, a regex option with readable errors; it follows new output.
- Command palette (Ctrl+Shift+K): every command that applies, saved sessions and `~/.ssh/config` hosts, fuzzy matching (letters in order, word starts and runs weigh more), the last 20 picks first, kept in the settings.
- One key table (`keys.rs`) for every command: the menus, the palette, the shortcut help and the key bindings editor all read it, and key handling goes through it. The editor (Ctrl+Shift+J) adds, removes and resets keys, refuses keys that would stop typing and asks before taking keys terminal programs use; only changes are saved. Files (SFTP) moved from Ctrl+Shift+F to Ctrl+Shift+U.

### 11.3 Plan for what is missing

Each phase ends with tests, docs and a PR, as before. Sizes are rough:
S about a day, M a few days, L a week or more.

**Phase 12: find and act (built, see 11.2)**
- Find in scrollback (Ctrl+Shift+F), next/previous, highlight, regex option. M
- Command palette: every menu action, saved session and ssh_config host, fuzzy matching, recent picks first. M
- Key bindings editor (shortcuts shown everywhere from one table). M

**Phase 13: process separation (decided 2026-11-29: yes)**

The network side moves out of the UI process into a worker process per
connection, as FeroSSH does with AppContainer, on all three platforms.
Split into four PRs (Jurgen, 2026-11-29):

- **13a, the worker (built, `hermes/phase13-worker`).** Every connection,
  and every hop of a jump chain, runs in its own `feroshell-worker`
  process (same release archive) that speaks SSH, SFTP and forwarded
  channels with fero-core. The window keeps everything else:
  - the transport: the window opens the TCP connection (or the tunnel
    through the previous hop's worker) and hands the worker a stream, only
    to that connection's host and port. So the worker needs no network
    access at all, a stricter sandbox than "network only", and it avoids
    the AppContainer loopback problem on Windows;
  - private keys: the worker logs in through an SSH agent the window
    serves, which signs only a well-formed login request for this user,
    this key and an allowed algorithm, at most 16 per authentication (and
    passes checked requests on to the system agent for agent logins);
  - `known_hosts`: the worker gets only the lines for its host (plus
    `@revoked`); a new key is written by the window, after checking the
    proposed line is for this host and has the fingerprint the user
    accepted;
  - the local ends of forwards, SFTP transfers and prompts.
  The pipe protocol (`crates/ipc`): length-prefixed frames with a version,
  every length capped, streams with per-direction credit windows, each
  side refusing what only the other may send. Fuzzed with cargo-fuzz in a
  CI job (`fuzz/`: message decoding, framing, the signing check).
- **13b, Linux sandbox (built, `hermes/phase13b-linux-sandbox`):**
  - Applied in the worker right after its tokio runtime exists (event
    loop and signal pipe made) and before any I/O, so it covers every
    later thread.
  - Landlock first, best effort up to ABI 6: every file access right, TCP
    bind and connect, and the signal and abstract-socket scopes, with no
    rules, so nothing is allowed.
  - Then a seccomp allowlist of 43 system calls, measured with strace over
    real sessions (shell, forwards, SFTP, jump host, keepalive): the pipes,
    epoll, memory, futex, time, getrandom and mlock.
    - `clone` is allowed only with `CLONE_VM|CLONE_THREAD` (threads, not
      processes).
    - `clone3` is refused, so glibc falls back to `clone`.
    - `prctl` is allowed only to name threads, and `tgkill` only for its
      own threads.
    - Everything else fails with `ENOSYS`.
  - Fails closed. If seccomp cannot be installed, the worker reports
    `Sandbox::Failed` in `Ready` and serves nothing, and the window refuses
    the connection with the reason and points to `--no-sandbox`.
  - The status line shows "sandboxed" or "no sandbox".
- **13c, macOS sandbox (built, `hermes/phase13c-macos-sandbox`):**
  - `sandbox_init(3)` with an SBPL profile, applied at the same point as
    on Linux: `(deny default)`, plus only `signal (target self)` and
    `sysctl-read` of a fixed list of `hw.*` CPU, page and cache names.
    Reading and writing descriptors the worker already has is not
    checked by the sandbox, so its pipes and kqueue keep working.
  - The FFI is in its own crate, `crates/seatbelt` (`feroshell-seatbelt`,
    no dependencies): FeroShell's only `unsafe`, two documented blocks.
    The worker stays `forbid(unsafe_code)`.
  - Fails closed as on Linux (`sandbox_init`'s error text goes into
    `Sandbox::Failed`).
  - Checked in CI on macOS: `--check-sandbox`, and an end-to-end test
    (`crates/app/tests/worker_ssh.rs`, Linux and macOS) that drives the
    sandboxed worker as the window does through a real `sshd` and
    `ssh-agent`: key exchange, host key question, agent login, a command
    and its exit status, and a tunnel.
  - `--check-sandbox` now connects to a listener it opened before the
    sandbox, so "connect over TCP" is refused by the sandbox and not by an
    empty port.
- **13d, Windows sandbox (built, `hermes/phase13d-windows-sandbox`):**
  - Applied by the window when it creates the worker (Windows cannot
    confine a running process), in `crates/appcontainer`
    (`feroshell-appcontainer`, windows-sys only, every `unsafe` block
    documented). The worker checks from inside that it is in an
    AppContainer and in a job of one process; otherwise it reports
    `Sandbox::Failed` and serves nothing.
  - AppContainer `FeroShell.SSHWorker`, registered on first use
    (`CreateAppContainerProfile`; Windows will not start a process in an
    unregistered one), with no capabilities. The worker program is
    granted read and execute for the container's SID when its ACL allows
    that (a program in Program Files is open to all app packages anyway).
  - Child process policy `RESTRICTED`. The worker is started
    `DETACHED_PROCESS`: with a console Windows would start a console
    host for it, which that policy refuses, so the worker would die in
    DLL initialisation (0xC0000142).
  - Mitigations: heap terminate, bottom-up and high-entropy ASLR, strict
    handle checks, no win32k system calls, no extension points, no
    dynamic code, Microsoft-signed DLLs only, system fonts only, no
    remote or low-label DLLs, System32 first.
  - Job: kill on close, one active process, 1 GiB memory,
    die on unhandled exception, and every UI restriction (desktop,
    clipboard, global atoms, handles, display and system settings,
    exit Windows).
  - Pipes: named pipes made by the window, one instance each, remote
    clients refused. The worker gets the client ends open on its
    standard input and output, and only those are inherited
    (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). Worker starts are
    serialised.
  - Known limit: an AppContainer may create (and bind) sockets. Without
    network capabilities the firewall blocks their traffic: outbound TCP
    is checked by `--check-sandbox`, and outbound UDP by a datagram the
    window waits for. Inbound loopback to an AppContainer is blocked by
    Windows' loopback isolation; that one is documented by Microsoft,
    not measured here.
- In 13b to 13d: `--check-sandbox` reports what the system allows;
  `--no-sandbox` turns it off.
- fero-core is unchanged (no process spawning): the worker is in the
  feroshell repo, and fero-core's traits (connector, storage, agent,
  host key policy, prompts) are what the pipe implements.

Approved dependencies (2026-11-29): landlock 0.4 and seccompiler 0.5 for
Linux, more features of windows-sys (already in the tree) for Windows,
none for macOS; cargo-fuzz (libFuzzer, needs C++) only in its CI job.

**Phase 14: terminal comfort**
- **14a done (branch `hermes/phase14a-themes`):** colour themes. 44 built-in themes from FeroSSH (credited in NOTICE), contrast test, View › Theme with live preview, per-session saved theme, default theme, rules by host pattern or tag (saved session group / ssh_config folder) with red or amber tint, FeroSSH-format `.theme` files. Not yet: ssh_config `Tag` keyword as a tag (needs fero-core's parser), answering OSC 10/11 colour queries (fero-core terminal).
- Colour themes (decided 2026-11-29: port FeroSSH's palette values): its 42 built-in themes (dark, light, classics), each a few dozen bytes of published palette colours (MIT, Tokyo Night Apache-2.0, credited in NOTICE), 4.5:1 contrast checked by a test; Production and Staging warning themes; custom theme files; theme per saved session and rules by host pattern or tag, with an optional tint. M
- **14b done (branch `hermes/phase14b-links`):** OSC 8 and plain URLs, tooltip with the real target, Ctrl+click and context menu, confirmation when an OSC 8 link's text differs from its target, ssh:// and sftp:// open a tab, other schemes refused. Not yet: the sftp:// path, URLs wrapped across lines.
- Clickable links: OSC 8 and plain URLs, Ctrl+click after showing the real target; `ssh://` and `sftp://` open a tab. S
- **14c done (CI run 46298775678 green; branch `hermes/phase14c-shell-integration`):** OSC 133 marks kept in the grid (private OSC 8 addresses with a per-process key), previous/next command (Ctrl+Shift+PageUp/PageDown), select command output, copy last command's output, red bar with exit code for failed commands; bash/zsh snippets in install.md.
- Shell integration (OSC 133): jump between commands, select or copy a command's output, mark failed commands. M
- **14d done (branch `hermes/phase14d-cwd`, stacked on 14c):** OSC 7 read with the OSC 133 scanner (other hosts not followed); splits, Duplicate tab (Ctrl+Shift+D) and reconnects start the shell in that folder via `cd 'dir'; exec "$SHELL" -l` (POSIX/fish login shells; others get the home folder); Files follows `cd` (toggle), opens at an `sftp://` link's folder. Not yet: tmux panes' split folder (fero-core's split-window), Files at the start folder when the new shell itself reports none.
- OSC 7 working directory: new tabs, splits and the SFTP browser follow `cd`. S
- **14e done (branch `hermes/phase14e-notify`, stacked on 14d):** OSC 9 (not ConEmu's `9;n;…`) and OSC 777 notify; in-app message, tab flag with the text, amber title; desktop notification through the system tool (notify-send / osascript / Windows PowerShell toast via -EncodedCommand, texts in env vars; decided 2026-11-29: no notification crate), at most one per tab per 3 s, optionally for the bell; RequestUserAttention in the background; Test notification button. Not yet: a toast seen on a real Windows desktop (CI checks the script parses), clicking a notification to bring its tab forward.
- Notifications: bell and OSC 9/777 mark the tab and optionally raise a desktop notification. S
- **14f done (branch `hermes/phase14f-highlight`, stacked on 14e):** keyword highlighting of the rows on screen with regex-automata (already in the tree via alacritty_terminal, now a direct dependency), default rules errors/warnings/`@ip` (checked with std's address parser), user rules (text whole-word or regex, case, colour, background, stop) in Settings; stop rules checked per output line in the stream scanner (escapes stripped, CR overwrites), the view stops a third from the top with a notice, Shift+End/click/scroll to the bottom follows again. Not yet: matches across wrapped rows, per-host rule sets.
- Keyword highlighting (errors, warnings, IPs) with user rules; "stop following at a match". M
- **14g done (branch `hermes/phase14g-fullscreen`, stacked on 14f):** View › Full screen (F11, ⌃⌘F on macOS; egui viewport fullscreen), View › Hide menu bar (Ctrl+Shift+M, remembered), both undone from the terminal context menu too; Help › Test pattern (16/256/true colour, attributes, box drawing, wide and combining characters, ruler) played as an in-memory recording. Not verified: full screen itself (the Xvfb test display has no window manager).
- Full screen (F11), hide the menu bar, a test pattern page. S
- Images in the terminal (Sixel, kitty, iTerm2) behind an option. L (later in the order)

**Phase L: look and feel as FeroSSH (priority, before 15c; asked 2026-11-30)**

Compared against FeroSSH's source (`win.rs` menus, `ui_colours.rs`,
`tabstrip.rs`, `toolpane.rs`, `live_panel.rs`) and its screenshots.

- **L1+L4 done (branch `hermes/look-colours`):** `ui_colours.rs` ported from FeroSSH (`ui_colours.rs`, `tabstrip.rs` palette): Settings › Window colours with FeroSSH's 18 choices (default Light, as FeroSSH), egui visuals from them each time they change; menu bar in the bar colour, tab strip and rail in the strip colour; tabs flat as FeroSSH's (selected = window colour, bold; others dim); `ui_colours::on` keeps state colours readable (4.5:1) on every look. "Follow the system" uses egui's system theme (Light where unknown).
- **L1 Window colours.** FeroSSH paints menu bar, tab strip, rail and
  tools pane from the focused pane's theme by default (background, text,
  cursor as accent; strip = 8% toward the text, dim text kept at 4.5:1),
  with fixed looks under Settings › Window colours (Light, Soft grey,
  Silver, Mid grey, Steel, Graphite, Dark, Black, Sand, Sage, Mist,
  Taupe, Slate, Moss, Espresso, Heather). FeroShell: egui's fixed dark.
  Port the colour logic, apply it to egui's visuals each frame. M
- **L2+L3 done (branch `hermes/look-menus`, stacked on 15b):** File · Edit · Settings · Tools · Window · Session · Help with FeroSSH's wording; Settings menu ticks (tools rail, keep tools open, tab strip, notifications, bell; copy on select in Edit; log timestamps, highlight, shared connections in Session); FeroSSH's default keys (keys.rs `defaults`), menus show the first key as FeroSSH does; new commands Close tab (Ctrl+F4), Move tab left/right, Join tab, Move pane to its own tab, Show last hidden pane, Open download folder. Grow pane (Alt+Shift+arrows) and Upload files… (Ctrl+Shift+U) done on branch `hermes/look-shortcuts`, with Jurgen's yes to L3. Not yet: Disconnect, Right-click pastes, Stop following at a match…/Follow new output/Clear scrollback as menu items, Side pane on the right.
- **L2 Menus.** FeroSSH: File · Edit · Settings · Tools · Window ·
  Session · Help. FeroShell: Session · Edit · View · Help. Regroup to
  FeroSSH's menus and wording:
  - File: Connect to…, Reconnect, Disconnect, Reconnect automatically,
    Recent connections, Upload files…, Open download folder, Exit.
  - Edit: Copy, Paste, Find in scrollback, Stop following at a match…,
    Follow new output, Clear scrollback, Previous/Next command, Select
    command output, Copy last command's output, Copy on select,
    Right-click pastes.
  - Settings: File transfer follows cd, Side pane on the right, Tools
    rail, Keep tools open, Tab strip, Server status bar, Desktop
    notifications, Notify on the bell too, Larger/Smaller/Reset text,
    Font (this pane), Theme (this pane), Window colours, Show test
    pattern, Hide menu bar, Full screen, Key bindings…, Open links.
  - Tools: Connection manager, Session manager, File transfer, Port
    forwards, (Known hosts, Connection log, Theme manager… as they
    come), Command palette.
  - Window: New tab, Rename session…, Next/Previous tab, Move tab
    left/right, Split right, Split down, Move pane to its own tab, Hide
    pane, Show last hidden pane, Join tab into the tab before it,
    Broadcast…, Focus pane/Grow pane, Workspaces, Close pane, Close tab.
  - Session: Logs and recordings, tmux, Highlight keywords, Start new
    tabs and panes in this directory, …
  - Help: About FeroShell (FeroSSH also: Check for updates).
  The settings that FeroSSH has as menu ticks move out of the Settings
  page into the Settings menu (the page stays for the rest). M
- **L3 Shortcuts as FeroSSH** (done; Jurgen agreed, 2026-12-04): Ctrl+Shift+N connect to, T new tab, S connection manager, L
  session manager, E file transfer, P forwards, A command palette, H hide
  pane, J join tab, B broadcast, M menu bar, F find, U upload, Ctrl+F4
  close tab, Alt+Shift+= / Alt+Shift+- split, Alt+arrows focus pane,
  Alt+Shift+arrows grow pane, Ctrl+Shift+Up/Down previous/next command,
  Ctrl+Shift+End follow output. Logging (FeroShell's Ctrl+Shift+L) loses
  its key. S
- **L4 Tab strip.** FeroSSH: flat cells in the strip colour, active tab
  in the pane's background with an accent line, a state dot (green,
  amber, grey), title, forwarding badge, close mark, `+`; shown only with
  two or more tabs. FeroShell: rounded pills, blue active fill. S
- **L5 done (branch `hermes/look-tools`, stacked on `hermes/look-colours`):** `toolpane.rs` (heading with count, search line, table with column titles and lines between the columns, buttons along the bottom); Session manager, Port forwards (Connection · Type · Listen · To · State, details of the selected one under the table) and Key bindings (Action · Shortcut · Menu · Default; Add key…, Remove key, Default, Reset all) as tables; Connection manager buttons at the bottom (Connect, New…, Edit…, Delete…); command palette as a side-pane tool (Name · Shortcut or details · From; Run, Close), opened from a magnifying glass above the pin, Settings off the rail; rail tooltips show the current keys; default tools pane width 320. File transfer and Logs keep their layout (File transfer becomes FeroSSH's two panes in phase 17).
- **L5 Tools pane as FeroSSH.** Heading with a count at the right, a
  search line with a cue, lists as tables with column headers (Session
  manager: Session · Kind · Tab · State · Details; Connection manager:
  folders, favourites first), the action buttons along the bottom (Show,
  Rename, Close…). Command palette as a tool of the pane (Name · Shortcut
  or details · From; Run, Close) with a search icon on the rail above the
  pin; Settings leaves the rail (it is a menu in FeroSSH). Key bindings
  as a table (Action · Shortcut · Default; Change, Add key, No shortcut,
  Reset). M
- **L6+L7 done (branch `hermes/look-status-font`, stacked on `hermes/look-tools`):** `stats.rs`: FeroSSH's sampler and command (`worker/src/stats.rs`) and the bar's wording (`statusbar.rs`), ported with their tests; the sampling command runs on an exec channel of the focused terminal's own connection (`SessionHandle::open_exec`, no fero-core change), one at a time, closed when the focus moves or the bar is turned off; Settings › Server status bar (off by default, as FeroSSH). Figures are parsed in the app (FeroShell's worker relays channel data; the parser caps lines and checks every number). `fonts.rs`: the system UI font through fontique's `system-ui` (Segoe UI, the macOS system font, fontconfig's `system-ui`), never bundled, egui's font behind it; text 12 pt, headings 16 pt. Headings are not semi-bold as FeroSSH's: only the regular face is loaded.
- **L6 Server status bar** at the bottom: host, CPU, memory, disk,
  network rates (read over an exec channel), Settings › Server status
  bar. M
- **L7 UI font**: the system UI font where present (Segoe UI on
  Windows, read from the system, not bundled) at FeroSSH's size. S
- File transfer as two panes (local and remote) with a transfer list is
  already phase 17; it follows FeroSSH's layout then.

**Phase 15: sessions and layout**
- **15a done (branch `hermes/phase15a-shared-connection`):** `connections.rs` pool keyed by host/port/user/auth/algorithm switches/keepalive/jump chain; new terminals join a live connection (lease counting, last one disconnects), profile forwards only in the first, setting `share_connections` (on). No fero-core change was needed: the app's `Remote` already opens several channels.
- New tabs and splits on a host already connected open another channel on the same connection (no second login). M (fero-core: channel API, additive)
- **15b done (branch `hermes/phase15b-sessions`, stacked on 15a):** Tab.name (Rename terminal…, menus, dialog), Hide terminal (Ctrl+Shift+H; `App::hidden`, sessions keep running, shown back beside their old tab's panes), Session manager as a side-pane tool with its own rail icon, as in FeroSSH (`Page::Live`, `sessions.rs`: search, rows with kind/place/state/notes, Show/Rename-in-place/Hide/Close; Ctrl+Shift+S); rail tooltips renamed to FeroSSH's (Connection manager, Session manager, File transfer). Hidden terminals are not auto-reconnected.
- Rename a terminal; session manager listing open sessions (state, forwards, logging, tmux); hide a pane and show it again. M
- Workspaces: save tabs, splits and their sessions under a name, reopen (also `--workspace NAME`), optionally the last layout at start. M
- **15c done (branch `hermes/phase15c-workspaces`, stacked on look-menus):** `workspace.rs` ported from FeroSSH's `ferossh-config` (same file format, files move between the two); Window › Workspaces (save, open, folder, Reopen the last layout at start), palette entries, `--workspace NAME`; `splits::Shape` for saving a split tree. Shared connections: terminals starting together claim the key (`connections::claim`), so a workspace logs in once. Fixed: anything opened in eframe's first (hidden) frame left the window without input on X11 (start-up connect from the command line was hit too); start-up actions now run from the second frame. Not done: local-shell and prompt panes, scripts/commands (FeroShell has neither), per-pane font, auto-login switch.
- **15d done (branch `hermes/phase15d-recent`, stacked on `hermes/look-status-font`):** File › Recent connections as FeroSSH's (last 8, newest first, numbered, `(none yet)`, Clear this list); `Settings::recent` + `note_recent` (FeroSSH's rules: trimmed, exact match, at most `MAX_RECENT` = 8; hand-edited lists cleaned on load); entries are a saved/`~/.ssh/config` name when it resolves back to the same destination, else `user@host:port`, reopened through `resolve_destination`. Noted on Connect, Connect in split and Connect group (not on reconnects or workspaces).
- **15e done (branch `hermes/phase15e-tab-drag`, stacked on `hermes/phase15d-recent`):** tab drag as FeroSSH's (`StripDrag`, `strip_drag_frame`): along the strip it reorders live (past the other tab's middle, so unequal widths do not flip back); below the strip the window shows the tab shown before the drag (else a neighbour), or another tab the pointer goes over in the strip; dropping on a pane of it joins the tab beside that pane (side nearest the pointer); elsewhere or Escape goes back. Before, a tab dropped on another tab joined it and there was no reorder by drag; `DragSrc::Tab` is gone (Ctrl+Shift+drag of a pane unchanged). Join tab (Ctrl+Shift+J) on the first tab now joins the next one, as FeroSSH, instead of refusing.

**Phase 16: connection reach**
- **16a done (branch `hermes/phase16a-proxy`, with fero-core `hermes/proxy`):** SOCKS 5 and HTTP CONNECT proxies per session, ported from FeroSSH. fero-core (additive): `proxy` module (`ProxyServer` URL, `from_command` for `nc`/`ncat`/`connect` ProxyCommands, the sans-I/O `Client` handshake and an async `handshake`), `Profile.proxy` (a proxy or jump hosts, not both; only the first jump host may have one), ssh_config maps such ProxyCommands to the proxy. FeroShell: the window connects to the proxy and does the handshake (the worker still has no network), Advanced › Proxy in the editor, the proxy password asked once and kept in memory until exit (never stored, per fero-core's rule), the session list shows "via SOCKS 5 proxy".
- **16b done (branch `hermes/phase16b-proxy-command`, stacked on 16a; fero-core `hermes/proxy-command`, stacked on `hermes/proxy`):** other ProxyCommands run after a confirmation per command line, as FeroSSH: `proxycmd.rs` (approvals in `approved-proxy-commands.txt`, `locate` on absolute PATH folders only, no shell, no window, killed with the connection, stderr tail shown on failure), `Transport::Ready` now takes any stream. fero-core stays process-free: ProxyCommand split as `sh` would (`shell_words`; lines needing a shell become `Proxy::Shell` and stay blocked), `Profile.proxy_command` (serde-skipped, config hosts only) and `expand_proxy_command` (%h %p %r %n %%, never the program). Config hosts with a command or a proxied jump host cannot be "Save as session"d.
- **16c done (branch `hermes/phase16c-escapes`, stacked on 16b):** OpenSSH escape sequences (`~.`, `~C` with `-L/-R/-D/-KL/-KR/-KD`, `~#`, `~?`, `~~`), ported from FeroSSH's `escape.rs`: only typed keys (`TermIo::typed`), the escape character from Settings (`none` turns it off), not in tmux control mode. Also fixes 16b: the window's bridge ends when either side ends, so a ProxyCommand no longer outlives its connection.
- **16d done (branch `hermes/phase16d-agent-forwarding`, stacked on 16c; fero-core `hermes/agent-forwarding`):** agent forwarding with a confirmation per signature, as FeroSSH's `agent_fwd.rs`. fero-core: `Profile.forward_agent` (from `ForwardAgent`), `open_shell_with`/`open_exec_with` ask for it, `accept_agent_forwarding` hands the server's channels on (refused otherwise; russh accepted them by default). FeroShell: the worker passes agent channels to the window unread (`AgentChannel`), the window answers identities and signatures from the system agent only after `check_forwarded` (login or SSHSIG) and the user's answer (Sign once, Refuse, Refuse all), at most four waiting; `forward_agent` is part of the shared-connection key.
- **16f done (branch `hermes/phase16f-x11`, stacked on 16e; fero-core `hermes/x11-forwarding`, stacked on `hermes/legacy-algorithms`):** X11 forwarding, trusted (`ssh -Y`), off by default (editor Advanced, `ForwardX11`). fero-core: `Session::open_session` with `ChannelOptions` (agent, `X11Request::mit_cookie`), `accept_x11` and `X11Channel`, `Profile.forward_x11` from ssh_config. FeroShell: `x11.rs` in the window: `DISPLAY` parsing (Unix socket, TCP, XQuartz paths), `.Xauthority` lookup, a random made-up cookie for the server, and for each X connection the setup is read, the made-up cookie checked (otherwise closed, with a notice) and the real one put in its place; at most 64 open. The worker passes `X11Channel` streams to the window unread. Fixed while hand-testing: the IPC mux did not open a stream for `X11Channel`, so X programs hung (now covered by a mux test and a worker_ssh step).
- **16g done (branch `hermes/phase16g-host-keys`, stacked on 16f; fero-core `hermes/host-certificates`, stacked on `hermes/x11-forwarding`):** host certificates, `UpdateHostKeys` and SSHFP. fero-core: `KnownHosts::check_certificate` (host cert, no critical options, CA from a matching `@cert-authority`, signature, neither revoked, validity, exact principal; RSA CA only with SHA-2) with certificates offered only to hosts with such a line, `HostCertificateRejected`, `Session::host_certificate`; `Session::host_key_update` (hostkeys-00, proven with hostkeys-prove-00, only for hosts on lines of their own, not after a certificate) and `KnownHostsStore::apply_update`; the I/O-free `sshfp` module (query, bounded parser with CNAME chains, check) and `Profile.update_host_keys`/`verify_host_key_dns` from ssh_config; `UnknownHostKey` carries the key (non_exhaustive, `::new`). FeroShell: the window serves `@cert-authority` lines to the worker, sends SSHFP queries (`dns.rs`, resolv.conf or `FEROSHELL_DNS_SERVERS`; not on Windows yet) while the worker reads the answer and gives a verdict for the host key question (`VerifyHostKeyDNS yes`: a DNSSEC-validated match is trusted, decided in the window), and applies `HostKeysUpdate` after checking it, with notices.
- **16h done for Linux (branch `hermes/phase16h-security-keys`, stacked on 16g; fero-core `hermes/security-keys`, stacked on `hermes/host-certificates`):** FIDO2 security keys. New crate `crates/fido` (pure Rust, no new crates in the tree): bounded CBOR, CTAPHID, CTAP2 getInfo/makeCredential/getAssertion/clientPIN with PIN protocols one and two, OpenSSH `PROTOCOL.u2f` enrolment and signing, Linux hidraw, and a software key (`soft-key` feature) for tests, the `fido_cbor`/`fido_answers` fuzz targets and the app's debug-only `soft-security-key` feature. The UI signs for `sk-` key files through the existing agent path (`Policy.security_key`), with PIN and touch prompts in the tab (Cancel stops the key); Tools › New security key makes keys. fero-core: `signature_hash` allows `sk-` user keys. Not yet: resident keys, testing with real hardware.
- **16i done (branch `hermes/phase16i-windows-security-keys`, stacked on 16h):** security keys on Windows through the system's WebAuthn service (`webauthn.dll`, `crates/fido/src/windows.rs`, FFI through `windows-sys` with two more features). Windows hashes the data as client data with SHA-256, which is what OpenSSH `sk-` signatures cover, so signing and enrolment give ordinary OpenSSH keys and signatures (the same approach as libfido2's `winhello.c`). Windows shows its own PIN, touch and phone dialogs. The software key bypasses it. Checked by cross-compiled clippy and Windows CI only: not yet run with a real key on Windows.
- **16j done (branch `hermes/phase16j-macos-security-keys`):** USB security keys on macOS through IOKit's HID manager (`crates/fido/src/macos.rs`): FIDO usage page `0xF1D0` on USB, 64-byte reports out with `IOHIDDeviceSetReport` and in through an input report callback while the read runs the thread's run loop in a mode of its own (as libfido2's `hid_osx.c`). FFI declared in the crate; CF types from `core-foundation-sys`, already in the tree. Checked by cross-compiled clippy and macOS CI only: not run with a real key on a Mac.
- **Connection log (branch `hermes/connection-log`):** FeroSSH's Connection log tool. `connections.log` uses FeroSSH's line format (`crates/app/src/connlog.rs`), with one entry per connected / disconnected / lost / failed event. Each entry has the via, the host key (`ED25519 SHA256:…`, from fero-core's new `Session::host_key`), why the connection ended and how long it was up. A rail tool with FeroSSH's columns, sorting, search, Save CSV, Delete and Connect again (`connlog_ui.rs`). Needs fero-core `hermes/host-key-accessor`.
- FIDO2 security keys (`sk-ecdsa` and `sk-ed25519` key files, and through the agent). L. Decided 2026-11-29: a pure-Rust path, no libfido2 (C):
  - A small CTAP2 client of our own: CTAPHID framing, the few CBOR messages SSH needs (getAssertion with the `ssh:` relying party and the challenge hash OpenSSH uses), and PIN protocol 2 for keys with a PIN, built on crates already in the tree (`p256`, `aes`, `cbc`, `hmac`, `sha2`). Fuzz-tested parsers for what the key sends.
  - Device access: Linux `/dev/hidraw*` (std file I/O; the user needs the usual udev rule, which the docs give), macOS IOKit HID (small FFI, `unsafe` justified in code and PR), Windows through `webauthn.dll` (Windows only lets administrators talk HID to security keys, so the Windows path uses the system API, which also gives Windows Hello).
  - Why not an existing crate: `ctap-hid-fido2` needs hidapi (C), Mozilla's `authenticator` needs NSS or OpenSSL for PINs.
  - Lives in the UI process (never the sandboxed worker): the worker asks to sign, the UI touches the key.
  - fero-core: a signer for `sk-` keys through the existing secrets/signer traits (additive).
  - Making new `sk-` keys (like `ssh-keygen -t ed25519-sk`) comes with it.
- **16e done (branch `hermes/phase16e-legacy-algorithms`, stacked on 16d; fero-core `hermes/legacy-algorithms`, stacked on `hermes/agent-forwarding`):** per-session older algorithms, as FeroSSH's `LegacyAlgorithms`: ECDH-NIST, DH 14/16/18 (SHA-2), AES-CTR, plain HMAC-SHA2, after the modern set; never SHA-1, CBC, DSA or `ssh-rsa`. `Profile.legacy_algorithms` (also from older names in ssh_config `KexAlgorithms`/`Ciphers`/`MACs`), a status bar warning when used, a hint when a negotiation fails for want of it.

**Phase 17: files**
- **17a done (branch `hermes/phase17a-two-pane-files`, stacked on `hermes/connection-log`):** two-pane Local/Remote browser, sort, filter, bookmarks, sync browsing. M
- **17b done (branch `hermes/phase17b-file-ops`, stacked on 17a; fero-core `hermes/sftp-set-permissions`, stacked on `hermes/host-key-accessor`):** whole folders both ways (walked first, made on the way, links inside not followed, at most 20 000 files and 32 levels; server names become local names one component at a time through `sanitize::local_file_name`), overwrite / skip / keep both for files that are there already, with "For all", Permissions (octal, `rwxr-x---` or chmod clauses such as `u+x,go-w`, as FeroSSH's `parse_mode`; fero-core `Sftp::set_permissions`, new `SftpOp::SetPermissions`), Delete of several entries and whole folders on the server, Rename (F2) and New folder in the Local list (no Delete there: the file manager does that), and at most four transfers at a time (the others wait). M
- **17c in-app part done (branch `hermes/phase17c-drag`, stacked on 17b):** drag the selection from one list to the other, onto the list's folder, onto a folder row (or `..`) in it; drag the Local selection onto a terminal pane to upload it to that shell's folder (OSC 7; the home folder when the shell has not said, with a note); a label at the pointer, the target outlined, Escape cancels. As FeroSSH.
- **17c drag out (same branch):** the Remote selection dragged out of the window goes to the desktop or any program that takes files, in the new crate `crates/dragout` (its `unsafe` kept there). Windows: OLE drag of empty stand-ins under `%TEMP%\FeroShell-drag` (kept a day), downloaded when let go somewhere that takes them, before the drop goes through (Escape cancels; the window does not redraw meanwhile), as FeroSSH. macOS: file promises (`NSFilePromiseProvider`), written where the target says on a background queue. Linux: not possible (winit has no drag source); the Local list is the way. Checked by cross-compiled clippy and CI only, not by hand. M
- **17d done (branch `hermes/phase17d-queue`, stacked on 17c):** the queue is a table as FeroSSH's (Transfer, Direction, Progress, Status); right-click a row to pause, resume, cancel (Delete too) or retry it, copy a download's path, remove it, or clear the finished. A dropped connection pauses the transfers it stops, and they carry on from where they stopped once the tab's files connect again. "Verify (SHA-256)" over the queue (`transfer.verify`, FeroSSH's `VerifyTransfers`) compares sums on both ends after each file: the server's from `xargs -0 sha256sum -b --` on an exec channel of the same connection, the name on stdin, never on the command line. A resumed transfer is always checked before its part file becomes the file: a mismatch deletes the part file; no sum from the server fails it and keeps the part file. Fixed: transfers past the first four never started (the queue only moved when another was added). M
- **17e done (branch `hermes/phase17e-edit-locally`, stacked on 17d):** "Edit locally" on a Remote file, as FeroSSH's: it is downloaded through the queue into a folder of its own (mode 0700; `%TEMP%\FeroShell-edit` on Windows, the user's temp folder on macOS, `$XDG_CACHE_HOME/feroshell/edit` elsewhere, as `/tmp` is shared; folders older than a week cleared) and opened in a text editor, never run: Windows the file type's Edit verb else Notepad, macOS `open -t`, Linux the `text/plain` application's desktop entry started without a shell (else a common graphical editor on the `PATH`), never `xdg-open`. Each save (once it has held still for a second; editors that save by renaming are followed) is uploaded over the server's file through the queue, keeping its permissions; the line under the lists says so. Watched while the tab lives (`crates/app/src/edit_local.rs`; the launcher in `crates/dragout/src/editor.rs`). M
- **17f done (branch `hermes/phase17f-sftp-only`, stacked on 17e; fero-core `hermes/profile-kind`, stacked on `hermes/sftp-set-permissions`):** a session's Type is "SSH terminal" or "SFTP file transfer only" (fero-core `Profile::kind`, saved only when not a terminal). File transfer only logs in without asking for a shell (an account with `ForceCommand internal-sftp` would close the connection on one) and opens File transfer on the host; the tab says so, and the shell-only options (X11, agent, tmux, logging) are hidden in the editor. `sftp://[user@]host[:port][/folder]` makes one, from a link, Connect to… or the command line, named after the address so that File transfer opens its folder, and Recent connections opens it the same way again. It runs no commands: exec channels are refused at once (`internal-sftp` takes them and never answers), so Verify says "not checked" and the status bar has no statistics. A resumed transfer, which must be checked, reads the server's file back over SFTP and hashes it when the server cannot run `sha256sum` (on any server). After a drop a browser not following the shell opens in the folder it was in, not the home folder. S
- **17g done (branch `hermes/phase17g-zmodem`, stacked on 17f):** ZMODEM (`rz`/`sz`) in terminals, off by default (Session › "ZMODEM transfers (rz, sz)", setting `zmodem`, takes effect in open tabs), as FeroSSH's: its sans-I/O crate comes over as `crates/zmodem` (`feroshell-zmodem`, no dependencies, fuzzed by `zmodem_feed`), driven from the shell loop (`crates/app/src/zmodem.rs`). Every transfer is asked about first; the server's output waits meanwhile. `sz` goes into the download folder: one plain name per file (`sanitize::local_file_name` of the last part), written as `.part` (`create_new`) and given its name only when whole, never over an existing file (`name (2)`). For `rz` the files are a list of paths, filled from the Files pane's Local selection (no native file picker: that would be a new dependency). Progress on one line; Ctrl+C cancels, and what the server had already sent is then dropped, not shown. Tested against lrzsz's `sz`/`rz` (CI installs lrzsz on Linux; `FEROSHELL_REQUIRE_LRZSZ`). M

**Phase 18: keys, secrets and data**
- **18a done (branch `hermes/phase18a-keys`, stacked on 17g):** Tools › "New key file…" makes an Ed25519 key as `ssh-keygen -t ed25519` does (FeroSSH's `keygen`, now `crates/app/src/keygen.rs`): proposed `~/.ssh/id_ed25519` or the next free name, optional passphrase (asked twice, 8 characters at least) encrypting it as ssh-keygen does (bcrypt-pbkdf, aes256-ctr); the private file owner-only, neither file replaces one, no half key left behind. Session › "Copy public key to server…" adds a `.pub` to `~/.ssh/authorized_keys` on the tab's server as `ssh-copy-id` does, over an exec channel of the same connection (FeroSSH's `copy_id` script: `sh`, `umask 077`, a key already there is not added twice, a last line without newline is fixed, `restorecon` if there); the key made last is proposed; only public keys are accepted; not for file-transfer-only or playback tabs. No new dependencies. S
- **18b done (branch `hermes/phase18b-known-hosts`, stacked on 18a; fero-core `hermes/known-hosts-listing`):** Tools › "Known hosts" (Ctrl+Shift+K, ⇧⌘K on macOS; in the rail between Port forwards and the Connection log, FeroSSH's place) lists every line of the known_hosts file FeroShell checks: host, kind (host key, CA, revoked, unreadable), key type with RSA size, SHA-256 fingerprint, comment, line number. The search takes words, or a host (`host`, `host:port`, `[host]:port`) that also finds the hashed lines a connection to it would use and names them. Remove… (button, Delete, right-click) asks first, twice for a `@revoked` line; only the picked lines go, the rest stays byte for byte, and nothing is removed if the file changed since it was listed. Copy fingerprint and Copy line in the right-click menu. fero-core gains `hostkeys::list` and `KnownHostsStore::remove_lines` (additive). S
- **18c done (branch `hermes/phase18c-password-sources`, stacked on 18b; fero-core `hermes/password-command`):** a saved session with Password or Keyboard-interactive authentication has a "Password from" row: a password manager's command line, with templates for 1Password (`op read`), Bitwarden (`bw get password`), KeePassXC (`keepassxc-cli show`) and `pass`. The first line it prints is the password. The line is split without a shell (spaces separate, double quotes group); `%n` `%h` `%u` `%p` are filled into the arguments only, never the program, and the program is found as a `ProxyCommand` is (full path or `PATH`). Before a line first runs FeroShell asks (no Enter shortcut); allowed lines are kept in `approved-password-commands.txt`. The command gets no input and no window and has a minute; the password is used once (a refused one is not sent again, the prompt follows with a notice), and a lone hidden "password" keyboard-interactive prompt is answered with it too. Its error, with the end of its stderr, is shown before the prompt. Tested against an in-process russh server through the real sandboxed worker. fero-core gains `Profile.password_command` (additive). M
- **18d done (branch `hermes/phase18d-encrypted-export`, stacked on 18c):** File › Export sessions writes the saved sessions, custom themes and workspaces (and, if ticked, the settings) to one file encrypted with a passphrase of at least 10 characters; File › Import encrypted sessions opens one and shows what it adds and replaces (sessions by id, theme and workspace files by name) before anything changes, with the settings only when ticked. Other sessions stay. The format is FeroSSH's sealed file with its own first line (new crate `crates/sealed`: Argon2id at 64 MiB, 3 passes, then ChaCha20-Poly1305 from ring, with the header as associated data; out-of-bounds costs are refused before any work), with no new external crate. The bundle inside is versioned TOML: a newer one is refused, and an invalid session or file is listed as not taken. File names are checked against folder parts and reserved names. No secret travels (FeroShell stores no login password), and neither do the allowed `ProxyCommand` and password-command lines, so an imported command still asks before its first run. Exports are written `0600`, never over an existing file; key derivation runs off the UI thread. A `sealed_open` fuzz target covers the reader. M
- **18e done (branch `hermes/phase18e-master-password`, stacked on 18d):** Settings › Master password… sets, changes or removes an optional master password (10 characters at least, asked twice). With it, the saved sessions, the settings and the remembered key passphrases are kept in one file, `sessions.vault` in the config folder, and the connection log as `connections.log.sealed` beside it, both in the `crates/sealed` format (`0600`); their plain files are removed once the vault reads back. FeroShell then starts with a lock screen and reads nothing before the password is right; key derivation runs off the UI thread. Passphrases remembered in the OS keychain for the sessions' key files and the usual `~/.ssh` keys move into the vault; ones remembered afterwards go there, and older keychain entries keep working. Removing the master password writes the plain files back and returns the passphrases to the keychain. Each save rereads the vault and replaces only its own part, so several windows keep each other's changes, and a window whose vault was re-keyed or removed elsewhere refuses to write instead of overwriting it. Workspaces, themes, session logs and recordings stay plain. No fero-core change and no new crate. M
- **18f done (branch `hermes/phase18f-portable`, stacked on 18e):** a folder named `FeroShell-data` beside the program (beside `FeroShell.app` on macOS, beside the AppImage on Linux) makes FeroShell portable. Settings, sessions, the vault, `known_hosts`, the connection log, session logs, recordings and Edit locally copies are then kept in it; `~/.ssh/config` and `~/.ssh` keys are still read. Nothing is kept on the PC it runs on: no OS keychain (key passphrases can be remembered only with a master password, in the vault on the stick), allowed `ProxyCommand` and password command lines are remembered for that run only (the dialog says so), and on Windows the sandbox profile is removed on quit. Help › About shows the folder. The `FEROSHELL_*` overrides still apply. S

**Phase 19: scripts and automation**
- Script library (per category, files on disk), run in a pane or broadcast; arguments with defaults. M
- Login scripts (`expect`/`send`/`password`/`pause`) and script steps (`@expect`, `@capture`, `@key`, labels and jumps). L
- Run a script on many hosts without tabs, with a live report and CSV export. L
  - **19d done (branch `hermes/phase19d-script-runs`):** Scripts › Run on hosts… (button and right-click), FeroSSH's `batch.rs` ported (`crates/app/src/batch.rs`): a picker of the saved sessions by folder (filter, a folder's box ticks all of it; those the script is kept to start ticked), At once (1 to 16, remembered as `run_parallel`, default 4) and an optional password for hosts that ask, kept in memory for the run only (zeroized) and given once per host. Each host connects in a hidden terminal (no tab); once logged in the script is typed with that host's variables, and its `@capture` values fill the report. A login that asks anything else (unknown host key, passphrase, code, a refused password) fails its row with what it asked and stays open: Show brings it into a tab to answer. Two minutes per host. The report (live; Show, Copy as a table, Save CSV into the download folder, Retry failed, Stop run, Close) neutralises formula-like cells (`=`, `+`, `-`, `@`, full-width forms; signed numbers stay numbers). Hosts with the Production theme or tag are asked about first. Scripts that move panes (`@pane`, `@tab`) are refused. Tested on Xvfb against the test sshd: refused port, unknown host key (Show, accept, Retry), Production question, queueing at 1 at once, Stop, captured values.
- Auto-responses (`--More--` and the like) with rate limits; production guard; record keystrokes as a script. M
  - **19e done (branch `hermes/phase19e-auto-responses`):** a script's new **Answers** field (`When` in the file) makes it an auto-response: when the host prints that text it is typed by itself (e.g. `@key space` at `--More--`). Only lines and keys are allowed (no expect, pause, password, secret or script logic; the editor refuses and says why), no clipboard or arguments, and the host/folder limits apply. On by default, Edit › Auto-responses from scripts turns it off. Not while a script runs in that pane (the script answers), not in tmux control mode. 20 answers in a second pause that pane's auto-responses with a notice; they start again when the user types. The list shows the text as «--More--». **Edit › Record keystrokes as script** records the active shell's typing (keys, text, pastes; no mouse) until Stop recording keystrokes; then the editor opens with the lines to name and save. Enter waits 300 ms for the line's echo, so a line the host did not echo (a password) becomes `@password` and is never saved; arrow/function/Alt keys are left out (noted). Tested on Xvfb against the test sshd: `| more` pages through with it on and stops with it off; 50 prompts pause after 20 and typing resumes; a recording of `uname -r`, a hidden `read -s` answer and `echo done` saved as those lines with `@password` and no secret on disk; Answers on a script with `@password` refused.

**Phase 20: other transports**
- Serial consoles (port, speed, framing, flow control, break). M
- Telnet, clearly marked as unencrypted. M
- Mosh (SSH login, then UDP, own protocol implementation). L
  - **20c done (branch `hermes/phase20c-mosh`; fero-core `hermes/mosh`, on `hermes/kitty-keyboard`):** a session's Type can be "Mosh terminal (SSH, then UDP)" (fero-core `Kind::Mosh`, `Profile.mosh_server`, `Kind::logs_in_with_ssh`, `mosh://user@host` as its destination). The login is the profile's SSH one (keys, jump hosts, proxies, host-key checks, a shared connection); it runs `mosh-server new -s -c 256 -l LANG=C.UTF-8` (the program settable per profile; 127 says it is not installed), reads `MOSH CONNECT port key` and `$SSH_CONNECTION`, and lets SSH go once UDP answers. If nothing answers in 15 s the server is stopped over SSH (its pid from `mosh-server detached`) and the tab fails as unreachable, naming UDP 60000-61000. The protocol is our own, I/O-free crate `crates/mosh` (`feroshell-mosh`; new dependencies `ocb3` and `dbl`, RustCrypto, Apache-2.0 OR MIT; `aes` and `miniz_oxide` were in the tree): AES-128-OCB3 datagrams with the direction bit, sequence number and 16-bit timestamps (RFC 7253 vector in the tests), fragments with ids, zlib, hand-written protobuf for `TransportInstruction`, `UserMessage` and `HostMessage`, and mosh's `TransportSender` timing (SRTT/RTTVAR, RTO 50-1000 ms, send interval 20-250 ms, 8 ms minimum delay, 100 ms delayed ack, 3 s heartbeat, assumed-receiver resends, 16 shutdown tries). The server's screen diffs feed the tab's terminal; only the latest screen state is kept, so a diff from an older one waits for the server's next (it follows the acknowledgement). No contact for 3 s shows in the status bar ("no contact for N s, still trying"); after 10 s it sends from a new local port, as mosh does, so a NAT or a changed network finds it again. `~.`, File › Disconnect and closing the tab tell the server (SHUTDOWN state, acknowledged or 3 s); a shell that exits ends the tab. Resizes go to the server. No SFTP, forwards, agent, X11 or tmux control mode over Mosh (the editor hides them; logging stays). A `mosh_receive` fuzz target feeds raw and correctly sealed garbage. Tested against mosh-server 1.4.0: `crates/mosh/tests/mosh_server.rs` (over loopback UDP; skipped without `mosh-server` unless `FEROSHELL_REQUIRE_MOSH=1`) and in the app on Xvfb through a test sshd (prompt, colours, resize to 90×27 seen by `tput`, `exit`, Reconnect, `~.`; no server left behind). Not yet: local echo prediction (mosh's speculative typing), and the old screen states mosh keeps to apply any diff.

**Phase 21: tmux, the rest of FeroSSH's menu**
Control mode is in since phase 5 (windows as tabs, panes as splits, reattach). Session › tmux gets the rest of FeroSSH's:
- Attach tmux from a plain shell tab (no typing `tmux -CC`), and Switch tmux session… (list, pick, or start a new one). S
- Detach tmux shown greyed when not attached, as FeroSSH; Detach other clients (asks first). S
- tmux as native panes, as FeroSSH (**FeroShell layout**): every tmux window holds one pane and is one native FeroShell pane, sized on its own (`refresh-client -C @window:WxH`, tmux 3.3+), with its own theme and font. FeroShell owns the splits and keeps them, with each pane's look, in the session option `@feroshell-layout`, so attaching from another PC brings them back. Borders drag, Alt+arrow moves between panes, panes drag to other places or tabs, and no gap is left between panes, all as for any split. The tab that ran `tmux -CC` is hidden while attached and comes back on detach. Split = new tmux window placed beside; closing a pane kills its window. Older tmux, or a window another client split, falls back to **tmux layout** (tmux's splits as native splits, resizes sent back with `select-layout`). L
  - 21b: one tmux window = one native pane, the gateway tab hidden, split/close/focus/resize, per-window sizes.
  - 21c: the layout and each pane's theme and font saved in `@feroshell-layout` and restored on attach; panes moved to other tabs; tmux layout as fallback.
  - **21c done (branch `hermes/phase21c-split-windows`, on `hermes/hide-in-place`):** the layout part came with 21b; older tmux and FeroSSH's tmux mode already kept the gateway's window view. What was left: a window that tmux splits while it is shown as a native pane (another client's `split-window`) showed only its first pane. Such a window is now drawn in its pane with tmux's layout (`TmuxTab::show_window`, sized with `refresh-client -C @w:WxH`), its panes take clicks, copy, paste, find and the tmux keys (arrows go on to the native panes beside it), Close closes the focused tmux pane, Split still opens a window beside. When the window's first pane closes, the native pane follows the one left.
- Use tmux keybindings for tabs and panes (Session › tmux, a tick): the prefix key read from the server (Ctrl+B by default) then `c` `n` `p` `%` `"` `x` `o` `z` arrows `s`/`w` and the like act on FeroShell's tabs and panes, as FeroSSH's `tmux_keys.rs`. M (21d)
  - **21d done (branch `hermes/phase21d-tmux-keys`; fero-core `hermes/tmux-keys`, on `hermes/tmux-native`):** Session › tmux › Use tmux keybindings (setting `tmux_keybindings`, off by default). On attach FeroShell asks tmux for `#{prefix} #{prefix2} #{base-index} #{repeat-time}` (fero-core `Controller::read_keys`, `Event::Keys`); FeroSSH's `tmux_keys.rs` (prefix parsing, key → action, repeat, help text) comes over with its tests. The keys are taken out of egui's input before the shortcuts and the terminal see them: `c` (new tmux window in a tab of its own that takes the keyboard), `%` `"`, `n` `p` `l` `0`-`9`, `o` `;` arrows, Ctrl/Alt+arrows (resize: `Layout::nudge`), `x` `&` (ask first), `!`, `z` (zoom: the pane fills its tab until `z` again or another pane takes the keyboard), `d`, `s`/`w`, `[`/PageUp/PageDown, `:`, `f`, `?` (list), the prefix twice sends it. Repeatable keys follow tmux's `repeat-time`. In tmux layout (older tmux) the pane keys use tmux's panes (neighbour by geometry); resize, zoom and `!` do nothing there. M
- **Word wrap per pane and scroll bars done (branch `hermes/word-wrap`, on `hermes/phase21c-split-windows`; fero-core `hermes/no-wrap`):** Window › Word wrap in this pane (and the pane's context menu, the palette's `word-wrap` command), on by default. Ported from FeroSSH's terminal: with wrap off the main screen's grid is 512 columns (`NO_WRAP_COLS`) while the server is told the pane's width, auto-wrap is held off there (not if the server turned it off itself), the alternate screen gets the pane's width; `hscroll`, `line_width`, `scroll_columns`, `reveal_cursor`, `reveal_column` in fero-core. tmux pane snapshots are captured with `-J` (history and screen apart, the alternate screen row by row), so lines tmux had wrapped wrap again locally as wrapped lines and unwrap; with wrap off the alternate screen takes the pane's width at the switch itself. See-through scroll bars: vertical through the scrollback (shown while scrolled back or with the pointer near the right edge; a right click on the track glides there along an S-curve in 2.5 s), horizontal (wrap off, a line wider than the pane) across; drag or click the track; Shift+wheel or a sideways wheel scrolls across, typing and find bring the cursor or match into view. S
- **21e done (branch `hermes/phase21e-sharing`, on `hermes/word-wrap`; fero-core `hermes/tmux-share`):** Session › tmux › Share this session… / Join a shared session… / Stop sharing (and the palette's `tmux-share`, `tmux-join`, `tmux-stop-sharing`), ported from FeroSSH. fero-core `tmux::share`: `share_line` / `join_line` (`sh -c` scripts that check `/tmp/ferossh-share-ACCOUNT` is a 0711 directory of that account), `account_name(s)`, `share_owner`; `Controller::open_share` (refuses unless on the shared server, tmux 3.3+, and read-only only on a 3.9+ release; `server-access -r|-w`, then the socket 666) and `Controller::stop_sharing` (socket 600, `server-access -d` for every other entry, checked with `server-access -l`; read-only clients detached; `Event::Unshared` says how it went). Same-account sharing changes nothing and says how to join. A joined session: keys dropped while watching (told once); no new windows, splits, closes, sizes, focus or saved layout sent to tmux; closing its pane hides it; not rejoined after a dropped connection. Shares and joins typed while attached detach first and type the line once control mode ended; a typed line counts for the control mode that starts within 60 s. Longer messages show in a dialog. Same directory as FeroSSH, so they interoperate.

**Phase 23: FeroSSH menu items still missing (asked 2026-12-02, after 21e)**
- **Done (branch `hermes/phase21e-sharing`):** File › Disconnect (ends the connection, or stops the retries) and File › Reconnect automatically (setting `auto_reconnect`, on). Fixed on the way: a dropped connection often showed as "the connection was closed" and was not reconnected, because the channel ended a moment before the worker said why (`end_soon` waits up to a second for it).
- **Done (branch `hermes/phase21e-sharing`):** Edit › Stop following at a match… (a bar for a regex per terminal or tmux pane; `Highlighter::stop_at`, `Scanner::own_stop`; the matched line held on the middle row with the match selected, which stays selected as the lines move under the still view), Edit › Follow new output (Ctrl+Shift+End), Edit › Clear scrollback (fero-core `Terminal::clear_scrollback`, tmux `clear-history` for a tmux pane). The stop line is now looked for up to two screens from the counted guess (a cleared screen or wrapped lines put it further off than the 8 lines looked at before).
- **Done (branch `hermes/phase21e-sharing`):** Edit › Save selection as script… (`scripts_ui::Page::new_from`: the selection as lines, at most 50, the name field focused; Enter in the name saves, as in FeroSSH) and Edit › Right-click pastes (setting `right_click_paste`, off; `view::Habits` carries it with copy on select; Shift+right click, a link or a program with the mouse still get the menu or the button).
- Command history: suggest commands as you type; clear command history for this host; for all hosts. M
- **Done (branch `hermes/phase23-fonts`, on `hermes/phase23-history`):** Settings › Font (this pane): FeroSSH's 18 fonts (`fonts::CHOICES`, the 5 Windows ones greyed when missing, the free ones "(download)" opening `fonts::page`), per pane (`Tab::font`, egui family `pane:NAME` with the terminal font's fallbacks behind it, used only once egui has it: `fonts::active_pane_fonts`); kept by splits, workspaces (`Font`), the tmux layout (`saved::Look::font`, which FeroShell had only passed through) and Save theme for this session (`session_fonts`).
- **Done (branch `hermes/phase23-menus`, on `hermes/phase23-theme-manager`):** Settings › Full screen with a tick and *F11 switches full screen* (`full_screen_key`, on; off, the key goes to the terminal); Settings › Open links › Open ssh:// / sftp:// links with FeroShell (`url_handlers.rs`: a hidden desktop file plus the user's `mimeapps.list` on Linux, `HKCU\Software\Classes` via reg.exe on Windows, greyed on macOS; `feroshell -- URL`, `ssh://` now accepted as the start destination); Tools › Connection log (Ctrl+Shift+I, `show-connection-log`) and Tools › Open scripts folder; Scripts takes FeroSSH's place (after Port forwards) and `</>` icon on the rail and in the Tools menu.
- **Done (branch `hermes/phase23-ligatures`):** Settings › Font ligatures (`font_ligatures`, off; palette `font-ligatures`). egui 0.37 does shape text with harfrust, with the font's default features on, so ligatures were in fact always on for a ligature font. Off now loads the terminal and pane fonts with `calt`, `liga`, `dlig` and `clig` renamed in their GSUB feature list (`fonts::without_ligatures`; shaping each cell as its own section would cost ten times as much). On, a run is shaped whole except the cursor's cell (`view::pieces`); colour changes and the selection already end a run.
- **Done (branch `hermes/phase23-custom-themes`, on `hermes/phase23-fonts`):** Settings › Custom themes (font and colours) as FeroSSH's: `theme::Custom` (palette, `Font`, `FontSize`, `Window` look or `WindowBackground`/`WindowText`/`WindowAccent`, checked with FeroSSH's `all_readable`), smaller mistakes as warnings ("(see file)") and bad files greyed with the reason; picking sets the pane's theme, font (if installed), size and window colours; *Save this look as a theme…* (`theme::write`, `theme::file_name`, palette `save-theme`); a theme's own window colours show under Follow the terminal theme. The custom themes left View › Theme (this pane) for this menu, as in FeroSSH.

**Phase 24: remote desktops, VNC and RDP as FeroSSH (asked 2026-12-04, after L3)**
- The server is reached only through an SSH tunnel on loopback. Everything it sends is parsed in a separate viewer process (`feroshell-viewer`) under the worker's sandbox (crate `feroshell-sandbox`, split out of the worker): no network, no files. The window only moves bytes and keeps a picture it checks rectangle by rectangle (`feroshell-viewer-proto`'s `Framebuffer::apply`).
- The viewer is its own workspace (`viewer/`, own `Cargo.lock`, `deny.toml` and `.cargo/audit.toml`; CI job `viewer`): IronRDP's sspi pins `rsa`/`pkcs1 =0.10.0-rc.18`, which cannot share a lock with the `rsa 0.10.0` russh uses.
- **24a done (branch `hermes/phase24a-viewer`):** FeroSSH's viewer crate ported: `crates/viewer-proto` (pipe protocol, framebuffer, keysyms) in the main workspace; `viewer/` (VNC with DES auth, ZRLE, resize and clipboard; RDP on IronRDP with TLS/NLA, Display Control, clipboard, certificate fingerprint sent to the window) with `--check-sandbox`. Live tests against Xvnc and xrdp in CI (`FEROSHELL_TEST_VNC`, `FEROSHELL_TEST_RDP`).
- **24b next:** the window's half (FeroSSH's `desktop.rs`): start the viewer and the tunnel, a desktop tab with keyboard, mouse and clipboard, RDP fingerprint pinning, Session › Remote desktop and VNC/RDP connection types; ship `feroshell-viewer` next to the app in releases.

**Phase 22: extras**
- Server status bar (CPU, memory, disk, network) on its own channel: done earlier (Look L6, `hermes/look-status-font`).
- Coding-agent helpers, split as FeroSSH's Session › Coding agents:
  - **22a done (branch `hermes/phase22a-agents`, stacked on `hermes/tmux-tab-names`; fero-core `hermes/tmux-agents`):** Start … in tmux (`agent_commands`, default claude, codex, aider): a tmux window of its own in the pane's folder, named and marked `@ferossh-agent` (FeroSSH's option), the command typed at its shell. Into the tmux session the pane shows, else one shown on the same host, else session `agents`, attached by the shell (FeroSSH's start script). fero-core `Controller::start_agent`, `Window::agent`, `agent_name`.
  - **22b done (branch `hermes/phase22b-agent-dashboard`, stacked on 22a; merged):** Session › Coding agents › Agent dashboard (the session manager's `is:agent` view: working, needs you, quiet, idle, for how long, last line; waiting longest first) and the quiet watch (`attention.rs`) on agent panes and on panes ticked with Session › Notify when this pane goes quiet.
  - **22c done (branch `hermes/phase22c-paste-files`, stacked on 22b):** Paste and drop files (`paste_uploads`, off): a pasted image (egui's `PasteImage`, encoded as PNG with `miniz_oxide`), files on the clipboard (arboard's file list) or files dropped on a pane go to `~/.cache/ferossh/paste/` (0700, names numbered) over the pane's SFTP, and their paths are typed as one bracketed paste once all are up (`paste_upload.rs`). Unlike FeroSSH these uploads do not show in File transfer's queue.
  - **22e done (branch `hermes/phase22e-worktrees`, stacked on 22c; fero-core `hermes/tmux-agents` 3bd86c3):** Session › Coding agents › Start … in a new git worktree, Start … in an existing worktree… and Remove this agent's worktree… (FeroSSH's `worktree.rs` scripts, run on an exec channel with their input on stdin; the window is marked `@ferossh-worktree`, read back with tmux's `q:`); the dashboard shows the branch. Not ported: FeroSSH's WSL and Windows variants, and the branch of agents not in a worktree.
  - **22f done (branch `hermes/phase22f-diff`, on the macOS worktree fix):** Session › Coding agents › Show what changed here (FeroSSH's `diff.rs`: the script on an exec channel, the parser and the side-by-side layout, with its tests); a diff tab is a text tab (`SessionHandle::text`, `app/diff_tab.rs`) FeroShell writes the layout into at its width, with r, n/p and scrolling keys kept local. Not ported: FeroSSH's WSL variant.
  - **22g done (branch `hermes/phase22g-agents-rest`; fero-core `hermes/kitty-keyboard` d815612, on `hermes/tmux-agents`):** the rest of FeroSSH's Coding agents menu, each a setting off by default: Log agent panes (each tmux pane gets its own log, `Logs::panes`, so a tmux window tab logs its pane, not the whole tmux client); Ask before running agents on Production hosts; Forward web servers agents print (`localhost`/`127.0.0.1`/`[::1]` URLs, asked once per port, opened as a local forward and in the browser); Shift+Enter as Enter, `ESC CR` or `CSI 13;2u`; the kitty keyboard protocol (first level, in fero-core's `Terminal`, guarded against unbounded pushes); Answer from the notification (an agent's yes/no question, numbered or `y/n`, read off its screen and answered from a dialog when its tab is out of view).
- **22d done (branch `hermes/phase22d-update-check`):** Help › Check for updates… and Check for updates weekly (`update_check_weekly`, off), as FeroSSH: `update.txt` and its Ed25519 signature from the latest release (crate `feroshell-update`, ed25519-dalek, key in `crates/update/update-key.pub`), fetched with the system `curl` (HTTPS only, 4 KiB at most); a newer release only opens its page. The release workflow signs the file with `openssl` when the `UPDATE_SIGNING_KEY` secret is set and checks it before publishing (docs/releasing.md). Greyed out until the project has a key.
- **25a done (branch `hermes/phase25a-remote-apps`, on 24c): remote apps through FeroStream and Xvfb.** Session › Remote desktop › Run remote app… (the Open remote desktop dialog's *App*): a program run by FeroStream's agent (`ferostream-agent --stdio`) on an exec channel of the pane's own connection, on a private Xvfb display on the host (3840x2160, the pane its monitor). The command is FeroStream's `remote_command`: when FeroShell has agent binaries next to it (or in `FEROSTREAM_AGENT_DIR`) and the host's `~/.local/bin/ferostream-agent` is missing or differs, the host asks (`\0FEROSTREAM-UPLOAD <arch>`) and the window sends ours on the same channel, re-checked against its cksum; otherwise the host's own agent. The agent's stream is read only in the sandboxed viewer (`viewer/src/stream.rs`, crates `ferostream-proto`/`ferostream-client` pinned by commit), which lays the program's windows out on one desktop the size of the pane, with title bars of its own (drag to move, double-click to fill the pane, × closes, edges resize), menus above, and hands the window plain pixels as for VNC; keys go as keysyms, clipboard both ways. The agent's stderr tail is shown when it ends. Tested live with xcalc on the test sshd (agent uploaded, clicks, keys, move, fill, close). Not yet: shipping `ferostream-agent` in release packages, saved app profiles, reattaching after a dropped connection.
- **26a done (branch `hermes/phase26a-security-rules`): security rules, as FeroSSH's.** `[[security_rules]]` in `settings.toml`: connections matched by host pattern (`!` rules one out; a typed address gets the rules of a saved connection to the same machine), tag or folder (a saved connection's group, or a `~/.ssh/config` host's `# folder:`; a folder covers the folders inside it) get limits whatever their own settings say: keys only (no password from a dialog, a password command or a keyboard-interactive password field; one-time codes still asked), no saved passphrases (the keychain is neither read nor offered), no agent forwarding, no clipboard writes from the server (OSC 52, and the remote desktop's host-to-local clipboard), ask before connecting (user, host, port and the way there; not on a reconnect), and always log the session (a log that cannot be opened or written disconnects; the log cannot be turned off). Rules only tighten; values that would loosen set nothing, and keys not understood are kept, written back, marked ⚠ and named in the pane, but not applied. Each jump host gets its own rules (keys only per login; any keys-only login turns connection sharing off). The pane starts with a grey line naming the limits. Tools › Security rules (the rail's padlock, the palette): the rules with what they match, their limits and the saved connections they cover; search (`-word`, `nothing`), sort by column, New rule…, Edit… (Enter, double click), Delete… (Del, asks, naming who loses the limits); dropping a limit in an edit says so. Tested live on the test sshd: the question, the pane line, a key login, and a password login refused under keys only.
- **26b done (branch `hermes/phase26b-tags-theme-rules`, on 26a): tags and Tools › Theme rules, as FeroSSH's.** A connection has tags (`tags = [...]` in `profiles.toml`, fero-core `hermes/profile-tags`; a `~/.ssh/config` host gets its `Tag`): typed in the connection editor as words (spaces or commas, a leading `#` dropped, each once whatever its case, at most 32 tags of 64 characters), with the tags of the other connections offered as you type (a click completes the word). The Connections list shows them (`#web #eu`) and its search finds them (`#web` needs the tag, `*` as in the rules; a plain word also matches part of a tag). Theme and security rules see a connection's tags as well as its group. Tools › Theme rules (rail, palette, Tools menu): the rules in the order they are tried, what each matches, its look (theme, tint, font) and the saved connections it covers; a rule that covers nothing is greyed and one whose every connection an earlier rule already decides is marked red, both counted under the list. Search (`-word`, `nothing`, `hidden`), sort by column, New rule…, Edit… (Enter, double click; the Theme manager's rule form, saving in place), Move up/Move down (Alt+Up/Down), Delete… (asks, naming who loses the look).

**Phases 27 to 31: what is still missing from FeroSSH (compared 2026-12-11)**

Compared with FeroSSH's README and checked in FeroShell's code. Windows-only features stay in 11.4.

- **Phase 27: smallest gaps first (asked 2026-12-11).**
  - 27a, Replace host key (done): Session › Replace host key… for a host whose key changed. Asks twice, names the old and new fingerprints, removes only that host's lines (hashed ones too) and trusts the new key on the next login. The changed-key warning itself still cannot be bypassed. S
  - 27b, SSH tunnels only (done): a connection type that logs in, starts its forwards and opens no shell, like `ssh -N`. Also `SessionType none` in `~/.ssh/config` and `-N` on the command line. The tab shows the forwards and their state; reconnects as a shell tab does. Needs fero-core `Kind::Tunnels`. S
  - 27c, Local shell (done): a terminal on this PC (`feroshell --local [command]`, File › Open local shell, the connection type *Local shell*). The pty lives in the window (`openpty` and the login shell on Linux and macOS, ConPTY on Windows), with no worker since nothing comes from the network. Logs, themes, splits, broadcast, scripts and workspaces work as for SSH tabs, and splits start in the shell's folder (OSC 7). M
- **Phase 28: forwarding and workspaces.**
  - 28a, Server-side SOCKS (`-R 1080` on its own, OpenSSH 7.6 style), parsed in the worker as the local SOCKS forward is. S
  - 28b, Workspace extras: panes that log in by themselves (a password asked once is kept in the vault), and a script or command per pane after login (asked before the first run), as FeroSSH's workspaces. M
  - 28c, Import scripts from Windows Terminal, SecureCRT button bars, MobaXterm macros and text files (file formats only, no Windows registry needed). S
- **Phase 29: remote desktops and apps, the rest.**
  - 29a, Virtual desktop (Xvfb): Xvfb and x11vnc started over SSH with their own cookie and a one-time password on stdin, shown through the tunnel in the VNC viewer. Also as a saved connection type (*Virtual desktop (Xvfb)*). Desktop size per connection: follows the pane, or fixed. M
  - 29b, Remote apps: reattach after a dropped connection, saved remote-app connections, and `ferostream-agent` in the release packages. M
- **Phase 30: terminal and notifications.**
  - Mosh local echo prediction: typing shows at once on slow links, underlined until the server confirms it; never for hidden text.
  - Answer OSC 10/11 colour queries (fero-core terminal).
  - URLs wrapped across lines, and the folder of an `sftp://` link.
  - Highlighting across wrapped rows, and per-host rule sets.
  - Theme rule tint of any colour and strength (`Tint ffb000 40`).
  - Clicking a notification brings its tab forward; an agent's yes/no question answered from the notification (typed only if the same question still shows).
  - A notification when a long command finishes (OSC 133).
  - Splits in tmux start in the pane's folder; Files opens at the start folder when the shell reports none.
  - To check first, then build if missing: Side pane on the right, a confirmation for a multi-line paste while broadcast is on, Recycle Bin for Local deletes in File transfer, Ctrl+D favourites.
  - M overall.
- **Phase 31: sign-in.**
  - 31a, Kerberos (GSSAPI, `gssapi-with-mic`) on all platforms, through the system's GSSAPI (MIT/Heimdal on Linux and macOS, SSPI on Windows), in the window: the worker only passes the tokens on. With `GSSAPIDelegateCredentials`. The server must prove its key first. L
  - 31b, Security keys: resident keys, and a test with real hardware on each platform. M

### 11.4 Not planned (and why)
- **WinRM, Kerberos via Windows SSPI, Windows Hello keys, Credential Manager-specific features, imports from PuTTY/WinSCP/MobaXterm/mRemoteNG/SecureCRT, standby hotkey:** Windows-specific. Kerberos (GSSAPI) on all platforms can come later if asked.
- **Virtual desktops:** non-goal in §3. (The RDP and VNC viewers are now phase 24.)

### 11.5 Open questions for Jurgen
1. Order of phases 14 to 22: is this the right priority?

### 11.6 Decisions
- 2026-11-29: the network side goes into a sandboxed worker process on all three platforms (phase 13, right after phase 12).
- 2026-11-29: themes port FeroSSH's palette values (phase 14).
- 2026-11-29: FIDO2 keys through a pure-Rust CTAP2 client of our own (phase 16), `webauthn.dll` on Windows.
- 2026-12-01: the rest of FeroSSH's tmux menu becomes phase 21, after the other transports; the extras move to phase 22.
- 2026-12-04: VNC and RDP viewers as FeroSSH (phase 24). The viewer gets its own workspace and lock file until IronRDP leaves the rsa release candidate, and its audit/deny may ignore RUSTSEC-2023-0071 and the heapless, atomic-polyfill and pin-utils notices (all via sspi, inside the sandboxed viewer). Review 2027-03-01.
- 2026-12-02: tmux is rebuilt the FeroSSH way: each tmux window is a native pane with its own theme and font (phases 21b and 21c), the own pane renderer goes; the tmux keybindings follow (21d).
