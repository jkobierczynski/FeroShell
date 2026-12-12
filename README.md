# FeroShell

*Secure connections. Forged in Rust.*

FeroShell is a small, secure, cross-platform SSH client for **Windows, Linux and
macOS**, written in Rust with a single UI codebase
([egui](docs/ui-decision.md)). It is the cross-platform sibling of
[FeroSSH](https://github.com/jkobierczynski/FeroSSH) (Windows only) and follows
its menus, tools and look; both are built on the
[`fero-core`](https://github.com/jkobierczynski/fero-core) library.

**Latest release: [v0.3.0](https://github.com/jkobierczynski/FeroShell/releases/tag/v0.3.0)**:
packages for Linux (x86_64), macOS (universal) and Windows (x86_64).

![FeroShell: saved connections, tabs, split panes, and the Production theme on a production host](docs/screenshots/main-window.png)

## Features

**Terminal**
- Tabs and split panes, broadcast input, hidden panes, and workspaces that
  reopen a whole layout.
- xterm emulation with true colour and Unicode.
- OSC 8 links, shell integration (prompt marks), find, and word wrap per
  pane.
- Keyword highlighting for errors, warnings and IP addresses.
- 44 colour themes and eighteen fonts, both chosen per pane.
- Your own themes as `.theme` files, which you can edit in the theme
  manager.
- Theme rules by tag or host pattern: production machines can get a red
  theme of their own.
- Session logs, as text or raw and sealed with a hash chain, and asciicast
  recordings with a player.

**Connections**
- SSH login with a key, the agent, a password or keyboard-interactive.
- FIDO2 security keys, through FeroShell's own pure-Rust CTAP2 client.
- Strict host key checks, including `@cert-authority`, `@revoked` and host
  certificates. Session › Replace host key… for a key you know changed (asks
  twice).
- Hosts from `~/.ssh/config`.
- Jump hosts (ProxyJump), each hop checked and logged in on its own.
- SOCKS 5 and HTTP proxies, and automatic reconnect.
- Port forwarding (local, remote and SOCKS), agent forwarding and X11
  forwarding. "SSH tunnels only" connections (`-N`, `SessionType none`) run
  just the forwards.
- Local shell: a terminal on this computer (File › Open local shell, `feroshell
  --local [command]`), with `openpty` on Linux and macOS and ConPTY on Windows.
- Mosh (logs in with SSH, then runs over UDP through sleep and roaming),
  serial consoles and Telnet.
- `ssh://` and `sftp://` links in the browser open in FeroShell (optional,
  on Linux and Windows).

**Tools**, on the rail at the left as in FeroSSH:
- The connection manager and the session manager.
- File transfer over SFTP, with resumable transfers, drag and drop, and
  SHA-256 checks. ZMODEM (`rz`, `sz`) works too.
- Port forwards, known hosts, the connection log, and logs and
  recordings.
- Scripts, with login scripts and hotkeys.
- The theme manager and the command palette.

**tmux, natively.** In control mode (`tmux -CC`), every tmux window is a
native FeroShell pane with its own theme and font. FeroShell reattaches after
a reconnect, can share a tmux session, and understands tmux's own
keybindings if you want them.

**Security**
- The network side runs in a separate, sandboxed worker process, one per
  connection:
  - seccomp and Landlock on Linux
  - `sandbox_init` on macOS
  - an AppContainer on Windows
- Security rules by host, tag or folder: keys only, no saved
  passphrases, no agent forwarding, no clipboard writes from the server,
  ask before connecting, always log the session.
- Tags on connections, for the search and for theme rules (a theme, tint
  or font by tag or host pattern) in Tools › Theme rules.
- Modern cryptography only.
- No telemetry.
- An optional master password encrypts the saved connections and settings.

## Screenshots

| | |
|---|---|
| ![Theme manager: themes by kind, the rules that use them, a preview](docs/screenshots/theme-manager.png) | ![File transfer over SFTP](docs/screenshots/file-transfer.png) |
| *Tools › Theme manager* | *Tools › File transfer* |

![Edit colours: twenty colours, each with a picker and #RRGGBB](docs/screenshots/edit-colours.png)
*Theme manager › Edit colours…*

![tmux windows as native panes, each with its own theme](docs/screenshots/tmux-panes.png)
*tmux in control mode: three tmux windows as native panes, in Nord, Tokyo Night and Gruvbox Dark*

## Supported platforms

| OS      | Minimum version |
|---------|-----------------|
| Windows | 10 22H2         |
| macOS   | 13 (Ventura)    |
| Linux   | Ubuntu 22.04    |

## Installing and using

Download a package from [Releases](https://github.com/jkobierczynski/FeroShell/releases).
The install guide, [docs/install.md](docs/install.md), covers:
- installing
- the first start
- where files are stored
- keyboard shortcuts
- the features above in detail

## Building

```sh
cargo build --release          # target/release/feroshell and feroshell-worker
```

Building on Linux needs no GUI development packages. At run time FeroShell
uses the system's X11 or Wayland and OpenGL libraries.

## Layout

```
crates/app          the FeroShell application (egui UI, sessions, settings)
crates/worker       the SSH worker process, one per connection
crates/ipc          messages and streams between the window and its workers
crates/platform     per-OS implementations of fero-core traits (TCP, files,
                    SSH agent, OS keychain)
crates/appcontainer the Windows AppContainer for the worker
crates/seatbelt     the macOS sandbox call (the only unsafe code)
crates/fido         FIDO2 security keys (CTAPHID, CTAP2, OpenSSH sk- keys)
crates/sealed       the encrypted vault (Argon2id, ChaCha20-Poly1305)
crates/script       scripts and login scripts (from FeroSSH)
crates/serial       serial ports
crates/telnet       the Telnet protocol
crates/mosh         the Mosh protocol (client side)
crates/zmodem       ZMODEM (rz/sz)
crates/dragout      files dragged out of the window
fuzz/               cargo-fuzz targets
packaging/          desktop entry, installer script, macOS Info.plist
assets/             icon (SVG source plus generated PNG/RGBA)
docs/               install guide and project documentation
```

[`docs/PROJECT.md`](docs/PROJECT.md) has the project brief and the roadmap.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
