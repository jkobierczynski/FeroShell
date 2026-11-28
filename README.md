# FeroShell

*Secure connections. Forged in Rust.*

FeroShell is a small, secure, cross-platform SSH client for **Windows, Linux and
macOS**, written in Rust with a single UI codebase. It is a sibling of
[FeroSSH](https://github.com/jkobierczynski/FeroSSH) (Windows, Win32,
AppContainer); both share the [`fero-core`](https://github.com/jkobierczynski/fero-core)
library.

> **Status:** phase 3 (MVP): tabs, saved sessions, host key checks, key,
> agent, password and keyboard-interactive login, OS keychain for key
> passphrases. SFTP and tmux integration follow in phases 4 and 5.
> UI toolkit: egui ([decision](docs/ui-decision.md)).

![FeroShell with two tabs and the session manager](docs/screenshots/tabs-sidepane.png)

## Goals

- Single binary per platform, no runtime to install.
- Minimalist UI: a menu bar, everything else optional and hidden by default.
- Tabbed terminals, tmux control-mode integration, SFTP browser.
- Correct VT/xterm emulation, truecolour, Unicode.
- Modern cryptography only, strict host key verification, no telemetry.

See [`docs/PROJECT.md`](docs/PROJECT.md) for the full project brief.

## Supported platforms

| OS      | Minimum version |
|---------|-----------------|
| Windows | 10 22H2         |
| macOS   | 13 (Ventura)    |
| Linux   | Ubuntu 22.04    |

## Installing and using

See [docs/install.md](docs/install.md): downloads, first start, where files
are stored, keyboard shortcuts.

## Layout

```
crates/app        the FeroShell application (egui UI, sessions, settings)
crates/platform   per-OS implementations of fero-core traits (TCP, files,
                  SSH agent, OS keychain)
packaging/        desktop entry, installer script, macOS Info.plist
assets/           icon (SVG source plus generated PNG/RGBA)
docs/             project documentation
```

## Building

```sh
cargo build --release          # target/release/feroshell
```

Linux needs no GUI development packages to build; at run time it uses the
system's X11 or Wayland and OpenGL libraries.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
