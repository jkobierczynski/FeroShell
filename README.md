# FeroShell

*Secure connections. Forged in Rust.*

FeroShell is a small, secure, cross-platform SSH client for **Windows, Linux and
macOS**, written in Rust with a single UI codebase. It is a sibling of
[FeroSSH](https://github.com/jkobierczynski/FeroSSH) (Windows, Win32,
AppContainer); both share the [`fero-core`](https://github.com/jkobierczynski/fero-core)
library.

> **Status:** phase 2 done, UI toolkit: **egui** (see [docs/ui-decision.md](docs/ui-decision.md)). Not usable yet.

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

## Layout

```
crates/app        the FeroShell application (UI)
crates/platform   per-OS implementations of fero-core traits
docs/             project documentation
```

## Building

```sh
cargo build --release
```

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
