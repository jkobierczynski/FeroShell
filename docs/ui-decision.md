# Phase 2: UI toolkit decision — egui or gpui

Status: **decided: egui** (Jurgen, 2026-11-28). The gpui prototype has been
removed from the tree; this document and its screenshots are kept as the
record of the comparison. Phase 3 builds on egui.

## What was built

Two prototypes of the same app, one SSH terminal per window:

| | egui | gpui |
|---|---|---|
| Crate | `crates/spike-egui` (binary `feroshell-egui`) | `crates/spike-gpui` (binary `feroshell-gpui`) |
| Toolkit | `eframe`/`egui` 0.37, OpenGL (`glow`) backend | `gpui` 0.2.2 from crates.io (Zed), Metal / Vulkan / DirectX via `blade` |
| UI code | 583 lines | 634 lines |

Everything that is not drawing or input lives in `crates/spike-common` and is
shared, so the comparison measures the toolkits only:

- SSH session on a background tokio thread (fero-core): key file or system
  agent, `xterm-256color` PTY, window-change on resize.
- Host key prompt: unknown keys are shown with their SHA-256 fingerprint and
  must be accepted; the key is then appended to `known_hosts`. Changed keys are
  blocked by fero-core with no override.
- Key encoding (xterm: application cursor mode, modifiers, F1–F12, Ctrl/Alt
  combinations, AltGr), bracketed paste (embedded ESC removed), local
  scrollback (10 000 lines, wheel and Shift+PageUp/Down; on the alternate
  screen the wheel sends arrow keys), mouse selection and copy (wrapped lines
  joined), colours (16 / 256 / truecolour, server palette changes), bold,
  italic, underline, strike-through, inverse, dim, hidden, wide characters,
  cursor shapes.

`crates/platform` now implements the fero-core traits for FeroShell: TCP
connector, file-backed `known_hosts` (`~/.ssh/known_hosts` by default), and
the system SSH agent (`SSH_AUTH_SOCK`, or `\\.\pipe\openssh-ssh-agent` on
Windows).

Run either one:

```
feroshell-egui --host HOST --user USER (--key FILE | --agent) [--port N]
               [--known-hosts FILE] [--font FAMILY] [--font-size PT]
```

Copy / paste: egui Ctrl+Shift+C / Ctrl+V (egui cannot read the clipboard on
demand, so Ctrl+Shift+V is not possible); gpui Ctrl+Shift+C / Ctrl+Shift+V.
On macOS both use Cmd+C / Cmd+V.

## How it was tested

`scripts/spike/drive.sh` starts a throw-away unprivileged `sshd` on
127.0.0.1 (`scripts/spike-sshd.sh`, clean history-free shell), an Xvfb
display, and the prototype; it then **types into the real window with
xdotool**, so every key goes through the toolkit's own keyboard handling, and
takes screenshots. Same script, same steps for both prototypes:

1. host key prompt → click *Accept* → key recorded in `known_hosts` ✔ both
2. colour / attribute test (`scripts/spike/colours.sh`) ✔ both
3. `htop` ✔ both — `vim` with syntax highlighting ✔ both
4. `tmux` with two splits ✔ both; window resized 900×560 → 1200×720:
   `tput` reports 52×14 → 70×18 (egui) and 52×13 → 70×17 (gpui; slightly
   taller cells) ✔ both
5. scrollback with the mouse wheel ✔ both
6. select text with the mouse, copy, paste it back into the shell ✔ both
7. `cat` of a 15 MB file (2 000 000 lines) ✔ both
8. `exit` → status shows "shell exited with status 0" ✔ both

Unit tests: 14 (shared crate and platform). Release binaries were used for
all measurements.

**Limits of this test.** The VPS has no GPU: Xvfb with Mesa llvmpipe
(software OpenGL / Vulkan) on 2 cores. Frame rates and memory are only
comparable with each other, not with real hardware. macOS and Windows were
only built (CI artifacts), not run; HiDPI, IME, multi-monitor and
accessibility on those platforms need Jurgen's own testing.

### Screenshots (Linux, Xvfb)

| | egui | gpui |
|---|---|---|
| Host key prompt | ![](ui-spike/egui-hostkey.png) | ![](ui-spike/gpui-hostkey.png) |
| Colours, attributes, wide chars | ![](ui-spike/egui-colours.png) | ![](ui-spike/gpui-colours.png) |
| htop | ![](ui-spike/egui-htop.png) | ![](ui-spike/gpui-htop.png) |
| vim | ![](ui-spike/egui-vim.png) | ![](ui-spike/gpui-vim.png) |
| tmux | ![](ui-spike/egui-tmux.png) | ![](ui-spike/gpui-tmux.png) |
| tmux after resize | ![](ui-spike/egui-tmux-resized.png) | ![](ui-spike/gpui-tmux-resized.png) |
| Scrollback | ![](ui-spike/egui-scrollback.png) | ![](ui-spike/gpui-scrollback.png) |
| Copy and paste | ![](ui-spike/egui-copy-paste.png) | ![](ui-spike/gpui-copy-paste.png) |
| After `cat` of 15 MB | ![](ui-spike/egui-cat.png) | ![](ui-spike/gpui-cat.png) |

### Measurements (Linux x86_64, release, LTO, stripped)

| | egui | gpui |
|---|---|---|
| Binary size | **14.5 MB** | 16.3 MB |
| Release build from scratch (2 vCPU) | **4 m 37 s** | 6 m 19 s |
| Crates (Linux / Windows / macOS) | **338 / 259 / 266** | 605 / 525 / 527 |
| Shared libraries linked (Linux) | libc, libm, libgcc_s only (X11/Wayland/GL loaded at run time) | + libxkbcommon, libxkbcommon-x11, libxcb, libxcb-xkb |
| Build needs C headers (Linux) | no | yes (xkbcommon, xcb, fontconfig, freetype, wayland) |
| RSS after connect | **121 MB** | 128 MB |
| RSS after 15 MB `cat` | **149 MB** | 159 MB |
| `cat` 15 MB, wall time | 5.5 s | **5.0 s** |
| Frames/s during `cat` (llvmpipe) | ~155 | ~30 |

The RSS numbers include Mesa's software renderer (llvmpipe) and are much
higher than on a real GPU. The `cat` time is limited by SSH plus VT parsing
(shared code), not by drawing: both receive ~4 MB/s. gpui coalesces redraws
(~30 fps here), egui redraws on every wake-up; both stayed responsive.
Raw logs: `docs/ui-spike/*-metrics.txt`, `*-stats-cat.log`.

## Comparison

| Criterion | egui | gpui |
|---|---|---|
| **Text rendering quality** (hinting, subpixel, DPI scaling) | Own rasteriser (skrifa + vello_cpu) on all platforms: hinting and subpixel positioning, greyscale AA. **No bold or italic font faces**: bold is faked (drawn twice, 1 px apart), italic is a skew. Glyphs are laid out by egui per run, so wide characters and box drawing need care; small gaps between box-drawing characters remain. DPI scaling via `pixels_per_point`. | Native rasterisers: CoreText (macOS), DirectWrite (Windows), cosmic-text/swash (Linux); subpixel positioning. **Real bold and italic faces**, every glyph forced onto the cell grid (`force_width`, as Zed's terminal does). Visibly cleaner terminal text. DPI via the platform scale factor. **Better.** |
| **Input latency, smoothness under heavy output** | Immediate mode: redraws on every wake-up; ~155 fps during `cat` on llvmpipe; stayed responsive. Key events arrive per frame. | Retained: coalesces redraws (~30 fps on llvmpipe, will be vsync on real GPUs); stayed responsive. Lower GPU/CPU cost per byte of output. Comparable; neither was a bottleneck. |
| **Platform maturity** (IME, accessibility, HiDPI, multi-monitor) | winit underneath: IME on all three, per-monitor HiDPI, multi-monitor. **AccessKit screen-reader support built in** on Windows, macOS, Linux. Used by many shipping apps. | Zed's own platform layer: IME on all three, HiDPI, multi-monitor; very good on macOS. **No accessibility support** (no AccessKit; Zed itself has none). Linux X11 needed a nudge to draw its first frame under Xvfb (no WM); not seen on real desktops. |
| **Binary size and memory** | 14.5 MB, 121 MB RSS (llvmpipe). Half the crates. Pure-Rust build. **Better.** | 16.3 MB, 128 MB RSS. 605 crates; links C libraries on Linux. |
| **API stability and licence** | MIT OR Apache-2.0. Regular releases (every few months), breaking changes each release (seen here: `App::ui`, `Panel::show`, new `IMEOutput` field), well documented. Fonts crate needs OFL-1.1 / Ubuntu-font licence exceptions; clipboard crate BSL-1.0. | Apache-2.0. **The crates.io release is 13 months old** (0.2.2, October 2025); Zed develops gpui in its monorepo without regular crates.io releases. It **does not build as-is** with today's `libc` (needed a one-line patch to `xattr`, `patches/`). 7 RustSec "unmaintained" notices only from gpui (async-std, instant, rustybuzz, ttf-parser…). Little documentation outside Zed's source. Following upstream means a git dependency on the whole Zed repo or a third-party fork (`gpui-ce`, `gpui-unofficial`). **Weak.** |
| **Effort: menu bar, dockable bars, side pane** | Menu bar, menus, buttons, modal dialogs, side panels, scroll areas and text fields all built in (`MenuBar`, `Panel`, `Modal`). Dockable toolbars: `egui_dock` or own code. Native look: no (egui look). **Less effort.** | Layout and styling (flexbox) are excellent, but **no widget library**: no menu, button, text field or dialog widgets (Zed has its own `ui` crate, not published). Native macOS menu bar via `cx.set_menus` is available; everything else hand-built (the prototype's "menu bar" is plain labels). Third-party `gpui-component` exists but is built on newer gpui forks. **More effort.** |

## Security and policy notes (both)

- Licences, approved by Jurgen: BSL-1.0 (`clipboard-win`, `error-code`;
  egui), CC0-1.0 (`tiny-keccak` both, `hexf-parse` gpui) and Apache-2.0 WITH
  LLVM-exception (`ar_archive_writer`, build-time, gpui) are on the global
  allowlist in `deny.toml`. OFL-1.1 + Ubuntu-font-1.0 stay a per-crate
  exception for the fonts in `epaint_default_fonts` (egui).
- `.cargo/audit.toml` ignores 12 RustSec *unmaintained* notices (no
  vulnerabilities), each with a reason and a review date. 7 are gpui-only,
  4 come from both toolkits, and 1 (`chrono`, via fero-core → russh) also
  affects fero-core's own CI and should be fixed there.
- `fero-core` is a git dependency pinned to commit `e6bca2c` (main after
  phase 1); `deny.toml` allows exactly that repository.
- Both prototypes keep fero-core's defaults: no clipboard writes from the
  server (OSC 52), titles sanitised, no stored passwords.

## Recommendation

Jurgen decides. My recommendation is **egui**, because it fits the brief's
first goals (smallest, most secure, maintainable, one codebase) better:
half the dependencies, a pure-Rust build, current releases, accessibility,
and the widgets phase 3 needs (menu bar, side pane, dialogs, settings).

gpui's real advantage is terminal text quality (true bold/italic, native
rasterisers, exact grid placement), and it is noticeable. But using it means
either a 13-month-old crates.io release that needs patching and carries seven
unmaintained crates, or tracking Zed's monorepo / a third-party fork, plus
building every widget ourselves. The egui text gaps can be closed in our own
code: draw box-drawing and block characters as shapes (as Alacritty, kitty
and WezTerm do), and register bold/italic faces of the terminal font as
separate egui font families instead of fake bold.

If gpui is chosen: decide first between crates.io 0.2.2 (+ patch), Zed git,
or a fork, since that choice drives everything else.

## Decision

Jurgen chose **egui**. Done on this branch: `crates/spike-gpui`, `patches/`
(the xattr fix) and the `[patch.crates-io]` section are deleted, the gpui-only
ignores are gone from `.cargo/audit.toml`, the release workflow builds only
`feroshell-egui`, and CI no longer installs Linux GUI headers (eframe does not
need them to build). The gpui source stays available in git history
(commit `0ad959f`).
