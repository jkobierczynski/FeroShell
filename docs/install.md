# Installing FeroShell

FeroShell is one download per platform. Nothing else needs to be installed.
It has three programs that must stay together: `feroshell`, the window,
`feroshell-worker`, which runs each SSH connection (see
[One process per connection](#one-process-per-connection)), and
`feroshell-viewer`, which shows VNC and RDP desktops.
Release builds are attached to each GitHub Actions run of the
*Release builds* workflow (and to tagged releases).

| Platform | Download | Minimum |
|---|---|---|
| Linux (x86_64) | `feroshell-<version>-linux-x86_64.tar.gz` | Ubuntu 22.04 or similar (X11 or Wayland) |
| macOS (Apple silicon and Intel) | `feroshell-<version>-macos-universal.zip` | macOS 13 |
| Windows (x86_64) | `feroshell-<version>-windows-x86_64.zip` | Windows 10 22H2 |

## Linux

```sh
tar xzf feroshell-*-linux-x86_64.tar.gz
cd feroshell-*-linux-x86_64
./install.sh            # ~/.local/bin/feroshell, feroshell-worker and feroshell-viewer, menu entry, icon; no root
```

`./install.sh --uninstall` removes it again (settings and saved sessions are
kept). The program also runs directly from the extracted folder.

## macOS

1. Unzip and drag **FeroShell.app** to *Applications*.
2. The app is not notarised yet. The first time, **right-click it and choose
   Open**, then confirm. (Or run
   `xattr -dr com.apple.quarantine /Applications/FeroShell.app`.)

## Windows

Unzip and run `feroshell.exe` (keep `feroshell-worker.exe` and
`feroshell-viewer.exe` in the same folder). Windows SmartScreen may warn because the program
is not code-signed yet: choose *More info* → *Run anyway*. You can pin it to
the Start menu or taskbar.

For agent authentication, start the *OpenSSH Authentication Agent* service
(Settings → System → Optional features → OpenSSH Client; then
`Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent`
in an administrator PowerShell) and add your key with `ssh-add`.

## First start

- **Connect to…** (File menu, Ctrl+Shift+N, ⌘N on macOS): type
  `user@host` or `user@host:port`.
- **Saved sessions**: File › New saved session…, or the Connection manager
  (Ctrl+Shift+S, ⇧⌘S on macOS). Double-click a session to connect.
- From a terminal: `feroshell NAME` opens a saved session, `feroshell
  user@host[:port]` connects with the SSH agent.

On the first connection to a server FeroShell shows its host key fingerprint.
Accepting it adds the key to `~/.ssh/known_hosts`, the same file OpenSSH uses.
If a server's key later changes, the connection is blocked with a warning;
there is no way to connect anyway.

## Updates

**Help › Check for updates…** asks GitHub whether a newer release exists
and offers to open its page; **Help › Check for updates weekly** (off) does
the same once a week, quietly unless there is one. FeroShell never
downloads or installs anything itself, and without either it contacts
nothing but your servers.

A check fetches two small files from the latest release, `update.txt` and
its Ed25519 signature, with the system's `curl` (part of Windows 10 and
later, macOS and nearly every Linux desktop): HTTPS only, at most 4 KiB
each, with no identifier but `User-Agent: FeroShell/<version>`. FeroShell
checks the signature against the key built into it before it reads
anything in the file, and the file can only point to a page on the
project's Releases. A build without the key (see
[releasing](releasing.md)) greys the items out.

## One process per connection

Each SSH connection runs in a separate `feroshell-worker` process, one per
hop for jump hosts; you can see them in the task manager. The worker does
the part that reads what the server sends (the SSH protocol, file
transfers, forwards) and gets nothing it does not need:

- **No keys.** It logs in through the window, which signs only a login
  request for that connection's user with the chosen key (or passes such a
  request on to your SSH agent) and refuses anything else.
- **No network of its own.** The window opens the connection to the
  server (or the tunnel through the jump host, or the connection through
  the proxy) and hands it over.
- **No files.** `known_hosts` lines for that server come from the window,
  and a newly accepted host key is written by the window, only for that
  server and only with the fingerprint you accepted. Downloads and uploads
  are read and written by the window.

So a server that found a flaw in the SSH code would get a process that
holds none of your keys or files.

### Sandbox

The worker is also locked into an operating system sandbox, so the system
refuses almost everything beyond reading and writing its pipes to the
window. On Linux and macOS it locks itself in as soon as it starts; on
Windows FeroShell starts it inside its sandbox.

On Linux:

- **seccomp:** a short list of allowed system calls. Opening files,
  creating sockets, starting programs and creating new processes are all
  refused.
- **Landlock** (Linux 5.13 and later, if enabled): no access to any file,
  no TCP, and from Linux 6.12 no signals to other processes. On older
  kernels seccomp alone still blocks all of this.

On macOS the worker puts itself in the system sandbox (the one App Store
apps use) with a profile that denies everything: no files, no network, no
other programs, no system services. It may only signal itself and read
the number of CPUs.

On Windows the worker runs in an **AppContainer** of its own
(`FeroShell.SSHWorker`) with no capabilities, the way Store apps run:
- **Files and network:** no access to your files, the registry or the
  network. Windows does let it create sockets, but its firewall rules
  block all traffic in and out.
- **Processes and hardening:** it may not start programs and runs with
  Windows' process hardening options (no dynamic code, only
  Microsoft-signed DLLs, no win32k).
- **Job object:** it runs in a job: one process, at most 1 GiB of memory,
  no clipboard or desktop, and ended when FeroShell ends.

The first connection registers the AppContainer. Windows then creates
`%LOCALAPPDATA%\Packages\feroshell.sshworker`, a private folder it gives
every AppContainer and the only place the worker can write, plus a
registry entry. Before uninstalling, `feroshell --remove-sandbox-profile`
removes both (the next connection would register them again).

The status line of a connected tab ends in "sandboxed". To see what your
system allows, run:

```sh
feroshell --check-sandbox
```

It prepares a file and a port, then tries to read, list and create files,
open sockets, connect, send a datagram and start a program from inside the
sandbox. All of these must be blocked. It also checks that threads, timers
and random numbers still work. On Windows, creating a socket shows as
"allowed … no traffic without capabilities", because sending through it
is what is blocked. (Run it from a terminal; on Windows the release build
then writes to that terminal.)

If the sandbox cannot be set up (an unusual kernel, or a container that
forbids seccomp), FeroShell refuses to connect and says why. Start it as
`feroshell --no-sandbox` to connect anyway; the status line then says
"no sandbox".

`feroshell-worker` must be next to `feroshell` (in macOS, inside
`FeroShell.app/Contents/MacOS`). Packagers can point to it elsewhere with
the `FEROSHELL_WORKER` environment variable. If it is missing, connecting
fails with "SSH worker: could not start …".

The same goes for `feroshell-viewer` (the VNC and RDP viewer; variable
`FEROSHELL_VIEWER`): without it a remote desktop tab says "the desktop
viewer is not installed". **Building from source:** the viewer is a
separate Cargo workspace, so `cargo build --release` at the top does not
build it. Also run `cargo build --release` in the `viewer` folder;
FeroShell started from `target/release` finds `viewer/target/release` by
itself.

## Where things are stored

| What | Linux | macOS | Windows |
|---|---|---|---|
| Settings, saved sessions | `~/.config/feroshell/` | `~/Library/Application Support/FeroShell/` | `%APPDATA%\FeroShell\` |
| Known hosts (shared with OpenSSH) | `~/.ssh/known_hosts` | `~/.ssh/known_hosts` | `%USERPROFILE%\.ssh\known_hosts` |
| Session logs and recordings | `~/.local/state/feroshell/logs/` | `~/Library/Logs/FeroShell/` | `%LOCALAPPDATA%\FeroShell\logs\` |
| Connection log | `~/.local/state/feroshell/connections.log` | `~/Library/Application Support/FeroShell/connections.log` | `%LOCALAPPDATA%\FeroShell\connections.log` |
| Remembered key passphrases (opt-in) | Secret Service (GNOME Keyring, KWallet) | Keychain | Credential Manager |

Passwords are never stored.

## Keyboard

These are FeroSSH's keys (FeroShell follows FeroSSH's menus and
shortcuts). **Settings › Key bindings…** changes them, and the menus, the
command palette and Help › Keyboard shortcuts always show the keys in use.

| Keys (macOS: ⌘ instead of Ctrl+Shift) | Action |
|---|---|
| Ctrl+Shift+N | Connect to… |
| Ctrl+Shift+R | Reconnect |
| Ctrl+Shift+T | New tab (the same session again; in tmux, a new tmux window) |
| Ctrl+Shift+W | Close pane (the tab with its last pane; in a tmux window the tmux pane) |
| Ctrl+F4 (macOS ⇧⌘W) | Close tab |
| Ctrl+Shift+C / Ctrl+Shift+V | Copy / paste (also Ctrl+Insert / Shift+Insert) |
| Ctrl+Shift+F | Find in scrollback |
| Ctrl+Shift+↑ / ↓ | Previous / next command (shell integration) |
| Ctrl+Shift+S (macOS ⇧⌘S) | Connection manager |
| Ctrl+Shift+L | Session manager |
| Ctrl+Shift+E | File transfer |
| Ctrl+Shift+U | Upload files… (opens the transfer's Upload box) |
| Ctrl+Shift+P | Port forwards |
| Ctrl+Shift+A | Command palette |
| Alt+Shift+= / Alt+Shift+- (macOS ⌘D / ⇧⌘D) | Split right / down (tmux: a tmux split) |
| Alt+arrows (macOS ⌘⌥ arrows) | Focus the pane that way, in a split tab |
| Alt+Shift+arrows (macOS ⇧⌘⌥ arrows) | Move the border next to the pane that way (Window › Grow pane) |
| Ctrl+Shift+H (macOS ⇧⌘H) | Hide pane (keeps running) |
| Ctrl+Shift+J | Join the tab into the tab before it (the first: into the next) |
| Ctrl+Shift+B | Broadcast input to this tab's panes, or stop |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Ctrl+Shift+PageUp / PageDown | Move the tab left / right |
| Ctrl+= / Ctrl+- / Ctrl+0, Ctrl+wheel (macOS ⌘) | Text size of the current pane, or of the one under the pointer for the wheel (0: back to the default) |
| Ctrl+Shift+M (macOS ⇧⌘M) | Hide the menu bar |
| F11 (macOS ⌃⌘F) | Full screen |
| Shift+PageUp / Shift+PageDown | Scroll back / forward |

Logging, recording, the side pane and Select all have no key by default;
they are in the menus and the command palette, and Settings › Key
bindings… can give them one. Alt+arrows and Alt+Shift+arrows only act in
a split tab; in a single terminal they go to the program.

Plain Ctrl+C, Ctrl+V and every other Ctrl/Alt combination go to the server.
Double-click selects a word, triple-click a line. When a program uses the
mouse (htop, vim, tmux), hold Shift to select text or open the context menu.

Edit › *Copy on select* and Edit › *Right-click pastes* (both off by
default) turn on the PuTTY habits: a selection is copied as soon as it is
made, and a right click pastes. With *Right-click pastes* on, Shift+right
click (or a right click on a link) still brings up the context menu, and a
program that uses the mouse still gets the right button.

**Edit › Save selection as script…** opens the script editor (Tools ›
Scripts) for a new script whose lines are the selected text: each line
becomes a script line, with trailing spaces, control characters and empty
lines at the ends left out (up to 50 lines). Type a name and press Enter or
Save.

### Scroll bars and word wrap

Each pane has see-through scroll bars that get brighter under the pointer.
The one on the right moves through the scrollback. It shows while you are
scrolled back, or when the pointer comes near the pane's right edge (once
there is scrollback, and not while a full-screen program such as vim, less
or htop has the screen). Drag it, or click the track to jump; a right
click on the track glides there instead, slowly at first and at the end,
in about two and a half seconds (the wheel or a key stops it).

**Window › Word wrap in this pane** (also *Word wrap* in the pane's
right-click menu, and in the command palette) turns wrapping off and on
for that pane only; every pane starts with it on. With it off, a line
longer than the pane stays on one row instead of going on to the next,
which keeps long log lines, tables and `ps` output readable; lines that
had wrapped are joined again. A scroll bar along the bottom then scrolls
across (only while a line in view is wider than the pane); so do
Shift+wheel and a sideways wheel, and typing brings the cursor back into
view. The server is still told the pane's width, so programs format their
output as before; only lines they print longer than that stay whole, up to
512 characters (the rest is cut). Full-screen programs still wrap as they
expect. In tmux panes it works the same way, also for what the pane
showed before FeroShell attached.

## Find, command palette and key bindings

**Find** (Ctrl+Shift+F, or Edit › Find in scrollback) opens a bar at the top right of
the terminal. It searches the whole scrollback as you type and jumps to
the newest match; Enter goes to the next older match, Shift+Enter to a
newer one (the ↑ ↓ buttons do the same), and Esc closes the bar. Matches
are marked in amber, the current one in orange, and the bar counts them
("3 of 12", where 1 is the newest). The search ignores case unless you
type a capital letter. The **.\*** button makes it a regular expression
(Rust regex syntax); a pattern that does not parse says why. If text is
selected when you open the bar, it starts with that text. Find works on
plain terminals; in a tmux window use tmux's own search for now.

**Command palette** (Ctrl+Shift+A, Tools › Command palette, or the
magnifying glass at the bottom of the tools rail) opens as a tool of the
side pane, as in FeroSSH. It lists every menu action that applies right
now, every saved connection, every host from `~/.ssh/config` and every
workspace, as a table: *Name*, *Shortcut or details* (the key, or where a
connection goes) and *From* (the menu, Connections, `~/.ssh/config`,
Workspaces). Type a few letters in order, for example `splr` for *Split
right* or `prod` for a host called `prod-db`; ↑ ↓ (and PgUp/PgDn) choose,
Enter or *Run* runs it, Escape clears the search and then closes. What
you picked recently comes first. After a run the side pane goes back to
what it showed before.

**Key bindings** (Settings › Key bindings…) is a table of every command:
*Action*, *Shortcut* (bold when changed), *Menu* and *Default*. Select a
row; *Add key…* (or a double-click) waits for a key (Esc cancels),
*Remove key* takes one of its keys off, *Default* puts its keys back, and
*Reset all* does that for every command.
Plain letters and Shift+letters are refused, since you could no longer
type them into the terminal. Keys that programs in the terminal use (such
as Ctrl+R in a shell) and keys that belong to another command ask first.
Only your changes are stored, in `settings.toml` under `[key_bindings]`:

```toml
[key_bindings]
find = ["Ctrl+Shift+F", "F4"]
split-right = []        # no key
```

## Recent connections

**File › Recent connections** lists the last eight places you connected
to, newest first, as in FeroSSH. Each is shown by the name it is found
by again: a saved connection's or `~/.ssh/config` host's name, or the
`user@host:port` you typed in Connect to… or on the command line. Pick
one to connect again in a new tab. *Clear this list* empties it. The list
is kept in `settings.toml` (`recent = [...]`), so it survives a restart.

A typed destination comes back with the defaults: agent login, and
`~/.ssh/config` applied as `ssh` would. Options you set only for that
one connection in Connect to… (a key file, a password login) are not kept
with it. Save the connection if you want those.

## Tools rail

A strip of icons along the window's left edge opens the side pane's tools:
as in FeroSSH, the Connection manager (saved sessions), the Session manager
(what is open now), File transfer (SFTP), Port forwards, Scripts (`</>`),
Known hosts, the Connection log, Logs and the Theme manager from the top,
the command palette and the pin at the bottom. The Tools menu lists them in
the same order, with *Open scripts folder* after the logs. Settings is a menu, as
in FeroSSH (Settings › All settings… opens the settings page).

The menus, dialogs and tools use the system's UI font, as FeroSSH does:
Segoe UI on Windows, the system font on macOS, and whatever fontconfig
calls `system-ui` on Linux (often DejaVu Sans or Cantarell). It is read
from the system, never bundled. Where the system has none, egui's own
font is used. Text is 12 points and headings 16, FeroSSH's sizes.

Every tool looks like FeroSSH's: a heading with a count at the right, a
search line, the list as a table with column titles, and the buttons
along the bottom (the Connection manager: *Connect*, *New…*, *Edit…*,
*Delete…*; Connect to… is in the File menu, Ctrl+Shift+N). Hover an icon for its name and shortcut; a click opens that
tool, and a click on the open tool's icon closes it again. With the pin
off (Settings › Keep tools open), an opened tool is a peek: a click in a
terminal or connecting somewhere closes it again. Settings › Tools rail
hides the rail; the tools then open from the Tools menu, their shortcuts and
the page row at the top of the side pane, as before.

## Fonts

**Settings › Font (this pane)** gives the focused pane a font of its own,
as Theme (this pane) gives it a theme; the other panes keep theirs. The list
is FeroSSH's eighteen monospace fonts. The five that come with Windows
(Cascadia Mono and Code, Consolas, Lucida Console, Courier New) are first;
they are greyed where they are not installed. A free font that is not
installed reads *(download)* and opens its official download page.
FeroShell sees a newly installed font after a restart. *The session's or
default font* undoes the pick. The settings' font (Settings › All settings
› Font) is used by every pane with no font of its own.

A new split starts with the font of the pane it came from. A tmux pane's
font is kept with the tmux layout, as FeroSSH's (FeroSSH's Windows fonts
are kept even where they are not installed, and the pane uses the default
font). Workspaces keep each pane's font. *Save theme for this session* in
the Theme menu also keeps the pane's font for its session.

**Settings › Font ligatures** (off) joins programming ligatures (`->`,
`!=`, `===`, `<=`) in fonts that have them, such as Cascadia Code, Fira
Code and JetBrains Mono, in every terminal pane. Each character keeps its
cell. The cursor, a selection and colour changes break a ligature into its
characters, so the character under the cursor is always the one you see.
Off, the terminal fonts are loaded without their ligature features
(contextual alternates and standard, discretionary and contextual
ligatures; required ligatures for scripts that need them stay), and every
character is drawn on its own. Also in the command palette.

## Colour themes

**Settings › Theme (this pane)** lists 44 themes in three columns: dark ones (GitHub Dark,
the default, Catppuccin, Dracula, Gruvbox, Nord, Solarized Dark, Tokyo
Night and more), light ones, the two warning themes **Production** (muted
red, red cursor) and **Staging** (amber), and the classics (Campbell, One
Half, PuTTY, Tango). The menu works on the focused pane: resting the
pointer on a theme shows it there, a click keeps it for that pane only, so
each pane of a split can have its own theme (click a pane first to pick
it). A new split starts with the theme of the pane it came from. Every theme's text reads at 4.5:1
contrast or better (a test checks it). The same menu has:

- *Back to the session's theme*: undo the pane's pick.
- *Save theme for this session*: the focused pane's session opens in
  this theme from now on (a saved session by its id, an ssh_config host or quick connect by
  its name), and in the pane's own font when it has one.
- *Use as default theme*: for every terminal with no other theme
  (also Settings › Theme).
- *Open themes folder*: your own themes, see below.

**Themes by host or tag** (Settings › Themes by host or tag) pick the
theme from where a session connects, so a production shell never looks
like a test box. Each rule has host patterns (`*.prod.example.com
!sandbox.prod.example.com`, matched against the session's name and host
name), tags (a saved session's group, or the `# folder:` of a host in
`~/.ssh/config`), a theme, and an optional red or amber tint over the
pane's theme. The first rule that matches is used. A new settings file
starts with two: tag `production` gives Production, tag `staging` gives
Staging (*Default rules* brings them back). A pane's theme is, in order:
your pick in Settings › Theme (this pane), the session's saved theme, the first matching
rule's theme, the default; a rule's tint applies over any of them.

**Custom themes** (Settings › Custom themes (font and colours)) are your own
themes: text files ending in `.theme` in the `themes` folder of the config
folder. The format is FeroSSH's, so a theme file works in both. Each file
holds a terminal palette, and can also set a font, a text size and window
colours:

```text
Name       Sandstorm
Base       Nord            # start from a built-in theme (optional)
Font       Cascadia Mono   # optional
FontSize   11              # optional
Foreground #D8DEE9
Background #2E3440
Cursor     #88C0D0
CursorText #2E3440
Color1     #BF616A         # Color0 to Color15: the ANSI colours
Window     sand            # a grey or tinted look (optional), or
WindowBackground #ECE5D8   # the window's own three colours
WindowText       #2A241C
WindowAccent     #8C5A1E
```

Only a name is needed; the file name serves when there is no `Name` line.
Without `Base` a file starts from Nord.

How the menu works:
- It lists the themes, with each one's font and size at the right.
  Resting the pointer on a theme shows its colours on the focused pane.
- Picking a theme gives the focused pane its colours, its font (when it
  is installed) and its size.
- A theme's `Window` look replaces Settings › Window colours. Its own
  `WindowBackground` colours set Window colours to Follow the terminal
  theme, and show while that pane has the focus.
- The folder is read again whenever the menu is open, so edits show at
  once.
- A file that cannot be used (a bad colour, a built-in theme's name) is
  listed greyed with the reason.
- A theme with a smaller mistake (an unknown line, a size outside 6 to 72,
  text that reads poorly, window colours that do not read) stays usable
  and reads *(see file)*; rest the pointer on it for what is wrong.

**Save this look as a theme…** (also in the command palette) writes the
focused pane's colours, font and size to a new file, named after the
theme. The window colours go in too when they are a grey or tinted look,
or a custom theme's own. The pane then uses the new theme, unless it has
Production or Staging, which it keeps so their warnings stay. A theme of
the same name is replaced, after the dialog says so. **Open themes
folder** opens the folder, and writes an `example.theme.txt` there.

Host rules, a session's saved theme and Settings › Theme can name a custom
theme like a built-in one; they give its colours only. Colours a program
sets for itself (OSC 4, 10, 11) still win over the theme.

### Window colours

**Settings › Window colours (menus, tools)** colours everything around
the terminals: the menu bar and menus, the tab strip, the tools rail, the
tools pane and dialogs. The choices are FeroSSH's:

- **Follow the terminal theme**: the focused pane's background, text and
  cursor colour, so a dark terminal sits in a dark window. It changes as
  you move between panes with different themes.
- **Follow the system (light or dark)**: Light or Dark, as the desktop's
  mode is (where the system reports it; otherwise Light).
- **Light** (the default, as in FeroSSH), then fixed greys from light to
  dark (Soft grey, Silver, Mid grey, Steel grey, Graphite, Dark, Black)
  and soft tinted looks (Sand, Sage, Mist, Taupe, Slate, Moss, Espresso,
  Heather).

Text keeps at least 4.5:1 contrast on every part where the colours allow
it; state colours (a green *Connected*, a red error) are darkened or
lightened to stay readable on the look chosen. The tab strip is drawn as
FeroSSH's: flat tabs on the strip colour, the selected one in the window
colour with bold text.

## Links

Web addresses in the output (`https://…`, `http://…`) and links a program
marks with OSC 8 (as `ls --hyperlink`, `gcc`, `systemd` and others print)
are underlined when the pointer is on them, and a tooltip shows where the
link really goes. **Ctrl+click** (Cmd+click on macOS) opens it; the
right-click menu has *Open link* and *Copy link*.

- Web pages open in your browser.
- `ssh://[user@]host[:port]` connects in a new tab, and
  `sftp://[user@]host[:port]` opens a new tab with Files; both go through
  `~/.ssh/config` as `ssh` would. Files opens at the link's folder
  (`sftp://host/var/log`; `sftp://host/~/src` is under the home folder).
- An OSC 8 link whose text is not the address it opens (text
  `https://bank.example` leading to another site) is shown first, and
  opens only after you confirm.
- Every other kind of link (`file:`, `mailto:`, custom schemes) is never
  opened; the tooltip says so.

A URL is found within one screen line: one that wraps onto the next line
is cut at the line's end.

**Settings › Open links** makes `ssh://` and `sftp://` links clicked in
other programs (a browser, a wiki, an inventory) open in FeroShell:
*Open ssh:// links with FeroShell* and *Open sftp:// links with FeroShell*,
each off until you tick it. They are set for your account only, and taken
out again when you untick them. On Linux a hidden
`feroshell-ssh.desktop` (or `-sftp`) goes into `~/.local/share/applications`
and is made the default for that scheme in `~/.config/mimeapps.list`;
another program's default is never removed. On Windows the scheme is
registered under `HKEY_CURRENT_USER\Software\Classes`. On macOS an app's
bundle declares the links it opens, so the items are greyed. The link is
passed as `feroshell -- ssh://user@host:port`; you can start FeroShell that
way yourself too.

## Shell integration

A shell that marks its prompts and commands (OSC 133) and reports its
folder (OSC 7) lets FeroShell find each command in the scrollback and
follow `cd`:

- **Edit › Previous command / Next command** (Ctrl+Shift+↑ / ↓, ⌘↑ / ⌘↓
  on macOS) scroll to the prompt before or
  after the top of the view, and outline it for a moment. Past the last
  one, the view goes back to the live screen.
- **Edit › Select command output** selects the output of the command you
  last jumped to (or else the last one that finished), ready to copy.
- **Edit › Copy last command's output** copies the output of the last
  finished command straight to the clipboard.
- A command that **failed** gets a red bar beside its prompt; the pointer
  on the bar shows its exit code.
- **Split right / down** and **Window › New tab** (Ctrl+Shift+T, ⌘T on
  macOS) open the same session again with its shell in the
  folder the current one is in. A reconnect also goes back to that
  folder.
- **Files** goes to the shell's folder after each `cd` while *Follow* in
  its path bar is on (the default; off for a tab opened from an
  `sftp://` link with a folder).

fish 4 does both by itself. Without the folder report, FeroShell reads the
folder from a `user@host:dir$ ` prompt, bash's default on Debian and
Ubuntu, so splits and Files follow `cd` there too (the jumps and the
failed-command marks still need the lines below). For both with any
prompt in bash (4.4 or later), add to `~/.bashrc`
on the server:

```bash
PS0=$'\e]133;C\a'
PROMPT_COMMAND='printf "\e]133;D;%s\a\e]7;file://%s%s\a\e]133;A\a" "$?" "$HOSTNAME" "${PWD// /%20}"'"${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
PS1="$PS1"'\[\e]133;B\a\]'
```

and for zsh, to `~/.zshrc`:

```zsh
precmd() { local ret=$?; printf '\e]133;D;%s\a\e]7;file://%s%s\a\e]133;A\a' $ret "$HOST" "${PWD// /%20}" }
preexec() { printf '\e]133;C\a' }
PS1="$PS1"$'%{\e]133;B\a%}'
```

A new terminal starts in the folder by asking the server to run
`cd 'folder'; exec "$SHELL" -l` instead of a plain shell. That reads the
same in sh, bash, zsh and fish. A folder that no longer exists leaves
the shell in the home folder, and one with a quote or backslash in its
name is not used (a plain shell starts). With a login shell of another
kind (csh, a Windows shell) the line may not run: such a shell does not
report its folder by itself, so this only matters if you made it. Reports from another machine (an `ssh` typed into the shell) are
not followed: only the host named in the shell's first report counts.
In tmux tabs, tmux decides where its new panes start.

The marks are kept with the lines they belong to, so they scroll and are
dropped with the scrollback. A program cannot fake one: FeroShell stores
them under a key the server never sees. Without the marks these commands
say so and do nothing else. In tmux (control mode) they work when tmux
passes the marks on.

## Full screen, menu bar, test pattern

- **Settings › Full screen** (F11; ⌃⌘F on macOS) fills the screen with the
  window, with a tick while it is on; the same key, or *Leave full screen*
  in the terminal's right-click menu, ends it.
- **Settings › F11 switches full screen** (on): untick it and F11 goes to
  the terminal like the other function keys, for programs that use it
  (some editors); Full screen stays in the menu and the command palette.
  With another key for Full screen (Settings › Key bindings…) the item
  names that key.
- **Settings › Hide menu bar** (Ctrl+Shift+M, ⇧⌘M on macOS) gives its row to
  the terminals; the shortcut, *Show menu bar* in the right-click menu
  or the command palette (Ctrl+Shift+A) bring it back. The choice is
  remembered. The connection details shown at the right of the menu bar
  are hidden with it.
- **Settings › Show test pattern** opens a page, played like a recording (no
  connection), with what the terminal can draw: the 16 theme colours,
  the 256-colour palette, true-colour ramps, text attributes, box drawing
  and block characters, wide (CJK, emoji) and combining characters and
  an 80-column ruler. Use it to check a font or a theme, or attach a
  screenshot to a bug report. Characters your font does not have show
  as boxes; curly and double underlines are drawn as a single line and
  blinking text does not blink.

## Keyword highlighting

Words in the output are coloured as they appear: errors (`error`,
`failed`, `fatal`, `refused`, `denied`, …) red, warnings (`warning`,
`deprecated`) amber, IP addresses (v4 and v6, with a `/prefix`) blue.
Only the view's colours change; the program's text and its own colours
are kept, and a selection or a find match is drawn over them.

Settings › *Colour keywords* turns it off; *Keyword rules* edits the
rules, earlier ones first where they overlap:

- **Pattern**: plain text matches whole words; tick *regex* for a regular
  expression (Rust regex syntax, size-limited); `@ip` stands for IP
  addresses (real ones: `999.1.1.1`, versions like `1.2.3.4.5` and
  `std::` are left alone).
- **Aa**: match case. **background**: colour the background (the text
  then dark) instead of the text.
- **stop**: *stop following at a match*. When new output has a line
  that matches, the view stops scrolling with it and holds that line on
  the middle row, the match selected, while the output goes on
  underneath; a notice at the top right says which rule. Click the
  notice, press Shift+End or Ctrl+Shift+End (Edit › *Follow new output*)
  or scroll to the bottom to follow again; the next match stops it
  again. Already scrolled back, the view is left alone. (A rule with
  *stop* stops the view even with *Colour keywords* off.)

For one terminal only, without a rule: **Edit › Stop following at a
match…** opens a bar at the bottom of the window for a regular
expression (case-insensitive unless it has a capital letter). Enter sets
it for the focused terminal (or tmux pane); it stops the view the same
way. Open the bar again to change it, or empty it and press Enter to stop
watching. **Edit › Clear scrollback** forgets the focused terminal's
scrollback (in a tmux pane, tmux's too); the screen stays.

Highlighting looks at the rows on screen, so it costs nothing for output
you do not see. A line is matched within one screen row: a word wrapped
onto the next row is not found.

## Notifications

A program can ask for attention: the bell, or a notification with
OSC 9 (`printf '\e]9;Backup finished\a'`) or OSC 777
(`printf '\e]777;notify;make;all targets built\a'`), as many build tools
and shell plugins send.

- A notification is shown as a message in the window. If its tab is not
  in view, the tab gets a flag (the text on hover) and its title turns
  amber until you look at it.
- If the tab is not in view or the window is in the background, a
  **desktop notification** goes out too (Settings › *Desktop
  notifications from programs*, on by default), at most one per tab every
  3 seconds. The bell can do the same (*The bell raises a desktop
  notification too*, off by default). *Test notification* sends one.
- With the window in the background, its taskbar entry also asks for
  attention.

The desktop notification uses the system's own tool, so nothing extra is
built in: `notify-send` on Linux (package `libnotify-bin` or `libnotify`;
without it only the in-app marks appear), `osascript` on macOS (the
notification shows as from Script Editor) and Windows PowerShell on
Windows (a toast shown as from PowerShell). The texts are passed as
arguments or environment variables, never through a shell, with control
characters removed and cut to 80/300 characters.

## Connection log

The Connection log tool (Tools › Connection log, Ctrl+Shift+I; ⇧⌘I on
macOS; the list icon on the tools rail, below Known hosts) lists every connection as FeroSSH's does: one row each time a
connection is made, ends, drops or fails, newest first. The columns are
Time, Event (Connected, Disconnected, Lost, Failed), Connection, Address,
Type, Via (jump hosts or proxy), Host key (`ED25519 SHA256:…`) and
Details. Details says how long the connection was up and why it ended:
"Up 15 min. The shell exited.", "Up 2 h 05 min. Closed in FeroShell.",
"Connection refused.", or the server's own reason.

- Click a heading to sort by that column; click it again for the other
  order.
- Search with words, `-word` to leave rows out, or `"two words"`.
- A double click or **Connect** opens the row's connection again.
- **Save CSV** writes the rows shown to the download folder.
- **Delete…** removes the rows shown, so search first to choose them.

The file has one line per entry, in the same format as FeroSSH's
`connections.log`, and only you can read it. It keeps the newest 20,000
entries. `FEROSHELL_CONNECTION_LOG` sets another file. If FeroShell is
killed rather than closed, the end of its open connections is not
recorded.

## Logs and recordings

**Logging.** Session › Logs and recordings › Log to file writes what the
terminal shows to a file in the log folder, one new file each time,
named after the session and the time (`web-01_2026-11-29_101500.log`).
A red **LOG** mark in the status line and the tab shows it is on; click the mark in the status line to stop. A saved
session can log itself from the moment it connects (session editor ›
Advanced › Log this session), and Settings › Logging › Log every session
does it for all of them. One log goes on through automatic reconnects,
with a line for the start, a lost connection, the reconnect and the end.

Settings › Logging chooses the folder, the format and timestamps:

- **Text** (the default) keeps what you would read: no colours or escape
  sequences, and each line as it ended up (progress bars, backspaces and
  edited command lines are applied). Full-screen programs such as vim,
  less or htop are left out, with a note. *Time at the start of each
  line* adds `[2026-11-29 10:15:02] ` in front of each line.
- **Raw** keeps every byte as the server sent it; `cat` it in a terminal
  to see it with colours.

The log folder is `~/.local/state/feroshell/logs` on Linux (or
`$XDG_STATE_HOME/feroshell/logs`), `~/Library/Logs/FeroShell` on macOS and
`%LOCALAPPDATA%\FeroShell\logs` on Windows; `FEROSHELL_LOG_DIR` overrides
it. Logs are readable by you only (0600 in a 0700 folder on Linux and
macOS). They hold everything the terminal shows, including secrets a
program prints; what you type at a password prompt is not echoed by the
server, so it is not in the log.

**Turned on late?** Session › Logs and recordings › Save this pane's
output to a log writes everything the terminal still holds, scrollback
and screen, as text (`…_saved.log`); Save output of all panes to logs
does that for every terminal, one file each.

**Recordings.** Session › Logs and recordings › Record this pane
(asciicast) records what the host sends from then on, with its timing, as an
asciicast v2 file (`.cast`, the format of asciinema); a **REC** mark shows
it is on. Only the host's output is recorded, never your keystrokes.
Recordings play in FeroShell (below) or with `asciinema play`.

**Logs page.** The Logs icon on the tools rail (or Tools › Logs and
recordings) lists the log folder, newest first:

- **Check** compares a log or recording with its seals (see below) and
  says whether it is intact, or where it was changed, cut short or added
  to.
- **Play** opens a recording in a new tab: Space pauses, Left and Right
  seek 5 seconds, Up and Down change the speed, Home starts over.

**Tamper evidence.** Every log and recording is sealed as it is written:
`<file>.chain` beside it holds a SHA-256 hash chain over its bytes, with
a seal at least every 10 seconds while output comes and one at the end,
and when a log ends its last seal goes into `log-index.chain` in the log
folder, where every line also hashes the one before. A log rewritten
together with its own chain then no longer matches the index. This makes
changes visible, not impossible: someone who can write to the log folder
can rewrite a log, its chain and the index together. Copy
`log-index.chain` somewhere else when a log has to hold up later.

## Split panes and broadcast input

### Session manager: naming, hiding, finding

- **The Session manager** (the terminal-window icon, second on the tools
  rail; Tools › Session manager, Ctrl+Shift+L, ⌘L on macOS, or the
  *N hidden* button in the tab bar) lists every terminal open now, shown
  or hidden, as FeroSSH's table: *Session* (its name), *Kind* (SSH, tmux,
  recording), *Tab* (tab number, or hidden), *State* (connected, logging
  in, dropped, ended…) and *Details* (where it goes, panes, shared
  connection, port forwards, logging, recording, tmux). *Search sessions* filters as you type; in
  the search line ↑/↓ move, Enter shows the selected one and F2 renames
  it. A double-click or *Show* shows it; *Rename*, *Hide* and *Close* act
  on the selected one (also in its right-click menu).
- **Rename** (Window › Rename session…, *Rename…* in the terminal's
  and the tab's right-click menu) edits the name in place, in the
  session manager's list: Enter keeps it, Escape cancels. The name is
  shown in the tab instead of the title the server sets; clear it to get
  that back. Names are not kept after
  the terminal closes (workspaces, coming next, will keep them).
  A tmux window's name goes to tmux (`rename-window`), as in FeroSSH, so
  other clients see it too; clearing it gives the window back to tmux's
  automatic name. A name given to the window elsewhere (`tmux
  rename-window`, prefix `,` in another client) names its tab here too.
  A window without a given name shows the title its program set, else
  tmux's automatic name (the program running). In someone else's shared
  session the name stays in FeroShell.
- **Window › Hide pane** (Ctrl+Shift+H, ⇧⌘H on macOS; *Hide* in the
  right-click menus) takes a terminal out of view; it keeps running,
  output and all. In a split, the other panes take its room; hiding a
  tab's only terminal (or *Hide* on the tab) hides the tab. The tab bar
  then shows *N hidden*.
- Showing a hidden terminal puts it back where it was: in its split, on
  the same side of the same panes and with the same share (tmux panes
  too). If those panes have closed meanwhile it goes beside the focused
  pane of its tab; a terminal that was a tab of its own comes back as a
  tab at the same place in the tab bar.
- A hidden terminal is not reconnected automatically after a drop; show
  it and use Reconnect. Quitting counts hidden terminals among those
  still connected.

### One login per host

A new tab, split or *Duplicate tab* on a host that is already connected
does not log in again: it opens another channel on the connection that is
up, so there is no second password, one-time code or security-key touch,
and it opens at once. The status line says *shared connection*.

- A connection is shared only with terminals that would connect the same
  way: same host, port and user, same authentication, the same algorithm
  settings and the same jump hosts. A profile that differs in any of
  these gets its own connection.
- The connection stays up until its last terminal closes. If it drops,
  every terminal on it is disconnected together.
- The profile's own port forwards run once, in the terminal that made
  the connection; terminals that join it do not start them again (the
  ports would be taken).
- Several terminals on one connection share one worker process (see
  *One process per connection*).
- A server allows only so many sessions on one connection (OpenSSH's
  sshd 10 by default, its `MaxSessions`; tinysshd one). When it refuses
  another, the new terminal logs in on its own instead, and the ones
  opened after it share that login. Closed tabs, panes and file browsers
  give their session back, so only the terminals that are open count.
- In a tab attached to tmux, a new tab (Ctrl+Shift+T) is a new tmux window
  in its own tab, so it belongs to the tmux session, comes back when you
  attach again, and takes no session of the connection.
- Turn it off under Settings › *New tabs and splits on a connected host
  share its connection* if you want each terminal to be independent. It
  applies to terminals opened afterwards.
- Terminals that start together (a workspace, or several reconnecting
  at once after a drop) log in once: the first makes the connection and
  the others wait for it and join it. If that login fails, the next one
  tries on its own.

### Workspaces

A workspace is a saved set of tabs and split panes, each pane on a
connection, so a working setup opens again in one go.

- **Window › Workspaces › Save layout as workspace…** keeps the open
  tabs, their splits and sizes, which pane has the focus, and per pane:
  the saved session or host it is on, its folder (when the shell reports
  it, see *Shell integration*), its name, its theme, its text size and
  its tmux session. Played-back recordings and hidden panes are left out.
  No passwords or keys are stored: a pane logs in as its session does.
- Open one from **Window › Workspaces** (the saved ones are listed
  there), from the command palette (type its name), or at start with
  `feroshell --workspace NAME`. Its tabs open after the ones already
  open; panes on the same host share one login (see above).
- **Reopen the last layout at start** (in the same menu) keeps the tabs
  and panes when FeroShell quits and opens them again next time.
- Workspaces are files in the config folder's `workspaces` folder
  (**Open workspaces folder**), one plain-text file per workspace, in
  FeroSSH's format: a file can be copied between FeroSSH and FeroShell.
  FeroShell has no local shell and does not run scripts yet, so panes
  that FeroSSH opens as a local shell or at the connect prompt are left
  out, and a pane's *Script* and *Command* lines are kept but not run
  (FeroShell says so when it opens such a workspace). A pane's *Font* line
  is kept but not used: FeroShell has one terminal font.
- A connection is named as in the session list (a saved session's or an
  `~/.ssh/config` host's name), otherwise as `user@host:port`, which
  opens with the SSH agent.

A tab can hold up to 16 terminals side by side, each its own shell (on a
shared connection, see above, unless that is turned off).
**Window › Split right / Split down** (Alt+Shift+= / Alt+Shift+-) opens
the current session again next to it; **Connect in split** in a session's
context menu (Connection manager) opens another server there; right-click a folder
in the session list and choose **Open all in one tab** to get its sessions
in a grid. Click a pane or use Alt+arrows to move between panes,
drag the single-line dividers to resize (the grab area reaches a few
points into the panes on both sides; the pointer turns into a resize
arrow and the line lights up), and close a
pane with Ctrl+Shift+W or *Close pane* in its right-click menu. Panes have
no title strips: the focused pane of a split has a thin outline.

To move a pane, Ctrl+Shift+drag it (Cmd+Shift on macOS): onto the edge of
another pane to put it on that side, onto the middle of one to swap the
two, onto another tab to move it into that tab, or onto an empty part of
the tab bar to give it a tab of its own. Holding it over a tab for a
moment shows that tab, so you can drop it beside one of its panes.
Escape cancels. The pane's right-click menu has the same moves (*Move pane
to its own tab*, *Move to tab*).

Tabs move as in FeroSSH. Drag a tab along the tab bar to put it
somewhere else (Ctrl+Shift+PgUp/PgDn move the current one by a place).
Drag it down out of the tab bar and the window shows the tab you were on
before, or the one next to it. Move back up over another tab to show that
one instead. Drop it on one of the shown tab's panes to join the two
tabs: the dragged tab's panes go on the side of that pane nearest the
pointer. Dropped anywhere else, or with Escape, nothing moves.
**Window › Join tab into the tab before it** (Ctrl+Shift+J) does the
same by keyboard; the first tab joins the one after it. A tab's
right-click menu also has *Move into tab* and *Split into separate
tabs*. A moved pane keeps its connection.
Each pane reconnects, transfers files and forwards ports on its own; the
side pane's Files and Forwards pages follow the focused pane.

Each terminal has its own font size: Ctrl+mouse wheel (Cmd+wheel on
macOS) over a pane changes that pane, Ctrl+= / Ctrl+- change the
pane (or single-pane tab) you are typing in, Ctrl+0 puts it back to
the default from the settings. In a split, a pane's right-click menu
also has *Larger text*, *Smaller text* and *Reset text size*; a split starts at the size of the pane
it came from. **Settings › Use this text size everywhere** makes the current
size the default for all terminals.

**Broadcast input** (Ctrl+Shift+B, or **Window › Broadcast input to this
tab's panes**) types what you type into every pane of the tab, or with
*Broadcast input to all tabs* into every open terminal. A red banner says how many terminals
receive it, and receiving panes have a red outline. Untick *Receive
broadcast input* in a pane's right-click menu to leave that pane out. Keys such as the arrows are sent
the way each terminal expects (a shell and `vim` next to each other both
work); mouse clicks and scrolling stay in the pane you are in. Passwords
typed while broadcasting go to every receiving terminal, too.

## Files (SFTP)

Tools › File transfer (Ctrl+Shift+E) browses the current tab's server over SFTP, on
the same connection (no second login). Double-click a file to download it to
the download folder (Settings › Files; by default your Downloads folder).
Use Upload… or drop files onto the window to upload them into the folder
shown. Transfers can be cancelled and resumed; an unfinished download is kept
as `name.feroshell-part` and never overwrites an existing file.

## Automatic reconnect

When the connection drops (the network goes away, the laptop sleeps, the
server reboots), FeroShell logs in again by itself: after 1, 2, 4, 8 and
15 seconds, then every 30 seconds, for up to 15 minutes. A bar at the
bottom of the tab shows the last error and the countdown, with
*Reconnect now*, *Stop* and *Close tab*. The terminal keeps its contents,
a tmux session is reattached, and port forwards start again.

It does not reconnect when the shell exits, tmux detaches or the server
ends the session on purpose, and it stops at a failure that waiting will
not fix, such as a changed host key or a refused login. A login that asks
for a password or passphrase asks again.

A silent drop is noticed through the keepalive: after three unanswered
keepalives (90 seconds with the default of 30). With the keepalive off, a
drop is only noticed when something is sent. Turn it off for every
connection with **File › Reconnect automatically** (on by default), or per
session with *Advanced › Reconnect automatically when the connection
drops*. Connecting gives up after 30 seconds without an answer from the
server.

**File › Disconnect** ends the focused terminal's connection (only its own
channel when other terminals share the connection), and does not reconnect
by itself; *Reconnect* or *Close tab* follow. While FeroShell is waiting to
reconnect, it stops the retries instead, as *Stop* does.

## Hosts from ~/.ssh/config

The hosts in OpenSSH's `~/.ssh/config` (and the files it `Include`s) are
listed under **~/.ssh/config** in the session list, grouped by a
`# folder: Name` comment above them or by the included file's name.
Double-click one to connect; `feroshell myhost` on the command line works
the same way, also for names that only match a pattern (`Host *.lan`).
FeroShell reads the file again when it changes and never writes it. To
change a host in FeroShell, use *Save as session…*: it becomes an ordinary
saved session (its jump hosts become typed `user@host:port` hops).

Used: `Host`, `Match` (`all`, `host`, `originalhost`, `user`, `localuser`,
`tagged`, `canonical`, `final`), `Include`, `HostName` (with `%h`),
`User`, `Port`, the first `IdentityFile` (otherwise the SSH agent),
`ServerAliveInterval`, `ForwardAgent`, `ForwardX11`, `ProxyJump` (each jump host is looked up in the
config too), `ProxyCommand` (see [Proxies](#proxies)), `LocalForward`, `RemoteForward`, `DynamicForward`,
`GatewayPorts`, `ClearAllForwardings`, `UpdateHostKeys` and
`VerifyHostKeyDNS` (see [Host keys](#host-keys)). `Match exec` never matches, so
reading the config runs nothing.

Not supported yet: a `ProxyCommand` that needs a shell (such hosts are
marked and do not connect, rather than connecting around the proxy), and
keywords such as
`RemoteCommand`, `CertificateFile` or
`StrictHostKeyChecking`; hovering a host lists the ones it sets that
FeroShell does not use. Host keys are always checked against
`known_hosts`; see [Host keys](#host-keys) for when an unknown key is not
asked about.

## Jump hosts

To reach a server through one or more jump hosts (SSH ProxyJump), edit the
saved session and add them under Advanced › Jump hosts, in order. A jump host
is either another saved session (its user, port, login method and its own
jump hosts are used) or a `user@host:port` typed in, which logs in with the
SSH agent or asks for a password.

FeroShell connects to the first jump host, asks it to open a connection to the
next one, and so on; the connection to your server runs inside that and stays
end-to-end encrypted, so the jump hosts cannot read it. Each jump host's host
key is checked like any other: an unknown key is shown for you to confirm,
and a changed key blocks the connection. Prompts and errors name the jump host
they are about. The session list shows the route (`via bastion`).

The jump hosts must allow TCP forwarding (OpenSSH: `AllowTcpForwarding`, on by
default). Up to 8 jump hosts can be chained; a route that visits the same host
twice is refused.

## Proxies

To reach a server through a SOCKS 5 or HTTP proxy, edit the saved session
and fill in Advanced › Proxy:

- `socks5://[user@]host[:port]` (port 1080 if left out). The proxy looks the
  server's name up, so names only the proxy's network knows work.
  `socks5h://` and `socks://` mean the same.
- `http://[user@]host[:port]` (port 8080 if left out): HTTP `CONNECT`, with
  Basic login when a user is given. Not `https://` to the proxy itself.

A URL never holds a password, and one with `user:password@` is refused. With a
user name, the proxy's password is asked for at the first connection through
that proxy and kept in memory until FeroShell closes, so other tabs and
reconnects do not ask again; it is never written anywhere. A refused password
is asked again. The proxy only sees encrypted SSH; the server's host key is
checked as always, under the server's own name.

A session has a proxy or jump hosts, not both. To reach jump hosts through a
proxy, give the proxy to the first jump host's saved session; a proxy on a
later jump host is refused, as it would not be used.

From `~/.ssh/config`, a `ProxyCommand` that only runs a proxy tool is read
as such a proxy, and no program runs (so it also works where the tool is not
installed):

```
ProxyCommand nc -X 5 -x proxy:1080 %h %p          # SOCKS 5 (also without -X)
ProxyCommand nc -X connect -x proxy:3128 %h %p    # HTTP
ProxyCommand ncat --proxy proxy:3128 --proxy-type http %h %p
ProxyCommand connect -S proxy:1080 %h %p          # -H for HTTP
```

`nc -P user` and `connect -S user@proxy:1080` give the proxy user. Without a
port, `nc` and `ncat` use 1080 for SOCKS and 3128 for HTTP. SOCKS 4 is not
supported.

### Other ProxyCommands

Any other `ProxyCommand` (such as `ssh -W %h:%p gateway`, a corporate tunnel
tool, or `nc %h %p`) is run as a program, the first time only after you
allow it:

- FeroShell shows the command line (as the config has it, before `%h`, `%p`,
  `%r`, `%n` and `%%` are filled in) and asks whether to run it. Allowed
  lines are remembered in `approved-proxy-commands.txt` in the config
  folder; delete a line there to be asked again. A changed line is asked
  about again.
- It runs **without a shell**, with your rights, in FeroShell's window
  process: outside the workers' sandbox, as it has to reach what the sandbox
  cannot. The connection goes through its input and output and stays
  encrypted end to end; the host key is checked as always.
- The line is split into words as `sh` would (single and double quotes,
  backslashes), but a line that needs a shell (a pipe, `;`, `&`,
  redirection, `$` outside single quotes, backquotes, `*`, `~`) is not run;
  OpenSSH runs it through your shell, FeroShell does not. Write it as one
  program with arguments, or wrap it yourself: `sh -c '...' %h %p`.
- The program is a full path or found in the folders on `PATH`, never in
  the current folder. On Windows no console window opens.
- If the connection fails, the end of what the program printed on its
  error output is shown with the error.
- Such a host cannot be saved as a session (*Save as session…* refuses),
  as a saved session cannot hold a command and would connect around it.
  The same goes for a host whose jump host goes through a proxy.

## Port forwarding

Forwards run over a session's connection (and its jump hosts):

- **Local** (`ssh -L`): FeroShell listens on a port here; each connection
  is opened from the server to the target. `8080:db.internal:5432` makes
  `localhost:8080` reach the database the server can see.
- **Remote** (`ssh -R`): the server listens; each connection is opened from
  here. `9000:localhost:3000` lets the server reach your local port 3000 as
  its `localhost:9000`.
- **SOCKS** (`ssh -D`): `1080` is a SOCKS 4/5 proxy here; point a browser
  at it and its connections go out from the server.

Save forwards with a session (Edit… › Advanced › Port forwards); they start
on connect. Tools › Port forwards (Ctrl+Shift+P) shows the current tab's
forwards as FeroSSH's table (*Connection*, *Type*, *Listen*, *To*,
*State*); under it the selected one's details (where it listens,
connections and bytes, the last error), and *Stop* / *Start* and *Remove*
along the bottom. Forwards added there belong to that tab only; they come back
after a reconnect unless you stopped them.

Local and SOCKS forwards listen on 127.0.0.1 unless you put an address in
front (`192.168.1.5:8080:…`, or `*:8080:…` for every interface); FeroShell
warns when a forward is reachable from other machines. Remote forwards
listen on the server's localhost; anything else is up to the server's
`GatewayPorts` setting. The server must allow forwarding
(`AllowTcpForwarding`, on by default in OpenSSH).

## Older algorithms

FeroShell offers only modern algorithms: ML-KEM and Curve25519 key
exchange, ChaCha20-Poly1305 and AES-GCM. Some switches, appliances and old
servers have none of these. For them, *Allow older algorithms* (session
editor, Advanced) also offers, after the modern ones:

- key exchange: ECDH over the NIST curves (P-256, P-384, P-521),
  Diffie-Hellman groups 16, 18 and 14 with SHA-2;
- ciphers: AES-256-CTR and AES-128-CTR;
- MACs: HMAC-SHA2-512 and -256 (encrypt-and-MAC).

SHA-1, CBC, DSA and `ssh-rsa` stay off, with or without the switch. When a
connection uses one of these algorithms, the status bar says so (⚠ older
algorithms: …). When a server offers nothing else, the error says which
switch would help.

A host from `~/.ssh/config` gets the switch when its `KexAlgorithms`,
`Ciphers` or `MACs` (the first of each, as OpenSSH reads them) names one of
these algorithms, for example `KexAlgorithms +ecdh-sha2-nistp256`. Other
algorithms named there are not used.

## Agent forwarding

*Forward the SSH agent* (session editor, Advanced; or `ForwardAgent yes` in
`~/.ssh/config`) lets programs on the host use the keys in your own agent
(`ssh-add`; on Windows the OpenSSH agent service), for example to log in to
another server or to sign a git commit. Off by default.

- **Every signature asks you first.** The question names the host that
  asks, the key (type, fingerprint, comment) and what it is for: a login as
  some user to another server (with that server's host key when its ssh
  says), or an SSHSIG signature such as git's. *Sign once*, *Refuse*, or
  *Refuse all from this connection* (until you reconnect). Questions come
  one at a time; more than four waiting are refused at once.
- **Only logins and SSHSIG signatures** are signed, with keys your agent
  listed. Anything else a program asks of the agent (other data, adding,
  removing or locking keys, extensions) is refused without asking. RSA keys
  are only used when the session allows them, never with SHA-1.
- **Only your agent**, never a key file, as in OpenSSH: a session that logs
  in with a key file forwards the agent, not that key. Without an agent the
  host sees an empty list.
- The sandboxed worker passes the agent channels to the window unread; it
  holds no key and no agent connection.
- The server's agent socket belongs to the connection: with shared
  connections, every terminal on it sees `SSH_AUTH_SOCK`. A session without
  forwarding therefore never shares a connection with one that forwards.
- A host that asks for an agent no session offered is refused.

## Security keys (FIDO2)

FeroShell logs in with OpenSSH security keys: key files of the kinds
`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`, as
`ssh-keygen -t ed25519-sk` makes them. Choose the key file in the session
editor as for any other key. When the server takes the key, FeroShell asks
in the tab for the security key's PIN (only for keys made with
*verify-required*, or when the key wants it) and then to touch the key;
**Cancel** stops the login. The PIN is never stored.

**Tools › New security key…** makes such a key: Ed25519 (or ECDSA P-256
for older security keys), a file name (`~/.ssh/id_ed25519_sk` by
default), a comment, and whether every login needs a touch and the PIN. It
writes the key file and the `.pub` beside it, and never over an existing
file. The file holds no secret, only the credential id: the private key
stays on the security key. Keys are not resident (no `-O resident`);
loading resident keys from the device is not there yet.

FeroShell talks to the security key itself, in pure Rust (no libfido2),
from the window process; the sandboxed worker only asks it to sign.

Platforms:

- **Linux:** USB security keys through `/dev/hidraw*`. Most distributions
  give the logged-in user access through `uaccess` (the `libfido2` or
  `u2f-udev` package). Without it, add a udev rule such as
  `/etc/udev/rules.d/70-fido.rules`:

  ```
  KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", TAG+="uaccess", MODE="0660", GROUP="plugdev"
  ```

  (`1050` is Yubico; use your key's vendor id from `lsusb`), then
  `sudo udevadm control --reload && sudo udevadm trigger`, and plug the
  key in again.
- **Windows (10 version 1903 or later):** through Windows' own security
  key service (`webauthn.dll`), because Windows lets only administrators
  talk to security keys directly. Windows shows its own dialogs for the
  PIN and the touch instead of FeroShell's, and to cancel you use its
  Cancel. Each login asks for a touch, also for keys made with
  *no-touch-required*. Ed25519 needs a recent Windows and security key;
  choose ECDSA P-256 if Windows says it is not supported. Windows also
  offers "iPhone, iPad or Android device" (QR code and Bluetooth); whether
  a phone makes usable SSH keys has not been tried.
- **macOS:** USB security keys through IOKit, with FeroShell's own PIN
  and touch prompts as on Linux. No permission or driver is needed.
  Not yet tried with a real key on a Mac.

Security keys in an SSH agent (`ssh-add` of an `sk-` key, with the agent
as the session's authentication) are passed to the agent like any other
key; this has not been tried with a real key yet.

### Trying it without a security key

A debug build with the `soft-security-key` feature uses a software
security key instead of real ones when `FEROSHELL_SOFT_SECURITY_KEY` names
a file:

```
cargo run -p feroshell --features soft-security-key
FEROSHELL_SOFT_SECURITY_KEY=~/feroshell-test-key target/debug/feroshell
```

Its secret is made in that file on first use, so its keys keep working
across runs. It touches itself two seconds after being asked (so Cancel
can be tried); `FEROSHELL_SOFT_SECURITY_KEY_PIN=1234` gives it a PIN.
Release builds cannot have it. It protects nothing: anyone with the file
can log in with its keys, so use it only with test servers.

The software key works the same on Windows (it bypasses Windows'
service). In `cmd` set the variables with `set`, in PowerShell with
`$env:`, in the window you start FeroShell from:

```
set FEROSHELL_SOFT_SECURITY_KEY=%USERPROFILE%\feroshell-test-key
cargo run -p feroshell --features soft-security-key
```

## X11 forwarding

*Forward X11* (session editor, Advanced; or `ForwardX11 yes` in
`~/.ssh/config`) shows X programs started on the host as windows on your
display, like `ssh -Y`. Off by default.

- **This is OpenSSH's trusted forwarding.** X programs on the host can see
  and type into every other window of your display, so only turn it on for
  hosts you trust. There is no untrusted mode (`ssh -X`); `ForwardX11Trusted`
  is not read.
- **You need a local X server**, which FeroShell finds through `DISPLAY`:
  - Linux: the desktop's X server, or Xwayland under Wayland;
  - macOS: XQuartz;
  - Windows: an X server such as VcXsrv or Xming, with `DISPLAY` set to a
    TCP display (for example `localhost:0.0`; `:0` alone means a Unix socket
    and does not work there) before starting FeroShell. The real cookie is
    read only from the file `XAUTHORITY` names; without it FeroShell sends
    none, which suits an X server started with access control off (VcXsrv's
    *Disable access control*). Not tested on Windows yet.

  Without `DISPLAY` the shell still starts, without X11, and a notice says why.
- **The host needs** `X11Forwarding yes` in its `sshd_config` and `xauth`
  installed. Then `echo $DISPLAY` there shows something like
  `localhost:10.0`.
- **Your cookie stays here.** The host gets a made-up cookie. FeroShell
  checks that each X connection from the host carries it and puts the real
  one (from `~/.Xauthority`, or `XAUTHORITY`) in its place before anything
  reaches your display. A connection with another cookie is closed with a
  notice. At most 64 X connections are open at once per connection.
- The sandboxed worker passes the X connections to the window unread.
- As with the agent, the host's display belongs to the connection: a session
  with X11 never shares a connection with one without it.

## Host keys

Host keys are checked against `known_hosts` (shared with OpenSSH). A
changed or `@revoked` key blocks the connection; an unknown one is asked
about. Three things work as in OpenSSH:

- **Host certificates.** For a host that an `@cert-authority` line in
  `known_hosts` covers, for example
  `@cert-authority *.example.org ssh-ed25519 AAAA…`, FeroShell asks the
  server for a host certificate and accepts it without asking when it is
  signed by that CA, is a host certificate, is valid now, names the host
  exactly as you connect to it, and neither the CA nor the key is
  `@revoked`. Anything wrong blocks the connection with the reason. The
  status bar says *host certificate*, and a notice names the CA and key ID.
  Hosts without such a line are never offered certificates. RSA CA keys
  count only when the session allows RSA, and never with SHA-1.
- **The server's list of its host keys** (`UpdateHostKeys`; session editor,
  Advanced; on by default). After the login, OpenSSH servers list all their
  host keys. Keys `known_hosts` lacks are saved once the server proves it
  holds each, and keys it no longer has are removed. A notice says what
  changed. Nothing changes when the host proved itself with a certificate,
  when the list lacks the key it used, or when the host is saved on a line
  together with other names or patterns (only lines of its own, hashed or
  not, are rewritten). The rest of the file stays as it was.
- **DNS** (`VerifyHostKeyDNS`; session editor, Advanced: *Check new host
  keys in DNS*; off by default). For an unknown key, FeroShell looks up the
  host's SSHFP records and says in the question whether DNS lists the key,
  lists a different one (a warning), or has none, and whether your DNS
  server validated the answer with DNSSEC. With *trust if DNSSEC*
  (`VerifyHostKeyDNS yes`) a key listed in a validated answer is accepted
  without asking, and a notice says so. Only use that with a validating
  resolver you trust, over a network path you trust: FeroShell relies on
  its word (the AD bit), as OpenSSH does. Only keys not yet known are looked
  up; IP addresses are not. The servers are those of `/etc/resolv.conf`.
  **Windows: not supported yet**; the question then says the lookup
  failed. The worker reads the DNS answer in its sandbox; the window only
  sends the query.

## Escape sequences

As in OpenSSH, the escape character typed first on a line (after Enter, or
as the first key of a connection) starts a command for FeroShell instead of
the server:

- `~.` ends the connection (the tab shows *Reconnect* and *Close tab*, and
  it does not reconnect by itself). With shared connections, only this
  terminal's channel closes.
- `~C` opens an `ssh>` line: `-L`, `-R` or `-D` with the usual forward
  syntax adds a forward to the tab (it shows on the Forwards page),
  `-KL`, `-KR` or `-KD` with `[bind_address:]port` cancels one, `?` lists
  the commands. Escape or Ctrl+C leaves the line.
- `~#` lists the forwards with their state and connections.
- `~?` lists the sequences; `~~` types one `~`.

Any other character after `~` goes to the server with the `~`, as in
OpenSSH. `~R`, `~B`, `~V`, `~&` and `~^Z` are not supported and say so.

Only keys you type are read this way; a paste or a snippet goes to the
server as it is. With broadcast input, only the focused terminal reads the
sequence (the others receive the keys). In tmux control mode the keys go to
the tmux pane unread. *Settings › Terminal › Escape character* changes the
character: one character, `^` and a letter (`^]` is Ctrl+]), or `none` to
turn escapes off. `EscapeChar` in `~/.ssh/config` is not read.

## Server status bar

Settings › Server status bar (off by default, as in FeroSSH) puts one row
under the terminals with the load of the server the focused terminal is
logged in to:

```text
 web01   CPU 12%   Memory 3.1 / 7.8 GB   Disk 41% of 40 GB   ↓ 1.2 MB/s  ↑ 8.0 KB/s
```

CPU, memory or disk at 90% or more shows in amber. The figures come from
a read-only command FeroShell runs on a second channel of the terminal's
own connection (no second login), every 2 seconds: it reads `/proc` and
`df -kP /`. Only that one channel is open at a time; it moves when the
focus moves to another terminal and closes when the bar is turned off.

Limits:
- Linux servers show everything. macOS and the BSDs have no `/proc`, so
  only the disk shows.
- A server without `sh` (Windows, a restricted shell) or one that refuses
  a second channel shows *This server does not report its load*.
- Recordings being played back show *No server statistics for this pane*.

## tmux

FeroShell shows tmux sessions natively: tmux windows become tabs and panes
become splits, laid out as tmux lays them out. It uses tmux's control mode,
so tmux 3.0 or later is needed on the server.

- **By hand:** type `tmux -CC` (new session) or `tmux -CC attach` in a tab.
- **Per saved session:** Advanced › tmux session. FeroShell then attaches to
  that session on connect, creating it if needed.

The tab you started from shows the connection (`· tmux`); its windows follow
it in the tab bar. Click a pane to type in it. Split with Alt+Shift+= (right)
or Alt+Shift+- (down), open windows with the `+` next to them, and find
the rest under Session › tmux.

**tmux keybindings.** In control mode tmux never sees its prefix key, so
Ctrl+B goes to the program in the pane. If your fingers know tmux's keys,
tick Session › tmux › Use tmux keybindings (off by default). In a pane of a
tmux session your prefix (Ctrl+B unless your tmux config sets another;
FeroShell asks tmux, `prefix2` too) followed by one of these keys then works
the tabs and panes:

| Key after the prefix | Does |
|---|---|
| `c` | New tab (a tmux window) |
| `%` / `"` | Split right / down |
| `n` / `p` / `l` | Next / previous / last tab |
| `0`–`9` | Tab by number (counted from tmux's `base-index`) |
| `o` / `;` | Next pane / last pane |
| Arrows | Move to the pane in that direction |
| Ctrl+arrows or Alt+arrows | Resize the pane |
| `x` / `&` | Close the pane / the tab (asks first) |
| `!` | Move the pane to a tab of its own |
| `z` | Zoom the pane to fill its tab; again, or moving to another pane, brings the others back |
| `d` / `s` or `w` | Detach / switch tmux session |
| `[` or PageUp, PageDown | Scroll back / forward a page |
| `:` / `f` | Command palette / find |
| `?` | This list |
| The prefix again | Sends the prefix to the program |

Arrows, Ctrl or Alt+arrows, `[`, PageUp and PageDown repeat as in tmux:
after the first one, press them again without the prefix within tmux's
`repeat-time` (half a second unless your tmux config sets another). Any
other key after the prefix does nothing, as in tmux. In tmux layout (tmux
older than 3.3, or a session FeroSSH keeps in tmux layout) the pane keys
act on tmux's own panes; resize, zoom and `!` are not available there.
They never act in a plain SSH tab, which may run a tmux of its own.

With tmux 3.3 or later every tmux window is one pane in FeroShell, sized on
its own. A window that tmux itself splits (another client ran
`split-window`, or a plain tmux client is attached too) is shown in that
pane with tmux's own layout: its panes side by side or stacked as tmux has
them, with a thin border between, and sized as one window. Click a pane to
type in it; closing a pane, splitting (a new window beside it) and the tmux
keybindings work as anywhere else. When the other panes close, it is one
pane again.

**Detach** (Session › tmux) leaves the tmux session running on the server.
If the connection drops, Reconnect attaches to the same session again, with
its windows, panes and screen contents. Closing a tmux window or pane ends
the programs in it, so FeroShell asks first.

![tmux windows as native panes, each with its own theme](screenshots/tmux-panes.png)

### Shared tmux sessions

A colleague on the same host can watch your tmux session live, or join it
to type along. **Session › tmux › Share this session** (also in the command
palette) asks for the session and, optionally, other accounts:

- **Your own account** (leave Accounts empty): anyone who logs in to the
  host as you can already reach your tmux, so nothing changes on the server.
  FeroShell says how they join: Session › tmux › Join a shared session with
  the session's name, or `tmux attach -E -r -t NAME`.
- **Other accounts** (tmux 3.3 or later): FeroShell starts the session on a
  tmux server of its own, at `/tmp/ferossh-share-YOU/default` (a directory
  only you can write to, which FeroShell checks is yours before using it),
  and lets only the accounts you name connect. tmux 3.9 and later keeps
  them watch-only. Older tmux does not: through tmux's control mode a
  "read-only" account can still type and run commands as you. So on older
  tmux FeroShell shares with other accounts only when you tick **Let them
  type**, which means trusting them with your account. A session already
  running on your private tmux cannot move: sharing it with other accounts
  starts a new session of that name on the shared server. If tmux does not
  know an account, FeroShell says so.

**Session › tmux › Join a shared session** asks whose session (empty for
your own account) and which one (empty for the most recent). FeroShell joins
read-only unless you tick **Type into it too**; while you only watch,
typing does not reach the session. It never changes the owner's window
sizes, layout, splits or options: closing a pane of a session you joined
only hides it here, and new windows or splits are refused. It checks that
`/tmp/ferossh-share-OWNER` really belongs to that account before connecting,
so nobody else can pose as them. A session you joined is not joined again
by itself after a dropped connection; join again from the menu.

**Session › tmux › Stop sharing** takes every other account off the shared
server (which detaches them), makes its socket private again, and detaches
whoever watches your session read-only. It then asks tmux again who may
connect, and says plainly if any other account is still let in.

Sharing and joining type a short `sh -c '...'` script at the pane's shell
(detaching first when the tab is attached to tmux), so they work from any
login shell. FeroShell uses the same directory as FeroSSH, so the two
share and join each other's sessions.

### Coding agents in tmux

**Session › Coding agents › Start … in tmux** starts a coding agent
(`claude`, `codex` and `aider` unless `agent_commands` in `settings.toml`
lists others, such as `agent_commands = ["claude --resume", "my-agent"]`)
in tmux on the server the focused tab is logged in to, as FeroSSH does. It
keeps working when your computer sleeps or the network drops, and comes
back when FeroShell reconnects and attaches again.

Each agent gets a tmux window of its own, a new tab named after the agent,
in the pane's folder (as tmux knows it; else the folder the prompt shows).
FeroShell types the agent's command at that window's shell, so the shell
stays when the agent exits and you can start it again in place:
- from a tab that shows tmux, the window goes into that session;
- from a shell outside tmux, into the session that another tab shows on
  the same host, if there is one;
- otherwise into tmux session `agents`, made when needed, which the shell
  then attaches in control mode (it types one line for that, starting
  with a space so shells that keep such lines out of their history do).

The window is marked with the tmux window option `@ferossh-agent`, the
same as FeroSSH's, so either recognises the other's agents after a
reconnect or from another computer. It needs an SSH tab with tmux on the
server, not a serial console, Telnet or a file-transfer-only connection,
and not someone else's shared tmux session.

### Seeing what an agent changed

**Session › Coding agents › Show what changed here (side-by-side git
diff)** opens a tab with the changes in the git repository the pane (or
the agent in it) works in, compared with the last commit:

- A heading with the repository, its branch (an agent's worktree has its
  own) and the commit compared with, then the changed files with their
  added and removed lines.
- Then each file, the old version on the left and the new one on the
  right, line numbers on both sides, removed lines tinted red and added
  lines green. New files git does not track yet show as added (up to
  500, none over 1 MiB); files git ignores do not show.
- In the tab, `r` asks git again, `n` and `p` go to the next and previous
  file, and the arrow keys, PgUp/PgDn (or Space and `b`) and Home/End
  scroll. Nothing typed there goes to the server.

For a tmux pane FeroShell asks tmux which folder it is in; for any other
pane it uses the folder the shell reports (see Shell integration). git
runs on the server over the pane's own connection, with `sh`, so the
server needs both. The folder goes to the script on its input, never in
the command, and everything git prints is shown as text, so a file cannot
send the terminal escape sequences. The tab takes the host's colours (a
Production host stays red). Very large changes show in part (8 MiB of
diff, 200,000 lines), and the tab says so. When the pane's connection
closes, reconnect it and press `r`.

### An agent in a git worktree of its own

Two agents in one folder edit the same files. **Session › Coding agents ›
Start claude in a new git worktree** (and the same for each of your agent
commands) gives each agent a git worktree and branch of its own, so
several can work on one repository at once:

1. From a pane in any folder of the repository (the folder tmux knows for
   a tmux pane, else the one the prompt reports; see Shell integration),
   FeroShell runs `git worktree add -b claude ../<repo>-claude` next to
   the repository's main folder, from the commit the pane has checked
   out. When the branch or folder is taken it uses `claude-2`, `claude-3`
   and so on. Uncommitted changes in your own folder do not go along.
2. The agent starts there in its own tmux window, as Start … in tmux
   does, and the window remembers its branch and folder (the window
   option `@ferossh-worktree`, FeroSSH's), from any PC. The agent
   dashboard shows *branch claude-2* in the agent's details, and the
   search after `is:agent` finds the branch.

**Start claude in an existing worktree…** lists the repository's
worktrees (not its main folder, nor one with no branch checked out) and
starts the agent in the one you pick, marked as if FeroShell had made it:
for a worktree whose window was closed, or one you made yourself.

When you are done, merge or push the branch as usual, then **Remove this
agent's worktree…** from the agent's pane asks and runs `git worktree
remove`. git keeps a worktree with uncommitted or untracked changes, and
FeroShell then says so and changes nothing. Files git ignores (build
output, `node_modules`, a local `.env`) are deleted with the folder. Once
it is gone the agent's tmux window closes, and the branch is deleted only
if it is merged (`git branch -d`); an unmerged one stays with the agent's
commits. The repository's main folder is never removed.

The scripts run on a channel of their own on the pane's connection under
`sh`, whatever your login shell, with the folder and names on their
standard input, never in the command line. The server needs `git`.

### Pasting screenshots and files for an agent

Agents on a server take images and files by path and cannot read your
computer's clipboard. Tick **Session › Coding agents › Paste and drop
files: upload and type the path** (`paste_uploads`, off), and then:
- **Paste** (Ctrl+Shift+V, Shift+Insert, Edit › Paste, or a right click
  with right-click paste on) with an image on the clipboard saves it as a
  PNG named after the time (`image-20261118-171530.png`), uploads it and
  types its path at the cursor;
- **Paste** with files copied in a file manager uploads those files and
  types their paths;
- **dropping** files on a terminal pane (from the file manager, or File
  transfer's Local list) does the same, instead of uploading to the
  shell's folder.

Files go to `~/.cache/ferossh/paste/` on the pane's host (FeroSSH's
folder), made when needed and readable only by you; a name already there
is kept and the new file numbered, `image (2).png`. The paths are typed
once every file of the paste or drop is up, quoted for the shell where
needed and with a space after each, as one bracketed paste; nothing is
pressed after them. Text on the clipboard pastes as text, as before. Only
files go this way (use File transfer for folders); a file that fails is
named in a message with the host and the reason, and its path is not
typed. FeroShell does not clean the folder on the server. It works on
panes logged in over SSH, tmux panes included. Off, dropping uploads to
the shell's folder and pasting an image does nothing.

## Screenshots

| | |
|---|---|
| ![Connection manager, tabs and split panes](screenshots/main-window.png) | ![tmux windows as native panes](screenshots/tmux-panes.png) |
| ![Theme manager](screenshots/theme-manager.png) | ![File transfer](screenshots/file-transfer.png) |
| ![Edit colours](screenshots/edit-colours.png) | ![Session editor](screenshots/session-editor.png) |
| ![Unknown host key](screenshots/hostkey-unknown.png) | ![Changed host key: blocked](screenshots/hostkey-changed.png) |
| ![Settings](screenshots/settings.png) | |
