# Installing FeroShell

FeroShell is one program per platform. Nothing else needs to be installed.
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
./install.sh            # ~/.local/bin/feroshell, menu entry, icon; no root
```

`./install.sh --uninstall` removes it again (settings and saved sessions are
kept). The binary also runs directly from the extracted folder.

## macOS

1. Unzip and drag **FeroShell.app** to *Applications*.
2. The app is not notarised yet. The first time, **right-click it and choose
   Open**, then confirm. (Or run
   `xattr -dr com.apple.quarantine /Applications/FeroShell.app`.)

## Windows

Unzip and run `feroshell.exe`. Windows SmartScreen may warn because the program
is not code-signed yet: choose *More info* → *Run anyway*. You can pin it to
the Start menu or taskbar.

For agent authentication, start the *OpenSSH Authentication Agent* service
(Settings → System → Optional features → OpenSSH Client; then
`Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent`
in an administrator PowerShell) and add your key with `ssh-add`.

## First start

- **Quick connect** (Ctrl+Shift+T, ⌘T on macOS): type `user@host` or
  `user@host:port`.
- **Saved sessions**: Session → New saved session (Ctrl+Shift+N), or the side
  pane (Ctrl+Shift+B) → *Sessions*. Double-click a session to connect.
- From a terminal: `feroshell NAME` opens a saved session, `feroshell
  user@host[:port]` connects with the SSH agent.

On the first connection to a server FeroShell shows its host key fingerprint.
Accepting it adds the key to `~/.ssh/known_hosts`, the same file OpenSSH uses.
If a server's key later changes, the connection is blocked with a warning;
there is no way to connect anyway.

## Where things are stored

| What | Linux | macOS | Windows |
|---|---|---|---|
| Settings, saved sessions | `~/.config/feroshell/` | `~/Library/Application Support/FeroShell/` | `%APPDATA%\FeroShell\` |
| Known hosts (shared with OpenSSH) | `~/.ssh/known_hosts` | `~/.ssh/known_hosts` | `%USERPROFILE%\.ssh\known_hosts` |
| Remembered key passphrases (opt-in) | Secret Service (GNOME Keyring, KWallet) | Keychain | Credential Manager |

Passwords are never stored.

## Keyboard

| Keys (macOS: ⌘ instead of Ctrl+Shift) | Action |
|---|---|
| Ctrl+Shift+T | Quick connect |
| Ctrl+Shift+N | New saved session |
| Ctrl+Shift+W | Close tab |
| Ctrl+Shift+C / Ctrl+Shift+V | Copy / paste (Shift+Insert also pastes) |
| Ctrl+Shift+A | Select all |
| Ctrl+Shift+B | Side pane |
| Ctrl+Shift+R | Reconnect |
| Ctrl+Shift+Plus / Minus / 0 | Font size |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Shift+PageUp / Shift+PageDown | Scroll back / forward |

Plain Ctrl+C, Ctrl+V and every other Ctrl/Alt combination go to the server.
Double-click selects a word, triple-click a line. When a program uses the
mouse (htop, vim, tmux), hold Shift to select text or open the context menu.

## Screenshots

| | |
|---|---|
| ![Tabs and session manager](screenshots/tabs-sidepane.png) | ![Session editor](screenshots/session-editor.png) |
| ![Unknown host key](screenshots/hostkey-unknown.png) | ![Changed host key: blocked](screenshots/hostkey-changed.png) |
| ![Settings](screenshots/settings.png) | |
