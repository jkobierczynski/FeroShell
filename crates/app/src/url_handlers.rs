// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Settings › Open links: `ssh://` and `sftp://` links clicked in a browser,
//! a wiki or an inventory open in FeroShell. Off until turned on, written
//! for this user only, and taken out again when turned off.
//!
//! - Linux: a hidden `feroshell-ssh.desktop` (and `-sftp`) in the user's
//!   applications folder, made the default for `x-scheme-handler/ssh` in
//!   the user's `mimeapps.list`.
//! - Windows: `HKEY_CURRENT_USER\Software\Classes\ssh` (and `sftp`), with
//!   a `FeroShell` value so that only our own key is ever removed.
//! - macOS: an app's bundle declares the links it opens, so this cannot be
//!   switched from inside the program.

/// The schemes, in the menu's order.
pub const SCHEMES: [&str; 2] = ["ssh", "sftp"];

/// Why links cannot be switched here, if they cannot.
#[must_use]
pub fn unsupported() -> Option<&'static str> {
    if cfg!(any(target_os = "linux", windows)) {
        None
    } else {
        Some("On macOS the app bundle declares the links it opens")
    }
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
/// The program links start: an AppImage's own file rather than the
/// mounted copy inside it, which is gone once it stops.
fn program() -> Result<std::path::PathBuf, String> {
    if let Some(p) = std::env::var_os("APPIMAGE").filter(|p| !p.is_empty()) {
        return Ok(p.into());
    }
    std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// The desktop file for `scheme`.
#[must_use]
pub fn desktop_name(scheme: &str) -> String {
    format!("feroshell-{scheme}.desktop")
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// A desktop file that starts `exe` with the link (after `--`, so that a
/// link is never read as an option).
#[must_use]
pub fn desktop_file(scheme: &str, exe: &str) -> String {
    // Inside double quotes the desktop entry spec escapes `"`, `` ` ``,
    // `$` and `\`; a `%` is doubled everywhere.
    let mut quoted = String::new();
    for c in exe.chars() {
        match c {
            '"' | '`' | '$' | '\\' => {
                quoted.push('\\');
                quoted.push(c);
            }
            '%' => quoted.push_str("%%"),
            c => quoted.push(c),
        }
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=FeroShell ({scheme}:// links)\n\
         Exec=\"{quoted}\" -- %u\nIcon=feroshell\nTerminal=false\nNoDisplay=true\n\
         MimeType=x-scheme-handler/{scheme};\n"
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const DEFAULTS: &str = "[Default Applications]";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// The default `mimeapps.list` gives `key`, if any.
#[must_use]
pub fn default_of<'a>(list: &'a str, key: &str) -> Option<&'a str> {
    let mut inside = false;
    for line in list.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == DEFAULTS;
        } else if inside
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim().trim_end_matches(';'));
        }
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// `list` with `key` set to `value` among the defaults, or (`None`) with
/// `key` taken out where it is `ours`. Everything else stays as it was.
#[must_use]
pub fn set_default(list: &str, key: &str, value: Option<&str>, ours: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    let mut seen_section = false;
    let mut done = false;
    for line in list.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if inside
                && !done
                && let Some(v) = value
            {
                out.push(format!("{key}={v}"));
                done = true;
            }
            inside = t == DEFAULTS;
            seen_section |= inside;
        } else if inside
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == key
        {
            match value {
                Some(v) if !done => {
                    out.push(format!("{key}={v}"));
                    done = true;
                }
                // Someone else's default stays when turning ours off.
                None if v.trim().trim_end_matches(';') != ours => out.push(line.to_owned()),
                _ => {}
            }
            continue;
        }
        out.push(line.to_owned());
    }
    if let Some(v) = value
        && !done
    {
        if !seen_section {
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push(DEFAULTS.to_owned());
        }
        out.push(format!("{key}={v}"));
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{default_of, desktop_file, desktop_name, program, set_default};
    use std::path::PathBuf;

    fn home_dir(var: &str, fallback: &str) -> Option<PathBuf> {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
    }

    fn mimeapps() -> Option<PathBuf> {
        home_dir("XDG_CONFIG_HOME", ".config").map(|d| d.join("mimeapps.list"))
    }

    fn applications() -> Option<PathBuf> {
        home_dir("XDG_DATA_HOME", ".local/share").map(|d| d.join("applications"))
    }

    pub fn is_on(scheme: &str) -> bool {
        let (Some(list), Some(apps)) = (mimeapps(), applications()) else {
            return false;
        };
        let name = desktop_name(scheme);
        apps.join(&name).is_file()
            && std::fs::read_to_string(list).is_ok_and(|l| {
                default_of(&l, &format!("x-scheme-handler/{scheme}")) == Some(name.as_str())
            })
    }

    pub fn set(scheme: &str, on: bool) -> Result<(), String> {
        let list = mimeapps().ok_or("no home folder")?;
        let apps = applications().ok_or("no home folder")?;
        let name = desktop_name(scheme);
        let file = apps.join(&name);
        if on {
            let exe = program()?;
            std::fs::create_dir_all(&apps).map_err(|e| format!("{}: {e}", apps.display()))?;
            std::fs::write(&file, desktop_file(scheme, &exe.to_string_lossy()))
                .map_err(|e| format!("{}: {e}", file.display()))?;
        }
        let old = std::fs::read_to_string(&list).unwrap_or_default();
        let key = format!("x-scheme-handler/{scheme}");
        let new = set_default(&old, &key, on.then_some(name.as_str()), &name);
        if new != old {
            if let Some(dir) = list.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            std::fs::write(&list, new).map_err(|e| format!("{}: {e}", list.display()))?;
        }
        if !on && file.is_file() {
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        }
        // Menus that cache the handlers read them again (best effort).
        let _ = std::process::Command::new("update-desktop-database")
            .arg(&apps)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::program;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    /// No console window flashing up for `reg.exe`.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn key(scheme: &str) -> String {
        format!(r"HKCU\Software\Classes\{scheme}")
    }

    fn reg(args: &[&str]) -> Result<String, String> {
        let out = Command::new("reg.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("reg.exe: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }

    pub fn is_on(scheme: &str) -> bool {
        let Ok(exe) = program() else {
            return false;
        };
        let k = key(scheme);
        reg(&["query", k.as_str(), "/v", "FeroShell"]).is_ok()
            && reg(&["query", format!(r"{k}\shell\open\command").as_str(), "/ve"])
                .is_ok_and(|o| o.contains(&*exe.to_string_lossy()))
    }

    pub fn set(scheme: &str, on: bool) -> Result<(), String> {
        let k = key(scheme);
        if !on {
            // Only a key we wrote ourselves.
            if reg(&["query", k.as_str(), "/v", "FeroShell"]).is_ok() {
                reg(&["delete", k.as_str(), "/f"])?;
            }
            return Ok(());
        }
        let exe = program()?;
        let command = format!("\"{}\" -- \"%1\"", exe.display());
        let url = format!("URL:{scheme}");
        reg(&["add", k.as_str(), "/ve", "/d", url.as_str(), "/f"])?;
        reg(&["add", k.as_str(), "/v", "URL Protocol", "/d", "", "/f"])?;
        reg(&["add", k.as_str(), "/v", "FeroShell", "/d", "1", "/f"])?;
        reg(&[
            "add",
            format!(r"{k}\shell\open\command").as_str(),
            "/ve",
            "/d",
            command.as_str(),
            "/f",
        ])?;
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    pub fn is_on(_scheme: &str) -> bool {
        false
    }

    pub fn set(_scheme: &str, _on: bool) -> Result<(), String> {
        Err(super::unsupported().unwrap_or_default().to_owned())
    }
}

/// Whether `scheme` links open in this FeroShell now.
#[must_use]
pub fn is_on(scheme: &str) -> bool {
    imp::is_on(scheme)
}

/// Make `scheme` links open in this FeroShell, or stop that.
pub fn set(scheme: &str, on: bool) -> Result<(), String> {
    imp::set(scheme, on)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_desktop_file_quotes_the_program() {
        let f = desktop_file("ssh", "/opt/my \"fero\"$/100%/feroshell");
        assert!(f.contains("Exec=\"/opt/my \\\"fero\\\"\\$/100%%/feroshell\" -- %u\n"));
        assert!(f.contains("MimeType=x-scheme-handler/ssh;\n"));
        assert!(f.contains("NoDisplay=true"));
    }

    #[test]
    fn turning_on_sets_the_default_and_keeps_the_rest() {
        let list = "[Added Associations]\ntext/plain=gedit.desktop;\n\n[Default Applications]\n\
                    x-scheme-handler/ssh=putty.desktop\ntext/html=firefox.desktop\n";
        let on = set_default(
            list,
            "x-scheme-handler/ssh",
            Some("feroshell-ssh.desktop"),
            "feroshell-ssh.desktop",
        );
        assert_eq!(
            default_of(&on, "x-scheme-handler/ssh"),
            Some("feroshell-ssh.desktop")
        );
        assert_eq!(default_of(&on, "text/html"), Some("firefox.desktop"));
        assert!(on.contains("text/plain=gedit.desktop;"));
        assert_eq!(on.matches("x-scheme-handler/ssh").count(), 1);
        let off = set_default(&on, "x-scheme-handler/ssh", None, "feroshell-ssh.desktop");
        assert_eq!(default_of(&off, "x-scheme-handler/ssh"), None);
        assert_eq!(default_of(&off, "text/html"), Some("firefox.desktop"));
    }

    #[test]
    fn a_new_list_gets_the_section() {
        let on = set_default(
            "",
            "x-scheme-handler/sftp",
            Some("feroshell-sftp.desktop"),
            "x",
        );
        assert_eq!(
            on,
            "[Default Applications]\nx-scheme-handler/sftp=feroshell-sftp.desktop\n"
        );
        let other = set_default("[Added Associations]\na=b\n", "k", Some("v"), "v");
        assert_eq!(
            other,
            "[Added Associations]\na=b\n\n[Default Applications]\nk=v\n"
        );
        // Set in the section, before the next one.
        let mid = set_default(
            "[Default Applications]\na=b\n[Other]\nc=d\n",
            "k",
            Some("v"),
            "v",
        );
        assert_eq!(mid, "[Default Applications]\na=b\nk=v\n[Other]\nc=d\n");
    }

    #[test]
    fn turning_off_leaves_another_programs_default() {
        let list = "[Default Applications]\nx-scheme-handler/ssh=putty.desktop\n";
        let off = set_default(list, "x-scheme-handler/ssh", None, "feroshell-ssh.desktop");
        assert_eq!(off, list);
    }
}
