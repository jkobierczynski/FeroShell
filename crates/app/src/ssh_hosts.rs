// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The hosts of OpenSSH's `~/.ssh/config`, read only.
//!
//! The file (and what it `Include`s) is read at start and again when it
//! changes; FeroShell never writes it. Each `Host` without wildcards is
//! listed in the side pane; any name, listed or not, connects with the
//! settings `ssh name` would use (see `fero_core::ssh_config`).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use fero_core::config::{Profile, ProfileList};
use fero_core::ssh_config::{self, Includes, ProfileContext, SshConfigHost};
use feroshell_platform::SshConfigIncludes;

/// How often to look whether the file changed.
const CHECK_EVERY: Duration = Duration::from_secs(3);

/// `~/.ssh/config` and its hosts.
pub struct SshConfig {
    path: PathBuf,
    includes: SshConfigIncludes,
    home: String,
    local_user: String,
    text: String,
    modified: Option<SystemTime>,
    checked: Instant,
    hosts: Vec<SshConfigHost>,
}

impl SshConfig {
    /// Read `path` (a missing file is an empty config).
    pub fn load(path: PathBuf, home: &Path, local_user: &str) -> Self {
        let ssh_dir = path
            .parent()
            .map_or_else(|| home.join(".ssh"), Path::to_path_buf);
        let mut c = Self {
            includes: SshConfigIncludes {
                ssh_dir,
                home: home.to_path_buf(),
            },
            home: home.to_string_lossy().into_owned(),
            local_user: local_user.to_owned(),
            path,
            text: String::new(),
            modified: None,
            checked: Instant::now(),
            hosts: Vec::new(),
        };
        c.read();
        c
    }

    fn read(&mut self) {
        self.modified = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        self.text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let ctx = self.ctx();
        let entries = ssh_config::hosts(&self.text, &self.includes);
        let hosts = entries
            .iter()
            .filter_map(|e| {
                ssh_config::profile_for(
                    &self.text,
                    &e.name,
                    &self.includes,
                    &ctx,
                    e.folder.as_deref(),
                )
            })
            .collect();
        self.hosts = hosts;
    }

    fn ctx(&self) -> ProfileContext<'_> {
        ProfileContext {
            home: &self.home,
            local_user: &self.local_user,
        }
    }

    /// Read the file again if it changed (checked every few seconds).
    /// Returns whether it was read. Included files are only re-read with
    /// the main file.
    pub fn refresh(&mut self) -> bool {
        if self.checked.elapsed() < CHECK_EVERY {
            return false;
        }
        self.checked = Instant::now();
        let modified = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        if modified == self.modified {
            return false;
        }
        self.read();
        true
    }

    /// The listed hosts, in file order.
    pub fn hosts(&self) -> &[SshConfigHost] {
        &self.hosts
    }

    /// A listed host by profile id.
    pub fn get(&self, id: &str) -> Option<&SshConfigHost> {
        self.hosts.iter().find(|h| h.profile.id == id)
    }

    /// `destination` (an alias, or `user@alias:port`) as `ssh` would
    /// connect it.
    pub fn resolve(&self, destination: &str) -> Option<SshConfigHost> {
        let listed = self
            .hosts
            .iter()
            .find(|h| h.profile.name == destination.trim());
        let folder = listed.map(|h| h.profile.group.clone());
        ssh_config::profile_for(
            &self.text,
            destination,
            &self.includes as &dyn Includes,
            &self.ctx(),
            folder.as_deref().filter(|f| !f.is_empty()),
        )
    }

    /// The jump hosts `profile` needs from the config, resolved, added to
    /// a copy of `saved`, for `jump_chain`. Fails if one of them (or
    /// `profile` itself, if it is from the config) has a `ProxyCommand`.
    pub fn route_list(
        &self,
        profile: &Profile,
        saved: &ProfileList,
    ) -> Result<ProfileList, String> {
        // A ProxyCommand that FeroShell can run (after asking) is no
        // reason to refuse; one that needs a shell is.
        if let Some(dest) = profile.id.strip_prefix(ssh_config::ID_PREFIX)
            && let Some(h) = self.resolve(dest)
            && let Some(why) = h.blocked
            && h.profile.proxy_command.is_empty()
        {
            return Err(format!("{}: {why}", profile.name));
        }
        let mut list = saved.clone();
        for hop in ssh_config::route(&self.text, profile, &self.includes, &self.ctx()) {
            if let Some(why) = &hop.blocked
                && hop.profile.proxy_command.is_empty()
            {
                return Err(format!("jump host {}: {why}", hop.profile.name));
            }
            list.upsert(hop.profile);
        }
        Ok(list)
    }
}

impl SshConfig {
    /// Why the config host `id` cannot become a saved session, if so: it
    /// (or a jump host on its way) goes through a `ProxyCommand`, which a
    /// saved session cannot hold, or a jump host has a proxy, which a
    /// typed jump host loses. Saving it anyway would connect around them.
    #[must_use]
    pub fn unsaveable(&self, id: &str) -> Option<String> {
        let h = self.get(id)?;
        if !h.profile.proxy_command.is_empty() {
            return Some(format!(
                "{} goes through a ProxyCommand, which only ~/.ssh/config can hold; \
                 connect it from there",
                h.profile.name
            ));
        }
        ssh_config::route(&self.text, &h.profile, &self.includes, &self.ctx())
            .into_iter()
            .find(|hop| hop.profile.proxy.is_some() || !hop.profile.proxy_command.is_empty())
            .map(|hop| {
                format!(
                    "{}'s jump host {} goes through a proxy, which a saved session's \
                     jump hosts cannot hold; connect it from ~/.ssh/config",
                    h.profile.name, hop.profile.name
                )
            })
    }
}

/// Whether a profile came from the config (and so cannot be edited here).
pub fn is_from_config(profile: &Profile) -> bool {
    profile.id.starts_with(ssh_config::ID_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lists_and_routes() {
        let dir = std::env::temp_dir().join(format!("feroshell-sshcfg-{}", std::process::id()));
        let ssh = dir.join(".ssh");
        std::fs::create_dir_all(ssh.join("conf.d")).unwrap();
        std::fs::write(
            ssh.join("config"),
            "Include conf.d/*\nHost app\n  HostName 10.0.0.5\n  ProxyJump bastion\nHost piped\n  ProxyCommand nc %h %p\nHost shelled\n  ProxyCommand nc %h %p | tee x\nHost *.lan\n  User lanuser\n",
        )
        .unwrap();
        std::fs::write(
            ssh.join("conf.d").join("work"),
            "Host bastion\n  HostName bastion.example.org\n  Port 2222\n",
        )
        .unwrap();
        let c = SshConfig::load(ssh.join("config"), &dir, "me");
        let names: Vec<(&str, &str)> = c
            .hosts()
            .iter()
            .map(|h| (h.profile.name.as_str(), h.profile.group.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("bastion", "work"),
                ("app", ""),
                ("piped", ""),
                ("shelled", "")
            ]
        );
        let app = c.get("ssh-config:app").unwrap().profile.clone();
        let list = c.route_list(&app, &ProfileList::new()).unwrap();
        let chain = list.jump_chain(&app).unwrap();
        assert_eq!(chain[0].host, "bastion.example.org");
        assert_eq!(chain[0].port, 2222);
        // Not listed, still resolved through the patterns.
        let nas = c.resolve("nas.lan").unwrap();
        assert_eq!(nas.profile.user, "lanuser");
        assert!(c.resolve("-oProxyCommand=x").is_none());
        // A ProxyCommand FeroShell can run (after asking) routes, but
        // cannot become a saved session; one that needs a shell is refused.
        let piped = c.get("ssh-config:piped").unwrap().profile.clone();
        assert_eq!(piped.proxy_command, ["nc", "%h", "%p"]);
        assert!(c.route_list(&piped, &ProfileList::new()).is_ok());
        assert!(
            c.unsaveable("ssh-config:piped")
                .unwrap()
                .contains("ProxyCommand")
        );
        assert_eq!(c.unsaveable("ssh-config:bastion"), None);
        let shelled = c.get("ssh-config:shelled").unwrap().profile.clone();
        assert!(
            c.route_list(&shelled, &ProfileList::new())
                .unwrap_err()
                .contains("shell")
        );
        assert!(is_from_config(&app));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
