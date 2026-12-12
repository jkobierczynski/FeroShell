// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! FeroShell: a cross-platform SSH client.
//!
//! ```text
//! feroshell                     start with the welcome screen
//! feroshell NAME                connect to the saved session NAME
//! feroshell [user@]host[:port]  connect with the SSH agent
//! ```

// No console window for the GUI build on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod agent;
mod agent_fwd;
mod app;
mod attention;
mod batch;
mod broadcast;
mod cast;
mod checksum;
mod coding_agents;
mod connections;
mod connlog;
mod connlog_ui;
mod copy_id;
mod desktop;
mod dialogs;
mod diff;
mod dns;
mod edit_local;
mod escape;
mod fido_devices;
mod filelist;
mod fileops;
mod files;
mod find;
mod fonts;
mod forwards;
mod highlight;
mod history_store;
mod hostkey_replace;
mod input;
mod keyfile;
mod keygen;
mod keyrec;
mod keys;
mod known_hosts_ui;
mod links;
mod localfs;
mod logging;
mod newkey;
mod palette;
mod passwordcmd;
mod paste_upload;
mod portable;
mod profiles;
mod proxycmd;
mod rail;
mod reconnect;
mod remote;
mod render;
mod script_run;
mod scripts_ui;
mod seal;
mod security;
mod security_ui;
mod selection;
mod session;
mod sessions;
mod settings;
mod shell;
mod sidepane;
mod splits;
mod ssh_hosts;
mod stats;
mod suggest;
mod tags;
mod testpattern;
mod theme;
mod theme_rules_ui;
mod theme_ui;
mod tmux_keys;
mod tmux_ui;
mod toolpane;
mod ui_colours;
mod update_check;
mod url_handlers;
mod vault;
mod vault_ui;
mod view;
mod workspace;
mod worktree;
mod x11;
mod zmodem;

use eframe::egui;

const USAGE: &str = "usage: feroshell [--no-sandbox] [-N] [SESSION-NAME | [user@]host[:port]]
       feroshell [--no-sandbox] --workspace NAME
       feroshell --local [COMMAND...]
       feroshell --check-sandbox

A host is looked up in ~/.ssh/config, as ssh does.

  -N               SSH tunnels only: the connection's forwards, no shell
  --local [COMMAND] a shell on this computer (or COMMAND, run by the shell)
  --workspace NAME open a saved workspace (Window › Workspaces)
  --check-sandbox  show how SSH connections are confined on this system
  --no-sandbox     run SSH connections without their sandbox
  --remove-sandbox-profile
                   Windows: unregister the workers' AppContainer (before uninstalling)";

/// The window icon (256×256 RGBA, generated from `assets/icon.svg`).
const ICON_RGBA: &[u8] = include_bytes!("../../../assets/icon-256.rgba");

fn main() -> eframe::Result {
    let mut destination = None;
    let mut workspace = None;
    let mut tunnels_only = false;
    let mut local = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace" | "-w" => match args.next() {
                Some(name) => workspace = Some(name),
                None => {
                    eprintln!("--workspace needs a name\n{USAGE}");
                    std::process::exit(2);
                }
            },
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("FeroShell {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--check-sandbox" => {
                let code = remote::check_sandbox();
                std::process::exit(i32::from(code != std::process::ExitCode::SUCCESS));
            }
            "--no-sandbox" => remote::disable_sandbox(),
            "-N" => tunnels_only = true,
            // The rest of the line is the command, as FeroSSH's
            // `--local wsl -d Ubuntu`.
            "--local" | "-l" => {
                local = Some(args.by_ref().collect::<Vec<_>>().join(" "));
                break;
            }
            // What follows is the destination even if it starts with a
            // dash: an `ssh://` link from the system is passed this way.
            "--" => {
                destination = args.next();
                break;
            }
            "--remove-sandbox-profile" => {
                let code = remote::remove_sandbox_profile();
                std::process::exit(i32::from(code != std::process::ExitCode::SUCCESS));
            }
            a if a.starts_with('-') => {
                eprintln!("unknown option {a}\n{USAGE}");
                std::process::exit(2);
            }
            a => destination = Some(a.to_owned()),
        }
    }
    // A `FeroShell-data` folder beside the program makes it portable.
    let Some(paths) = feroshell_platform::Paths::detect() else {
        eprintln!("FeroShell: cannot find the home directory");
        std::process::exit(1);
    };
    // With a master password nothing is read before it is typed; the
    // window opens at the default size then.
    let locked = vault::exists(&paths);
    let [w, h] = if locked {
        settings::Settings::default().window_size
    } else {
        settings::SettingsFile::load(Some(paths.settings()))
            .0
            .settings
            .window_size
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FeroShell")
            .with_app_id("feroshell")
            .with_inner_size([w, h])
            .with_min_inner_size([360.0, 200.0])
            .with_icon(egui::IconData {
                rgba: ICON_RGBA.to_vec(),
                width: 256,
                height: 256,
            }),
        ..Default::default()
    };
    let start = app::Start {
        destination,
        workspace,
        tunnels_only,
        local,
    };
    eframe::run_native(
        "FeroShell",
        options,
        Box::new(move |cc| {
            let root = if locked {
                app::Root::Locked(Box::new(vault_ui::LockScreen::new(paths)), start)
            } else {
                let startup = start.startup(vault::Persist::plain(paths));
                app::Root::Open(Box::new(app::App::new(&cc.egui_ctx, startup)))
            };
            Ok(Box::new(root) as Box<dyn eframe::App>)
        }),
    )
}
