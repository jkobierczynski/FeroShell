// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Port forwards of a session: listening, accepting and pumping, and the
//! side-pane page that shows them.
//!
//! A [`Forwarder`] lives inside a connected session's task. Local and
//! SOCKS forwards listen here (on loopback unless the forward says
//! otherwise) and open a tunnel from the server per connection; remote
//! forwards ask the server to listen and connect each of its connections
//! to the target from here. Progress is published as [`ForwardInfo`]s for
//! the UI.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::remote::Remote as Session;
use eframe::egui::{self, Color32, RichText};
use fero_core::forward::{Forward, ForwardKind, pump, socks_accept};
use fero_core::traits::Connector;
use feroshell_platform::TcpConnector;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Connections one forward may have open at once; more are closed.
const MAX_CONNECTIONS: u32 = 256;

/// How long a SOCKS client may take to say where it wants to go.
const SOCKS_TIMEOUT: Duration = Duration::from_secs(15);

const WARN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x40);
const BAD: Color32 = Color32::from_rgb(0xff, 0x70, 0x70);
const GOOD: Color32 = Color32::from_rgb(0x80, 0xd0, 0x80);

/// What a forward is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwdState {
    /// Binding, or waiting for the server's answer.
    Starting,
    /// Accepting connections; the address and port it listens on.
    Listening(String),
    /// Could not start, with why.
    Failed(String),
    /// Stopped by the user, or the connection ended.
    Stopped,
}

/// One forward of a session, for display.
#[derive(Debug, Clone)]
pub struct ForwardInfo {
    /// Stable within the session.
    pub id: u64,
    /// What it forwards.
    pub forward: Forward,
    /// From the saved session (else added to this tab only).
    pub saved: bool,
    /// What it is doing.
    pub state: FwdState,
    /// Connections open now.
    pub open: u32,
    /// Connections so far.
    pub total: u64,
    /// Bytes sent towards the target and received from it, counted when a
    /// connection closes.
    pub sent: u64,
    /// See `sent`.
    pub received: u64,
    /// The latest connection that failed, and why.
    pub last_error: Option<String>,
    /// Stopped by the user (not restarted by a reconnect).
    pub paused: bool,
}

/// A change the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwdCmd {
    /// Start a new forward for this tab only.
    Add(Forward),
    /// Stop accepting (open connections stay).
    Stop(u64),
    /// Start a stopped or failed forward again.
    Start(u64),
    /// Stop and remove it from the list.
    Remove(u64),
}

type Wake = Arc<dyn Fn() + Send + Sync>;
type List = Arc<Mutex<Vec<ForwardInfo>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Change forward `id` and redraw.
fn update(list: &List, wake: &Wake, id: u64, f: impl FnOnce(&mut ForwardInfo)) {
    if let Some(info) = lock(list).iter_mut().find(|i| i.id == id) {
        f(info);
    }
    wake();
}

/// Runs the forwards of one connected session.
pub struct Forwarder {
    session: Arc<Session>,
    list: List,
    wake: Wake,
    running: HashMap<u64, oneshot::Sender<()>>,
    next_id: u64,
}

impl Forwarder {
    /// Publish into `list` (cleared first).
    pub fn new(session: Arc<Session>, list: List, wake: Wake) -> Self {
        lock(&list).clear();
        Self {
            session,
            list,
            wake,
            running: HashMap::new(),
            next_id: 1,
        }
    }

    /// Add and start a forward.
    pub fn add(&mut self, forward: Forward, saved: bool) {
        let id = self.next_id;
        self.next_id += 1;
        lock(&self.list).push(ForwardInfo {
            id,
            forward,
            saved,
            state: FwdState::Starting,
            open: 0,
            total: 0,
            sent: 0,
            received: 0,
            last_error: None,
            paused: false,
        });
        self.start(id);
    }

    /// Apply a user command.
    pub fn command(&mut self, cmd: FwdCmd) {
        match cmd {
            FwdCmd::Add(f) => self.add(f, false),
            FwdCmd::Start(id) => {
                if !self.running.contains_key(&id) {
                    self.start(id);
                }
            }
            FwdCmd::Stop(id) => self.stop(id),
            FwdCmd::Remove(id) => {
                self.stop(id);
                lock(&self.list).retain(|i| i.id != id);
                (self.wake)();
            }
        }
    }

    fn stop(&mut self, id: u64) {
        if let Some(stop) = self.running.remove(&id) {
            let _ = stop.send(());
        }
        update(&self.list, &self.wake, id, |i| {
            i.state = FwdState::Stopped;
            i.paused = true;
        });
    }

    fn start(&mut self, id: u64) {
        let Some(forward) = lock(&self.list)
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.forward.clone())
        else {
            return;
        };
        update(&self.list, &self.wake, id, |i| {
            i.state = FwdState::Starting;
            i.last_error = None;
            i.paused = false;
        });
        let (stop_tx, stop_rx) = oneshot::channel();
        self.running.insert(id, stop_tx);
        let ctx = Ctx {
            session: self.session.clone(),
            list: self.list.clone(),
            wake: self.wake.clone(),
            id,
        };
        tokio::spawn(async move {
            let result = match forward.kind() {
                ForwardKind::Remote => run_remote(&ctx, &forward, stop_rx).await,
                _ => run_listening(&ctx, &forward, stop_rx).await,
            };
            if let Err(e) = result {
                update(&ctx.list, &ctx.wake, ctx.id, |i| {
                    i.state = FwdState::Failed(e)
                });
            }
        });
    }
}

impl Drop for Forwarder {
    /// The connection ended: everything stops.
    fn drop(&mut self) {
        for (_, stop) in self.running.drain() {
            let _ = stop.send(());
        }
        for i in lock(&self.list).iter_mut() {
            if matches!(i.state, FwdState::Starting | FwdState::Listening(_)) {
                i.state = FwdState::Stopped;
            }
        }
        (self.wake)();
    }
}

/// What a forward's tasks need.
#[derive(Clone)]
struct Ctx {
    session: Arc<Session>,
    list: List,
    wake: Wake,
    id: u64,
}

impl Ctx {
    /// Count a new connection; `false` if there are too many open.
    fn opened(&self) -> bool {
        let mut ok = false;
        update(&self.list, &self.wake, self.id, |i| {
            if i.open < MAX_CONNECTIONS {
                i.open += 1;
                i.total += 1;
                ok = true;
            } else {
                i.last_error = Some(format!("more than {MAX_CONNECTIONS} connections; refused"));
            }
        });
        ok
    }

    fn closed(&self, result: Result<(u64, u64), String>) {
        update(&self.list, &self.wake, self.id, |i| {
            i.open = i.open.saturating_sub(1);
            match result {
                Ok((sent, received)) => {
                    i.sent += sent;
                    i.received += received;
                }
                Err(e) => i.last_error = Some(e),
            }
        });
    }
}

/// The addresses to listen on for `bind_address`: `localhost` is both
/// loopback addresses, `*` every IPv4 interface.
fn bind_addresses(bind_address: &str) -> Vec<IpAddr> {
    if bind_address.eq_ignore_ascii_case("localhost") {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else if bind_address == "*" {
        vec![Ipv4Addr::UNSPECIFIED.into()]
    } else {
        bind_address.parse().map(|ip| vec![ip]).unwrap_or_default()
    }
}

/// Bind every address; fine if at least one works (a machine without
/// IPv6 still gets `localhost` on 127.0.0.1).
async fn bind(bind_address: &str, port: u16) -> Result<Vec<TcpListener>, String> {
    let mut listeners = Vec::new();
    let mut first_error = None;
    for ip in bind_addresses(bind_address) {
        match TcpListener::bind(SocketAddr::new(ip, port)).await {
            Ok(l) => listeners.push(l),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    if listeners.is_empty() {
        let why = first_error.map_or_else(|| "not a valid address".to_owned(), |e| e.to_string());
        return Err(format!("could not listen on {bind_address}:{port}: {why}"));
    }
    Ok(listeners)
}

/// Local and SOCKS forwards: listen here.
async fn run_listening(
    ctx: &Ctx,
    forward: &Forward,
    stop: oneshot::Receiver<()>,
) -> Result<(), String> {
    let (addr, port) = forward.listen();
    let listeners = bind(addr, port).await?;
    let shown = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    update(&ctx.list, &ctx.wake, ctx.id, |i| {
        i.state = FwdState::Listening(shown)
    });
    let accepts: Vec<_> = listeners
        .into_iter()
        .map(|l| {
            let ctx = ctx.clone();
            let forward = forward.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = l.accept().await else {
                        // Out of file descriptors and the like: back off.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    };
                    if !ctx.opened() {
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let ctx = ctx.clone();
                    let forward = forward.clone();
                    tokio::spawn(async move {
                        let r = serve_local(&ctx.session, &forward, stream, peer).await;
                        ctx.closed(r);
                    });
                }
            })
        })
        .collect();
    // Stopped by the user, or the session ended (sender dropped).
    let _ = stop.await;
    for a in accepts {
        a.abort();
    }
    Ok(())
}

/// One connection to a local or SOCKS forward.
async fn serve_local(
    session: &Session,
    forward: &Forward,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<(u64, u64), String> {
    let origin = peer.ip().to_string();
    let (host, port, socks) = match forward.target() {
        Some((h, p)) => (h.to_owned(), p, None),
        None => {
            let req = tokio::time::timeout(SOCKS_TIMEOUT, socks_accept(&mut stream))
                .await
                .map_err(|_| format!("SOCKS client {peer} sent no request"))?
                .map_err(|e| format!("SOCKS client {peer}: {e}"))?;
            (req.host.clone(), req.port, Some(req))
        }
    };
    let tunnel = session
        .open_tunnel_from(&host, port, &origin, peer.port())
        .await;
    if let Some(req) = &socks {
        let _ = req.reply(&mut stream, tunnel.is_ok()).await;
    }
    let mut tunnel = tunnel.map_err(|e| e.to_string())?;
    pump(&mut stream, &mut tunnel)
        .await
        .map_err(|e| e.to_string())
}

/// Remote forwards: the server listens.
async fn run_remote(
    ctx: &Ctx,
    forward: &Forward,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), String> {
    let (addr, port) = forward.listen();
    let Some((host, target_port)) = forward.target() else {
        return Err("a remote forward needs a target".into());
    };
    let host = host.to_owned();
    let mut remote = ctx
        .session
        .request_remote_forward(addr, port)
        .await
        .map_err(|e| e.to_string())?;
    let shown = if addr.contains(':') {
        format!("[{addr}]:{} on the server", remote.port())
    } else {
        format!("{addr}:{} on the server", remote.port())
    };
    update(&ctx.list, &ctx.wake, ctx.id, |i| {
        i.state = FwdState::Listening(shown)
    });
    loop {
        tokio::select! {
            _ = &mut stop => {
                let _ = ctx.session.cancel_remote_forward(remote).await;
                return Ok(());
            }
            conn = remote.accept() => {
                let Some(mut conn) = conn else { return Ok(()) };
                if !ctx.opened() {
                    continue;
                }
                let ctx = ctx.clone();
                let host = host.clone();
                tokio::spawn(async move {
                    let r = async {
                        let mut target = TcpConnector
                            .connect(&host, target_port)
                            .await
                            .map_err(|e| format!("could not connect to {host}:{target_port}: {e}"))?;
                        pump(&mut conn.stream, &mut target).await.map_err(|e| e.to_string())
                    }
                    .await;
                    ctx.closed(r);
                });
            }
        }
    }
}

/// The text box state of the forwards page and the editor.
#[derive(Debug, Clone)]
pub struct AddForward {
    /// Which kind is being added.
    pub kind: ForwardKind,
    /// The `ssh`-style text.
    pub text: String,
    /// Why the last attempt was refused.
    pub error: Option<String>,
}

impl Default for AddForward {
    fn default() -> Self {
        Self {
            kind: ForwardKind::Local,
            text: String::new(),
            error: None,
        }
    }
}

impl AddForward {
    /// Empty the text field (after the forward was taken).
    pub fn clear(&mut self) {
        self.text.clear();
        self.error = None;
    }

    /// A kind picker, a text field and an Add button. Returns the parsed
    /// forward when Add (or Enter) was used and the text was valid; the
    /// text stays until [`AddForward::clear`].
    pub fn show(&mut self, ui: &mut egui::Ui, id_salt: &str) -> Option<Forward> {
        let mut out = None;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt(("fwd-kind", id_salt))
                .selected_text(kind_name(self.kind))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for k in [
                        ForwardKind::Local,
                        ForwardKind::Remote,
                        ForwardKind::Dynamic,
                    ] {
                        ui.selectable_value(&mut self.kind, k, kind_name(k));
                    }
                });
            let hint = match self.kind {
                ForwardKind::Remote => "9000:localhost:3000",
                ForwardKind::Dynamic => "1080",
                _ => "8080:db.internal:5432",
            };
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.text)
                    .hint_text(hint)
                    .desired_width(170.0),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Add").clicked() || enter) && !self.text.trim().is_empty() {
                match Forward::parse(self.kind, &self.text) {
                    Ok(f) => {
                        out = Some(f);
                        self.error = None;
                    }
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
        });
        ui.weak(match self.kind {
            ForwardKind::Local => "[address:]port:host:port: listen here, connect from the server",
            ForwardKind::Remote => {
                "[address:]port:host:port: the server listens, connect from here"
            }
            ForwardKind::Dynamic => {
                "[address:]port: a SOCKS proxy here, connections go out from the server"
            }
            _ => "",
        });
        if let Some(e) = &self.error {
            ui.colored_label(crate::ui_colours::on(ui, BAD), e);
        }
        out
    }
}

fn kind_name(k: ForwardKind) -> &'static str {
    match k {
        ForwardKind::Local => "Local (-L)",
        ForwardKind::Remote => "Remote (-R)",
        ForwardKind::Dynamic => "SOCKS (-D)",
        _ => "?",
    }
}

/// The warning for a forward that listens beyond loopback, if it does.
#[must_use]
pub fn exposure_warning(f: &Forward) -> Option<&'static str> {
    if f.is_loopback_only() {
        None
    } else if f.kind() == ForwardKind::Remote {
        Some("other machines may reach this port on the server (if its GatewayPorts allows it)")
    } else {
        Some("listens beyond this computer: others on your network can use it")
    }
}

/// Side-pane page state.
#[derive(Debug, Default)]
pub struct ForwardsPage {
    add: AddForward,
    /// Scroll the list to its end next frame (a forward was added).
    scroll_to_end: bool,
}

/// The active tab, for the forwards page.
pub struct ForwardsTab<'a> {
    /// Its name.
    pub name: &'a str,
    /// Whether it is connected (forwards can be added).
    pub connected: bool,
    /// Its forwards.
    pub forwards: Vec<ForwardInfo>,
}

impl ForwardsPage {
    /// Draw the page; returns what the user asked for.
    pub fn show(&mut self, ui: &mut egui::Ui, tab: Option<ForwardsTab<'_>>) -> Vec<FwdCmd> {
        let mut cmds = Vec::new();
        let Some(tab) = tab else {
            ui.weak("Open a session to see its port forwards.");
            return cmds;
        };
        ui.label(RichText::new(tab.name).strong());
        if tab.forwards.is_empty() {
            ui.weak("No port forwards. Add one below, or save them with the session (Edit… › Advanced).");
        }
        egui::ScrollArea::vertical()
            .max_height(ui.available_height() - 110.0)
            .show(ui, |ui| {
                for f in &tab.forwards {
                    forward_row(ui, f, tab.connected, &mut cmds);
                    ui.separator();
                }
                if std::mem::take(&mut self.scroll_to_end) {
                    ui.scroll_to_cursor(Some(egui::Align::BOTTOM));
                }
            });
        ui.add_enabled_ui(tab.connected, |ui| {
            ui.label("Add for this tab:");
            if let Some(f) = self.add.show(ui, "page") {
                if tab.forwards.iter().any(|i| i.forward == f) {
                    self.add.error = Some("this tab already has that forward".into());
                } else {
                    cmds.push(FwdCmd::Add(f));
                    self.add.clear();
                    self.scroll_to_end = true;
                }
            }
        });
        cmds
    }
}

fn forward_row(ui: &mut egui::Ui, f: &ForwardInfo, connected: bool, cmds: &mut Vec<FwdCmd>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(f.forward.to_string()).monospace());
        if !f.saved {
            ui.weak("(this tab only)");
        }
    });
    let (text, color) = match &f.state {
        FwdState::Starting => ("starting…".to_owned(), None),
        FwdState::Listening(on) => (format!("listening on {on}"), Some(GOOD)),
        FwdState::Failed(e) => (e.clone(), Some(BAD)),
        FwdState::Stopped => ("stopped".to_owned(), None),
    };
    match color {
        Some(c) => ui.colored_label(crate::ui_colours::on(ui, c), text),
        None => ui.weak(text),
    };
    if let Some(w) = exposure_warning(&f.forward) {
        ui.colored_label(crate::ui_colours::on(ui, WARN), w);
    }
    if f.total > 0 {
        ui.weak(format!(
            "{} open · {} so far · {} sent · {} received",
            f.open,
            f.total,
            bytes(f.sent),
            bytes(f.received)
        ));
    }
    if let Some(e) = &f.last_error {
        ui.colored_label(crate::ui_colours::on(ui, WARN), format!("last error: {e}"));
    }
    ui.horizontal(|ui| {
        let running = matches!(f.state, FwdState::Starting | FwdState::Listening(_));
        if running {
            if ui
                .button("Stop")
                .on_hover_text("Stop accepting; open connections stay")
                .clicked()
            {
                cmds.push(FwdCmd::Stop(f.id));
            }
        } else if ui
            .add_enabled(connected, egui::Button::new("Start"))
            .clicked()
        {
            cmds.push(FwdCmd::Start(f.id));
        }
        if !f.saved
            && ui
                .add_enabled(connected, egui::Button::new("Remove"))
                .clicked()
        {
            cmds.push(FwdCmd::Remove(f.id));
        }
    });
}

fn bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)] // display only
    let f = n as f64;
    if n < 1024 {
        format!("{n} B")
    } else if f < 1024.0 * 1024.0 {
        format!("{:.1} KiB", f / 1024.0)
    } else if f < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB", f / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB", f / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_addresses_default_to_loopback() {
        assert_eq!(
            bind_addresses("localhost"),
            vec![
                IpAddr::from(Ipv4Addr::LOCALHOST),
                IpAddr::from(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(
            bind_addresses("*"),
            vec![IpAddr::from(Ipv4Addr::UNSPECIFIED)]
        );
        assert_eq!(
            bind_addresses("::1"),
            vec![IpAddr::from(Ipv6Addr::LOCALHOST)]
        );
        assert!(bind_addresses("example.com").is_empty());
    }

    #[test]
    fn exposure_warnings() {
        let p = |k, s| Forward::parse(k, s).unwrap();
        assert_eq!(exposure_warning(&p(ForwardKind::Local, "8080:db:1")), None);
        assert!(exposure_warning(&p(ForwardKind::Local, "*:8080:db:1")).is_some());
        assert!(exposure_warning(&p(ForwardKind::Dynamic, "0.0.0.0:1080")).is_some());
        assert_eq!(exposure_warning(&p(ForwardKind::Remote, "9000:h:1")), None);
        assert!(exposure_warning(&p(ForwardKind::Remote, "*:9000:h:1")).is_some());
    }

    #[test]
    fn byte_counts() {
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn binding_a_used_port_fails_clearly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = taken.local_addr().unwrap().port();
            let e = bind("127.0.0.1", port).await.unwrap_err();
            assert!(
                e.starts_with(&format!("could not listen on 127.0.0.1:{port}: ")),
                "{e}"
            );
            // localhost still works on one family if the other is taken.
            let ok = bind("localhost", 0).await.unwrap();
            assert!(!ok.is_empty());
        });
    }
}
