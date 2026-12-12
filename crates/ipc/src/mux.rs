// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Requests and streams over one pipe, the same on both sides.
//!
//! [`Mux::start`] takes the pipe's two halves and runs a reader and a
//! writer task. Requests wait for their [`Reply`]; messages that are not
//! replies or stream traffic arrive on the inbound queue, each with the
//! stream it opens (if it opens one), already registered so no data is
//! lost. A protocol error from the other side ends everything: pending
//! requests fail, streams close, the inbound queue ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, mpsc};

use crate::{
    DecodeError, MAX_DATA, Message, Reply, STREAM_WINDOW, SftpOp, Side, WORKER_IDS, next_frame,
};

/// The other side went away or broke the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gone(pub String);

impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Gone {}

/// Something that arrives on a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Data(Vec<u8>),
    Ext(u32, Vec<u8>),
    Eof,
    Exit(u32),
}

/// A message for the owner, with the stream it opens.
#[derive(Debug)]
pub struct Inbound {
    pub msg: Message,
    pub stream: Option<MuxStream>,
}

struct Stream {
    events: mpsc::UnboundedSender<StreamEvent>,
    /// Bytes the other side may still send before it gets more credit.
    may_receive: u32,
    /// Bytes this side may still send.
    may_send: u32,
    sent_eof: bool,
}

#[derive(Default)]
struct State {
    next_req: u32,
    next_chan: u32,
    pending: HashMap<u32, mpsc::UnboundedSender<Reply>>,
    streams: HashMap<u32, Stream>,
    /// Set once the pipe is gone: why.
    gone: Option<String>,
}

struct Inner {
    side: Side,
    state: Mutex<State>,
    out: mpsc::UnboundedSender<Vec<u8>>,
    /// Woken when send credit arrives (or the pipe goes).
    credit: Notify,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One side of the pipe.
#[derive(Clone)]
pub struct Mux(Arc<Inner>);

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux")
            .field("side", &self.0.side)
            .finish_non_exhaustive()
    }
}

impl Mux {
    /// Run the pipe for `side`. Returns the handle and the inbound queue.
    pub fn start<Rd, Wr>(side: Side, read: Rd, write: Wr) -> (Mux, mpsc::UnboundedReceiver<Inbound>)
    where
        Rd: AsyncRead + Unpin + Send + 'static,
        Wr: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let first_chan = match side {
            Side::Window => 1,
            Side::Worker => WORKER_IDS,
        };
        let inner = Arc::new(Inner {
            side,
            state: Mutex::new(State {
                next_req: 1,
                next_chan: first_chan,
                ..State::default()
            }),
            out: out_tx,
            credit: Notify::new(),
        });
        let mux = Mux(inner);
        tokio::spawn(writer(write, out_rx));
        let m = mux.clone();
        tokio::spawn(async move {
            let why = reader(&m, read, &in_tx).await;
            m.shut(why);
        });
        (mux, in_rx)
    }

    fn peer(&self) -> Side {
        match self.0.side {
            Side::Window => Side::Worker,
            Side::Worker => Side::Window,
        }
    }

    /// Send a message that needs no answer.
    ///
    /// # Errors
    /// The pipe is gone or the message is too large.
    pub fn send(&self, msg: &Message) -> Result<(), Gone> {
        if let Some(why) = &lock(&self.0.state).gone {
            return Err(Gone(why.clone()));
        }
        let frame = msg.encode().map_err(|e| Gone(e.to_string()))?;
        self.0
            .out
            .send(frame)
            .map_err(|_| Gone("the other process has ended".into()))
    }

    /// Ask, and wait for the first reply.
    ///
    /// # Errors
    /// The pipe went away first.
    pub async fn request(&self, make: impl FnOnce(u32) -> Message) -> Result<Reply, Gone> {
        let mut rx = self.request_many(make)?;
        rx.recv().await.ok_or_else(|| self.why())
    }

    /// Ask; replies arrive on the queue until the request is
    /// [finished](Mux::finish) (for listings that come in parts).
    ///
    /// # Errors
    /// The pipe is gone.
    pub fn request_many(
        &self,
        make: impl FnOnce(u32) -> Message,
    ) -> Result<mpsc::UnboundedReceiver<Reply>, Gone> {
        let (tx, rx) = mpsc::unbounded_channel();
        let req = {
            let mut s = lock(&self.0.state);
            if let Some(why) = &s.gone {
                return Err(Gone(why.clone()));
            }
            let req = s.next_req;
            s.next_req = s.next_req.wrapping_add(1).max(1);
            s.pending.insert(req, tx);
            req
        };
        if let Err(e) = self.send(&make(req)) {
            lock(&self.0.state).pending.remove(&req);
            return Err(e);
        }
        Ok(rx)
    }

    /// Stop waiting for more replies to `req`.
    pub fn finish(&self, req: u32) {
        lock(&self.0.state).pending.remove(&req);
    }

    /// Answer the other side's request `req`.
    ///
    /// # Errors
    /// The pipe is gone.
    pub fn reply(&self, req: u32, reply: Reply) -> Result<(), Gone> {
        self.send(&Message::Reply { req, reply })
    }

    /// A new stream id of this side, registered.
    #[must_use]
    pub fn open_stream(&self) -> MuxStream {
        let chan = {
            let mut s = lock(&self.0.state);
            let chan = s.next_chan;
            let base = match self.0.side {
                Side::Window => 1,
                Side::Worker => WORKER_IDS,
            };
            s.next_chan = s.next_chan.wrapping_add(1);
            if s.next_chan == base.wrapping_add(WORKER_IDS - 1) {
                s.next_chan = base;
            }
            chan
        };
        self.register(chan)
            .unwrap_or_else(|| MuxStream::dead(self.clone(), chan))
    }

    fn register(&self, chan: u32) -> Option<MuxStream> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut s = lock(&self.0.state);
        if s.gone.is_some() || s.streams.contains_key(&chan) {
            return None;
        }
        s.streams.insert(
            chan,
            Stream {
                events: tx,
                may_receive: STREAM_WINDOW,
                may_send: STREAM_WINDOW,
                sent_eof: false,
            },
        );
        Some(MuxStream {
            mux: self.clone(),
            chan,
            events: rx,
            unacked: 0,
            closed: false,
        })
    }

    fn why(&self) -> Gone {
        Gone(
            lock(&self.0.state)
                .gone
                .clone()
                .unwrap_or_else(|| "the other process has ended".into()),
        )
    }

    /// Close the pipe: the other side sees it end. Pending requests fail.
    pub fn close(&self) {
        self.shut("closed".into());
        // An empty frame tells the writer to finish.
        let _ = self.0.out.send(Vec::new());
    }

    /// `true` once the pipe has gone.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        lock(&self.0.state).gone.is_some()
    }

    fn shut(&self, why: String) {
        let mut s = lock(&self.0.state);
        if s.gone.is_none() {
            s.gone = Some(why);
        }
        s.pending.clear();
        s.streams.clear();
        drop(s);
        self.0.credit.notify_waiters();
    }

    /// Send `data` on `chan`, waiting for credit as needed.
    async fn send_data(&self, chan: u32, mut data: &[u8], ext: Option<u32>) -> Result<(), Gone> {
        while !data.is_empty() {
            let notified = self.0.credit.notified();
            let n = {
                let mut s = lock(&self.0.state);
                if let Some(why) = &s.gone {
                    return Err(Gone(why.clone()));
                }
                let Some(st) = s.streams.get_mut(&chan) else {
                    return Err(Gone("the stream is closed".into()));
                };
                let n = data
                    .len()
                    .min(MAX_DATA)
                    .min(usize::try_from(st.may_send).unwrap_or(usize::MAX));
                st.may_send -= u32::try_from(n).unwrap_or(0);
                n
            };
            if n == 0 {
                notified.await;
                continue;
            }
            let (now, rest) = data.split_at(n);
            let msg = match ext {
                None => Message::Data {
                    chan,
                    data: now.to_vec(),
                },
                Some(ext) => Message::ExtData {
                    chan,
                    ext,
                    data: now.to_vec(),
                },
            };
            self.send(&msg)?;
            data = rest;
        }
        Ok(())
    }

    /// Handle stream traffic; `Err` is a protocol error.
    fn on_stream(&self, msg: Message) -> Result<(), DecodeError> {
        let mut s = lock(&self.0.state);
        match msg {
            Message::Data { chan, data } | Message::ExtData { chan, data, .. }
                if !s.streams.contains_key(&chan) =>
            {
                // A stream this side already closed: drop it.
                let _ = (chan, data);
            }
            Message::Data { chan, data } => {
                let st = s
                    .streams
                    .get_mut(&chan)
                    .ok_or(DecodeError("no such stream"))?;
                take_window(st, data.len())?;
                let _ = st.events.send(StreamEvent::Data(data));
            }
            Message::ExtData { chan, ext, data } => {
                let st = s
                    .streams
                    .get_mut(&chan)
                    .ok_or(DecodeError("no such stream"))?;
                take_window(st, data.len())?;
                let _ = st.events.send(StreamEvent::Ext(ext, data));
            }
            Message::Eof { chan } => {
                if let Some(st) = s.streams.get(&chan) {
                    let _ = st.events.send(StreamEvent::Eof);
                }
            }
            Message::ExitStatus { chan, status } => {
                if let Some(st) = s.streams.get(&chan) {
                    let _ = st.events.send(StreamEvent::Exit(status));
                }
            }
            Message::Close { chan } => {
                // Dropping the sender ends the stream for its reader.
                s.streams.remove(&chan);
                drop(s);
                self.0.credit.notify_waiters();
            }
            Message::Window { chan, credit } => {
                if let Some(st) = s.streams.get_mut(&chan) {
                    st.may_send = st
                        .may_send
                        .checked_add(credit)
                        .filter(|c| *c <= STREAM_WINDOW)
                        .ok_or(DecodeError("too much stream credit"))?;
                }
                drop(s);
                self.0.credit.notify_waiters();
            }
            _ => {}
        }
        Ok(())
    }
}

fn take_window(st: &mut Stream, n: usize) -> Result<(), DecodeError> {
    let n = u32::try_from(n).map_err(|_| DecodeError("too much data"))?;
    st.may_receive = st
        .may_receive
        .checked_sub(n)
        .ok_or(DecodeError("more data than the stream window"))?;
    Ok(())
}

/// The stream a request from the other side opens (by the other side's id).
fn opened_stream(msg: &Message) -> Option<u32> {
    match msg {
        Message::OpenShell { chan, .. }
        | Message::OpenTunnel { chan, .. }
        | Message::OpenTransport { chan, .. }
        | Message::OpenAgent { chan }
        | Message::AgentChannel { chan }
        | Message::X11Channel { chan, .. }
        | Message::Incoming { chan, .. }
        | Message::Sftp {
            op: SftpOp::Upload { chan, .. } | SftpOp::Download { chan, .. },
            ..
        } => Some(*chan),
        _ => None,
    }
}

async fn writer<Wr: AsyncWrite + Unpin>(mut write: Wr, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    'frames: while let Some(frame) = rx.recv().await {
        if frame.is_empty() {
            break;
        }
        if write.write_all(&frame).await.is_err() {
            return;
        }
        // Batch what is already queued, then flush.
        while let Ok(more) = rx.try_recv() {
            if more.is_empty() {
                break 'frames;
            }
            if write.write_all(&more).await.is_err() {
                return;
            }
        }
        if write.flush().await.is_err() {
            return;
        }
    }
    let _ = write.shutdown().await;
}

/// Read until the pipe ends or breaks; returns why.
async fn reader<Rd: AsyncRead + Unpin>(
    mux: &Mux,
    mut read: Rd,
    inbound: &mpsc::UnboundedSender<Inbound>,
) -> String {
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        loop {
            let body = match next_frame(&mut buf) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) => return e.to_string(),
            };
            let msg = match Message::decode(&body) {
                Ok(m) => m,
                Err(e) => return e.to_string(),
            };
            if !msg.sent_by(mux.peer()) {
                return DecodeError("a message the other side may not send").to_string();
            }
            if let Err(e) = dispatch(mux, msg, inbound) {
                return e.to_string();
            }
        }
        match read.read(&mut chunk).await {
            Ok(0) => return "the other process has ended".into(),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return format!("the pipe broke: {e}"),
        }
    }
}

fn dispatch(
    mux: &Mux,
    msg: Message,
    inbound: &mpsc::UnboundedSender<Inbound>,
) -> Result<(), DecodeError> {
    match msg {
        Message::Reply { req, reply } => {
            let tx = lock(&mux.0.state).pending.get(&req).cloned();
            // A reply nobody waits for (a cancelled request) is dropped.
            if let Some(tx) = tx {
                let _ = tx.send(reply);
            }
            Ok(())
        }
        m @ (Message::Data { .. }
        | Message::ExtData { .. }
        | Message::Eof { .. }
        | Message::Close { .. }
        | Message::Window { .. }
        | Message::ExitStatus { .. }) => mux.on_stream(m),
        m => {
            let stream = match opened_stream(&m) {
                Some(chan) => {
                    let theirs = match mux.peer() {
                        Side::Window => chan != 0 && chan < WORKER_IDS,
                        Side::Worker => chan >= WORKER_IDS,
                    };
                    if !theirs {
                        return Err(DecodeError("a stream id from the wrong range"));
                    }
                    Some(
                        mux.register(chan)
                            .ok_or(DecodeError("a stream id already in use"))?,
                    )
                }
                None => None,
            };
            let _ = inbound.send(Inbound { msg: m, stream });
            Ok(())
        }
    }
}

/// One stream: events in, data out. Dropping it closes the stream.
#[derive(Debug)]
pub struct MuxStream {
    mux: Mux,
    chan: u32,
    events: mpsc::UnboundedReceiver<StreamEvent>,
    /// Bytes delivered but not yet credited back.
    unacked: u32,
    closed: bool,
}

impl MuxStream {
    fn dead(mux: Mux, chan: u32) -> Self {
        let (_, rx) = mpsc::unbounded_channel();
        Self {
            mux,
            chan,
            events: rx,
            unacked: 0,
            closed: true,
        }
    }

    /// The stream id (to put in the request that opens it).
    #[must_use]
    pub fn id(&self) -> u32 {
        self.chan
    }

    /// The next event; `None` when the stream or the pipe closed. Data is
    /// credited back as it is taken.
    pub async fn next(&mut self) -> Option<StreamEvent> {
        let ev = self.events.recv().await?;
        if let StreamEvent::Data(d) | StreamEvent::Ext(_, d) = &ev {
            self.delivered(d.len());
        }
        Some(ev)
    }

    fn delivered(&mut self, n: usize) {
        self.unacked = self
            .unacked
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        if self.unacked >= STREAM_WINDOW / 4 {
            let credit = std::mem::take(&mut self.unacked);
            if let Some(st) = lock(&self.mux.0.state).streams.get_mut(&self.chan) {
                st.may_receive = st.may_receive.saturating_add(credit).min(STREAM_WINDOW);
            }
            let _ = self.mux.send(&Message::Window {
                chan: self.chan,
                credit,
            });
        }
    }

    /// A sending half, for another task.
    #[must_use]
    pub fn sender(&self) -> StreamSender {
        StreamSender {
            mux: self.mux.clone(),
            chan: self.chan,
        }
    }

    /// Bridge to an `AsyncRead + AsyncWrite` (for SSH transports, tunnels,
    /// the agent): a task copies between the two until both ends close.
    #[must_use]
    pub fn into_io(self) -> DuplexStream {
        let (ours, theirs) = tokio::io::duplex(256 * 1024);
        tokio::spawn(bridge(self, ours));
        theirs
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if !self.closed {
            let removed = lock(&self.mux.0.state).streams.remove(&self.chan).is_some();
            if removed {
                let _ = self.mux.send(&Message::Close { chan: self.chan });
            }
            self.mux.0.credit.notify_waiters();
        }
    }
}

/// The sending half of a stream.
#[derive(Debug, Clone)]
pub struct StreamSender {
    mux: Mux,
    chan: u32,
}

impl StreamSender {
    /// Send bytes (split and paced by the stream window).
    ///
    /// # Errors
    /// The stream or the pipe closed.
    pub async fn data(&self, data: &[u8]) -> Result<(), Gone> {
        self.mux.send_data(self.chan, data, None).await
    }

    /// Send extended data (`ext == 1`: stderr).
    ///
    /// # Errors
    /// As [`StreamSender::data`].
    pub async fn ext(&self, ext: u32, data: &[u8]) -> Result<(), Gone> {
        self.mux.send_data(self.chan, data, Some(ext)).await
    }

    /// No more data from this side.
    pub fn eof(&self) {
        let first = lock(&self.mux.0.state)
            .streams
            .get_mut(&self.chan)
            .is_some_and(|s| !std::mem::replace(&mut s.sent_eof, true));
        if first {
            let _ = self.mux.send(&Message::Eof { chan: self.chan });
        }
    }

    /// Close the stream (both directions).
    pub fn close(&self) {
        let removed = lock(&self.mux.0.state).streams.remove(&self.chan).is_some();
        if removed {
            let _ = self.mux.send(&Message::Close { chan: self.chan });
        }
        self.mux.0.credit.notify_waiters();
    }

    /// A command's exit status.
    pub fn exit(&self, status: u32) {
        let _ = self.mux.send(&Message::ExitStatus {
            chan: self.chan,
            status,
        });
    }

    /// The stream id.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.chan
    }

    /// Change the terminal size (window → worker, on a shell stream).
    pub fn resize(&self, pty: crate::Pty) {
        let _ = self.mux.send(&Message::Resize {
            chan: self.chan,
            pty,
        });
    }
}

async fn bridge(mut stream: MuxStream, io: DuplexStream) {
    let (mut rd, mut wr) = tokio::io::split(io);
    let sender = stream.sender();
    let up = async {
        let mut buf = vec![0u8; MAX_DATA];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    sender.eof();
                    return;
                }
                Ok(n) => {
                    if sender.data(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    };
    let down = async {
        while let Some(ev) = stream.next().await {
            match ev {
                StreamEvent::Data(d) | StreamEvent::Ext(_, d) => {
                    if wr.write_all(&d).await.is_err() {
                        break;
                    }
                }
                StreamEvent::Eof => break,
                StreamEvent::Exit(_) => {}
            }
        }
        let _ = wr.shutdown().await;
    };
    tokio::join!(up, down);
    drop(stream);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every message that hands the other side a channel opens its stream
    /// there: one that does not leaves the channel hanging (X11 once did).
    #[tokio::test]
    async fn channels_handed_to_the_window_come_with_their_stream() {
        let (a, b) = tokio::io::duplex(4096);
        let (c, d) = tokio::io::duplex(4096);
        let (_window, mut win_in) = Mux::start(Side::Window, a, d);
        let (worker, _work_in) = Mux::start(Side::Worker, c, b);
        let make: [fn(u32) -> Message; 3] = [
            |chan| Message::AgentChannel { chan },
            |chan| Message::X11Channel {
                chan,
                originator: "127.0.0.1".into(),
            },
            |chan| Message::Incoming {
                chan,
                fwd: 1,
                originator: "127.0.0.1".into(),
                originator_port: 1,
                target: None,
            },
        ];
        for m in make {
            let s = worker.open_stream();
            worker.send(&m(s.id())).unwrap();
            let ib = win_in.recv().await.unwrap();
            assert!(ib.stream.is_some(), "{:?} came without its stream", ib.msg);
        }
    }

    #[tokio::test]
    async fn requests_streams_and_credit() {
        let (a, b) = tokio::io::duplex(4096);
        let (c, d) = tokio::io::duplex(4096);
        let (window, _win_in) = Mux::start(Side::Window, a, d);
        let (worker, mut work_in) = Mux::start(Side::Worker, c, b);

        // A request and its reply.
        let w2 = worker.clone();
        let server = tokio::spawn(async move {
            let ib = work_in.recv().await.unwrap();
            let Message::OpenTunnel { req, .. } = ib.msg else {
                panic!("{:?}", ib.msg)
            };
            let mut s = ib.stream.unwrap();
            w2.reply(req, Reply::Done).unwrap();
            // Echo everything back, then end.
            let tx = s.sender();
            let mut total = 0;
            while let Some(ev) = s.next().await {
                match ev {
                    StreamEvent::Data(d) => {
                        total += d.len();
                        tx.data(&d).await.unwrap();
                    }
                    StreamEvent::Eof => break,
                    _ => {}
                }
            }
            tx.eof();
            total
        });
        let mut s = window.open_stream();
        let chan = s.id();
        let r = window
            .request(|req| Message::OpenTunnel {
                req,
                chan,
                host: "h".into(),
                port: 22,
                originator: "127.0.0.1".into(),
                originator_port: 1,
            })
            .await
            .unwrap();
        assert_eq!(r, Reply::Done);
        // More than the window: the credit has to flow for this to finish.
        let big: Vec<u8> = (0..(3 * STREAM_WINDOW as usize)).map(|i| i as u8).collect();
        let tx = s.sender();
        let send = {
            let big = big.clone();
            tokio::spawn(async move {
                tx.data(&big).await.unwrap();
                tx.eof();
            })
        };
        let mut back = Vec::new();
        while let Some(ev) = s.next().await {
            match ev {
                StreamEvent::Data(d) => back.extend_from_slice(&d),
                StreamEvent::Eof => break,
                _ => {}
            }
        }
        send.await.unwrap();
        assert_eq!(server.await.unwrap(), big.len());
        assert_eq!(back, big);
    }

    #[tokio::test]
    async fn a_bad_frame_ends_everything() {
        let (a, mut b) = tokio::io::duplex(4096);
        let (_c, d) = tokio::io::duplex(4096);
        let (window, mut inbound) = Mux::start(Side::Window, a, d);
        let pending = window
            .request_many(|req| Message::AuthNone { req })
            .unwrap();
        // A message the worker may not send.
        let frame = Message::Disconnect { req: 1 }.encode().unwrap();
        b.write_all(&frame).await.unwrap();
        assert!(inbound.recv().await.is_none());
        let mut pending = pending;
        assert!(pending.recv().await.is_none());
        assert!(window.is_gone());
    }

    #[tokio::test]
    async fn too_much_data_is_a_protocol_error() {
        let (a, mut b) = tokio::io::duplex(1 << 20);
        let (_c, d) = tokio::io::duplex(4096);
        let (window, mut inbound) = Mux::start(Side::Window, a, d);
        let s = window.open_stream();
        let chunk = vec![0u8; MAX_DATA];
        for _ in 0..=(STREAM_WINDOW as usize / MAX_DATA) {
            let f = Message::Data {
                chan: s.id(),
                data: chunk.clone(),
            }
            .encode()
            .unwrap();
            b.write_all(&f).await.unwrap();
        }
        assert!(inbound.recv().await.is_none());
        assert!(window.is_gone());
    }

    #[tokio::test]
    async fn peer_streams_must_use_their_ids() {
        let (a, mut b) = tokio::io::duplex(4096);
        let (_c, d) = tokio::io::duplex(4096);
        let (window, mut inbound) = Mux::start(Side::Window, a, d);
        // The worker names a window id.
        let f = Message::OpenAgent { chan: 5 }.encode().unwrap();
        b.write_all(&f).await.unwrap();
        assert!(inbound.recv().await.is_none());
        assert!(window.is_gone());
    }
}
