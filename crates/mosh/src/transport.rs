// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Mosh's state-synchronisation protocol, client side: `TransportSender`
//! for the keystrokes, `TransportReceiver` for the screen and
//! `Network::Connection`'s round-trip timing, without sockets or clocks.
//! Every call takes the time in milliseconds from any fixed start.

use std::collections::VecDeque;

use crate::Key;
use crate::crypto::{NO_TIMESTAMP, Session};
use crate::fragment::{Assembly, Fragment, Fragmenter};
use crate::wire::{self, HostEvent, Instruction, PROTOCOL_VERSION, UserEvent};

/// The largest datagram worth reading.
pub const MAX_DATAGRAM: usize = 65_536;

/// What one datagram may hold: 1280, the least MTU IPv6 guarantees, less
/// an IPv6 and UDP header (mosh uses the same for IPv4).
const SEND_MTU: usize = 1280 - 48;

/// The state number of a side that is shutting down.
const SHUTDOWN: u64 = u64::MAX;

const SEND_MINDELAY: u64 = 8;
const ACK_INTERVAL: u64 = 3000;
const ACK_DELAY: u64 = 100;
const ACTIVE_RETRY_TIMEOUT: u64 = 10_000;
const SHUTDOWN_RETRIES: u32 = 16;
const CHAFF_MAX: usize = 16;
const SENT_STATES_MAX: usize = 32;

/// What came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Terminal output that takes the screen from what was last shown to
    /// the server's latest.
    Output(Vec<u8>),
    /// The server has ended the session (the shell exited); the client
    /// acknowledges and is then [`Client::finished`].
    Closed,
    /// The server speaks another protocol version.
    VersionMismatch(u32),
}

/// One of the client's states as sent: the keystrokes and resizes up to
/// `end` (an index into the whole session's events).
#[derive(Debug, Clone, Copy)]
struct Sent {
    num: u64,
    end: usize,
    at: u64,
}

/// A Mosh client connection.
#[derive(Debug)]
pub struct Client {
    session: Session,
    seq: u64,
    // Round-trip timing (`Network::Connection`).
    srtt: f64,
    rttvar: f64,
    rtt_hit: bool,
    expected_seq: u64,
    saved_timestamp: Option<(u16, u64)>,
    last_heard: Option<u64>,
    // Sending (`TransportSender`).
    log: Vec<UserEvent>,
    log_base: usize,
    sent: VecDeque<Sent>,
    assumed: usize,
    fragmenter: Fragmenter,
    next_ack_time: u64,
    next_send_time: Option<u64>,
    mindelay_clock: Option<u64>,
    pending_data_ack: bool,
    ack_num: u64,
    last_ack_sent: Option<u64>,
    shutdown_start: Option<u64>,
    shutdown_tries: u32,
    rng: u64,
    // Receiving (`TransportReceiver`), keeping only the latest state.
    assembly: Assembly,
    remote_num: u64,
    closed: bool,
}

impl Client {
    /// A client for the session with this key, whose window is `cols` ×
    /// `rows`; `seed` feeds the chaff (padding) lengths and contents.
    #[must_use]
    pub fn new(key: &Key, cols: u16, rows: u16, seed: u64) -> Self {
        let mut c = Self {
            session: Session::new(key),
            seq: 0,
            srtt: 1000.0,
            rttvar: 500.0,
            rtt_hit: false,
            expected_seq: 0,
            saved_timestamp: None,
            last_heard: None,
            log: Vec::new(),
            log_base: 0,
            sent: VecDeque::from([Sent {
                num: 0,
                end: 0,
                at: 0,
            }]),
            assumed: 0,
            fragmenter: Fragmenter::default(),
            next_ack_time: ACK_INTERVAL,
            next_send_time: None,
            mindelay_clock: Some(0),
            pending_data_ack: false,
            ack_num: 0,
            last_ack_sent: None,
            shutdown_start: None,
            shutdown_tries: 0,
            rng: seed | 1,
            assembly: Assembly::default(),
            remote_num: 0,
            closed: false,
        };
        c.log.push(UserEvent::Resize { cols, rows });
        c
    }

    fn current_end(&self) -> usize {
        self.log_base + self.log.len()
    }

    /// Typed or pasted bytes.
    pub fn keys(&mut self, now: u64, bytes: &[u8]) {
        if bytes.is_empty() || self.shutdown_start.is_some() {
            return;
        }
        let unsent = self.current_end() > self.back().end;
        match self.log.last_mut() {
            // Not yet in a sent state: join them, as mosh does.
            Some(UserEvent::Keys(k)) if unsent => k.extend_from_slice(bytes),
            _ => self.log.push(UserEvent::Keys(bytes.to_vec())),
        }
        self.mindelay_clock.get_or_insert(now);
    }

    /// The window's new size.
    pub fn resize(&mut self, now: u64, cols: u16, rows: u16) {
        if self.shutdown_start.is_some() {
            return;
        }
        self.log.push(UserEvent::Resize { cols, rows });
        self.mindelay_clock.get_or_insert(now);
    }

    /// Starts ending the session from this side: the server is told until
    /// it acknowledges, or for a while if it never does.
    pub fn shutdown(&mut self, now: u64) {
        if self.shutdown_start.is_none() {
            self.shutdown_start = Some(now);
        }
    }

    /// Whether there is nothing more to do: the server acknowledged this
    /// side's shutdown (or did not within the retries), or ended the
    /// session itself and has been told it was heard.
    #[must_use]
    pub fn finished(&self, now: u64) -> bool {
        if let Some(start) = self.shutdown_start
            && (self.front().num == SHUTDOWN
                || self.shutdown_tries >= SHUTDOWN_RETRIES
                || now.saturating_sub(start) >= ACTIVE_RETRY_TIMEOUT)
        {
            return true;
        }
        self.last_ack_sent == Some(SHUTDOWN)
    }

    /// When a packet from the server last came in, if one has.
    #[must_use]
    pub fn last_heard(&self) -> Option<u64> {
        self.last_heard
    }

    /// The smoothed round-trip time in milliseconds (1000 until measured).
    #[must_use]
    pub fn srtt(&self) -> f64 {
        self.srtt
    }

    fn front(&self) -> Sent {
        self.sent.front().copied().unwrap_or(Sent {
            num: 0,
            end: 0,
            at: 0,
        })
    }

    fn back(&self) -> Sent {
        self.sent.back().copied().unwrap_or(Sent {
            num: 0,
            end: 0,
            at: 0,
        })
    }

    /// The retransmission timeout, as mosh's `Connection::timeout`.
    fn timeout(&self) -> u64 {
        let rto = (self.srtt + 4.0 * self.rttvar).ceil();
        clamp_ms(rto, 50, 1000)
    }

    fn send_interval(&self) -> u64 {
        clamp_ms((self.srtt / 2.0).ceil(), 20, 250)
    }

    /// A datagram from the server: what it says, if it is one.
    pub fn receive(&mut self, now: u64, datagram: &[u8]) -> Vec<Event> {
        let Some(p) = self.session.open(datagram) else {
            return Vec::new();
        };
        if p.seq >= self.expected_seq {
            self.expected_seq = p.seq.saturating_add(1);
            if p.timestamp != NO_TIMESTAMP {
                self.saved_timestamp = Some((p.timestamp, now));
            }
            if p.timestamp_reply != NO_TIMESTAMP {
                let r = f64::from(timestamp16(now).wrapping_sub(p.timestamp_reply));
                if r < 5000.0 {
                    if self.rtt_hit {
                        self.rttvar = 0.75 * self.rttvar + 0.25 * (self.srtt - r).abs();
                        self.srtt = 0.875 * self.srtt + 0.125 * r;
                    } else {
                        self.srtt = r;
                        self.rttvar = r / 2.0;
                        self.rtt_hit = true;
                    }
                }
            }
        }
        let Some(frag) = Fragment::decode(&p.payload) else {
            return Vec::new();
        };
        let Some(inst) = self.assembly.add(frag) else {
            return Vec::new();
        };
        if inst.protocol_version != PROTOCOL_VERSION {
            return vec![Event::VersionMismatch(inst.protocol_version)];
        }
        self.acknowledged_through(inst.ack_num);
        if inst.new_num == self.remote_num || inst.old_num != self.remote_num {
            // Had it already, or it builds on a screen this client does
            // not show (lost, or already replaced): wait for one from the
            // state acknowledged.
            return Vec::new();
        }
        if inst.new_num < self.remote_num && inst.new_num != SHUTDOWN {
            return Vec::new();
        }
        let Some(host) = wire::decode_host(&inst.diff) else {
            return Vec::new();
        };
        self.remote_num = inst.new_num;
        self.ack_num = inst.new_num;
        self.last_heard = Some(now);
        if !inst.diff.is_empty() {
            self.pending_data_ack = true;
        }
        let mut out: Vec<Event> = host
            .into_iter()
            .filter_map(|e| match e {
                HostEvent::Bytes(b) => Some(Event::Output(b)),
                _ => None,
            })
            .collect();
        if inst.new_num == SHUTDOWN && !self.closed {
            self.closed = true;
            out.push(Event::Closed);
        }
        out
    }

    fn acknowledged_through(&mut self, ack: u64) {
        if let Some(i) = self.sent.iter().position(|s| s.num == ack) {
            self.sent.drain(..i);
            self.assumed = self.assumed.saturating_sub(i);
            // The events before the acknowledged state are not needed
            // again.
            let keep_from = self.front().end.saturating_sub(self.log_base);
            if keep_from > 0 && keep_from <= self.log.len() {
                self.log.drain(..keep_from);
                self.log_base += keep_from;
            }
        }
    }

    /// When to call [`Client::tick`] next, at the latest.
    pub fn wakeup(&mut self, now: u64) -> u64 {
        self.calculate_timers(now);
        self.next_send_time
            .map_or(self.next_ack_time, |s| s.min(self.next_ack_time))
    }

    fn calculate_timers(&mut self, now: u64) {
        let back = self.back();
        let current = self.current_end();
        let assumed_end = self.sent.get(self.assumed).map_or(0, |s| s.end);
        let active = self
            .last_heard
            .is_some_and(|h| h + ACTIVE_RETRY_TIMEOUT > now);
        if self.pending_data_ack && self.next_ack_time > now + ACK_DELAY {
            self.next_ack_time = now + ACK_DELAY;
        }
        // Before anything is heard, keep trying at the frame rate for the
        // first packets (mosh counts "heard" from the start).
        let active = active || (self.last_heard.is_none() && now < ACTIVE_RETRY_TIMEOUT + back.at);
        self.next_send_time = if current != back.end {
            let clock = *self.mindelay_clock.get_or_insert(now);
            // The first packet goes out at once: the server waits for it to
            // learn where the client is.
            let interval = if self.seq == 0 {
                0
            } else {
                self.send_interval()
            };
            Some((clock + SEND_MINDELAY).max(back.at + interval))
        } else if current != assumed_end && active {
            let t = back.at + self.send_interval();
            Some(self.mindelay_clock.map_or(t, |c| t.max(c + SEND_MINDELAY)))
        } else if current != self.front().end && active {
            Some(back.at + self.timeout() + ACK_DELAY)
        } else {
            None
        };
        if self.shutdown_start.is_some() || self.ack_num == SHUTDOWN {
            self.next_ack_time = back.at + self.send_interval();
        }
    }

    /// What to send now.
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        self.calculate_timers(now);
        let send_due = self.next_send_time.is_some_and(|t| now >= t);
        let ack_due = now >= self.next_ack_time;
        if !send_due && !ack_due {
            return Vec::new();
        }
        self.update_assumed(now);
        let current = self.current_end();
        let mut diff = self.diff_from(self.sent.get(self.assumed).map_or(0, |s| s.end));
        // Resending from the acknowledged state costs little more: do so,
        // then a lost packet does not stall the next ones.
        let resend = self.diff_from(self.front().end);
        if resend.len() <= diff.len() || (resend.len() < 1000 && resend.len() - diff.len() < 100) {
            self.assumed = 0;
            diff = resend;
        }
        if diff.is_empty() {
            let mut out = Vec::new();
            if ack_due {
                out = self.send_empty_ack(now);
                self.mindelay_clock = None;
            }
            if send_due {
                self.next_send_time = None;
                self.mindelay_clock = None;
            }
            out
        } else {
            self.mindelay_clock = None;
            let back = self.back();
            let mut new_num = if current == back.end {
                back.num
            } else {
                back.num.wrapping_add(1)
            };
            if self.shutdown_start.is_some() {
                new_num = SHUTDOWN;
            }
            if new_num == back.num {
                if let Some(b) = self.sent.back_mut() {
                    b.at = now;
                }
            } else {
                self.add_sent(now, new_num, current);
            }
            let out = self.send_instruction(now, diff, new_num);
            self.pending_data_ack = false;
            self.next_ack_time = now + ACK_INTERVAL;
            self.next_send_time = None;
            out
        }
    }

    fn send_empty_ack(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut new_num = self.back().num.wrapping_add(1);
        if self.shutdown_start.is_some() {
            new_num = SHUTDOWN;
        }
        let current = self.current_end();
        self.add_sent(now, new_num, current);
        let out = self.send_instruction(now, Vec::new(), new_num);
        self.pending_data_ack = false;
        self.next_ack_time = now + ACK_INTERVAL;
        self.next_send_time = None;
        out
    }

    fn add_sent(&mut self, now: u64, num: u64, end: usize) {
        self.sent.push_back(Sent { num, end, at: now });
        if self.sent.len() > SENT_STATES_MAX {
            // Drop one from the middle; never the acknowledged one or the
            // newest.
            let i = self.sent.len() - 16;
            self.sent.remove(i);
            if self.assumed >= i {
                self.assumed = self.assumed.saturating_sub(1);
            }
        }
    }

    /// The states sent recently enough that the server is taken to have
    /// them (mosh's `update_assumed_receiver_state`).
    fn update_assumed(&mut self, now: u64) {
        self.assumed = 0;
        let limit = self.timeout() + ACK_DELAY;
        for (i, s) in self.sent.iter().enumerate().skip(1) {
            if now.saturating_sub(s.at) < limit {
                self.assumed = i;
            } else {
                break;
            }
        }
    }

    fn diff_from(&self, end: usize) -> Vec<u8> {
        let from = end.saturating_sub(self.log_base).min(self.log.len());
        wire::encode_user(self.log.get(from..).unwrap_or_default())
    }

    fn send_instruction(&mut self, now: u64, diff: Vec<u8>, new_num: u64) -> Vec<Vec<u8>> {
        if new_num == SHUTDOWN {
            self.shutdown_tries += 1;
        }
        let chaff = self.chaff();
        let inst = Instruction {
            protocol_version: PROTOCOL_VERSION,
            old_num: self.sent.get(self.assumed).map_or(0, |s| s.num),
            new_num,
            ack_num: self.ack_num,
            throwaway_num: self.front().num,
            diff,
            chaff,
        };
        self.last_ack_sent = Some(self.ack_num);
        let mtu = SEND_MTU - crate::crypto::OVERHEAD;
        let frags = self.fragmenter.fragments(&inst, mtu);
        frags
            .into_iter()
            .map(|f| {
                let reply = match self.saved_timestamp.take() {
                    Some((ts, at)) if now.saturating_sub(at) < 1000 => {
                        ts.wrapping_add(u16::try_from(now - at).unwrap_or(0))
                    }
                    _ => NO_TIMESTAMP,
                };
                let seq = self.seq;
                self.seq += 1;
                self.session.seal(seq, timestamp16(now), reply, &f.encode())
            })
            .collect()
    }

    fn chaff(&mut self) -> Vec<u8> {
        let len = usize::try_from(self.next_random() % (CHAFF_MAX as u64 + 1)).unwrap_or(0);
        (0..len)
            .map(|_| self.next_random().to_le_bytes()[0])
            .collect()
    }

    fn next_random(&mut self) -> u64 {
        // xorshift64*: padding needs no more.
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

/// The clock in a packet: milliseconds modulo 2¹⁶, never the "none"
/// value.
fn timestamp16(now: u64) -> u16 {
    let t = u16::try_from(now & 0xffff).unwrap_or(0);
    if t == NO_TIMESTAMP { 0 } else { t }
}

fn clamp_ms(v: f64, lo: u64, hi: u64) -> u64 {
    if v.is_nan() || v <= lo as f64 {
        lo
    } else if v >= hi as f64 {
        hi
    } else {
        // In range, so the cast is exact enough.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let r = v as u64;
        r
    }
}

#[cfg(test)]
mod tests;
