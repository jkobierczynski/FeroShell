// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The client against a stand-in server that does what mosh-server's
//! transport does with what it receives, over a lossy, reordering link.

use super::*;
use crate::fragment::Assembly;
use crate::wire::{UserEvent, decode_user, encode_host};

/// Keeps the client's states (as event lists) by number, and sends screen
/// states built from strings.
struct Server {
    session: Session,
    assembly: Assembly,
    fragmenter: Fragmenter,
    states: Vec<(u64, Vec<UserEvent>)>,
    seq: u64,
    screen_num: u64,
    acked_screen: u64,
}

impl Server {
    fn new(key: &Key) -> Self {
        Self {
            session: Session::new(key),
            assembly: Assembly::default(),
            fragmenter: Fragmenter::default(),
            states: vec![(0, Vec::new())],
            seq: 0,
            screen_num: 0,
            acked_screen: 0,
        }
    }

    /// Applies a datagram; the instruction if one completed.
    fn receive(&mut self, d: &[u8]) -> Option<Instruction> {
        let p = self.session.open_from_client(d)?;
        let inst = self.assembly.add(Fragment::decode(&p.payload)?)?;
        self.acked_screen = self.acked_screen.max(inst.ack_num);
        if self.states.iter().any(|(n, _)| *n == inst.new_num) {
            return Some(inst);
        }
        let base = self
            .states
            .iter()
            .find(|(n, _)| *n == inst.old_num)?
            .1
            .clone();
        let mut new = base;
        new.extend(decode_user(&inst.diff)?);
        self.states.retain(|(n, _)| *n >= inst.throwaway_num);
        self.states.push((inst.new_num, new));
        self.states.sort_by_key(|(n, _)| *n);
        Some(inst)
    }

    /// The latest client state's keystrokes, joined.
    fn typed(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.states.last().unwrap().1 {
            if let UserEvent::Keys(k) = e {
                out.extend_from_slice(k);
            }
        }
        out
    }

    fn latest(&self) -> u64 {
        self.states.last().unwrap().0
    }

    /// A screen state `new` from `old`, with these bytes.
    fn screen(&mut self, old: u64, new: u64, bytes: &[u8]) -> Vec<Vec<u8>> {
        let inst = Instruction {
            protocol_version: PROTOCOL_VERSION,
            old_num: old,
            new_num: new,
            ack_num: self.latest(),
            throwaway_num: old,
            diff: if bytes.is_empty() {
                Vec::new()
            } else {
                encode_host(&[HostEvent::Bytes(bytes.to_vec())])
            },
            chaff: Vec::new(),
        };
        self.screen_num = self.screen_num.max(new);
        self.fragmenter
            .fragments(&inst, 1200)
            .into_iter()
            .map(|f| {
                self.seq += 1;
                self.session
                    .seal_from_server(self.seq, 0, NO_TIMESTAMP, &f.encode())
            })
            .collect()
    }
}

fn key() -> Key {
    Key::parse("4NeCCgvZFe2RnPgrcU1PQw").unwrap()
}

#[test]
fn first_packet_carries_the_size_and_keys_follow() {
    let mut c = Client::new(&key(), 100, 30, 7);
    let mut s = Server::new(&key());
    // Due at once (only the minimum delay).
    assert!(c.wakeup(0) <= SEND_MINDELAY);
    let out = c.tick(SEND_MINDELAY);
    assert_eq!(out.len(), 1);
    let inst = s.receive(&out[0]).unwrap();
    assert_eq!((inst.old_num, inst.new_num, inst.ack_num), (0, 1, 0));
    assert_eq!(
        s.states.last().unwrap().1,
        [UserEvent::Resize {
            cols: 100,
            rows: 30
        }]
    );

    // Server answers with a screen and acknowledges state 1.
    let reply = s.screen(0, 1, b"hello");
    let ev = c.receive(50, &reply[0]);
    assert_eq!(ev, [Event::Output(b"hello".to_vec())]);
    assert_eq!(c.last_heard(), Some(50));

    // Keystrokes in quick succession go out together.
    c.keys(60, b"l");
    c.keys(61, b"s");
    assert!(c.tick(61).is_empty());
    let t = c.wakeup(61);
    let out = c.tick(t);
    assert_eq!(out.len(), 1);
    let inst = s.receive(&out[0]).unwrap();
    assert_eq!(inst.ack_num, 1, "acknowledges the screen");
    assert_eq!(inst.old_num, 1, "from the state the server acknowledged");
    assert_eq!(s.typed(), b"ls");
}

#[test]
fn a_screen_from_an_unknown_state_is_dropped_and_duplicates_ignored() {
    let mut c = Client::new(&key(), 80, 24, 1);
    let mut s = Server::new(&key());
    let _ = c.tick(10);
    let one = s.screen(0, 1, b"a");
    let two = s.screen(1, 2, b"b");
    // State 1 lost: 2 cannot be applied.
    assert!(c.receive(20, &two[0]).is_empty());
    assert_eq!(c.receive(21, &one[0]), [Event::Output(b"a".to_vec())]);
    assert!(c.receive(22, &one[0]).is_empty(), "duplicate");
    assert_eq!(c.receive(23, &two[0]), [Event::Output(b"b".to_vec())]);
    // Garbage and another key's packets do nothing.
    assert!(c.receive(24, b"junk").is_empty());
    let other = Session::new(&Key::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap());
    assert!(
        c.receive(25, &other.seal_from_server(9, 0, 0, b"x"))
            .is_empty()
    );
}

#[test]
fn a_new_screen_is_acknowledged_after_the_delay_and_heartbeats_follow() {
    let mut c = Client::new(&key(), 80, 24, 1);
    let mut s = Server::new(&key());
    let first = c.tick(10);
    s.receive(&first[0]).unwrap();
    let screen = s.screen(0, 1, b"x");
    c.receive(100, &screen[0]);
    assert_eq!(c.wakeup(100), 100 + ACK_DELAY);
    assert!(c.tick(150).is_empty());
    let ack = c.tick(200);
    assert_eq!(ack.len(), 1);
    assert_eq!(s.receive(&ack[0]).unwrap().ack_num, 1);
    // Then quiet until the heartbeat.
    assert!(c.tick(1000).is_empty());
    assert_eq!(c.wakeup(1000), 200 + ACK_INTERVAL);
    assert_eq!(c.tick(200 + ACK_INTERVAL).len(), 1);
}

#[test]
fn unacknowledged_input_is_resent_and_the_round_trip_measured() {
    let mut c = Client::new(&key(), 80, 24, 3);
    let mut s = Server::new(&key());
    // The first packet is lost.
    let lost = c.tick(10);
    assert_eq!(lost.len(), 1);
    // Resent within the timeout (1 s before any measurement, plus the
    // acknowledgement delay).
    let mut t = 10;
    let again = loop {
        t += 10;
        let out = c.tick(t);
        if !out.is_empty() {
            break out;
        }
        assert!(t < 2000, "never resent");
    };
    let inst = s.receive(&again[0]).unwrap();
    assert_eq!(inst.old_num, 0);
    assert_eq!(
        s.states.last().unwrap().1,
        [UserEvent::Resize { cols: 80, rows: 24 }]
    );

    // A reply carrying the client's timestamp back gives the round trip.
    let p = s.session.open_from_client(&again[0]).unwrap();
    let inst2 = Instruction {
        protocol_version: PROTOCOL_VERSION,
        old_num: 0,
        new_num: 1,
        ack_num: inst.new_num,
        throwaway_num: 0,
        diff: Vec::new(),
        chaff: Vec::new(),
    };
    let f = s.fragmenter.fragments(&inst2, 1200).remove(0);
    let d = s.session.seal_from_server(1, 5, p.timestamp, &f.encode());
    c.receive(t + 40, &d);
    assert!((c.srtt() - 40.0).abs() < 0.5, "srtt {}", c.srtt());
    // The acknowledged events are dropped from the log.
    assert_eq!(c.log_base, 1);
    assert!(c.log.is_empty());
}

#[test]
fn lossy_reordering_link_delivers_every_keystroke() {
    let mut c = Client::new(&key(), 80, 24, 11);
    let mut s = Server::new(&key());
    let mut rng: u32 = 12345;
    let mut rand = move || {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        rng
    };
    let mut to_server: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut to_client: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut typed = Vec::new();
    let mut screen = 0u64;
    let mut shown = Vec::new();
    let mut now = 0u64;
    while now < 60_000 {
        now += 5;
        if now.is_multiple_of(50) && now < 40_000 {
            let k = b'a' + u8::try_from(rand() % 26).unwrap();
            typed.push(k);
            c.keys(now, &[k]);
        }
        for d in c.tick(now) {
            if rand() % 100 >= 30 {
                to_server.push((now + 20 + u64::from(rand() % 30), d));
            }
        }
        // Deliver what is due, in arrival order (so reordered).
        to_server.sort_by_key(|(t, _)| *t);
        while to_server.first().is_some_and(|(t, _)| *t <= now) {
            let (_, d) = to_server.remove(0);
            let before = s.latest();
            if s.receive(&d).is_some() && s.latest() != before {
                // Echo the latest keystrokes back as a new screen, from
                // the screen the client last acknowledged.
                let new = s.screen_num + 1;
                let text = s.typed();
                for d in s.screen(s.acked_screen, new, &text) {
                    if rand() % 100 >= 30 {
                        to_client.push((now + 20 + u64::from(rand() % 30), d));
                    }
                }
            }
        }
        to_client.sort_by_key(|(t, _)| *t);
        while to_client.first().is_some_and(|(t, _)| *t <= now) {
            let (_, d) = to_client.remove(0);
            for e in c.receive(now, &d) {
                if let Event::Output(b) = e {
                    shown = b;
                    screen += 1;
                }
            }
        }
    }
    assert_eq!(s.typed(), typed, "the server has every keystroke, in order");
    assert!(screen > 10, "screens arrived: {screen}");
    assert!(!shown.is_empty());
    // Nothing is left unacknowledged, and the log has been trimmed.
    assert_eq!(c.front().end, c.current_end());
    assert!(c.log.is_empty());
}

#[test]
fn shutdown_both_ways() {
    // The client ends: SHUTDOWN states until acknowledged.
    let mut c = Client::new(&key(), 80, 24, 5);
    let mut s = Server::new(&key());
    s.receive(&c.tick(10)[0]).unwrap();
    c.shutdown(20);
    let w = c.wakeup(20);
    let out = c.tick(w);
    let inst = s.receive(&out[0]).unwrap();
    assert_eq!(inst.new_num, SHUTDOWN);
    assert!(!c.finished(100));
    let ack = s.screen(0, 1, b"");
    // `screen` acknowledges the server's latest client state: SHUTDOWN.
    c.receive(120, &ack[0]);
    assert!(c.finished(120));

    // The server ends: Closed, an acknowledgement right away, finished.
    let mut c = Client::new(&key(), 80, 24, 5);
    let mut s = Server::new(&key());
    s.receive(&c.tick(10)[0]).unwrap();
    let bye = s.screen(0, SHUTDOWN, b"");
    assert_eq!(c.receive(30, &bye[0]), [Event::Closed]);
    assert!(!c.finished(30));
    let t = c.wakeup(30);
    assert!(t <= 30 + 250);
    let out = c.tick(t);
    assert_eq!(s.receive(&out[0]).unwrap().ack_num, SHUTDOWN);
    assert!(c.finished(t));

    // A server that never answers: give up after the retries.
    let mut c = Client::new(&key(), 80, 24, 5);
    c.shutdown(0);
    let mut now = 0;
    while !c.finished(now) {
        now += 10;
        let _ = c.tick(now);
        assert!(now < 20_000);
    }
}

#[test]
fn a_large_paste_is_fragmented_and_arrives_whole() {
    let mut c = Client::new(&key(), 80, 24, 9);
    let mut s = Server::new(&key());
    let mut x: u32 = 99;
    let paste: Vec<u8> = (0..20_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b' ' + u8::try_from(x % 90).unwrap()
        })
        .collect();
    c.keys(0, &paste);
    let w = c.wakeup(0);
    let out = c.tick(w);
    assert!(out.len() > 5);
    assert!(out.iter().all(|d| d.len() <= SEND_MTU));
    let mut got = None;
    for d in out.iter().rev() {
        got = got.or(s.receive(d));
    }
    assert!(got.is_some());
    assert_eq!(s.typed(), paste);
}

#[test]
fn version_mismatch_is_reported() {
    let mut c = Client::new(&key(), 80, 24, 1);
    let mut s = Server::new(&key());
    let inst = Instruction {
        protocol_version: 3,
        ..Instruction::default()
    };
    let f = s.fragmenter.fragments(&inst, 1200).remove(0);
    let d = s.session.seal_from_server(1, 0, NO_TIMESTAMP, &f.encode());
    assert_eq!(c.receive(0, &d), [Event::VersionMismatch(3)]);
}
