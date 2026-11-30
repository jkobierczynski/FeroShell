// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! CTAPHID: the framing FIDO security keys speak over USB HID (CTAP 2.1
//! §11.2). A message goes out as one initialisation packet and up to 128
//! continuation packets of 64 bytes; the answer comes back the same way.
//! While the key waits for a touch it sends KEEPALIVE packets, which turn
//! into [`Prompts::touch`]. Everything the key sends is checked: channel,
//! command, sequence numbers and lengths.

use std::time::{Duration, Instant};

use crate::{Error, Prompts, Result};

/// Bytes in one HID report.
pub const REPORT: usize = 64;

/// The largest message (one init packet, 128 continuation packets).
pub const MAX_MESSAGE: usize = REPORT - 7 + 128 * (REPORT - 5);

const BROADCAST: u32 = 0xffff_ffff;

pub(crate) const CMD_PING: u8 = 0x01;
pub(crate) const CMD_INIT: u8 = 0x06;
pub(crate) const CMD_CBOR: u8 = 0x10;
pub(crate) const CMD_CANCEL: u8 = 0x11;
pub(crate) const CMD_KEEPALIVE: u8 = 0x3b;
pub(crate) const CMD_ERROR: u8 = 0x3f;

/// INIT capability: the key speaks CTAP2 (CBOR).
pub(crate) const CAP_CBOR: u8 = 0x04;

pub(crate) const KEEPALIVE_UPNEEDED: u8 = 2;

/// How long one packet may take while the key is busy (it sends a
/// KEEPALIVE every 100 ms or so while it works or waits).
const PACKET_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the key may wait for a touch.
pub const TOUCH_TIMEOUT: Duration = Duration::from_secs(60);

/// A security key's HID reports.
pub trait Transport: Send {
    /// Send one output report.
    ///
    /// # Errors
    /// The device is gone or refused the write.
    fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()>;

    /// The next input report, or `None` if none came within `timeout`.
    ///
    /// # Errors
    /// The device is gone.
    fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>>;
}

/// A security key, with the channel the key gave us.
pub struct Device {
    transport: Box<dyn Transport>,
    cid: u32,
    /// The key speaks CTAP2.
    pub cbor: bool,
    /// For the user: the product name, if the platform gave one.
    pub name: String,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("name", &self.name)
            .field("cid", &self.cid)
            .finish_non_exhaustive()
    }
}

impl Device {
    /// Open a channel to the key (CTAPHID_INIT).
    ///
    /// # Errors
    /// The key did not answer, or answered wrongly.
    pub fn open(transport: Box<dyn Transport>, name: String) -> Result<Self> {
        let mut dev = Self {
            transport,
            cid: BROADCAST,
            cbor: false,
            name,
        };
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| Error::Protocol("no random numbers"))?;
        dev.send(CMD_INIT, &nonce)?;
        let deadline = Instant::now() + PACKET_TIMEOUT;
        // Answers to other programs' INITs on the broadcast channel are
        // skipped by their nonce.
        loop {
            let (cmd, data) = dev.receive(deadline, &crate::NoPrompts)?;
            if cmd != CMD_INIT {
                return Err(Error::Protocol("unexpected answer to INIT"));
            }
            if data.len() < 17 {
                return Err(Error::Protocol("short INIT answer"));
            }
            if data[..8] != nonce {
                continue;
            }
            let cid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
            if cid == 0 || cid == BROADCAST {
                return Err(Error::Protocol("the key gave an invalid channel"));
            }
            dev.cid = cid;
            dev.cbor = data[16] & CAP_CBOR != 0;
            return Ok(dev);
        }
    }

    /// Send a CTAP2 command and return the key's answer: status byte
    /// checked, CBOR data after it. While the key waits for a touch,
    /// `prompts.touch()` is called; if `prompts.cancelled()` turns true
    /// the request is cancelled.
    ///
    /// # Errors
    /// [`Error::Ctap`] with the key's status, [`Error::Cancelled`],
    /// [`Error::Timeout`], or a transport or framing error.
    pub fn cbor(
        &mut self,
        command: u8,
        params: Option<&[u8]>,
        prompts: &dyn Prompts,
    ) -> Result<Vec<u8>> {
        if !self.cbor {
            return Err(Error::NotCtap2);
        }
        let mut msg = vec![command];
        if let Some(p) = params {
            msg.extend_from_slice(p);
        }
        self.send(CMD_CBOR, &msg)?;
        let deadline = Instant::now() + TOUCH_TIMEOUT;
        let (cmd, data) = self.receive(deadline, prompts)?;
        match cmd {
            CMD_CBOR => {}
            CMD_ERROR => {
                return Err(Error::Hid(data.first().copied().unwrap_or(0)));
            }
            _ => return Err(Error::Protocol("unexpected answer to a CBOR command")),
        }
        let (&status, rest) = data.split_first().ok_or(Error::Protocol("empty answer"))?;
        match status {
            0 => Ok(rest.to_vec()),
            0x2d => Err(Error::Cancelled),
            s => Err(Error::Ctap(s)),
        }
    }

    /// Ask the key to echo `data` (CTAPHID_PING).
    ///
    /// # Errors
    /// As [`Device::cbor`].
    pub fn ping(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.send(CMD_PING, data)?;
        let (cmd, back) = self.receive(Instant::now() + PACKET_TIMEOUT, &crate::NoPrompts)?;
        if cmd != CMD_PING {
            return Err(Error::Protocol("unexpected answer to PING"));
        }
        Ok(back)
    }

    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::Protocol("message too long"));
        }
        for packet in packets(self.cid, cmd, data) {
            self.transport.write(&packet).map_err(Error::Io)?;
        }
        Ok(())
    }

    /// One whole message for our channel (KEEPALIVEs handled).
    fn receive(&mut self, deadline: Instant, prompts: &dyn Prompts) -> Result<(u8, Vec<u8>)> {
        let mut cancel_sent = false;
        let mut touched = false;
        loop {
            let p = self.packet(deadline, prompts, &mut cancel_sent)?;
            let cmd = p[4];
            if cmd & 0x80 == 0 {
                // A stray continuation packet: not ours to start with.
                continue;
            }
            let cmd = cmd & 0x7f;
            let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
            if cmd == CMD_KEEPALIVE {
                if len >= 1 && p[7] == KEEPALIVE_UPNEEDED && !touched {
                    touched = true;
                    prompts.touch();
                }
                continue;
            }
            if len > MAX_MESSAGE {
                return Err(Error::Protocol("the key announced too long a message"));
            }
            let mut data = Vec::with_capacity(len);
            data.extend_from_slice(&p[7..7 + len.min(REPORT - 7)]);
            let mut seq = 0u8;
            while data.len() < len {
                let c = self.packet(deadline, prompts, &mut cancel_sent)?;
                if c[4] & 0x80 != 0 {
                    return Err(Error::Protocol(
                        "a new message started in the middle of another",
                    ));
                }
                if c[4] != seq {
                    return Err(Error::Protocol("packets out of sequence"));
                }
                seq += 1;
                let want = (len - data.len()).min(REPORT - 5);
                data.extend_from_slice(&c[5..5 + want]);
            }
            return Ok((cmd, data));
        }
    }

    /// The next packet on our channel.
    fn packet(
        &mut self,
        deadline: Instant,
        prompts: &dyn Prompts,
        cancel_sent: &mut bool,
    ) -> Result<[u8; REPORT]> {
        loop {
            if prompts.cancelled() && !*cancel_sent {
                *cancel_sent = true;
                // The key answers the cancelled command with
                // CTAP2_ERR_KEEPALIVE_CANCEL.
                self.send(CMD_CANCEL, &[])?;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout);
            }
            let wait = (deadline - now)
                .min(PACKET_TIMEOUT)
                .min(Duration::from_millis(250));
            match self.transport.read(wait).map_err(Error::Io)? {
                Some(p) if u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == self.cid => {
                    return Ok(p);
                }
                // Another channel's packet, or nothing yet.
                Some(_) | None => {}
            }
        }
    }
}

/// `data` as CTAPHID packets for channel `cid`.
pub(crate) fn packets(cid: u32, cmd: u8, data: &[u8]) -> Vec<[u8; REPORT]> {
    let mut out = Vec::new();
    let mut p = [0u8; REPORT];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = 0x80 | cmd;
    p[5..7].copy_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes());
    let first = data.len().min(REPORT - 7);
    p[7..7 + first].copy_from_slice(&data[..first]);
    out.push(p);
    for (seq, chunk) in data[first..].chunks(REPORT - 5).enumerate() {
        let mut c = [0u8; REPORT];
        c[..4].copy_from_slice(&cid.to_be_bytes());
        c[4] = u8::try_from(seq).unwrap_or(0x7f);
        c[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_split_and_number() {
        let data: Vec<u8> = (0..200u8).collect();
        let p = packets(0x0102_0304, CMD_CBOR, &data);
        // 57 + 59 + 59 + 25
        assert_eq!(p.len(), 4);
        assert_eq!(&p[0][..7], &[1, 2, 3, 4, 0x90, 0, 200]);
        assert_eq!(&p[0][7..], &data[..57]);
        assert_eq!(&p[1][..5], &[1, 2, 3, 4, 0]);
        assert_eq!(&p[3][..5], &[1, 2, 3, 4, 2]);
        assert_eq!(&p[3][5..30], &data[175..]);
        assert!(p[3][30..].iter().all(|&b| b == 0));
        assert_eq!(packets(7, CMD_PING, &[]).len(), 1);
        assert_eq!(packets(7, CMD_PING, &vec![0; MAX_MESSAGE]).len(), 129);
    }
}
