// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A hostile security key: after a proper INIT, every report it sends is
//! fuzz input (on our channel). The client must only ever fail, never
//! panic or hang.

#![no_main]

use std::time::Duration;

use feroshell_fido::ctaphid::{REPORT, Transport};
use feroshell_fido::{Device, NoPrompts, ctap2};
use libfuzzer_sys::fuzz_target;

const CID: u32 = 0x0102_0304;

struct Hostile {
    init: Option<[u8; REPORT]>,
    reports: Vec<[u8; REPORT]>,
}

impl Transport for Hostile {
    fn write(&mut self, r: &[u8; REPORT]) -> std::io::Result<()> {
        if r[4] == 0x86 && self.init.is_none() {
            let mut a = [0u8; REPORT];
            a[..4].copy_from_slice(&r[..4]);
            a[4] = 0x86;
            a[6] = 17;
            a[7..15].copy_from_slice(&r[7..15]);
            a[15..19].copy_from_slice(&CID.to_be_bytes());
            a[23] = 0x04;
            self.init = Some(a);
        }
        Ok(())
    }

    fn read(&mut self, _: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
        if let Some(a) = self.init.take() {
            self.init = Some([0; REPORT]);
            if a[4] == 0x86 {
                return Ok(Some(a));
            }
        }
        // Out of input: the device is gone.
        let Some(mut r) = self.reports.pop() else {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        };
        r[..4].copy_from_slice(&CID.to_be_bytes());
        Ok(Some(r))
    }
}

fuzz_target!(|data: &[u8]| {
    let mut reports: Vec<[u8; REPORT]> = data
        .chunks(REPORT - 4)
        .map(|c| {
            let mut r = [0u8; REPORT];
            r[4..4 + c.len()].copy_from_slice(c);
            r
        })
        .collect();
    reports.reverse();
    let t = Hostile { init: None, reports };
    let Ok(mut dev) = Device::open(Box::new(t), String::new()) else {
        return;
    };
    let _ = ctap2::get_info(&mut dev);
    let _ = ctap2::get_assertion(&mut dev, "ssh:", &[1; 16], &[0; 32], true, None, &NoPrompts);
});
