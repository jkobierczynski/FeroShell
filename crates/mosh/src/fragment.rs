// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Instructions split over datagrams, as mosh's `Fragmenter` and
//! `FragmentAssembly`: the instruction is serialised and zlib-compressed,
//! then cut into pieces that each carry the instruction's id (8 bytes) and
//! the piece's number (15 bits, the top bit marking the last).

use crate::wire::Instruction;

/// Bytes a fragment adds.
pub const HEADER: usize = 10;

/// How much compressed instruction one assembly holds, and how large it
/// may grow when inflated: far beyond any screen, short of a memory
/// problem.
const MAX_COMPRESSED: usize = 4 << 20;
const MAX_INFLATED: usize = 16 << 20;

/// One fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// Which instruction.
    pub id: u64,
    /// Which piece of it.
    pub num: u16,
    /// The last piece.
    pub last: bool,
    /// The piece.
    pub contents: Vec<u8>,
}

impl Fragment {
    /// On the wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.contents.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&((u16::from(self.last) << 15) | (self.num & 0x7fff)).to_be_bytes());
        out.extend_from_slice(&self.contents);
        out
    }

    /// From the wire; `None` if shorter than a header.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let id = u64::from_be_bytes(b.get(..8)?.try_into().ok()?);
        let n = u16::from_be_bytes(b.get(8..10)?.try_into().ok()?);
        Some(Self {
            id,
            num: n & 0x7fff,
            last: n & 0x8000 != 0,
            contents: b.get(10..)?.to_vec(),
        })
    }
}

/// Cuts instructions into fragments.
#[derive(Debug, Default)]
pub struct Fragmenter {
    next_id: u64,
    last: Option<(Instruction, usize)>,
}

impl Fragmenter {
    /// The fragments of `inst`, each at most `mtu` bytes. A resend of the
    /// same instruction keeps its id, so the receiver can complete it from
    /// pieces of either sending.
    #[must_use]
    pub fn fragments(&mut self, inst: &Instruction, mtu: usize) -> Vec<Fragment> {
        let room = mtu.saturating_sub(HEADER).max(1);
        let same = self.last.as_ref().is_some_and(|(l, m)| {
            l.old_num == inst.old_num
                && l.new_num == inst.new_num
                && l.ack_num == inst.ack_num
                && l.throwaway_num == inst.throwaway_num
                && l.chaff == inst.chaff
                && l.protocol_version == inst.protocol_version
                && *m == room
        });
        if !same {
            self.next_id = self.next_id.wrapping_add(1);
        }
        self.last = Some((inst.clone(), room));
        let payload = miniz_oxide::deflate::compress_to_vec_zlib(&inst.encode(), 6);
        let pieces: Vec<&[u8]> = payload.chunks(room).collect();
        let count = pieces.len();
        pieces
            .into_iter()
            .enumerate()
            .map(|(i, c)| Fragment {
                id: self.next_id,
                num: u16::try_from(i & 0x7fff).unwrap_or(0),
                last: i + 1 == count,
                contents: c.to_vec(),
            })
            .collect()
    }
}

/// Puts fragments back together. Only one instruction at a time: a
/// fragment of another throws away what there was, as mosh does.
#[derive(Debug, Default)]
pub struct Assembly {
    id: Option<u64>,
    pieces: Vec<Option<Vec<u8>>>,
    total: Option<usize>,
    arrived: usize,
    bytes: usize,
}

impl Assembly {
    /// Adds a fragment; the instruction once it is complete and well
    /// formed.
    pub fn add(&mut self, f: Fragment) -> Option<Instruction> {
        let num = usize::from(f.num);
        if self.id != Some(f.id) {
            *self = Self {
                id: Some(f.id),
                ..Self::default()
            };
        }
        if let Some(total) = self.total {
            // A piece past the end, or a second "last" elsewhere: not one
            // instruction any more. Start over from this piece.
            if num >= total || (f.last && num + 1 != total) {
                *self = Self {
                    id: Some(f.id),
                    ..Self::default()
                };
            }
        }
        if f.last {
            if self.pieces.len() > num + 1 {
                self.pieces.truncate(num + 1);
                self.arrived = self.pieces.iter().flatten().count();
                self.bytes = self.pieces.iter().flatten().map(Vec::len).sum();
            }
            self.total = Some(num + 1);
        }
        if self.pieces.len() <= num {
            self.pieces.resize(num + 1, None);
        }
        if let Some(slot) = self.pieces.get_mut(num)
            && slot.is_none()
        {
            if self.bytes + f.contents.len() > MAX_COMPRESSED {
                *self = Self::default();
                return None;
            }
            self.bytes += f.contents.len();
            self.arrived += 1;
            *slot = Some(f.contents);
        }
        if Some(self.arrived) != self.total {
            return None;
        }
        let compressed: Vec<u8> = self.pieces.iter().flatten().flatten().copied().collect();
        // Leave the id: a late duplicate of a piece of this instruction
        // then starts nothing.
        self.pieces.clear();
        self.total = None;
        self.arrived = 0;
        self.bytes = 0;
        let raw =
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&compressed, MAX_INFLATED)
                .ok()?;
        Instruction::decode(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst(n: u64, diff: Vec<u8>) -> Instruction {
        Instruction {
            protocol_version: 2,
            old_num: 0,
            new_num: n,
            ack_num: 0,
            throwaway_num: 0,
            diff,
            chaff: vec![],
        }
    }

    #[test]
    fn header() {
        let f = Fragment {
            id: 0x0102_0304_0506_0708,
            num: 3,
            last: true,
            contents: b"x".to_vec(),
        };
        let b = f.encode();
        assert_eq!(b, [1, 2, 3, 4, 5, 6, 7, 8, 0x80, 3, b'x']);
        assert_eq!(Fragment::decode(&b), Some(f));
        assert!(Fragment::decode(&b[..9]).is_none());
    }

    #[test]
    fn split_and_join_out_of_order() {
        // Incompressible, so it takes several fragments.
        let mut x: u32 = 1;
        let diff: Vec<u8> = (0..5000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect();
        let i = inst(5, diff);
        let mut fr = Fragmenter::default();
        let mut fs = fr.fragments(&i, 500);
        assert!(fs.len() > 9);
        assert!(fs.iter().all(|f| f.encode().len() <= 500));
        assert!(fs.last().unwrap().last);
        // Same instruction again: same id; another: a new one.
        assert_eq!(fr.fragments(&i, 500)[0].id, fs[0].id);
        assert_ne!(fr.fragments(&inst(6, vec![]), 500)[0].id, fs[0].id);

        fs.reverse();
        let dup = fs[3].clone();
        let mut a = Assembly::default();
        let n = fs.len();
        for (k, f) in fs.into_iter().enumerate() {
            let r = a.add(f);
            if k == 4 {
                assert!(a.add(dup.clone()).is_none());
            }
            assert_eq!(r.is_some(), k + 1 == n, "fragment {k}");
            if let Some(got) = r {
                assert_eq!(got, i);
            }
        }
        // A late duplicate completes nothing.
        assert!(a.add(dup).is_none());
    }

    #[test]
    fn another_id_starts_over_and_garbage_is_refused() {
        let mut fr = Fragmenter::default();
        let one = fr.fragments(&inst(1, vec![b'a'; 10]), 1400);
        let two = fr.fragments(&inst(2, vec![b'b'; 10]), 1400);
        let mut a = Assembly::default();
        assert_eq!(a.add(two[0].clone()).unwrap().new_num, 2);
        assert_eq!(a.add(one[0].clone()).unwrap().new_num, 1);
        let junk = Fragment {
            id: 9,
            num: 0,
            last: true,
            contents: b"not zlib".to_vec(),
        };
        assert!(a.add(junk).is_none());
        // A zip bomb stops at the limit.
        let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&vec![0u8; MAX_INFLATED + 1], 9);
        let f = Fragment {
            id: 10,
            num: 0,
            last: true,
            contents: bomb,
        };
        assert!(a.add(f).is_none());
    }
}
