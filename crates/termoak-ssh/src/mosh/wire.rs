//! What goes inside a datagram: fragments of a compressed instruction, and
//! the three small protocol buffer messages of the protocol, read and
//! written by hand (a generator is too much for a dozen fields).

use std::io::{Read, Write};

/// Version of the protocol (`Instruction::protocol_version`).
pub(super) const VERSION: u64 = 2;
/// Most a compressed instruction may expand to.
const MAX_INFLATED: u64 = 4 * 1024 * 1024;
/// Id, and number with the "last one" bit.
pub(super) const FRAGMENT_HEADER: usize = 10;
/// The most fragments of an instruction accepted (some 9 MB compressed).
const MAX_FRAGMENTS: usize = 8192;

// ----- Protocol buffers -----

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    /// Fixed-size numbers: not used by the protocol, skipped.
    Other,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (b, rest) = self.0.split_first()?;
            self.0 = rest;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    /// The next field; `Some(None)` at the end, `None` if it is malformed.
    fn next(&mut self) -> Option<Option<(u64, Field<'a>)>> {
        if self.0.is_empty() {
            return Some(None);
        }
        let key = self.varint()?;
        let value = match key & 7 {
            0 => Field::Number(self.varint()?),
            1 => {
                self.take(8)?;
                Field::Other
            }
            2 => {
                let n = usize::try_from(self.varint()?).ok()?;
                Field::Bytes(self.take(n)?)
            }
            5 => {
                self.take(4)?;
                Field::Other
            }
            _ => return None,
        };
        Some(Some((key >> 3, value)))
    }
}

/// All the fields of a message (`None`: malformed).
fn fields(data: &[u8]) -> Option<Vec<(u64, Field<'_>)>> {
    let mut r = Reader(data);
    let mut out = Vec::new();
    while let Some(f) = r.next()? {
        out.push(f);
    }
    Some(out)
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_number(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

fn put_bytes(out: &mut Vec<u8>, field: u64, v: &[u8]) {
    put_varint(out, field << 3 | 2);
    put_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

/// A step of the synchronization: "from state `old` to state `new`".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Instruction {
    pub version: u64,
    pub old: u64,
    pub new: u64,
    /// The newest state received from the other end.
    pub ack: u64,
    /// States before this one will not be used as `old` again.
    pub throwaway: u64,
    pub diff: Vec<u8>,
    /// Random bytes, so sizes say less about what is typed.
    pub chaff: Vec<u8>,
}

impl Instruction {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.diff.len() + 48);
        put_number(&mut out, 1, self.version);
        put_number(&mut out, 2, self.old);
        put_number(&mut out, 3, self.new);
        put_number(&mut out, 4, self.ack);
        put_number(&mut out, 5, self.throwaway);
        put_bytes(&mut out, 6, &self.diff);
        put_bytes(&mut out, 7, &self.chaff);
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut i = Self::default();
        for (n, v) in fields(data)? {
            match (n, v) {
                (1, Field::Number(v)) => i.version = v,
                (2, Field::Number(v)) => i.old = v,
                (3, Field::Number(v)) => i.new = v,
                (4, Field::Number(v)) => i.ack = v,
                (5, Field::Number(v)) => i.throwaway = v,
                (6, Field::Bytes(b)) => i.diff = b.to_vec(),
                _ => {}
            }
        }
        Some(i)
    }
}

/// What the user does, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UserEvent {
    Byte(u8),
    Resize(u16, u16),
}

/// The diff of the user's side: events as keystrokes and window sizes.
pub(super) fn encode_user(events: impl Iterator<Item = UserEvent>) -> Vec<u8> {
    fn flush(out: &mut Vec<u8>, keys: &mut Vec<u8>) {
        if keys.is_empty() {
            return;
        }
        let mut stroke = Vec::with_capacity(keys.len() + 4);
        put_bytes(&mut stroke, 4, keys);
        let mut item = Vec::with_capacity(stroke.len() + 4);
        put_bytes(&mut item, 2, &stroke);
        put_bytes(out, 1, &item);
        keys.clear();
    }
    let mut out = Vec::new();
    let mut keys = Vec::new();
    for e in events {
        match e {
            UserEvent::Byte(b) => keys.push(b),
            UserEvent::Resize(cols, rows) => {
                flush(&mut out, &mut keys);
                let mut size = Vec::new();
                put_number(&mut size, 5, cols.into());
                put_number(&mut size, 6, rows.into());
                let mut item = Vec::new();
                put_bytes(&mut item, 3, &size);
                put_bytes(&mut out, 1, &item);
            }
        }
    }
    flush(&mut out, &mut keys);
    out
}

/// What the host's side changes, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HostEvent {
    /// Terminal output that goes from the old screen to the new one.
    Output(Vec<u8>),
    Resize(u16, u16),
    /// The user states up to this one have had time to show their effect.
    EchoAck(u64),
}

/// The diff of the host's side (`None`: malformed).
pub(super) fn decode_host(data: &[u8]) -> Option<Vec<HostEvent>> {
    let mut out = Vec::new();
    for (n, v) in fields(data)? {
        let (1, Field::Bytes(item)) = (n, v) else {
            continue;
        };
        for (kind, v) in fields(item)? {
            let Field::Bytes(body) = v else { continue };
            let body = fields(body)?;
            match kind {
                2 => {
                    for (n, v) in body {
                        if let (4, Field::Bytes(b)) = (n, v) {
                            out.push(HostEvent::Output(b.to_vec()));
                        }
                    }
                }
                3 => {
                    let (mut cols, mut rows) = (0, 0);
                    for (n, v) in body {
                        match (n, v) {
                            (5, Field::Number(v)) => cols = v,
                            (6, Field::Number(v)) => rows = v,
                            _ => {}
                        }
                    }
                    // The size of a window (this side asked for it).
                    if !(1..=2000).contains(&cols) || !(1..=2000).contains(&rows) {
                        return None;
                    }
                    out.push(HostEvent::Resize(cols as u16, rows as u16));
                }
                7 => {
                    for (n, v) in body {
                        if let (8, Field::Number(v)) = (n, v) {
                            out.push(HostEvent::EchoAck(v));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some(out)
}

// ----- Fragments -----

/// Compresses an instruction and cuts it in fragments of at most `room`
/// bytes of content.
pub(super) fn fragments(instruction: &Instruction, id: u64, room: usize) -> Vec<Vec<u8>> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&instruction.encode())
        .expect("writing to memory");
    let packed = z.finish().expect("writing to memory");
    let count = packed.len().div_ceil(room);
    packed
        .chunks(room)
        .enumerate()
        .map(|(i, part)| {
            let mut out = Vec::with_capacity(FRAGMENT_HEADER + part.len());
            out.extend_from_slice(&id.to_be_bytes());
            let last = if i + 1 == count { 0x8000 } else { 0 };
            out.extend_from_slice(&(i as u16 | last).to_be_bytes());
            out.extend_from_slice(part);
            out
        })
        .collect()
}

/// Puts together the fragments of the newest instruction.
#[derive(Default)]
pub(super) struct Assembly {
    id: Option<u64>,
    parts: Vec<Option<Vec<u8>>>,
    /// How many there are, once the last one arrives.
    total: Option<usize>,
}

impl Assembly {
    /// The instruction, when this fragment completes it.
    pub fn add(&mut self, fragment: &[u8]) -> Option<Instruction> {
        if fragment.len() < FRAGMENT_HEADER {
            return None;
        }
        let id = u64::from_be_bytes(fragment[..8].try_into().ok()?);
        let number = u16::from_be_bytes(fragment[8..10].try_into().ok()?);
        let index = usize::from(number & 0x7fff);
        if index >= MAX_FRAGMENTS {
            return None;
        }
        if self.id != Some(id) {
            *self = Self {
                id: Some(id),
                ..Default::default()
            };
        }
        if self.parts.len() <= index {
            self.parts.resize(index + 1, None);
        }
        self.parts[index] = Some(fragment[FRAGMENT_HEADER..].to_vec());
        if number & 0x8000 != 0 {
            self.total = Some(index + 1);
        }
        let total = self.total?;
        if self.parts.len() < total || self.parts[..total].iter().any(Option::is_none) {
            return None;
        }
        let packed: Vec<u8> = self.parts[..total]
            .iter()
            .flatten()
            .flatten()
            .copied()
            .collect();
        // A repeated fragment of it must not deliver it again.
        *self = Self::default();
        let mut plain = Vec::new();
        flate2::read::ZlibDecoder::new(&packed[..])
            .take(MAX_INFLATED + 1)
            .read_to_end(&mut plain)
            .ok()?;
        if plain.len() as u64 > MAX_INFLATED {
            return None;
        }
        Instruction::decode(&plain)
    }
}

/// The other end's half of the messages, for the stand-in server.
#[cfg(test)]
pub(super) mod server {
    use super::*;

    pub fn encode_host(events: &[HostEvent]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in events {
            let mut body = Vec::new();
            let kind = match e {
                HostEvent::Output(b) => {
                    put_bytes(&mut body, 4, b);
                    2
                }
                HostEvent::Resize(cols, rows) => {
                    put_number(&mut body, 5, (*cols).into());
                    put_number(&mut body, 6, (*rows).into());
                    3
                }
                HostEvent::EchoAck(n) => {
                    put_number(&mut body, 8, *n);
                    7
                }
            };
            let mut item = Vec::new();
            put_bytes(&mut item, kind, &body);
            put_bytes(&mut out, 1, &item);
        }
        out
    }

    pub fn decode_user(data: &[u8]) -> Option<Vec<UserEvent>> {
        let mut out = Vec::new();
        for (_, v) in fields(data)? {
            let Field::Bytes(item) = v else { continue };
            for (kind, v) in fields(item)? {
                let Field::Bytes(body) = v else { continue };
                let (mut cols, mut rows) = (0, 0);
                for (n, v) in fields(body)? {
                    match (kind, n, v) {
                        (2, 4, Field::Bytes(b)) => {
                            out.extend(b.iter().map(|b| UserEvent::Byte(*b)))
                        }
                        (3, 5, Field::Number(v)) => cols = v as u16,
                        (3, 6, Field::Number(v)) => rows = v as u16,
                        _ => {}
                    }
                }
                if kind == 3 {
                    out.push(UserEvent::Resize(cols, rows));
                }
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instruction(diff: Vec<u8>) -> Instruction {
        Instruction {
            version: VERSION,
            old: 3,
            new: u64::MAX,
            ack: 300,
            throwaway: 2,
            diff,
            chaff: vec![],
        }
    }

    #[test]
    fn instructions_travel_in_fragments() {
        let mut diff = vec![0u8; 5000];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut diff);
        let i = instruction(diff);
        let parts = fragments(&i, 9, 1000);
        assert!(parts.len() > 3);
        let mut a = Assembly::default();
        // In any order, and repeated.
        for p in parts.iter().skip(1).rev() {
            assert_eq!(a.add(p), None);
            assert_eq!(a.add(p), None);
        }
        assert_eq!(a.add(&parts[0]), Some(i.clone()));
        // Another instruction in between forgets the unfinished one.
        let small = instruction(b"x".to_vec());
        a.add(&parts[0]);
        assert_eq!(a.add(&fragments(&small, 10, 1000)[0]), Some(small));
        for p in &parts[1..] {
            assert_eq!(a.add(p), None);
        }
    }

    #[test]
    fn garbage_is_refused() {
        let mut a = Assembly::default();
        assert_eq!(a.add(b"short"), None);
        let mut f = 5u64.to_be_bytes().to_vec();
        f.extend_from_slice(&0x8000u16.to_be_bytes());
        f.extend_from_slice(b"not zlib");
        assert_eq!(a.add(&f), None);
        assert_eq!(Instruction::decode(&[0xff; 12]), None);
        assert_eq!(Instruction::decode(&[0x32, 0x7f, 1]), None);
        assert_eq!(decode_host(&[0x0a, 0x05, 0x12]), None);
        // A window of 0 columns.
        let zero = server::encode_host(&[HostEvent::Resize(0, 24)]);
        assert_eq!(decode_host(&zero), None);
    }

    #[test]
    fn a_bomb_does_not_expand() {
        let huge = instruction(vec![0; 5 * 1024 * 1024]);
        let mut a = Assembly::default();
        let parts = fragments(&huge, 1, 1000);
        assert!(parts.len() < 20);
        assert!(parts.iter().all(|p| a.add(p).is_none()));
    }

    #[test]
    fn what_the_user_does() {
        use UserEvent::*;
        let events = [Byte(b'l'), Byte(b's'), Resize(120, 40), Byte(b'\r')];
        let coded = encode_user(events.iter().copied());
        // Known bytes: keystroke "ls", a 120x40 window and a carriage return.
        assert_eq!(
            coded,
            [
                0x0a, 6, 0x12, 4, 0x22, 2, b'l', b's', 0x0a, 6, 0x1a, 4, 0x28, 120, 0x30, 40, 0x0a,
                5, 0x12, 3, 0x22, 1, b'\r'
            ]
        );
        assert_eq!(server::decode_user(&coded).unwrap(), events);
        assert!(encode_user(std::iter::empty()).is_empty());
    }

    #[test]
    fn what_the_host_changes() {
        let events = vec![
            HostEvent::EchoAck(70_000),
            HostEvent::Resize(132, 43),
            HostEvent::Output(b"\x1b[Hhi".to_vec()),
        ];
        assert_eq!(decode_host(&server::encode_host(&events)), Some(events));
        assert_eq!(decode_host(&[]), Some(vec![]));
    }
}
