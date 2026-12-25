//! The state synchronization protocol, without input or output of its own:
//! it is told the time and the datagrams that arrive, and says which ones to
//! send and when to be called again.
//!
//! Each end has a state that only grows by numbered versions: here, what
//! the user typed; there, the screen. A datagram says "from version *a*
//! (which you have) to version *b*", so a lost one is not repeated: the
//! next goes from the last version known to have arrived to the newest.

use std::collections::VecDeque;

use rand::{Rng, RngExt};

use super::crypto::{Cipher, Direction, OVERHEAD};
use super::frame::Frame;
use super::wire::{
    Assembly, FRAGMENT_HEADER, HostEvent, Instruction, UserEvent, VERSION, decode_host,
    encode_user, fragments,
};

/// All times are in milliseconds.
pub(super) type Millis = u64;

const SEND_INTERVAL: (Millis, Millis) = (20, 250);
/// Something is sent at least this often, so both ends know of the other.
const ACK_INTERVAL: Millis = 3000;
/// How long an acknowledgment waits for something to travel with.
const ACK_DELAY: Millis = 100;
/// Time to collect what is typed before sending it.
const COLLECT: Millis = 8;
const RTO: (f64, f64) = (50.0, 1000.0);
/// Without news for this long, only the periodic datagram insists.
const ACTIVE: Millis = 10_000;
const SHUTDOWN_TRIES: u32 = 16;
/// The number of the state that ends a session.
const LAST: u64 = u64::MAX;
/// States kept of each side.
const MAX_SENT: usize = 32;
const MAX_RECEIVED: usize = 1024;
/// Much pasted text goes in steps: per state, and without being acknowledged.
const STEP: u64 = 8 * 1024;
const WINDOW: u64 = 64 * 1024;
/// Largest datagram: it fits in the smallest path of IPv6 (1280) with its
/// headers. Some tunnels need less ([`Transport::shrink`]).
const DATAGRAM: usize = 1200;
const SMALL_DATAGRAM: usize = 500;

/// A version of what the user typed.
struct Sent {
    num: u64,
    at: Millis,
    /// How many events it has since the session started.
    len: u64,
}

/// A version of the screen.
struct Received {
    num: u64,
    frame: Frame,
    echo_ack: u64,
}

/// What a datagram brought.
#[derive(Debug, Default)]
pub(super) struct Update {
    /// The version it starts from, and the output that goes to the newest.
    pub base: u64,
    pub output: Vec<u8>,
    pub resized: bool,
}

pub(super) struct Transport {
    cipher: Cipher,
    datagram: usize,
    // The network.
    next_seq: u64,
    expected_seq: u64,
    /// The other end's clock, to send back, and when it came.
    their_clock: Option<(u16, Millis)>,
    rtt: Option<(f64, f64)>,
    last_heard: Option<Millis>,
    last_round_trip: Millis,
    // What the user does.
    events: VecDeque<UserEvent>,
    /// Events before the first of `events` (all acknowledged).
    dropped: u64,
    /// The first one is known to have arrived.
    sent: VecDeque<Sent>,
    next_ack_at: Millis,
    next_send_at: Option<Millis>,
    collecting_since: Option<Millis>,
    ack: u64,
    ack_waiting: bool,
    next_fragment_id: u64,
    // The end.
    closing: Option<(Millis, u32)>,
    end_acknowledged: u32,
    // The screen.
    assembly: Assembly,
    received: Vec<Received>,
}

impl Transport {
    pub fn new(cipher: Cipher, first: Frame, now: Millis) -> Self {
        Self {
            cipher,
            datagram: DATAGRAM,
            next_seq: 0,
            expected_seq: 0,
            their_clock: None,
            rtt: None,
            last_heard: None,
            last_round_trip: now,
            events: VecDeque::new(),
            dropped: 0,
            sent: VecDeque::from([Sent {
                num: 0,
                at: now,
                len: 0,
            }]),
            next_ack_at: now,
            next_send_at: None,
            collecting_since: None,
            ack: 0,
            ack_waiting: false,
            next_fragment_id: 0,
            closing: None,
            end_acknowledged: 0,
            assembly: Assembly::default(),
            received: vec![Received {
                num: 0,
                frame: first,
                echo_ack: 0,
            }],
        }
    }

    // ----- State -----

    fn newest(&self) -> &Received {
        self.received.last().expect("there is always one")
    }

    /// The newest screen and its version.
    pub fn screen(&self) -> (u64, &Frame) {
        (self.newest().num, &self.newest().frame)
    }

    /// The version of what was typed that the newest screen already shows
    /// the effect of (if it had any).
    pub fn echo_ack(&self) -> u64 {
        self.newest().echo_ack
    }

    /// The version the next thing typed will travel in, at the earliest.
    pub fn next_version(&self) -> u64 {
        self.sent
            .back()
            .expect("there is always one")
            .num
            .saturating_add(1)
    }

    /// Smoothed round trip, once measured.
    pub fn round_trip(&self) -> Option<f64> {
        self.rtt.map(|(srtt, _)| srtt)
    }

    pub fn last_heard(&self) -> Option<Millis> {
        self.last_heard
    }

    /// When something sent was last known to have arrived.
    pub fn last_round_trip(&self) -> Millis {
        self.last_round_trip
    }

    fn timeout(&self) -> Millis {
        let (srtt, var) = self.rtt.unwrap_or((1000.0, 500.0));
        (srtt + 4.0 * var).ceil().clamp(RTO.0, RTO.1) as Millis
    }

    fn send_interval(&self) -> Millis {
        let srtt = self.rtt.map_or(1000.0, |r| r.0);
        ((srtt / 2.0).ceil() as Millis).clamp(SEND_INTERVAL.0, SEND_INTERVAL.1)
    }

    // ----- What the user does -----

    pub fn type_bytes(&mut self, bytes: &[u8]) {
        if self.closing.is_none() {
            self.events
                .extend(bytes.iter().map(|b| UserEvent::Byte(*b)));
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        if self.closing.is_none() {
            self.events.push_back(UserEvent::Resize(cols, rows));
        }
    }

    /// Asks the other end to finish (see [`finished`](Self::finished)).
    pub fn close(&mut self, now: Millis) {
        if self.closing.is_none() {
            self.closing = Some((now, 0));
        }
    }

    /// The session ended: the host closed it, or it knows this end did (or
    /// it does not answer).
    pub fn finished(&self, now: Millis) -> bool {
        if self.end_acknowledged >= 3 {
            return true;
        }
        self.closing.is_some_and(|(since, tries)| {
            self.sent[0].num == LAST || tries >= SHUTDOWN_TRIES || now >= since + ACTIVE
        })
    }

    /// The host closed the session.
    pub fn closed_by_host(&self) -> bool {
        self.newest().num == LAST
    }

    /// The network said a datagram was too large for it.
    pub fn shrink(&mut self) {
        self.datagram = SMALL_DATAGRAM;
    }

    /// The network changed: say something now.
    pub fn poke(&mut self, now: Millis) {
        self.next_ack_at = now;
    }

    // ----- Sending -----

    /// Events that may be sent now.
    fn offered(&self) -> u64 {
        let total = self.dropped + self.events.len() as u64;
        let newest = self.sent.back().expect("there is always one").len;
        total
            .min(newest + STEP)
            .min((self.sent[0].len + WINDOW).max(newest))
    }

    /// The newest version the other end probably has: one it acknowledged,
    /// or sent so recently that its acknowledgment may be on its way.
    fn assumed(&self, now: Millis) -> usize {
        let wait = self.timeout() + ACK_DELAY;
        self.sent
            .iter()
            .skip(1)
            .take_while(|s| now.saturating_sub(s.at) < wait)
            .count()
    }

    fn plan(&mut self, now: Millis) {
        if self.ack_waiting {
            self.next_ack_at = self.next_ack_at.min(now + ACK_DELAY);
        }
        let offered = self.offered();
        let newest = self.sent.back().expect("there is always one");
        let (newest_len, newest_at) = (newest.len, newest.at);
        let active = self.last_heard.is_some_and(|t| t + ACTIVE > now);
        self.next_send_at = if offered != newest_len {
            let since = *self.collecting_since.get_or_insert(now);
            Some((since + COLLECT).max(newest_at + self.send_interval()))
        } else if active && offered != self.sent[self.assumed(now)].len {
            Some(newest_at + self.send_interval())
        } else if active && offered != self.sent[0].len {
            Some(newest_at + self.timeout() + ACK_DELAY)
        } else {
            None
        };
        if self.closing.is_some() || self.ack == LAST {
            self.next_ack_at = newest_at + self.send_interval();
        }
    }

    /// How long until [`tick`](Self::tick) has something to do.
    pub fn wait(&mut self, now: Millis) -> Millis {
        self.plan(now);
        self.next_send_at
            .map_or(self.next_ack_at, |t| t.min(self.next_ack_at))
            .saturating_sub(now)
    }

    fn diff(&self, from: u64, to: u64) -> Vec<u8> {
        let from = (from - self.dropped) as usize;
        let to = (to - self.dropped) as usize;
        encode_user(self.events.range(from..to).copied())
    }

    /// The datagrams to send now, if any.
    pub fn tick(&mut self, now: Millis) -> Vec<Vec<u8>> {
        self.plan(now);
        let send_due = self.next_send_at.is_some_and(|t| now >= t);
        let ack_due = now >= self.next_ack_at;
        if !send_due && !ack_due {
            return Vec::new();
        }
        let offered = self.offered();
        let mut from = self.assumed(now);
        let mut diff = self.diff(self.sent[from].len, offered);
        if from > 0 {
            // From what surely arrived, when it costs little more.
            let safe = self.diff(self.sent[0].len, offered);
            if safe.len() <= diff.len() || (safe.len() < 1000 && safe.len() - diff.len() < 100) {
                from = 0;
                diff = safe;
            }
        }
        let old = self.sent[from].num;
        let newest = self.sent.back().expect("there is always one");
        let num = if self.closing.is_some() {
            LAST
        } else if !diff.is_empty() && newest.len == offered {
            // The same version again.
            newest.num
        } else if diff.is_empty() && !ack_due {
            self.collecting_since = None;
            return Vec::new();
        } else {
            newest.num + 1
        };
        if num == newest.num {
            self.sent.back_mut().expect("checked").at = now;
        } else {
            self.sent.push_back(Sent {
                num,
                at: now,
                len: offered,
            });
            if self.sent.len() > MAX_SENT {
                // Not the first nor the last ones.
                self.sent.remove(MAX_SENT / 2);
            }
        }
        if let Some((_, tries)) = &mut self.closing {
            *tries += 1;
        }
        if self.ack == LAST {
            self.end_acknowledged += 1;
        }
        self.collecting_since = None;
        self.ack_waiting = false;
        self.next_ack_at = now + ACK_INTERVAL;
        self.next_send_at = None;

        let mut chaff = vec![0u8; rand::rng().random_range(0..=16)];
        rand::rng().fill_bytes(&mut chaff);
        let instruction = Instruction {
            version: VERSION,
            old,
            new: num,
            ack: self.ack,
            throwaway: self.sent[0].num,
            diff,
            chaff,
        };
        let id = self.next_fragment_id;
        self.next_fragment_id += 1;
        // Two clocks of 16 bits go in front of each fragment.
        let room = self.datagram - OVERHEAD - 4 - FRAGMENT_HEADER;
        fragments(&instruction, id, room)
            .iter()
            .map(|f| self.seal(now, f))
            .collect()
    }

    fn seal(&mut self, now: Millis, fragment: &[u8]) -> Vec<u8> {
        // The clock of the other end, moved on by how long it was here.
        let reply = match self.their_clock.take() {
            Some((clock, at)) if now.saturating_sub(at) < 1000 => {
                clock.wrapping_add((now - at) as u16)
            }
            _ => u16::MAX,
        };
        let mut plain = Vec::with_capacity(4 + fragment.len());
        plain.extend_from_slice(&clock(now).to_be_bytes());
        plain.extend_from_slice(&reply.to_be_bytes());
        plain.extend_from_slice(fragment);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.cipher.seal(Direction::ToServer, seq, &plain)
    }

    // ----- Receiving -----

    /// Takes a datagram; an [`Update`] when it brings the newest screen.
    pub fn receive(&mut self, now: Millis, datagram: &[u8]) -> Option<Update> {
        let (direction, seq, plain) = self.cipher.open(datagram)?;
        if direction != Direction::ToClient || plain.len() < 4 {
            return None;
        }
        self.last_heard = Some(now);
        // An old datagram (perhaps repeated by someone) says nothing about
        // the clocks.
        if seq >= self.expected_seq {
            self.expected_seq = seq + 1;
            let theirs = u16::from_be_bytes([plain[0], plain[1]]);
            let reply = u16::from_be_bytes([plain[2], plain[3]]);
            if theirs != u16::MAX {
                self.their_clock = Some((theirs, now));
            }
            if reply != u16::MAX {
                self.measured(f64::from(clock(now).wrapping_sub(reply)));
            }
        }
        let i = self.assembly.add(&plain[4..])?;
        if i.version != VERSION {
            return None;
        }
        self.acknowledged(i.ack);
        if self.received.iter().any(|r| r.num == i.new) {
            return None;
        }
        // Without its base it is of no use: the other end will find out.
        let base = self.received.iter().find(|r| r.num == i.old)?;
        let events = decode_host(&i.diff)?;
        let mut state = Received {
            num: i.new,
            frame: base.frame.clone(),
            echo_ack: base.echo_ack,
        };
        let mut update = Update {
            base: i.old,
            ..Default::default()
        };
        for e in events {
            match e {
                HostEvent::Output(b) => {
                    state.frame.write(&b);
                    update.output.extend_from_slice(&b);
                }
                HostEvent::Resize(cols, rows) => {
                    state.frame.resize(cols, rows);
                    update.resized = true;
                }
                HostEvent::EchoAck(n) => state.echo_ack = state.echo_ack.max(n),
            }
        }
        if i.throwaway <= i.old {
            self.received.retain(|r| r.num >= i.throwaway);
        }
        if self.received.len() >= MAX_RECEIVED {
            self.received.remove(1);
        }
        let at = self.received.partition_point(|r| r.num < state.num);
        let newest = at == self.received.len();
        self.received.insert(at, state);
        if !newest {
            return None;
        }
        self.ack = i.new;
        self.ack_waiting |= !i.diff.is_empty();
        Some(update)
    }

    fn measured(&mut self, trip: f64) {
        // The other end was stopped, or it is not the answer to anything.
        if trip >= 5000.0 {
            return;
        }
        self.rtt = Some(match self.rtt {
            None => (trip, trip / 2.0),
            Some((srtt, var)) => (
                srtt * 7.0 / 8.0 + trip / 8.0,
                var * 3.0 / 4.0 + (srtt - trip).abs() / 4.0,
            ),
        });
    }

    fn acknowledged(&mut self, num: u64) {
        let Some(at) = self.sent.iter().position(|s| s.num == num) else {
            return;
        };
        self.sent.drain(..at);
        self.last_round_trip = self.last_round_trip.max(self.sent[0].at);
        let gone = self.sent[0].len - self.dropped;
        self.events.drain(..gone as usize);
        self.dropped += gone;
    }
}

/// The low 16 bits of the clock (the top value means "none").
fn clock(now: Millis) -> u16 {
    match now as u16 {
        u16::MAX => 0,
        t => t,
    }
}

/// A stand-in for `mosh-server`: a terminal that shows what is typed.
#[cfg(test)]
pub(super) mod server {
    use super::super::frame::paint;
    use super::super::wire::server::{decode_user, encode_host};
    use super::*;

    pub struct Server {
        cipher: Cipher,
        seq: u64,
        id: u64,
        clock: Option<u16>,
        assembly: Assembly,
        /// Versions of the user's side: number and what was typed.
        user: Vec<(u64, Vec<UserEvent>)>,
        /// Versions of the screen: number, screen and echo.
        sent: Vec<(u64, Frame, u64)>,
        pub screen: Frame,
        pub echo: bool,
        pub closed_by_client: bool,
        shutdown: bool,
        dirty: bool,
    }

    impl Server {
        pub fn new(cipher: Cipher) -> Self {
            let first = Frame::new(80, 24);
            Self {
                cipher,
                seq: 0,
                id: 0,
                clock: None,
                assembly: Assembly::default(),
                user: vec![(0, vec![])],
                sent: vec![(0, first.clone(), 0)],
                screen: first,
                echo: true,
                closed_by_client: false,
                shutdown: false,
                dirty: false,
            }
        }

        pub fn typed(&self) -> String {
            let bytes = self.user.last().unwrap().1.iter();
            let bytes = bytes.filter_map(|e| match e {
                UserEvent::Byte(b) => Some(*b),
                _ => None,
            });
            String::from_utf8(bytes.collect()).unwrap()
        }

        pub fn print(&mut self, output: &str) {
            self.screen.write(output.as_bytes());
            self.dirty = true;
        }

        pub fn exit(&mut self) {
            self.shutdown = true;
            self.dirty = true;
        }

        pub fn receive(&mut self, datagram: &[u8]) {
            let Some((Direction::ToServer, _, plain)) = self.cipher.open(datagram) else {
                panic!("not from the client");
            };
            self.clock = Some(u16::from_be_bytes([plain[0], plain[1]]));
            let Some(i) = self.assembly.add(&plain[4..]) else {
                return;
            };
            assert_eq!(i.version, VERSION);
            if self.sent.iter().any(|s| s.0 == i.ack) {
                self.sent.retain(|s| s.0 >= i.ack);
            }
            self.dirty = true;
            if self.user.iter().any(|u| u.0 == i.new) {
                return;
            }
            let Some(base) = self.user.iter().find(|u| u.0 == i.old) else {
                return;
            };
            let mut events = base.1.clone();
            events.extend(decode_user(&i.diff).unwrap());
            let before = self.user.last().unwrap().clone();
            self.user.push((i.new, events.clone()));
            self.user.sort_by_key(|u| u.0);
            self.user.retain(|u| u.0 >= i.throwaway);
            if i.new == LAST {
                self.closed_by_client = true;
                return;
            }
            if i.new < before.0 {
                return;
            }
            for e in &events[before.1.len()..] {
                match e {
                    UserEvent::Resize(c, r) => self.screen.resize(*c, *r),
                    UserEvent::Byte(b'\r') => self.screen.write(b"\r\n$ "),
                    UserEvent::Byte(b) if self.echo => self.screen.write(&[*b]),
                    UserEvent::Byte(_) => {}
                }
            }
        }

        /// What to send, starting from version number `base` of those the
        /// client may have.
        pub fn send(&mut self, base: usize, datagram: usize) -> Vec<Vec<u8>> {
            if !std::mem::take(&mut self.dirty) {
                return vec![];
            }
            let base = self.sent[base.min(self.sent.len() - 1)].clone();
            let mut diff = Vec::new();
            let echo = self.user.last().unwrap().0;
            if echo != base.2 && echo != LAST {
                diff.push(HostEvent::EchoAck(echo));
            }
            if base.1.size() != self.screen.size() {
                diff.push(HostEvent::Resize(
                    self.screen.size().0,
                    self.screen.size().1,
                ));
            }
            diff.push(HostEvent::Output(paint(
                (base.1.size() == self.screen.size()).then_some(&base.1),
                &self.screen,
            )));
            let new = if self.shutdown {
                LAST
            } else {
                self.sent.last().unwrap().0 + 1
            };
            let i = Instruction {
                version: VERSION,
                old: base.0,
                new,
                ack: self.user.last().unwrap().0,
                throwaway: self.sent[0].0,
                diff: encode_host(&diff),
                chaff: vec![],
            };
            if self.sent.last().unwrap().0 != new {
                self.sent.push((new, self.screen.clone(), echo));
            }
            self.id += 1;
            fragments(&i, self.id, datagram)
                .iter()
                .map(|f| {
                    let mut plain = 5u16.to_be_bytes().to_vec();
                    plain.extend(self.clock.unwrap_or(u16::MAX).to_be_bytes());
                    plain.extend(f);
                    self.seq += 1;
                    self.cipher.seal(Direction::ToClient, self.seq, &plain)
                })
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::server::Server;
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODw";

    fn pair() -> (Transport, Server) {
        let cipher = || Cipher::from_text(KEY).unwrap();
        (
            Transport::new(cipher(), Frame::new(80, 24), 0),
            Server::new(cipher()),
        )
    }

    /// Runs both ends for some time over a network with a fixed delay that
    /// loses, repeats and disorders datagrams.
    struct Network {
        client: Transport,
        server: Server,
        now: Millis,
        delay: Millis,
        /// Of each 100 datagrams, how many are lost, repeated or late.
        trouble: u32,
        cut: bool,
        seed: u32,
        /// (when it arrives, to the server, datagram)
        flying: Vec<(Millis, bool, Vec<u8>)>,
        /// What a terminal that only follows the updates shows.
        updates: usize,
    }

    impl Network {
        fn new(delay: Millis, trouble: u32) -> Self {
            let (client, server) = pair();
            Self {
                client,
                server,
                now: 0,
                delay,
                trouble,
                cut: false,
                seed: 1,
                flying: vec![],
                updates: 0,
            }
        }

        fn chance(&mut self) -> bool {
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            (self.seed >> 16) % 100 < self.trouble
        }

        fn fly(&mut self, to_server: bool, datagrams: Vec<Vec<u8>>) {
            for d in datagrams {
                if self.cut || self.chance() {
                    continue;
                }
                let late = if self.chance() { self.delay * 2 } else { 0 };
                if self.chance() {
                    self.flying
                        .push((self.now + self.delay * 3, to_server, d.clone()));
                }
                self.flying
                    .push((self.now + self.delay + late, to_server, d));
            }
        }

        fn run(&mut self, millis: Millis) {
            for _ in 0..millis {
                self.now += 1;
                let now = self.now;
                let (here, still): (Vec<_>, Vec<_>) =
                    self.flying.drain(..).partition(|f| f.0 <= now);
                self.flying = still;
                for (_, to_server, d) in here {
                    if to_server {
                        self.server.receive(&d);
                    } else if self.client.receive(now, &d).is_some() {
                        self.updates += 1;
                    }
                }
                if now.is_multiple_of(20) {
                    // Now from what is known to have arrived, now from a later one.
                    let base = if self.chance() { 1 } else { 0 };
                    let out = self.server.send(base, 700);
                    self.fly(false, out);
                }
                let out = self.client.tick(now);
                assert!(out.iter().all(|d| d.len() <= DATAGRAM));
                self.fly(true, out);
            }
        }
    }

    #[test]
    fn types_and_sees_it() {
        let mut n = Network::new(40, 0);
        n.client.resize(100, 30);
        n.run(300);
        n.client.type_bytes("ls -l ñ\r".as_bytes());
        n.run(400);
        assert_eq!(n.server.typed(), "ls -l ñ\r");
        let (_, screen) = n.client.screen();
        assert_eq!(screen.size(), (100, 30));
        screen.assert_shows(&n.server.screen);
        let rtt = n.client.round_trip().unwrap();
        assert!((75.0..130.0).contains(&rtt), "{rtt}");
        // What was acknowledged is forgotten.
        assert!(n.client.events.is_empty() && n.client.sent.len() <= 2);
    }

    #[test]
    fn survives_a_bad_network() {
        let mut n = Network::new(60, 30);
        n.client.resize(90, 20);
        let mut all = String::new();
        for i in 0..60 {
            let text = format!("echo {i}\r");
            n.client.type_bytes(text.as_bytes());
            all.push_str(&text);
            if i % 7 == 0 {
                n.server.print("\x1b[1;32mnews\x1b[0m\r\n");
            }
            n.run(130);
        }
        n.trouble = 0;
        n.run(5000);
        assert_eq!(n.server.typed(), all);
        n.client.screen().1.assert_shows(&n.server.screen);
        assert!(n.updates > 20);
    }

    #[test]
    fn waits_for_the_network_to_come_back() {
        let mut n = Network::new(30, 0);
        n.client.resize(80, 25);
        n.run(500);
        n.cut = true;
        n.client.type_bytes(b"still here\r");
        n.run(60_000);
        assert!(!n.client.finished(n.now));
        assert!(n.now - n.client.last_heard().unwrap() > 59_000);
        // It does not insist more than every few seconds.
        let sent = n.client.next_seq;
        n.run(30_000);
        assert!(
            n.client.next_seq - sent <= 11,
            "{}",
            n.client.next_seq - sent
        );
        n.cut = false;
        n.client.poke(n.now);
        n.run(300);
        assert_eq!(n.server.typed(), "still here\r");
        assert!(n.now - n.client.last_heard().unwrap() < 300);
    }

    #[test]
    fn a_large_paste_goes_in_steps() {
        let mut n = Network::new(20, 10);
        n.client.resize(80, 24);
        n.run(200);
        let text = "0123456789abcdef".repeat(20_000);
        n.server.echo = false;
        n.client.type_bytes(text.as_bytes());
        n.run(60_000);
        assert_eq!(n.server.typed().len(), text.len());
        assert_eq!(n.server.typed(), text);
    }

    #[test]
    fn either_end_closes() {
        let mut n = Network::new(30, 20);
        n.client.resize(80, 30);
        n.run(300);
        n.client.close(n.now);
        n.client.type_bytes(b"too late");
        n.run(3000);
        assert!(n.server.closed_by_client && n.client.finished(n.now));
        assert!(!n.client.closed_by_host());

        let mut n = Network::new(30, 20);
        n.client.resize(80, 30);
        n.run(300);
        n.server.print("logout");
        n.server.exit();
        n.run(100);
        // Lost or not, the server repeats it.
        for _ in 0..20 {
            n.server.exit();
            n.run(100);
        }
        assert!(n.client.closed_by_host() && n.client.finished(n.now));
        assert_eq!(n.client.screen().1.text(0), "logout");

        // Without anybody there, it gives up.
        let (mut t, _) = pair();
        t.close(5);
        assert!(!t.finished(1000) && t.finished(10_006));
    }

    #[test]
    fn others_are_ignored() {
        let (mut t, mut s) = pair();
        let first = t.tick(10);
        assert_eq!(first.len(), 1);
        // Its own datagram sent back to it, garbage, and another key.
        assert!(t.receive(11, &first[0]).is_none());
        assert!(t.receive(11, b"hello").is_none());
        let other = Cipher::from_text("AAECAwQFBgcICQoLDA0OAA").unwrap();
        assert!(
            t.receive(11, &other.seal(Direction::ToClient, 1, &[0; 40]))
                .is_none()
        );
        assert_eq!(t.last_heard(), None);
        s.receive(&first[0]);
        s.print("hi");
        let answer = s.send(0, 700);
        assert!(t.receive(12, &answer[0]).is_some());
        // Repeated by someone, it changes nothing.
        assert!(t.receive(13, &answer[0]).is_none());
        assert_eq!(t.screen().1.text(0), "hi");
    }
}
