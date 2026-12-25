//! Terminal over the protocol of Mosh, for networks that change, sleep or
//! are slow: [`MoshSession`] has the shape of the SSH [`TerminalSession`]
//! and [`crate::Terminal`] holds either.
//!
//! It is an implementation of its own (docs-next/MOSH.md) that talks to the
//! `mosh-server` installed on the host: an SSH connection starts it and
//! gets the port and the key of the session, and from there everything goes
//! in encrypted UDP datagrams between the device and the host. They keep
//! the two ends' states in step (what was typed, what the screen shows), so
//! nothing breaks when datagrams are lost or the device changes address.
//!
//! [`TerminalSession`]: crate::TerminalSession

mod crypto;
mod frame;
mod predict;
mod ssp;
mod wire;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::AbortHandle;

use crate::client::Connection;
use crate::error::{Result, SshError};
use crate::exec::{ExecOptions, shell_quote};
use crate::recording::{InputAuthor, Recorder};
use crate::terminal::{OutputHub, TermStatus};
use crypto::Cipher;
use frame::{FIRST_SIZE, Frame, paint};
use predict::Predictor;
use ssp::{Millis, Transport, Update};

/// How long to wait for `mosh-server` to start, and for its first answer.
const START_TIMEOUT: Duration = Duration::from_secs(20);
const FIRST_ANSWER: Duration = Duration::from_secs(5);
/// Without a round trip for this long, another local port (and address of
/// the host) is tried.
const HOP: Millis = 10_000;
/// Sockets kept a while after a change, for what is on its way.
const OLD_SOCKETS: usize = 3;
/// Without news for this long the host does not answer (it speaks at least
/// every 3 seconds).
pub const SILENCE: Duration = Duration::from_millis(6500);
/// News arrive, but nothing sent for this long does (it also speaks every 3
/// seconds): what is typed does not get there.
const UNANSWERED: Duration = Duration::from_millis(10_000);
/// A closed terminal does not wait longer than this for the host to know.
const CLOSE_WAIT: Millis = 1000;

/// Options of a Mosh terminal.
#[derive(Debug, Clone, Default)]
pub struct MoshOptions {
    pub cols: u16,
    pub rows: u16,
    /// UDP port of the host, or range (`60000:60010`); `None`: Mosh's own
    /// (60001–60999).
    pub ports: Option<String>,
    /// Commands to type right after the shell opens.
    pub startup_script: Option<String>,
    pub env: std::collections::BTreeMap<String, String>,
}

/// Why a host's terminal cannot go over Mosh (an SSH one can).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoshUnavailable {
    /// The host has no `mosh-server`.
    NotInstalled,
    /// It is reached through jump hosts, a proxy or a private network, which
    /// do not carry UDP.
    Route,
    /// `mosh-server` started but nothing arrives from it: a firewall drops
    /// its UDP port.
    NoUdp { port: u16 },
    /// It did not start, and what it said.
    Failed(String),
}

impl MoshUnavailable {
    /// `not_installed`, `route`, `no_udp` or `failed`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::Route => "route",
            Self::NoUdp { .. } => "no_udp",
            Self::Failed(_) => "failed",
        }
    }
}

impl std::fmt::Display for MoshUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled => f.write_str("mosh-server is not installed on the host"),
            Self::Route => f.write_str(
                "Mosh needs a direct connection: jump hosts, proxies and private networks do not carry UDP",
            ),
            Self::NoUdp { port } => write!(
                f,
                "nothing arrives from UDP port {port} of the host: a firewall may be blocking it"
            ),
            Self::Failed(why) => write!(f, "mosh-server did not start: {why}"),
        }
    }
}

/// A UDP port, or a range `low:high`, as `mosh-server` takes it. `None` when
/// it is neither.
pub fn parse_ports(text: &str) -> Option<String> {
    let port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p > 0);
    // `60000-60010` too, as firewalls write it.
    match text.trim().split_once([':', '-']) {
        None => port(text).map(|p| p.to_string()),
        Some((a, b)) => {
            let (a, b) = (port(a)?, port(b)?);
            (a <= b).then(|| format!("{a}:{b}"))
        }
    }
}

// ----- Starting it over SSH -----

/// Said by the command when the host has no `mosh-server`.
const MISSING: &str = "TERMOAK-NO-MOSH";

/// What starts `mosh-server`, for any login shell (it goes in one pair of
/// single quotes).
///
/// Commands over SSH do not read the profile, so the usual places are added
/// to the path; the server needs a UTF-8 locale, and one is offered in case
/// the session has none. It ends by itself after a week without the client
/// (its key is lost with the app, so nobody could come back to it).
fn start_command(opts: &MoshOptions) -> std::result::Result<String, MoshUnavailable> {
    let ports = match opts
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        None => String::new(),
        Some(p) => match parse_ports(p) {
            Some(p) => format!(" -p {p}"),
            None => {
                return Err(MoshUnavailable::Failed(format!(
                    "{p} is not a UDP port or a range"
                )));
            }
        },
    };
    let script = format!(
        "PATH=\"$PATH:/usr/local/bin:/opt/homebrew/bin:/opt/local/bin:/snap/bin:$HOME/.local/bin:/home/linuxbrew/.linuxbrew/bin\"; \
         export PATH; \
         command -v mosh-server >/dev/null 2>&1 || {{ echo {MISSING}; exit 127; }}; \
         MOSH_SERVER_NETWORK_TMOUT=${{MOSH_SERVER_NETWORK_TMOUT:-604800}}; \
         export MOSH_SERVER_NETWORK_TMOUT; \
         utf=C.UTF-8; \
         for l in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8; do \
         if locale -a 2>/dev/null | grep -qx \"$l\"; then utf=$l; break; fi; done; \
         exec mosh-server new -s -c 256 -l LANG=$utf -l LC_ALL=$utf{ports}"
    );
    debug_assert!(!script.contains('\''));
    Ok(format!("sh -c {}", shell_quote(&script)))
}

/// The port and the key in what the command printed.
fn parse_started(
    stdout: &str,
    stderr: &str,
) -> std::result::Result<(u16, Cipher), MoshUnavailable> {
    for line in stdout.lines() {
        if line.trim() == MISSING {
            return Err(MoshUnavailable::NotInstalled);
        }
        let Some((_, rest)) = line.split_once("MOSH CONNECT ") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let port = words.next().and_then(|p| p.parse().ok());
        let cipher = words.next().and_then(Cipher::from_text);
        if let (Some(port), Some(cipher)) = (port, cipher) {
            return Ok((port, cipher));
        }
    }
    // Never what may have a key in it.
    let said = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.contains("MOSH CONNECT"))
        .unwrap_or("it did not say the port and the key");
    Err(MoshUnavailable::Failed(said.chars().take(300).collect()))
}

// ----- The network -----

/// The clock of a session, in milliseconds.
#[derive(Clone, Copy)]
struct Clock(Instant);

impl Clock {
    fn now(&self) -> Millis {
        self.0.elapsed().as_millis() as Millis
    }
}

struct Socket {
    udp: Arc<UdpSocket>,
    reader: AbortHandle,
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// The UDP side: a socket that is replaced when the network changes.
struct Network {
    name: String,
    /// Addresses of the host, and the one in use.
    targets: Vec<SocketAddr>,
    target: usize,
    sockets: Vec<Socket>,
    arrived: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    resolved: mpsc::Sender<Vec<SocketAddr>>,
    hopped_at: Millis,
}

impl Network {
    fn target(&self) -> SocketAddr {
        self.targets[self.target % self.targets.len()]
    }

    /// Another local port: the way there may have changed, or a router on it
    /// forgot this one.
    async fn hop(&mut self, now: Millis) -> std::io::Result<()> {
        self.hopped_at = now;
        let any: IpAddr = match self.target() {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let udp = Arc::new(UdpSocket::bind((any, 0)).await?);
        let (reading, arrived) = (udp.clone(), self.arrived.clone());
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut failures = 0;
            loop {
                match reading.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        failures = 0;
                        if arrived.send((from, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    // "Port unreachable" on some systems, or a socket the
                    // system took away while the app slept.
                    Err(_) => {
                        failures += 1;
                        if failures > 50 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        })
        .abort_handle();
        self.sockets.insert(0, Socket { udp, reader });
        self.sockets.truncate(OLD_SOCKETS);
        Ok(())
    }

    /// Changes socket when nothing makes the round trip any more: also to
    /// another address of the host, if its name has several (on another
    /// network, IPv6 or the translated address may be the one that works).
    async fn maintain(&mut self, now: Millis, last_round_trip: Millis) {
        if now < self.hopped_at + HOP || now < last_round_trip + HOP {
            return;
        }
        self.target += 1;
        let _ = self.hop(now).await;
        if self.name.parse::<IpAddr>().is_err() {
            let (name, port) = (self.name.clone(), self.target().port());
            let resolved = self.resolved.clone();
            tokio::spawn(async move {
                if let Ok(found) = tokio::net::lookup_host((name.as_str(), port)).await {
                    let _ = resolved.send(found.collect()).await;
                }
            });
        }
    }

    fn found(&mut self, addresses: Vec<SocketAddr>) {
        for a in addresses {
            if !self.targets.contains(&a) && self.targets.len() < 8 {
                self.targets.push(a);
            }
        }
    }

    /// The host answered from `from`.
    fn heard(&mut self, from: SocketAddr) {
        if let Some(i) = self.targets.iter().position(|a| *a == from) {
            self.target = i;
        }
    }

    async fn send(&mut self, transport: &mut Transport, datagrams: Vec<Vec<u8>>, now: Millis) {
        for d in datagrams {
            let Some(s) = self.sockets.first() else {
                let _ = self.hop(now).await;
                return;
            };
            let Err(e) = s.udp.send_to(&d, self.target()).await else {
                continue;
            };
            // Too large for this path (Linux, macOS and iOS, Windows).
            if matches!(e.raw_os_error(), Some(90 | 40 | 10040)) {
                transport.shrink();
            } else if now >= self.hopped_at + 1000 {
                // Without a network, or with another one.
                let _ = self.hop(now).await;
            }
            return;
        }
    }
}

// ----- What the terminal shows -----

/// Follows what the terminal of the app shows, to send it only what changes.
struct Display {
    size: (u16, u16),
    /// The version of the host's screen shown (`None`: with guesses on it),
    /// and how it looks. `None`: unknown, it has to be painted again.
    shown: Option<(Option<u64>, Frame)>,
}

impl Display {
    /// The output for the terminal of the app, now that `update` arrived (or
    /// the guesses changed).
    fn show(
        &mut self,
        transport: &Transport,
        predictor: &Predictor,
        update: Option<Update>,
    ) -> Vec<u8> {
        let (version, screen) = transport.screen();
        if screen.size() != self.size {
            // The host has not heard of the new size yet: its screen would
            // not fit, and it will send another one.
            return Vec::new();
        }
        let guessed = predictor.over(screen);
        let was = self.shown.take();
        let output = match (&was, &guessed) {
            // The usual case: the host's own output, as it is.
            (Some((Some(base), _)), None)
                if update
                    .as_ref()
                    .is_some_and(|u| u.base == *base && !u.resized) =>
            {
                update.map(|u| u.output).unwrap_or_default()
            }
            (Some((Some(same), _)), None) if *same == version => Vec::new(),
            _ => paint(
                was.as_ref().map(|(_, f)| f),
                guessed.as_ref().unwrap_or(screen),
            ),
        };
        self.shown = Some(match guessed {
            Some(f) => (None, f),
            None => (Some(version), screen.clone()),
        });
        output
    }
}

/// The host sends the arrows as programs ask for them, from these.
const OPENING: &[u8] = b"\x1b[?1h";
/// Leaves the terminal as it was, without the modes of a program.
const CLOSING: &[u8] = b"\x1b[r\x1b[0m\x1b]8;;\x07\x1b[?1l\x1b[?5l\x1b[?25h\x1b[?2004l\x1b[?1004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l";

// ----- The session -----

enum Input {
    Data(Bytes),
    Resize(u16, u16),
    Author(InputAuthor),
    NetworkChanged,
    Close,
}

/// How the connection is doing, for whoever looks at it.
struct Health {
    clock: Clock,
    heard: AtomicU64,
    /// When what the host last acknowledged was sent.
    answered: AtomicU64,
    /// Bits of the smoothed round trip in milliseconds (0: not measured).
    trip: AtomicU64,
}

/// `mosh-server` running on a host that answers ([`connect`]).
pub struct MoshLink {
    connection: Arc<Connection>,
    transport: Transport,
    network: Network,
    arrived: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    resolved: mpsc::Receiver<Vec<SocketAddr>>,
    clock: Clock,
    size: (u16, u16),
}

/// Starts `mosh-server` over `conn` and waits for its first answer by UDP.
pub async fn connect(
    conn: Arc<Connection>,
    opts: &MoshOptions,
) -> std::result::Result<MoshLink, MoshUnavailable> {
    let Some(peer) = conn.direct_peer() else {
        return Err(MoshUnavailable::Route);
    };
    let command = start_command(opts)?;
    let exec = ExecOptions {
        timeout: START_TIMEOUT,
        max_output: 64 * 1024,
        env: opts.env.clone(),
        ..Default::default()
    };
    let out = conn
        .exec(&command, &exec)
        .await
        .map_err(|e| MoshUnavailable::Failed(e.to_string()))?;
    let (port, cipher) = parse_started(&out.stdout_text(), &out.stderr_text())?;
    let name = conn.info().address.clone();
    MoshLink::establish(conn, name, SocketAddr::new(peer.ip(), port), cipher, opts).await
}

impl MoshLink {
    async fn establish(
        connection: Arc<Connection>,
        name: String,
        target: SocketAddr,
        cipher: Cipher,
        opts: &MoshOptions,
    ) -> std::result::Result<Self, MoshUnavailable> {
        let clock = Clock(Instant::now());
        let size = clamp(opts.cols, opts.rows);
        let mut transport = Transport::new(cipher, Frame::new(FIRST_SIZE.0, FIRST_SIZE.1), 0);
        transport.resize(size.0, size.1);
        if let Some(script) = opts
            .startup_script
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            transport.type_bytes(script.as_bytes());
            if !script.ends_with('\n') {
                transport.type_bytes(b"\n");
            }
        }
        let (arrived_tx, arrived) = mpsc::channel(256);
        let (resolved_tx, resolved) = mpsc::channel(4);
        let mut network = Network {
            name,
            targets: vec![target],
            target: 0,
            sockets: Vec::new(),
            arrived: arrived_tx,
            resolved: resolved_tx,
            hopped_at: 0,
        };
        network
            .hop(0)
            .await
            .map_err(|e| MoshUnavailable::Failed(e.to_string()))?;
        let mut link = Self {
            connection,
            transport,
            network,
            arrived,
            resolved,
            clock,
            size,
        };
        let answered = tokio::time::timeout(FIRST_ANSWER, link.first_answer()).await;
        if answered.is_err() {
            return Err(MoshUnavailable::NoUdp {
                port: target.port(),
            });
        }
        Ok(link)
    }

    /// Knocks until something of the host arrives.
    async fn first_answer(&mut self) {
        loop {
            let now = self.clock.now();
            self.transport.poke(now);
            let datagrams = self.transport.tick(now);
            self.network.send(&mut self.transport, datagrams, now).await;
            let wait = tokio::time::sleep(Duration::from_millis(400));
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    Some((_, d)) = self.arrived.recv() => {
                        self.transport.receive(self.clock.now(), &d);
                        if self.transport.last_heard().is_some() {
                            return;
                        }
                    }
                    _ = &mut wait => break,
                }
            }
        }
    }
}

fn clamp(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(10, 1000), rows.clamp(2, 500))
}

/// Interactive terminal over Mosh.
pub struct MoshSession {
    input: mpsc::Sender<Input>,
    hub: Arc<OutputHub>,
    status: watch::Receiver<TermStatus>,
    size: Mutex<(u16, u16)>,
    recorder: Option<Arc<Recorder>>,
    connection: Arc<Connection>,
    health: Arc<Health>,
}

impl std::fmt::Debug for MoshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoshSession")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl MoshSession {
    /// Runs the terminal of a [`MoshLink`].
    pub fn start(link: MoshLink, scrollback_bytes: usize, recorder: Option<Recorder>) -> Arc<Self> {
        let hub = Arc::new(OutputHub::new(scrollback_bytes));
        let (status_tx, status) = watch::channel(TermStatus::Running);
        let (input, input_rx) = mpsc::channel::<Input>(256);
        let recorder = recorder.map(Arc::new);
        if let Some(r) = &recorder {
            r.resize(link.size.0, link.size.1);
        }
        let health = Arc::new(Health {
            clock: link.clock,
            heard: AtomicU64::new(link.clock.now()),
            answered: AtomicU64::new(link.clock.now()),
            trip: AtomicU64::new(0),
        });
        let session = Arc::new(Self {
            input,
            hub: hub.clone(),
            status,
            size: Mutex::new(link.size),
            recorder: recorder.clone(),
            connection: link.connection.clone(),
            health: health.clone(),
        });
        let runner = Runner {
            display: Display {
                size: link.size,
                shown: None,
            },
            predictor: Predictor::new(),
            link,
            hub,
            recorder,
            status: status_tx,
            health,
        };
        tokio::spawn(runner.run(input_rx));
        session
    }

    /// The SSH connection it was started with (for SFTP and tunnels). It
    /// does not follow the device from one network to another: it may be
    /// closed while the terminal goes on.
    pub fn connection(&self) -> &Arc<Connection> {
        &self.connection
    }

    pub fn attach(&self) -> (Bytes, broadcast::Receiver<Bytes>) {
        self.hub.attach()
    }

    pub fn hub(&self) -> &Arc<OutputHub> {
        &self.hub
    }

    async fn tell(&self, input: Input) -> Result<()> {
        self.input.send(input).await.map_err(|_| SshError::Closed)
    }

    pub async fn write(&self, data: impl Into<Bytes>) -> Result<()> {
        self.tell(Input::Data(data.into())).await
    }

    /// Marks who types the input written after this (recordings only).
    pub async fn set_input_author(&self, author: InputAuthor) -> Result<()> {
        if self.recorder.is_none() {
            return Ok(());
        }
        self.tell(Input::Author(author)).await
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let new = clamp(cols, rows);
        if std::mem::replace(&mut *self.size.lock(), new) == new {
            return Ok(());
        }
        self.tell(Input::Resize(new.0, new.1)).await
    }

    /// Ends the session on the host too.
    pub async fn close(&self) {
        let _ = self.tell(Input::Close).await;
    }

    /// The device has another network, or woke up: it says so to the host at
    /// once instead of finding out by itself in some seconds.
    pub async fn network_changed(&self) {
        let _ = self.tell(Input::NetworkChanged).await;
    }

    /// How long without an answer of the host, when it is more than it should
    /// be: nothing arrives ([`SILENCE`]), or nothing gets there. The terminal
    /// goes on by itself when the network comes back.
    pub fn silent_for(&self) -> Option<Duration> {
        if self.is_closed() {
            return None;
        }
        let now = self.health.clock.now();
        let since =
            |t: &AtomicU64| Duration::from_millis(now.saturating_sub(t.load(Ordering::Relaxed)));
        let answered = since(&self.health.answered);
        (since(&self.health.heard) >= SILENCE || answered >= UNANSWERED).then_some(answered)
    }

    /// The usual round trip to the host (it is measured all the time).
    pub fn latency(&self) -> Result<Duration> {
        if self.is_closed() {
            return Err(SshError::Closed);
        }
        let trip = f64::from_bits(self.health.trip.load(Ordering::Relaxed));
        if self.silent_for().is_some() || trip <= 0.0 {
            return Err(SshError::Timeout(format!(
                "waiting for {}",
                self.connection.info().label
            )));
        }
        Ok(Duration::from_secs_f64(trip / 1000.0))
    }

    pub fn is_closed(&self) -> bool {
        self.status.borrow().is_closed()
    }

    pub fn status(&self) -> TermStatus {
        self.status.borrow().clone()
    }

    pub fn watch_status(&self) -> watch::Receiver<TermStatus> {
        self.status.clone()
    }

    pub fn size(&self) -> (u16, u16) {
        *self.size.lock()
    }

    pub fn recording_path(&self) -> Option<std::path::PathBuf> {
        self.recorder.as_ref().map(|r| r.path().to_path_buf())
    }

    pub fn text_tail(&self, max_chars: usize) -> String {
        self.hub.text_tail(max_chars)
    }
}

/// The task of a session.
struct Runner {
    link: MoshLink,
    predictor: Predictor,
    display: Display,
    hub: Arc<OutputHub>,
    recorder: Option<Arc<Recorder>>,
    status: watch::Sender<TermStatus>,
    health: Arc<Health>,
}

impl Runner {
    fn output(&self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        if let Some(r) = &self.recorder {
            r.output(&data);
        }
        self.hub.push(data.into());
    }

    fn show(&mut self, update: Option<Update>) {
        let now = self.link.clock.now();
        self.predictor.pace(self.link.transport.round_trip(), now);
        let data = self
            .display
            .show(&self.link.transport, &self.predictor, update);
        self.output(data);
    }

    fn receive(&mut self, from: SocketAddr, datagram: &[u8]) {
        let t = &mut self.link.transport;
        let now = self.link.clock.now();
        let before = t.last_heard();
        let update = t.receive(now, datagram);
        if t.last_heard() != before {
            self.health.heard.store(now, Ordering::Relaxed);
            self.link.network.heard(from);
        }
        self.health
            .answered
            .fetch_max(t.last_round_trip(), Ordering::Relaxed);
        if let Some(rtt) = t.round_trip() {
            self.health
                .trip
                .store(rtt.max(0.1).to_bits(), Ordering::Relaxed);
        }
        if let Some(update) = update {
            let echo = t.echo_ack();
            self.predictor.check(t.screen().1, echo);
            self.show(Some(update));
        }
    }

    async fn take(&mut self, input: Input) {
        let now = self.link.clock.now();
        let t = &mut self.link.transport;
        match input {
            Input::Data(data) => {
                if let Some(r) = &self.recorder {
                    r.input(&data);
                }
                self.predictor
                    .typed(&data, t.screen().1, t.next_version(), now);
                t.type_bytes(&data);
                self.show(None);
            }
            Input::Resize(cols, rows) => {
                if let Some(r) = &self.recorder {
                    r.resize(cols, rows);
                }
                t.resize(cols, rows);
                self.predictor.reset();
                // The terminal rearranged its text by itself.
                self.display.size = (cols, rows);
                self.display.shown = None;
                self.show(None);
            }
            Input::Author(author) => {
                if let Some(r) = &self.recorder {
                    r.author(&author);
                }
            }
            Input::NetworkChanged => {
                let _ = self.link.network.hop(now).await;
                t.poke(now);
            }
            Input::Close => t.close(now),
        }
    }

    async fn run(mut self, mut input: mpsc::Receiver<Input>) {
        self.output(OPENING.to_vec());
        // What came with the first answer.
        self.show(None);
        let mut listening = true;
        let mut closed_at: Option<Millis> = None;
        loop {
            let now = self.link.clock.now();
            let datagrams = self.link.transport.tick(now);
            self.link
                .network
                .send(&mut self.link.transport, datagrams, now)
                .await;
            if self.link.transport.finished(now) {
                break;
            }
            if closed_at.is_some_and(|t| now >= t + CLOSE_WAIT) {
                self.ended();
            }
            self.link
                .network
                .maintain(now, self.link.transport.last_round_trip())
                .await;
            let mut wait = self.link.transport.wait(now);
            if let Some(w) = self.predictor.wait(now) {
                wait = wait.min(w);
            }
            tokio::select! {
                Some((from, d)) = self.link.arrived.recv() => self.receive(from, &d),
                Some(found) = self.link.resolved.recv() => self.link.network.found(found),
                i = input.recv(), if listening => {
                    let i = i.unwrap_or(Input::Close);
                    if matches!(i, Input::Close) {
                        listening = false;
                        closed_at = Some(now);
                    }
                    self.take(i).await;
                }
                _ = tokio::time::sleep(Duration::from_millis(wait.max(1))) => self.show(None),
            }
        }
        self.ended();
    }

    /// Says it is closed, once.
    fn ended(&mut self) {
        if self.status.borrow().is_closed() {
            return;
        }
        self.output(CLOSING.to_vec());
        let status = if self.link.transport.closed_by_host() {
            // The shell ended. Mosh does not say how, only that it did.
            TermStatus::Closed {
                exit_code: Some(0),
                reason: None,
            }
        } else {
            TermStatus::Closed {
                exit_code: None,
                reason: Some("closed by the user".into()),
            }
        };
        let _ = self.status.send(status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(parse_ports("60001").as_deref(), Some("60001"));
        assert_eq!(
            parse_ports(" 60000 : 60010 ").as_deref(),
            Some("60000:60010")
        );
        assert_eq!(parse_ports("60000-60010").as_deref(), Some("60000:60010"));
        for bad in ["", "0", "70000", "10:5", "1:2:3", "60001; rm -rf /", "a"] {
            assert_eq!(parse_ports(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_command() {
        let c = start_command(&MoshOptions {
            ports: Some("60000-60010".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(
            c.starts_with("sh -c '") && c.ends_with("LC_ALL=$utf -p 60000:60010'"),
            "{c}"
        );
        assert_eq!(c.matches('\'').count(), 2);
        // Without a mosh-server anywhere it says so; run here for real.
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(
                start_command(&MoshOptions::default())
                    .unwrap()
                    .replace("/usr/local/bin:/opt/homebrew/bin", "/nowhere"),
            )
            .env_clear()
            .env("PATH", "/nowhere-either")
            .env("HOME", "/nowhere")
            .output();
        if let Ok(out) = out
            && out.status.code() == Some(127)
        {
            let r = parse_started(&String::from_utf8_lossy(&out.stdout), "");
            assert!(matches!(
                r.err(),
                Some(MoshUnavailable::NotInstalled | MoshUnavailable::Failed(_))
            ));
        }
        let bad = start_command(&MoshOptions {
            ports: Some("$(id)".into()),
            ..Default::default()
        });
        assert_eq!(bad.err().map(|e| e.code()), Some("failed"));
    }

    #[test]
    fn what_it_prints() {
        let ok = "Welcome!\r\n\r\nMOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODw\r\n";
        assert_eq!(parse_started(ok, "").ok().unwrap().0, 60001);
        assert_eq!(
            parse_started("TERMOAK-NO-MOSH\n", "").err(),
            Some(MoshUnavailable::NotInstalled)
        );
        assert_eq!(
            parse_started(
                "",
                "\nmosh-server needs a UTF-8 native locale to run.\n\nmore"
            )
            .err(),
            Some(MoshUnavailable::Failed(
                "mosh-server needs a UTF-8 native locale to run.".into()
            ))
        );
        assert!(parse_started("MOSH CONNECT x y", "").is_err());
    }

    /// The terminal of the app always ends up showing the host's screen,
    /// whatever was lost on the way.
    #[test]
    fn the_display_follows_the_host() {
        use ssp::server::Server;
        let cipher = || Cipher::from_text("AAECAwQFBgcICQoLDA0ODw").unwrap();
        let mut t = Transport::new(cipher(), Frame::new(80, 24), 0);
        let mut s = Server::new(cipher());
        let mut p = Predictor::new();
        let mut d = Display {
            size: (40, 10),
            shown: None,
        };
        let mut app = Frame::new(40, 10);
        app.write(b"something else\x1b[31m");
        t.resize(40, 10);
        let mut now = 0;
        let mut seed = 3u32;
        let mut whole = 0;
        for step in 0..600 {
            now += 25;
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let dice = (seed >> 16) % 100;
            if step % 3 == 0 {
                let key = [b'a' + (dice % 26) as u8, b'\r', 0x7f][(dice % 12 / 10) as usize];
                p.typed(&[key], t.screen().1, t.next_version(), now);
                t.type_bytes(&[key]);
            }
            if step % 40 == 0 {
                s.print("\x1b[1;34mbackground job\x1b[0m\r\n$ ");
            }
            for g in t.tick(now) {
                if !dice.is_multiple_of(5) {
                    s.receive(&g);
                }
            }
            let base = usize::from(dice.is_multiple_of(4));
            for g in s.send(base, 600) {
                if dice.is_multiple_of(7) {
                    continue;
                }
                if let Some(u) = t.receive(now, &g) {
                    p.check(t.screen().1, t.echo_ack());
                    p.pace(Some(if step % 200 < 100 { 100.0 } else { 5.0 }), now);
                    whole += usize::from(p.over(t.screen().1).is_none());
                    app.write(&d.show(&t, &p, Some(u)));
                }
            }
            app.write(&d.show(&t, &p, None));
            if t.screen().1.size() == (40, 10) {
                let expected = p.over(t.screen().1);
                app.assert_shows(expected.as_ref().unwrap_or(t.screen().1));
            }
        }
        assert!(whole > 50 && t.screen().0 > 50);
    }
}
