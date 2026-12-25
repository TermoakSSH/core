//! Mosh terminals against the real `mosh-server`, started over a real
//! OpenSSH server. Skipped where either is missing: `scripts/test-mosh.sh`
//! runs them in a container that has both.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use termoak_core::model::{Host, HostSettings};
use termoak_core::new_id;
use termoak_core::resolve::{ResolvedHost, ResolvedKey};
use termoak_ssh::keys::{KeyType, generate};
use termoak_ssh::mosh::{self, MoshOptions, MoshSession, MoshUnavailable};
use termoak_ssh::{AcceptAll, ConnectOptions, Connection, TermStatus};

struct Sshd {
    child: Child,
    port: u16,
    key: String,
    _dir: tempfile::TempDir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_sshd() -> Option<Sshd> {
    let sshd = "/usr/sbin/sshd";
    let has_mosh = Command::new("mosh-server")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !cfg!(target_os = "linux") || !std::path::Path::new(sshd).exists() || !has_mosh {
        eprintln!("sshd or mosh-server not available: test skipped");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let client = generate(KeyType::Ed25519, "test", None).unwrap();
    let host = generate(KeyType::Ed25519, "host", None).unwrap();
    std::fs::write(d.join("keys"), format!("{}\n", client.public_openssh)).unwrap();
    std::fs::write(d.join("host"), &host.private_openssh).unwrap();
    std::fs::set_permissions(
        d.join("host"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::create_dir_all("/run/sshd").ok();
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {0}/host\nPidFile {0}/pid\n\
         AuthorizedKeysFile {0}/keys\nStrictModes no\nUsePAM no\nPermitRootLogin yes\n\
         LogLevel ERROR\n",
        d.display()
    );
    std::fs::write(d.join("config"), config).unwrap();
    let running = Sshd {
        child: Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(d.join("config"))
            .spawn()
            .unwrap(),
        port,
        key: client.private_openssh,
        _dir: dir,
    };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(running);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("sshd did not start");
}

fn target(sshd: &Sshd) -> ResolvedHost {
    let settings = HostSettings::default();
    ResolvedHost {
        host: Host {
            id: new_id(),
            label: "local".into(),
            address: "127.0.0.1".into(),
            group_id: None,
            tags: vec![],
            settings: settings.clone(),
            notes: String::new(),
            color: None,
            os: None,
            os_version: None,
            favorite: false,
            protocol: Default::default(),
            icon: None,
        },
        settings,
        port: sshd.port,
        username: std::env::var("USER").unwrap_or_else(|_| "root".into()),
        password: None,
        key: Some(ResolvedKey {
            id: new_id(),
            label: "test".into(),
            private_key: sshd.key.clone(),
            passphrase: None,
            certificate: None,
            security_key: None,
        }),
        jumps: vec![],
        proxy: None,
        startup_script: None,
        network: None,
        group_name: None,
        e2ee_locked: false,
        host_ca: None,
    }
}

async fn open(sshd: &Sshd, startup: Option<&str>) -> Arc<MoshSession> {
    let opts = ConnectOptions::new(Arc::new(AcceptAll));
    let conn = Connection::connect(&target(sshd), &opts).await.unwrap();
    let opts = MoshOptions {
        cols: 90,
        rows: 20,
        startup_script: startup.map(Into::into),
        ..Default::default()
    };
    let link = mosh::connect(conn, &opts)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    MoshSession::start(link, 1 << 20, None)
}

/// Waits for the terminal to have shown `text`.
async fn shows(term: &MoshSession, text: &str) {
    let start = Instant::now();
    while !term.text_tail(100_000).contains(text) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no {text:?} in:\n{}",
            term.text_tail(4000)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_that_outlives_its_network() {
    let Some(sshd) = start_sshd() else { return };
    let term = open(&sshd, Some("export PS1='ready> '; echo start-$((40+2))")).await;
    shows(&term, "start-42").await;

    // The size arrives, also when it changes.
    term.write("stty size | tr ' ' x\r").await.unwrap();
    shows(&term, "20x90").await;
    term.resize(120, 33).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    term.write("stty size | tr ' ' x\r").await.unwrap();
    shows(&term, "33x120").await;

    // A long output, UTF-8 and colours.
    term.write("seq 1 5000 | tail -3000; printf '\\033[31mñandú\\033[0m\\n'\r")
        .await
        .unwrap();
    shows(&term, "ñandú").await;
    shows(&term, "5000").await;
    assert!(term.latency().unwrap() < Duration::from_secs(1));
    assert_eq!(term.silent_for(), None);

    // Without the SSH connection, and from other ports, it goes on.
    term.connection().disconnect().await;
    for i in 0..5 {
        term.network_changed().await;
        term.write(format!("echo hop-$((100+{i}))\r"))
            .await
            .unwrap();
        shows(&term, &format!("hop-10{i}")).await;
    }

    // A program of the whole screen.
    term.write("printf 'a\\nb\\n' | less\r").await.unwrap();
    shows(&term, "(END)").await;
    term.write("q").await.unwrap();
    term.write("echo back-$((1+1))\r").await.unwrap();
    shows(&term, "back-2").await;

    // The shell ends, and the terminal with it.
    assert!(!term.is_closed());
    term.write("exit\r").await.unwrap();
    let mut status = term.watch_status();
    tokio::time::timeout(
        Duration::from_secs(10),
        status.wait_for(TermStatus::is_closed),
    )
    .await
    .expect("still open")
    .unwrap();
    assert_eq!(
        term.status(),
        TermStatus::Closed {
            exit_code: Some(0),
            reason: None
        }
    );
    assert!(term.write("x").await.is_err() || term.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_it_ends_the_shell_of_the_host() {
    let Some(sshd) = start_sshd() else { return };
    let term = open(&sshd, None).await;
    let mark = format!("/tmp/termoak-mosh-{}", std::process::id());
    term.write(format!("trap 'touch {mark}' HUP EXIT; echo set-$((3*3))\r"))
        .await
        .unwrap();
    shows(&term, "set-9").await;
    term.close().await;
    let start = Instant::now();
    while !std::path::Path::new(&mark).exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the shell goes on"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    std::fs::remove_file(&mark).unwrap();
    assert!(term.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn says_why_it_cannot_start() {
    let Some(sshd) = start_sshd() else { return };
    let opts = ConnectOptions::new(Arc::new(AcceptAll));
    // Through a jump host there is no way for UDP.
    let mut far = target(&sshd);
    far.jumps = vec![target(&sshd)];
    let conn = Connection::connect(&far, &opts).await.unwrap();
    let why = mosh::connect(conn, &MoshOptions::default()).await.err();
    assert_eq!(why, Some(MoshUnavailable::Route));
    // Ports that are taken: what the server says.
    let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let conn = Connection::connect(&target(&sshd), &opts).await.unwrap();
    let why = mosh::connect(
        conn,
        &MoshOptions {
            ports: Some(busy.local_addr().unwrap().port().to_string()),
            ..Default::default()
        },
    )
    .await
    .err();
    assert!(matches!(why, Some(MoshUnavailable::Failed(_))), "{why:?}");
}

/// Drops (or lets through again) what goes to a UDP port of this machine.
/// Only inside the container of `scripts/test-mosh.sh`: elsewhere it would
/// change the firewall of whoever runs the tests.
fn firewall(change: &str, port: u16) {
    assert!(std::path::Path::new("/.dockerenv").exists());
    let done = Command::new("iptables")
        .args([change, "INPUT", "-p", "udp", "--dport"])
        .args([&port.to_string(), "-j", "DROP"])
        .status()
        .unwrap();
    assert!(done.success(), "iptables needs the NET_ADMIN capability");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_firewall_in_the_way() {
    if std::env::var_os("MOSH_TEST_FIREWALL").is_none() {
        eprintln!("only in scripts/test-mosh.sh: test skipped");
        return;
    }
    let Some(sshd) = start_sshd() else { return };
    let port = 60_050;
    let opts = MoshOptions {
        cols: 80,
        rows: 24,
        ports: Some(port.to_string()),
        ..Default::default()
    };
    let ssh = ConnectOptions::new(Arc::new(AcceptAll));

    // From the start: it says which port.
    firewall("-A", port);
    let conn = Connection::connect(&target(&sshd), &ssh).await.unwrap();
    let why = mosh::connect(conn.clone(), &opts).await.err();
    assert_eq!(why, Some(MoshUnavailable::NoUdp { port }));
    assert!(!conn.is_closed(), "the SSH terminal goes over it");
    firewall("-D", port);

    // In the middle, only what goes to the host: it notices although news
    // arrive, waits, and goes on by itself.
    let opts = MoshOptions {
        ports: Some((port + 1).to_string()),
        ..opts
    };
    let link = mosh::connect(conn, &opts)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let term = MoshSession::start(link, 1 << 20, None);
    term.write("echo before-$((1+1))\r").await.unwrap();
    shows(&term, "before-2").await;
    firewall("-A", port + 1);
    let start = Instant::now();
    while term.silent_for().is_none() {
        assert!(start.elapsed() < Duration::from_secs(20), "not noticed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(term.latency().is_err() && !term.is_closed());
    term.write("echo typed-$((2+2))-away\r").await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!term.text_tail(4000).contains("typed-4-away"));
    firewall("-D", port + 1);
    shows(&term, "typed-4-away").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(term.silent_for(), None);
    assert!(term.latency().is_ok());
}
