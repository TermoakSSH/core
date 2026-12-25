//! Termoak SSH engine (and the Telnet terminal, [`telnet`]).
//!
//! Shared by the server (persistent sessions and the AI), the desktop app, the
//! CLI and the mobile apps. Built on `russh`, pure-Rust SSH with no OpenSSH
//! dependency.

pub mod ansi;
pub mod ca;
pub mod client;
pub mod detect;
pub mod error;
pub mod exec;
pub mod forward;
pub mod keys;
pub mod monitor;
pub mod mosh;
pub mod net;
pub mod ops;
pub mod pool;
pub mod probe;
pub mod prompt;
mod proxy;
pub mod recording;
pub mod sftp;
pub mod sk;
pub mod sshconfig;
pub mod telnet;
pub mod terminal;
pub mod verify;

pub use client::{ConnectOptions, Connection, ConnectionInfo};
pub use error::{Result, SshError};
pub use exec::{ExecOptions, ExecOutput};
pub use forward::{ForwardHandle, ForwardSpec, ForwardStats};
pub use monitor::{DiskUsage, HostMetrics, ProcessInfo, collect_metrics, parse_metrics};
pub use mosh::{MoshOptions, MoshSession, MoshUnavailable};
pub use net::{BoxedStream, DialRequest, Dialer, NetworkDialer};
pub use ops::{
    ContainerAction, CronJob, CronSummary, DockerContainer, DockerSummary, FirewallRule,
    FirewallSummary, ListeningPort, OpsActionResult, OpsLogOutput, OpsSnapshot, PortsSummary,
    ServiceAction, SystemdSummary, SystemdUnit, describe_cron_schedule, docker_action, docker_logs,
    list_cron, list_docker, list_firewall, list_ops, list_ports, list_systemd, systemd_action,
    systemd_logs, tail_file, tail_file_from, valid_container_id, valid_unit_name,
};
pub use pool::ConnectionPool;
pub use prompt::{AuthPrompter, NoPrompter};
pub use sftp::{FileEntry, FileKind, Sftp};
pub use telnet::{TelnetInfo, TelnetOptions, TelnetSession};
pub use terminal::{PtyOptions, TermStatus, Terminal, TerminalSession};
pub use verify::{AcceptAll, HostKeyPolicy, HostKeyVerifier, KnownHostScope, StoreVerifier};

/// Re-export of the public key type.
pub use russh::keys::PublicKey;
