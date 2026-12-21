//! Agentless Docker / Podman and `systemd` operations over an existing SSH
//! connection. Every container/unit identifier and action is strictly validated
//! before running remote commands (no shell injection).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::Connection;
use crate::error::{Result, SshError};
use crate::exec::ExecOptions;

/// Strict validation of a Docker/Podman container ID or name.
pub fn valid_container_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Strict validation of a `systemd` unit name (e.g. `nginx.service`, `php8.3-fpm.service`,
/// `postgresql@16-main.service`).
pub fn valid_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | b':'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
    Pause,
    Unpause,
}

impl ContainerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerAction::Start => "start",
            ContainerAction::Stop => "stop",
            ContainerAction::Restart => "restart",
            ContainerAction::Pause => "pause",
            ContainerAction::Unpause => "unpause",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Reload => "reload",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub created: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerSummary {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub containers: Vec<DockerContainer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnit {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdSummary {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub units: Vec<SystemdUnit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub process: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub local_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortsSummary {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub ports: Vec<ListeningPort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub target: String,
    pub action: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSummary {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub status_text: String,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronJob {
    pub source: String,
    pub schedule: String,
    pub human: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSummary {
    pub available: bool,
    #[serde(default)]
    pub jobs: Vec<CronJob>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsSnapshot {
    pub docker: DockerSummary,
    pub systemd: SystemdSummary,
    #[serde(default)]
    pub ports: PortsSummary,
    #[serde(default)]
    pub firewall: FirewallSummary,
    #[serde(default)]
    pub cron: CronSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsActionResult {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsLogOutput {
    pub target: String,
    pub lines: String,
}

const DOCKER_LIST_CMD: &str = r#"sh -c '
if command -v docker >/dev/null 2>&1; then
  printf "===RUNTIME===\ndocker\n===OUT===\n"
  docker ps -a --format "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}"
elif command -v podman >/dev/null 2>&1; then
  printf "===RUNTIME===\npodman\n===OUT===\n"
  podman ps -a --format "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}"
else
  printf "===MISSING===\n"
fi
'"#;

const SYSTEMD_LIST_CMD: &str = r#"sh -c '
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  printf "===OK===\n"
  systemctl list-units --type=service --all --no-pager --no-legend --plain
else
  printf "===MISSING===\n"
fi
'"#;

const PORTS_LIST_CMD: &str = r#"sh -c '
if command -v ss >/dev/null 2>&1; then
  printf "===TOOL===\nss\n===OUT===\n"
  ss -H -tulnp 2>/dev/null || ss -H -tuln 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then
  printf "===TOOL===\nnetstat\n===OUT===\n"
  netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null
elif command -v lsof >/dev/null 2>&1; then
  printf "===TOOL===\nlsof\n===OUT===\n"
  lsof -nP -iTCP -sTCP:LISTEN -iUDP 2>/dev/null
else
  printf "===MISSING===\n"
fi
'"#;

const FIREWALL_CMD: &str = r#"sh -c '
if command -v ufw >/dev/null 2>&1; then
  OUT=$(ufw status 2>/dev/null || sudo -n ufw status 2>/dev/null || true)
  if [ -n "$OUT" ]; then
    printf "===BACKEND===\nufw\n===OUT===\n%s\n" "$OUT"
    exit 0
  fi
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  STATE=$(firewall-cmd --state 2>/dev/null || sudo -n firewall-cmd --state 2>/dev/null || true)
  if [ -n "$STATE" ]; then
    printf "===BACKEND===\nfirewalld\n===STATE===\n%s\n===OUT===\n" "$STATE"
    firewall-cmd --list-all 2>/dev/null || sudo -n firewall-cmd --list-all 2>/dev/null || true
    exit 0
  fi
fi
printf "===MISSING===\n"
'"#;

const CRON_LIST_CMD: &str = r#"sh -c '
printf "===USERCRON===\n"
crontab -l 2>/dev/null || true
printf "===SYSCRON===\n"
if [ -r /etc/crontab ]; then
  printf "===FILE:/etc/crontab===\n"
  cat /etc/crontab 2>/dev/null || true
fi
if [ -d /etc/cron.d ]; then
  for f in /etc/cron.d/*; do
    [ -r "$f" ] && [ -f "$f" ] || continue
    printf "===FILE:%s===\n" "$f"
    cat "$f" 2>/dev/null || true
  done
fi
printf "===TIMERS===\n"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl list-timers --all --no-pager --no-legend --plain 2>/dev/null || true
fi
'"#;

fn default_opts() -> ExecOptions {
    ExecOptions {
        timeout: Duration::from_secs(12),
        max_output: 512 * 1024,
        ..Default::default()
    }
}

/// Escapes a path inside POSIX single quotes (`'` -> `'\''`).
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Lists Docker (or Podman) containers over SSH.
pub async fn list_docker(conn: &Connection) -> Result<DockerSummary> {
    let out = conn.exec(DOCKER_LIST_CMD, &default_opts()).await?;
    Ok(parse_docker_list(
        &out.stdout_text(),
        &out.stderr_text(),
        out.exit_code.unwrap_or(1) as i32,
    ))
}

/// Runs a lifecycle action (`start`, `stop`, `restart`, `pause`, `unpause`) on a container.
pub async fn docker_action(
    conn: &Connection,
    container: &str,
    action: ContainerAction,
) -> Result<OpsActionResult> {
    if !valid_container_id(container) {
        return Err(SshError::Unsupported("invalid container identifier".into()));
    }
    let act = action.as_str();
    let cmd = format!(
        "sh -c 'if command -v docker >/dev/null 2>&1; then docker {act} -- {container}; else podman {act} -- {container}; fi'"
    );
    let out = conn.exec(&cmd, &default_opts()).await?;
    let code = out.exit_code.unwrap_or(1) as i32;
    Ok(OpsActionResult {
        ok: code == 0,
        exit_code: code,
        stdout: out.stdout_text(),
        stderr: out.stderr_text(),
    })
}

/// Fetches the last `tail` lines of a container's logs (clamped to 1..=1000).
pub async fn docker_logs(conn: &Connection, container: &str, tail: u32) -> Result<OpsLogOutput> {
    if !valid_container_id(container) {
        return Err(SshError::Unsupported("invalid container identifier".into()));
    }
    let n = tail.clamp(1, 1000);
    let cmd = format!(
        "sh -c 'if command -v docker >/dev/null 2>&1; then docker logs --tail {n} --timestamps -- {container} 2>&1; else podman logs --tail {n} --timestamps -- {container} 2>&1; fi'"
    );
    let out = conn.exec(&cmd, &default_opts()).await?;
    Ok(OpsLogOutput {
        target: container.to_string(),
        lines: out.stdout_text(),
    })
}

/// Lists `systemd` service units over SSH.
pub async fn list_systemd(conn: &Connection) -> Result<SystemdSummary> {
    let out = conn.exec(SYSTEMD_LIST_CMD, &default_opts()).await?;
    Ok(parse_systemd_list(
        &out.stdout_text(),
        &out.stderr_text(),
        out.exit_code.unwrap_or(1) as i32,
    ))
}

/// Runs a lifecycle action (`start`, `stop`, `restart`, `reload`) on a `systemd` unit.
pub async fn systemd_action(
    conn: &Connection,
    unit: &str,
    action: ServiceAction,
    use_sudo: bool,
) -> Result<OpsActionResult> {
    if !valid_unit_name(unit) {
        return Err(SshError::Unsupported("invalid systemd unit name".into()));
    }
    let act = action.as_str();
    let cmd = if use_sudo {
        format!("sudo -n systemctl {act} -- {unit}")
    } else {
        format!("systemctl {act} -- {unit}")
    };
    let out = conn.exec(&cmd, &default_opts()).await?;
    let code = out.exit_code.unwrap_or(1) as i32;
    Ok(OpsActionResult {
        ok: code == 0,
        exit_code: code,
        stdout: out.stdout_text(),
        stderr: out.stderr_text(),
    })
}

/// Fetches recent `journalctl` logs for a `systemd` unit (clamped to 1..=1000).
pub async fn systemd_logs(conn: &Connection, unit: &str, tail: u32) -> Result<OpsLogOutput> {
    if !valid_unit_name(unit) {
        return Err(SshError::Unsupported("invalid systemd unit name".into()));
    }
    let n = tail.clamp(1, 1000);
    let cmd = format!("journalctl -u {unit} -n {n} --no-pager 2>&1");
    let out = conn.exec(&cmd, &default_opts()).await?;
    Ok(OpsLogOutput {
        target: unit.to_string(),
        lines: out.stdout_text(),
    })
}

/// Reads the last `lines` (clamped 1..=2000) of a remote log file safely.
pub async fn tail_file(conn: &Connection, path: &str, lines: u32) -> Result<OpsLogOutput> {
    let p = path.trim();
    if p.is_empty() || p.contains('\0') || p.contains('\n') || p.contains('\r') {
        return Err(SshError::Unsupported("invalid file path".into()));
    }
    let n = lines.clamp(1, 2000);
    let cmd = format!("tail -n {n} -- {} 2>&1", shell_quote(p));
    let out = conn.exec(&cmd, &default_opts()).await?;
    Ok(OpsLogOutput {
        target: p.to_string(),
        lines: out.stdout_text(),
    })
}

/// Lists listening TCP/UDP sockets over SSH (`ss`, `netstat`, or `lsof`).
pub async fn list_ports(conn: &Connection) -> Result<PortsSummary> {
    let out = conn.exec(PORTS_LIST_CMD, &default_opts()).await?;
    Ok(parse_ports_output(
        &out.stdout_text(),
        &out.stderr_text(),
        out.exit_code.unwrap_or(0) as i32,
    ))
}

/// Inspects active firewall status and rules (`ufw` or `firewalld`) without prompting for sudo.
pub async fn list_firewall(conn: &Connection) -> Result<FirewallSummary> {
    let out = conn.exec(FIREWALL_CMD, &default_opts()).await?;
    Ok(parse_firewall_output(&out.stdout_text()))
}

/// Lists user crontabs, `/etc/cron.d` entries, and `systemd` timers over SSH.
pub async fn list_cron(conn: &Connection) -> Result<CronSummary> {
    let out = conn.exec(CRON_LIST_CMD, &default_opts()).await?;
    Ok(parse_cron_output(&out.stdout_text()))
}

/// Fetches Docker, `systemd`, listening ports, firewall, and cron/timers for a host.
pub async fn list_ops(conn: &Connection) -> Result<OpsSnapshot> {
    let (docker, systemd, ports, firewall, cron) = tokio::join!(
        list_docker(conn),
        list_systemd(conn),
        list_ports(conn),
        list_firewall(conn),
        list_cron(conn),
    );
    Ok(OpsSnapshot {
        docker: docker.unwrap_or_else(|e| DockerSummary {
            available: false,
            error: Some(e.to_string()),
            ..Default::default()
        }),
        systemd: systemd.unwrap_or_else(|e| SystemdSummary {
            available: false,
            error: Some(e.to_string()),
            ..Default::default()
        }),
        ports: ports.unwrap_or_else(|e| PortsSummary {
            available: false,
            error: Some(e.to_string()),
            ..Default::default()
        }),
        firewall: firewall.unwrap_or_default(),
        cron: cron.unwrap_or_default(),
    })
}

pub fn parse_docker_list(stdout: &str, stderr: &str, exit_code: i32) -> DockerSummary {
    if stdout.contains("===MISSING===") {
        return DockerSummary::default();
    }
    let mut runtime = None;
    let mut in_out = false;
    let mut containers = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        if line == "===RUNTIME===" {
            in_out = false;
            continue;
        }
        if line == "===OUT===" {
            in_out = true;
            continue;
        }
        if !in_out {
            if !line.trim().is_empty() && runtime.is_none() {
                runtime = Some(line.trim().to_string());
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 5 {
            containers.push(DockerContainer {
                id: cols[0].trim().to_string(),
                name: cols[1].trim().to_string(),
                image: cols[2].trim().to_string(),
                state: cols[3].trim().to_lowercase(),
                status: cols[4].trim().to_string(),
                ports: cols.get(5).copied().unwrap_or("").trim().to_string(),
                created: cols.get(6).copied().unwrap_or("").trim().to_string(),
            });
        }
    }
    let err = if exit_code != 0 && !stderr.trim().is_empty() {
        Some(stderr.trim().to_string())
    } else {
        None
    };
    DockerSummary {
        available: true,
        runtime,
        error: err,
        containers,
    }
}

pub fn parse_systemd_list(stdout: &str, stderr: &str, exit_code: i32) -> SystemdSummary {
    if stdout.contains("===MISSING===") {
        return SystemdSummary::default();
    }
    let mut in_out = false;
    let mut units = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line == "===OK===" {
            in_out = true;
            continue;
        }
        if !in_out || line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let description = if cols.len() > 4 {
                cols[4..].join(" ")
            } else {
                String::new()
            };
            units.push(SystemdUnit {
                name: cols[0].to_string(),
                load_state: cols[1].to_string(),
                active_state: cols[2].to_string(),
                sub_state: cols[3].to_string(),
                description,
            });
        }
    }
    let err = if exit_code != 0 && !stderr.trim().is_empty() {
        Some(stderr.trim().to_string())
    } else {
        None
    };
    SystemdSummary {
        available: true,
        error: err,
        units,
    }
}

fn is_loopback_addr(addr: &str) -> bool {
    let clean = addr
        .trim_matches(|c| c == '[' || c == ']')
        .split('%')
        .next()
        .unwrap_or(addr);
    clean == "::1" || clean == "localhost" || clean.starts_with("127.")
}

fn split_host_port(endpoint: &str) -> Option<(String, u16)> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let idx = trimmed.rfind(':')?;
    let port_str = &trimmed[idx + 1..];
    let port: u16 = port_str.parse().ok()?;
    let raw_addr = &trimmed[..idx];
    let addr = raw_addr
        .trim_matches(|c| c == '[' || c == ']')
        .split('%')
        .next()
        .unwrap_or(raw_addr);
    let addr = if addr.is_empty() || addr == "*" {
        "0.0.0.0"
    } else {
        addr
    };
    Some((addr.to_string(), port))
}

fn extract_ss_process(rest: &str) -> (String, Option<u32>) {
    // e.g. users:(("postgres",pid=1234,fd=5))
    let proc_name = rest
        .split('"')
        .nth(1)
        .map(|s| s.to_string())
        .unwrap_or_default();
    let pid = rest
        .split("pid=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse::<u32>().ok());
    (proc_name, pid)
}

pub fn parse_ports_output(stdout: &str, stderr: &str, exit_code: i32) -> PortsSummary {
    if stdout.contains("===MISSING===") {
        return PortsSummary::default();
    }
    let mut tool = None;
    let mut in_out = false;
    let mut ports = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line == "===TOOL===" {
            in_out = false;
            continue;
        }
        if line == "===OUT===" {
            in_out = true;
            continue;
        }
        if !in_out {
            if !line.is_empty() && tool.is_none() {
                tool = Some(line.to_string());
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match tool.as_deref() {
            Some("ss") => {
                // Netid State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port [Process]
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 5 {
                    continue;
                }
                let netid = cols[0].to_lowercase();
                if !netid.starts_with("tcp") && !netid.starts_with("udp") {
                    continue;
                }
                if let Some((address, port)) = split_host_port(cols[4]) {
                    let is_v6 = cols[4].contains('[') || address.contains(':');
                    let proto = if is_v6 && !netid.ends_with('6') {
                        format!("{netid}6")
                    } else {
                        netid
                    };
                    let rest = if cols.len() > 6 {
                        cols[6..].join(" ")
                    } else {
                        String::new()
                    };
                    let (process, pid) = extract_ss_process(&rest);
                    let local_only = is_loopback_addr(&address);
                    ports.push(ListeningPort {
                        proto,
                        address,
                        port,
                        process,
                        pid,
                        local_only,
                    });
                }
            }
            Some("netstat") => {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let proto = cols[0].to_lowercase();
                if !proto.starts_with("tcp") && !proto.starts_with("udp") {
                    continue;
                }
                if let Some((address, port)) = split_host_port(cols[3]) {
                    let last = cols.last().copied().unwrap_or("");
                    let (pid, process) = if let Some((p, name)) = last.split_once('/') {
                        (p.parse::<u32>().ok(), name.to_string())
                    } else {
                        (None, String::new())
                    };
                    let local_only = is_loopback_addr(&address);
                    ports.push(ListeningPort {
                        proto,
                        address,
                        port,
                        process,
                        pid,
                        local_only,
                    });
                }
            }
            Some("lsof") => {
                // COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 9 || cols[0] == "COMMAND" {
                    continue;
                }
                let process = cols[0].to_string();
                let pid = cols[1].parse::<u32>().ok();
                let node = cols[7].to_lowercase();
                if node != "tcp" && node != "udp" {
                    continue;
                }
                let endpoint = cols[8];
                if let Some((address, port)) = split_host_port(endpoint) {
                    let proto = if cols[4].eq_ignore_ascii_case("IPv6") {
                        format!("{node}6")
                    } else {
                        node
                    };
                    let local_only = is_loopback_addr(&address);
                    ports.push(ListeningPort {
                        proto,
                        address,
                        port,
                        process,
                        pid,
                        local_only,
                    });
                }
            }
            _ => {}
        }
    }
    ports.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.proto.cmp(&b.proto))
            .then_with(|| a.address.cmp(&b.address))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    ports.dedup_by(|a, b| {
        a.port == b.port && a.proto == b.proto && a.address == b.address && a.pid == b.pid
    });
    let err = if exit_code != 0 && ports.is_empty() && !stderr.trim().is_empty() {
        Some(stderr.trim().to_string())
    } else {
        None
    };
    PortsSummary {
        available: tool.is_some(),
        tool,
        error: err,
        ports,
    }
}

pub fn parse_firewall_output(stdout: &str) -> FirewallSummary {
    if stdout.contains("===MISSING===") {
        return FirewallSummary::default();
    }
    let mut backend = None;
    let mut state_line = String::new();
    let mut section = "";
    let mut out_lines = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        match line {
            "===BACKEND===" => section = "backend",
            "===STATE===" => section = "state",
            "===OUT===" => section = "out",
            _ => match section {
                "backend" if !line.trim().is_empty() && backend.is_none() => {
                    backend = Some(line.trim().to_string());
                }
                "state" if !line.trim().is_empty() => state_line = line.trim().to_string(),
                "out" => out_lines.push(line),
                _ => {}
            },
        }
    }
    let mut rules = Vec::new();
    let mut active = false;
    let mut status_text = String::new();
    match backend.as_deref() {
        Some("ufw") => {
            let mut past_sep = false;
            for line in &out_lines {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("Status:") {
                    let s = rest.trim();
                    status_text = s.to_string();
                    active = s.eq_ignore_ascii_case("active");
                    continue;
                }
                if t.starts_with("--") {
                    past_sep = true;
                    continue;
                }
                if !past_sep || t.is_empty() {
                    continue;
                }
                // Format: `22/tcp                     ALLOW       Anywhere`
                let parts: Vec<&str> = t
                    .split("  ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.len() >= 2 {
                    rules.push(FirewallRule {
                        target: parts[0].to_string(),
                        action: parts[1].to_string(),
                        source: parts.get(2).copied().unwrap_or("Anywhere").to_string(),
                    });
                }
            }
        }
        Some("firewalld") => {
            active = state_line.eq_ignore_ascii_case("running");
            status_text = if state_line.is_empty() {
                "unknown".into()
            } else {
                state_line
            };
            let mut zone = "default".to_string();
            for line in &out_lines {
                let t = line.trim();
                if !line.starts_with(' ') && t.contains("(active)") {
                    zone = t.split_whitespace().next().unwrap_or("default").to_string();
                } else if let Some(rest) = t.strip_prefix("services:") {
                    for svc in rest.split_whitespace() {
                        rules.push(FirewallRule {
                            target: svc.to_string(),
                            action: "ALLOW".into(),
                            source: zone.clone(),
                        });
                    }
                } else if let Some(rest) = t.strip_prefix("ports:") {
                    for port in rest.split_whitespace() {
                        rules.push(FirewallRule {
                            target: port.to_string(),
                            action: "ALLOW".into(),
                            source: zone.clone(),
                        });
                    }
                }
            }
        }
        _ => return FirewallSummary::default(),
    }
    FirewallSummary {
        available: true,
        backend,
        active,
        status_text,
        rules,
    }
}

/// Converts a 5-field cron expression or `@shortcut` into a concise human-readable label.
pub fn describe_cron_schedule(expr: &str) -> String {
    let e = expr.trim();
    match e {
        "@reboot" => return "On boot".into(),
        "@hourly" => return "Every hour".into(),
        "@daily" | "@midnight" => return "Every day at 00:00".into(),
        "@weekly" => return "Every week".into(),
        "@monthly" => return "Every month".into(),
        "@yearly" | "@annually" => return "Every year".into(),
        _ => {}
    }
    let parts: Vec<&str> = e.split_whitespace().collect();
    if parts.len() != 5 {
        return e.to_string();
    }
    let (min, hour, dom, mon, dow) = (parts[0], parts[1], parts[2], parts[3], parts[4]);
    if min == "*" && hour == "*" && dom == "*" && mon == "*" && dow == "*" {
        return "Every minute".into();
    }
    if let Some(step) = min.strip_prefix("*/")
        && hour == "*"
        && dom == "*"
        && mon == "*"
        && dow == "*"
    {
        return format!("Every {step} min");
    }
    if min == "0"
        && let Some(step) = hour.strip_prefix("*/")
        && dom == "*"
        && mon == "*"
        && dow == "*"
    {
        return format!("Every {step} hours");
    }
    if let (Ok(m), Ok(h)) = (min.parse::<u8>(), hour.parse::<u8>())
        && m < 60
        && h < 24
        && mon == "*"
    {
        let hm = format!("{h:02}:{m:02}");
        if dom == "*" && dow == "*" {
            return format!("Daily at {hm}");
        }
        if dom == "*" && dow != "*" {
            return format!("Weekday {dow} at {hm}");
        }
        if dom != "*" && dow == "*" {
            return format!("Day {dom} at {hm}");
        }
    }
    e.to_string()
}

pub fn parse_cron_output(stdout: &str) -> CronSummary {
    let mut section = "";
    let mut current_file = String::new();
    let mut jobs = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line == "===USERCRON===" {
            section = "user";
            continue;
        }
        if line == "===SYSCRON===" {
            section = "sys";
            continue;
        }
        if line == "===TIMERS===" {
            section = "timers";
            continue;
        }
        if let Some(rest) = line.strip_prefix("===FILE:")
            && let Some(path) = rest.strip_suffix("===")
        {
            current_file = path.to_string();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match section {
            "user" | "sys" => {
                // Skip env assignments like PATH=/usr/bin
                if !line.starts_with('@')
                    && let Some(first) = line.split_whitespace().next()
                    && first.contains('=')
                {
                    continue;
                }
                let is_sys = section == "sys";
                let source = if is_sys {
                    if current_file.is_empty() {
                        "/etc/crontab".into()
                    } else {
                        current_file.clone()
                    }
                } else {
                    "crontab".into()
                };
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if line.starts_with('@') {
                    let cmd_start = if is_sys { 2 } else { 1 };
                    if tokens.len() > cmd_start {
                        let schedule = tokens[0].to_string();
                        let human = describe_cron_schedule(&schedule);
                        let command = tokens[cmd_start..].join(" ");
                        jobs.push(CronJob {
                            source,
                            schedule,
                            human,
                            command,
                            next_run: None,
                            last_run: None,
                        });
                    }
                } else {
                    // 5 schedule fields (+ user field in /etc/crontab & /etc/cron.d)
                    let cmd_start = if is_sys { 6 } else { 5 };
                    if tokens.len() > cmd_start {
                        let schedule = tokens[0..5].join(" ");
                        let human = describe_cron_schedule(&schedule);
                        let command = tokens[cmd_start..].join(" ");
                        jobs.push(CronJob {
                            source,
                            schedule,
                            human,
                            command,
                            next_run: None,
                            last_run: None,
                        });
                    }
                }
            }
            "timers" => {
                // Columns: NEXT  LEFT  LAST  PASSED  UNIT  ACTIVATES
                // Extract the `.timer` token and optional `.service` activates token from the end.
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if let Some(unit_pos) = tokens.iter().rposition(|t| t.ends_with(".timer")) {
                    let unit = tokens[unit_pos];
                    let activates = tokens.get(unit_pos + 1).copied().unwrap_or(unit);
                    let next_run = if tokens.len() >= 3 && tokens[0] != "n/a" && tokens[0] != "-" {
                        Some(format!("{} {}", tokens[1], tokens[2]))
                    } else {
                        None
                    };
                    jobs.push(CronJob {
                        source: "systemd-timer".into(),
                        schedule: unit.to_string(),
                        human: next_run
                            .as_ref()
                            .map(|n| format!("Next: {n}"))
                            .unwrap_or_else(|| "Timer".into()),
                        command: activates.to_string(),
                        next_run,
                        last_run: None,
                    });
                }
            }
            _ => {}
        }
    }
    CronSummary {
        available: true,
        jobs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_container_and_unit_identifiers() {
        assert!(valid_container_id("a1b2c3d4e5f6"));
        assert!(valid_container_id("termoak-server_1.prod"));
        assert!(!valid_container_id(""));
        assert!(!valid_container_id("-rf"));
        assert!(!valid_container_id("web; rm -rf /"));
        assert!(!valid_container_id("$(whoami)"));

        assert!(valid_unit_name("nginx.service"));
        assert!(valid_unit_name("postgresql@16-main.service"));
        assert!(!valid_unit_name(""));
        assert!(!valid_unit_name("--help"));
        assert!(!valid_unit_name("nginx.service && id"));
    }

    #[test]
    fn parses_docker_and_systemd_outputs() {
        let docker = parse_docker_list(
            "===RUNTIME===\ndocker\n===OUT===\nabc123\tnginx\tnginx:1.27\trunning\tUp 3 days\t0.0.0.0:80->80/tcp\t2026-01-01\n",
            "",
            0,
        );
        assert!(docker.available);
        assert_eq!(docker.runtime.as_deref(), Some("docker"));
        assert_eq!(docker.containers.len(), 1);
        assert_eq!(docker.containers[0].name, "nginx");
        assert_eq!(docker.containers[0].state, "running");

        let sd = parse_systemd_list(
            "===OK===\nnginx.service loaded active running A high performance web server\nfailed.service loaded failed failed Broken daemon\n",
            "",
            0,
        );
        assert!(sd.available);
        assert_eq!(sd.units.len(), 2);
        assert_eq!(sd.units[0].name, "nginx.service");
        assert_eq!(sd.units[0].description, "A high performance web server");
        assert_eq!(sd.units[1].active_state, "failed");
    }

    #[test]
    fn parses_listening_ports_firewall_and_cron() {
        let ss_out = "===TOOL===\nss\n===OUT===\n\
tcp   LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=912,fd=5))\n\
tcp   LISTEN 0 511 [::]:443 [::]:* users:((\"caddy\",pid=420,fd=7))\n\
udp   UNCONN 0 0   127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=201,fd=13))\n";
        let ports = parse_ports_output(ss_out, "", 0);
        assert!(ports.available);
        assert_eq!(ports.tool.as_deref(), Some("ss"));
        assert_eq!(ports.ports.len(), 3);
        assert_eq!(ports.ports[0].port, 53);
        assert!(ports.ports[0].local_only);
        assert_eq!(ports.ports[1].port, 443);
        assert_eq!(ports.ports[1].proto, "tcp6");
        assert!(!ports.ports[1].local_only);
        assert_eq!(ports.ports[2].port, 5432);
        assert_eq!(ports.ports[2].process, "postgres");
        assert_eq!(ports.ports[2].pid, Some(912));
        assert!(ports.ports[2].local_only);

        let ufw_out = "===BACKEND===\nufw\n===OUT===\n\
Status: active\n\n\
To                         Action      From\n\
--                         ------      ----\n\
22/tcp                     ALLOW       Anywhere\n\
80,443/tcp                 ALLOW       10.0.0.0/8\n";
        let fw = parse_firewall_output(ufw_out);
        assert!(fw.available);
        assert!(fw.active);
        assert_eq!(fw.backend.as_deref(), Some("ufw"));
        assert_eq!(fw.rules.len(), 2);
        assert_eq!(fw.rules[0].target, "22/tcp");
        assert_eq!(fw.rules[1].source, "10.0.0.0/8");

        assert_eq!(describe_cron_schedule("30 3 * * *"), "Daily at 03:30");
        assert_eq!(describe_cron_schedule("*/5 * * * *"), "Every 5 min");
        assert_eq!(describe_cron_schedule("@reboot"), "On boot");

        let cron_out = "===USERCRON===\n\
PATH=/usr/bin\n\
*/15 * * * * /usr/local/bin/backup.sh\n\
===SYSCRON===\n\
===FILE:/etc/cron.d/certbot===\n\
0 3 * * * root certbot renew -q\n\
===TIMERS===\n\
Mon 2026-12-21 03:30:00 UTC  6h left  Sun 2026-12-20 03:30:00 UTC  17h ago  termoak-backup.timer  termoak-backup.service\n";
        let cron = parse_cron_output(cron_out);
        assert!(cron.available);
        assert_eq!(cron.jobs.len(), 3);
        assert_eq!(cron.jobs[0].human, "Every 15 min");
        assert_eq!(cron.jobs[1].source, "/etc/cron.d/certbot");
        assert_eq!(cron.jobs[1].command, "certbot renew -q");
        assert_eq!(cron.jobs[2].source, "systemd-timer");
        assert_eq!(cron.jobs[2].schedule, "termoak-backup.timer");
    }
}
