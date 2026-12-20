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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsSnapshot {
    pub docker: DockerSummary,
    pub systemd: SystemdSummary,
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

/// Fetches both Docker containers and `systemd` services for a host.
pub async fn list_ops(conn: &Connection) -> Result<OpsSnapshot> {
    let (docker, systemd) = tokio::join!(list_docker(conn), list_systemd(conn));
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
}
