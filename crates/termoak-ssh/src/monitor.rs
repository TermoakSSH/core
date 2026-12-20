//! Agentless live server metrics collected over an existing SSH connection.
//!
//! Runs a single read-only POSIX shell command reading `/proc`, `df`, and `ps`
//! (no remote agent required), returning structured CPU, RAM, swap, disk,
//! load average, network byte counters, and top processes.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::Connection;
use crate::error::Result;
use crate::exec::ExecOptions;

/// Snapshot of a remote host's live system metrics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostMetrics {
    pub collected_at_ms: i64,
    pub hostname: String,
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_1: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_5: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_15: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_avail_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_used_bytes: Option<u64>,
    /// Cumulative received bytes across non-loopback interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_rx_bytes: Option<u64>,
    /// Cumulative transmitted bytes across non-loopback interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_tx_bytes: Option<u64>,
    #[serde(default)]
    pub disks: Vec<DiskUsage>,
    #[serde(default)]
    pub top_processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub filesystem: String,
    pub mount: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_percent: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub user: String,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub command: String,
}

/// Read-only POSIX shell script collecting all metrics in a single SSH exec.
/// Uses a short 0.25s interval between two `/proc/stat` samples to compute
/// instantaneous CPU utilization without requiring `top` or `mpstat`.
const METRICS_SCRIPT: &str = r#"sh -c '
printf "===HOST===\n"
hostname 2>/dev/null || uname -n 2>/dev/null || true
printf "===OS===\n"
if [ -r /etc/os-release ]; then
  sed -n "s/^PRETTY_NAME=//p" /etc/os-release | head -n1 | tr -d "\""
else
  uname -sr 2>/dev/null || true
fi
printf "===UPTIME===\n"
cat /proc/uptime 2>/dev/null || true
printf "===CORES===\n"
nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || true
printf "===LOAD===\n"
cat /proc/loadavg 2>/dev/null || uptime 2>/dev/null || true
printf "===CPU1===\n"
head -n1 /proc/stat 2>/dev/null || true
printf "===MEM===\n"
cat /proc/meminfo 2>/dev/null || true
printf "===NET===\n"
cat /proc/net/dev 2>/dev/null || true
printf "===DF===\n"
df -kP 2>/dev/null || df -k 2>/dev/null || true
printf "===PS===\n"
ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu 2>/dev/null | head -n 9 || ps -eo pid,user,pcpu,pmem,comm 2>/dev/null | head -n 9 || true
if [ -r /proc/stat ]; then
  sleep 0.25 2>/dev/null || sleep 1
  printf "===CPU2===\n"
  head -n1 /proc/stat 2>/dev/null || true
fi
'"#;

/// Collects live metrics over an open SSH connection (no agent needed).
pub async fn collect_metrics(conn: &Connection) -> Result<HostMetrics> {
    let opts = ExecOptions {
        timeout: Duration::from_secs(8),
        max_output: 128 * 1024,
        ..Default::default()
    };
    let out = conn.exec(METRICS_SCRIPT, &opts).await?;
    let now = termoak_core::time::now_ms();
    Ok(parse_metrics(&out.stdout_text(), now))
}

fn parse_cpu_line(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = parts.filter_map(|s| s.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total: u64 = vals.iter().copied().sum();
    Some((idle, total))
}

fn skipped_fs(fs: &str, mount: &str) -> bool {
    matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "udev"
            | "overlay"
            | "squashfs"
            | "efivarfs"
            | "none"
            | "shm"
            | "cgroup"
            | "cgroup2"
    ) || mount.starts_with("/snap/")
        || mount.starts_with("/run")
        || mount.starts_with("/dev")
        || mount.starts_with("/sys")
        || mount.starts_with("/proc")
        || mount == "/boot/efi"
}

/// Parses the stdout of [`METRICS_SCRIPT`] into structured [`HostMetrics`].
pub fn parse_metrics(stdout: &str, collected_at_ms: i64) -> HostMetrics {
    let mut m = HostMetrics {
        collected_at_ms,
        ..Default::default()
    };
    let mut section = "";
    let mut cpu1: Option<(u64, u64)> = None;
    let mut cpu2: Option<(u64, u64)> = None;
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: Option<u64> = None;
    let mut mem_buffers_kb: u64 = 0;
    let mut mem_cached_kb: u64 = 0;
    let mut swap_total_kb: Option<u64> = None;
    let mut swap_free_kb: Option<u64> = None;
    let mut rx_sum: u64 = 0;
    let mut tx_sum: u64 = 0;
    let mut saw_net = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(tag) = line.strip_prefix("===").and_then(|s| s.strip_suffix("===")) {
            section = tag;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match section {
            "HOST" if m.hostname.is_empty() => m.hostname = line.to_string(),
            "OS" if m.os.is_empty() => m.os = line.to_string(),
            "UPTIME" if m.uptime_secs.is_none() => {
                if let Some(first) = line.split_whitespace().next()
                    && let Ok(secs) = first.parse::<f64>()
                {
                    m.uptime_secs = Some(secs.max(0.0) as u64);
                }
            }
            "CORES" if m.cpu_cores.is_none() => {
                if let Ok(n) = line.parse::<u32>()
                    && n > 0
                {
                    m.cpu_cores = Some(n);
                }
            }
            "LOAD" if m.load_1.is_none() => {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3
                    && let (Ok(l1), Ok(l5), Ok(l15)) = (
                        parts[0].parse::<f32>(),
                        parts[1].parse::<f32>(),
                        parts[2].parse::<f32>(),
                    )
                {
                    m.load_1 = Some(l1);
                    m.load_5 = Some(l5);
                    m.load_15 = Some(l15);
                } else if let Some(ix) = line.find("load average:") {
                    let nums: Vec<f32> = line[ix + 13..]
                        .split([',', ' '])
                        .filter_map(|s| s.trim().parse::<f32>().ok())
                        .collect();
                    if nums.len() >= 3 {
                        m.load_1 = Some(nums[0]);
                        m.load_5 = Some(nums[1]);
                        m.load_15 = Some(nums[2]);
                    }
                }
            }
            "CPU1" if cpu1.is_none() => cpu1 = parse_cpu_line(line),
            "CPU2" if cpu2.is_none() => cpu2 = parse_cpu_line(line),
            "MEM" => {
                if let Some((k, rest)) = line.split_once(':')
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                {
                    match k.trim() {
                        "MemTotal" => mem_total_kb = Some(kb),
                        "MemAvailable" => mem_avail_kb = Some(kb),
                        "MemFree" => mem_free_kb = Some(kb),
                        "Buffers" => mem_buffers_kb = kb,
                        "Cached" => mem_cached_kb = kb,
                        "SwapTotal" => swap_total_kb = Some(kb),
                        "SwapFree" => swap_free_kb = Some(kb),
                        _ => {}
                    }
                }
            }
            "NET" => {
                if let Some((iface, rest)) = line.split_once(':') {
                    let name = iface.trim();
                    if name == "lo" || name.is_empty() {
                        continue;
                    }
                    let cols: Vec<u64> = rest
                        .split_whitespace()
                        .filter_map(|v| v.parse::<u64>().ok())
                        .collect();
                    if cols.len() >= 9 {
                        rx_sum = rx_sum.saturating_add(cols[0]);
                        tx_sum = tx_sum.saturating_add(cols[8]);
                        saw_net = true;
                    }
                }
            }
            "DF" => {
                if line.starts_with("Filesystem") {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 6
                    && let (Ok(total_k), Ok(used_k), Ok(avail_k)) = (
                        cols[1].parse::<u64>(),
                        cols[2].parse::<u64>(),
                        cols[3].parse::<u64>(),
                    )
                {
                    let fs = cols[0];
                    let mount = cols[5..].join(" ");
                    if total_k == 0 || skipped_fs(fs, &mount) {
                        continue;
                    }
                    let pct = cols[4]
                        .trim_end_matches('%')
                        .parse::<f32>()
                        .unwrap_or_else(|_| (used_k as f32 / total_k as f32) * 100.0);
                    m.disks.push(DiskUsage {
                        filesystem: fs.to_string(),
                        mount,
                        total_bytes: total_k.saturating_mul(1024),
                        used_bytes: used_k.saturating_mul(1024),
                        avail_bytes: avail_k.saturating_mul(1024),
                        used_percent: pct.clamp(0.0, 100.0),
                    });
                }
            }
            "PS" => {
                if line.starts_with("PID") {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5
                    && let (Ok(pid), Ok(cpu), Ok(mem)) = (
                        cols[0].parse::<u32>(),
                        cols[2].parse::<f32>(),
                        cols[3].parse::<f32>(),
                    )
                {
                    let cmd = cols[4..].join(" ");
                    if m.top_processes.len() < 8 {
                        m.top_processes.push(ProcessInfo {
                            pid,
                            user: cols[1].to_string(),
                            cpu_percent: cpu,
                            mem_percent: mem,
                            command: cmd,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if let (Some((idle1, tot1)), Some((idle2, tot2))) = (cpu1, cpu2) {
        let d_tot = tot2.saturating_sub(tot1);
        let d_idle = idle2.saturating_sub(idle1);
        if d_tot > 0 {
            let busy = d_tot.saturating_sub(d_idle) as f32 / d_tot as f32 * 100.0;
            m.cpu_percent = Some((busy * 10.0).round() / 10.0);
        }
    }

    if let Some(total_kb) = mem_total_kb {
        let avail_kb = mem_avail_kb.unwrap_or_else(|| {
            mem_free_kb
                .unwrap_or(0)
                .saturating_add(mem_buffers_kb)
                .saturating_add(mem_cached_kb)
        });
        let used_kb = total_kb.saturating_sub(avail_kb);
        m.mem_total_bytes = Some(total_kb.saturating_mul(1024));
        m.mem_avail_bytes = Some(avail_kb.saturating_mul(1024));
        m.mem_used_bytes = Some(used_kb.saturating_mul(1024));
    }
    if let Some(st) = swap_total_kb {
        let sf = swap_free_kb.unwrap_or(0);
        m.swap_total_bytes = Some(st.saturating_mul(1024));
        m.swap_used_bytes = Some(st.saturating_sub(sf).saturating_mul(1024));
    }
    if saw_net {
        m.net_rx_bytes = Some(rx_sum);
        m.net_tx_bytes = Some(tx_sum);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_metrics_snapshot() {
        let sample = r#"===HOST===
prod-web-01
===OS===
Ubuntu 24.04.2 LTS
===UPTIME===
86412.55 340000.12
===CORES===
4
===LOAD===
0.42 0.35 0.28 1/312 9812
===CPU1===
cpu  1000 0 500 8000 500 0 0 0 0 0
===MEM===
MemTotal:       16384000 kB
MemFree:         2000000 kB
MemAvailable:    8192000 kB
SwapTotal:       2097152 kB
SwapFree:        1572864 kB
===NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0
  eth0: 10485760 5000 0 0 0 0 0 0 2097152 3000 0 0 0 0 0 0
===DF===
Filesystem     1024-blocks      Used Available Capacity Mounted on
tmpfs              1638400      1200   1637200       1% /run
/dev/sda1        104857600  41943040  62914560      40% /
/dev/sdb1        209715200 104857600 104857600      50% /data
===PS===
  PID USER     %CPU %MEM COMMAND
 1234 postgres 18.5  6.2 postgres
 2048 nginx     2.1  0.8 nginx
===CPU2===
cpu  1200 0 550 8700 550 0 0 0 0 0
"#;
        let m = parse_metrics(sample, 1_700_000_000_000);
        assert_eq!(m.hostname, "prod-web-01");
        assert_eq!(m.os, "Ubuntu 24.04.2 LTS");
        assert_eq!(m.uptime_secs, Some(86412));
        assert_eq!(m.cpu_cores, Some(4));
        // Delta total = 1000 (11000 - 10000), delta idle = 750 (9250 - 8500) -> 25.0%
        assert_eq!(m.cpu_percent, Some(25.0));
        assert_eq!(m.load_1, Some(0.42));
        assert_eq!(m.mem_total_bytes, Some(16384000 * 1024));
        assert_eq!(m.mem_used_bytes, Some(8192000 * 1024));
        assert_eq!(m.swap_used_bytes, Some(524288 * 1024));
        assert_eq!(m.net_rx_bytes, Some(10485760));
        assert_eq!(m.net_tx_bytes, Some(2097152));
        assert_eq!(m.disks.len(), 2);
        assert_eq!(m.disks[0].mount, "/");
        assert_eq!(m.disks[0].used_percent, 40.0);
        assert_eq!(m.top_processes.len(), 2);
        assert_eq!(m.top_processes[0].command, "postgres");
    }
}
