//! Built-in AI profiles (sysadmin workflows with a tuned hint and default
//! permission mode). Clients can offer them as 1-click presets in Copilot and
//! New Task.

use serde::{Deserialize, Serialize};

use crate::policy::PermissionMode;

/// A reusable sysadmin AI profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiProfile {
    pub id: String,
    pub label: String,
    pub description: String,
    /// Suggested permission mode (`read_only`, `ask`, `confirm`, `auto`).
    pub default_mode: String,
    /// Short instruction injected into the task context.
    pub system_hint: String,
    /// Starter prompt pre-filled when the user clicks the profile with an empty box.
    pub starter_prompt: String,
}

impl AiProfile {
    pub fn permission_mode(&self) -> PermissionMode {
        PermissionMode::parse(&self.default_mode).unwrap_or(PermissionMode::Ask)
    }
}

/// Built-in profiles offered by the server and local desktop engine.
pub fn builtin_profiles() -> Vec<AiProfile> {
    vec![
        AiProfile {
            id: "security_audit".into(),
            label: "Security audit".into(),
            description: "Inspect open ports, SSH config, failed logins, users and pending security updates.".into(),
            default_mode: "read_only".into(),
            system_hint: "Act as a Linux security auditor. Inspect listening ports (ss -tulpn), SSH configuration (/etc/ssh/sshd_config), recent failed logins, sudoers/users, firewall status and pending security updates. Report findings grouped by severity (High/Medium/Low) with concrete remediation commands.".into(),
            starter_prompt: "Run a quick read-only security audit on this server and summarize the top risks.".into(),
        },
        AiProfile {
            id: "web_logs".into(),
            label: "Web & Nginx logs".into(),
            description: "Diagnose 5xx/4xx errors, upstream timeouts and slow requests in Nginx/Caddy/Apache.".into(),
            default_mode: "read_only".into(),
            system_hint: "Focus on web server and reverse proxy diagnostics (Nginx, Caddy, Apache, HAProxy). Check error/access logs, upstream reachability, TLS cert expiry and config syntax (nginx -t / caddy validate). Quote the exact error lines and suggest the minimal fix.".into(),
            starter_prompt: "Check the web server logs for recent 5xx errors or timeouts and explain the root cause.".into(),
        },
        AiProfile {
            id: "docker_diag".into(),
            label: "Docker diagnostics".into(),
            description: "Inspect unhealthy/restarting containers, recent logs, resource limits and disk usage.".into(),
            default_mode: "read_only".into(),
            system_hint: "Focus on Docker / container diagnostics. Inspect `docker ps -a`, restarting or unhealthy containers, OOM kills (`docker inspect`), recent container logs (`--tail`), and `docker system df`. Summarize issues clearly before proposing any restart or cleanup.".into(),
            starter_prompt: "Inspect running and failed Docker containers, resource usage, and recent errors.".into(),
        },
        AiProfile {
            id: "disk_cleanup".into(),
            label: "Disk & cleanup".into(),
            description: "Find what fills the disk (logs, Docker, caches, old kernels) and propose safe cleanup.".into(),
            default_mode: "ask".into(),
            system_hint: "Focus on disk space analysis and safe cleanup. Check `df -h`, inodes (`df -i`), largest directories (`du -xh --max-depth=2`), journald size, Docker build cache/images, and package caches. Always ask before deleting anything and show how much space each action frees.".into(),
            starter_prompt: "Find what is using the most disk space and suggest safe ways to free room.".into(),
        },
        AiProfile {
            id: "systemd_debug".into(),
            label: "Systemd service debug".into(),
            description: "Investigate failed systemd units, crash loops and recent journalctl logs.".into(),
            default_mode: "ask".into(),
            system_hint: "Focus on systemd diagnostics. Check `systemctl --failed`, unit status, recent `journalctl -u <unit> -n 80 --no-pager`, environment files and permissions. Explain why the unit failed before suggesting restarts or unit edits.".into(),
            starter_prompt: "Check failed systemd services and recent journal errors, and help me fix them.".into(),
        },
    ]
}

/// Looks up a built-in profile by its stable `id`.
pub fn profile_by_id(id: &str) -> Option<AiProfile> {
    let clean = id.trim();
    builtin_profiles().into_iter().find(|p| p.id == clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_are_unique_and_valid() {
        let profiles = builtin_profiles();
        assert_eq!(profiles.len(), 5);
        for p in &profiles {
            assert!(!p.id.is_empty());
            assert!(!p.system_hint.is_empty());
            assert!(profile_by_id(&p.id).is_some());
        }
        assert!(profile_by_id("unknown").is_none());
    }
}
