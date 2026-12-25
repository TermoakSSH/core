//! The typed server calls against a fake server: what they send and how
//! they read the answers (typed AI, per-account calls, server SFTP,
//! cancellable downloads).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::runtime::block_on;
use crate::*;

/// A request the fake server got.
#[derive(Debug, Clone)]
struct Req {
    method: String,
    /// Path with the query.
    path: String,
    body: Vec<u8>,
}

impl Req {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

/// What it answers.
enum Resp {
    Json(u16, Value),
    Bytes(Vec<u8>),
    /// Says `len` bytes, sends 1 KiB and stalls (a slow download).
    Stall(usize),
}

type Handler = Arc<dyn Fn(&Req) -> Resp + Send + Sync>;

struct Fake {
    url: String,
    seen: Arc<Mutex<Vec<Req>>>,
}

impl Fake {
    fn last(&self, method: &str, prefix: &str) -> Req {
        self.seen
            .lock()
            .iter()
            .rev()
            .find(|r| r.method == method && r.path.starts_with(prefix))
            .cloned()
            .unwrap_or_else(|| panic!("no {method} {prefix}: {:?}", self.seen.lock()))
    }
}

const USER_ID: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b00";

fn user(locale: &str) -> Value {
    json!({
        "id": USER_ID, "email": "ana@example.com", "name": "Ana",
        "is_admin": false, "disabled": false, "totp_enabled": false,
        "created_at": 1, "email_verified": true, "locale": locale,
    })
}

/// Sign-in answers, then `handler`.
fn fake_server(handler: impl Fn(&Req) -> Option<Resp> + Send + Sync + 'static) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Req>>> = Arc::default();
    let handler: Handler = Arc::new(move |r: &Req| {
        if let Some(resp) = handler(r) {
            return resp;
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/api/v1/auth/login") => Resp::Json(
                200,
                json!({"user": user("en"), "verification_required": false, "tokens": {
                    "access_token": "at", "access_expires_at": i64::MAX,
                    "refresh_token": "rt", "refresh_expires_at": i64::MAX,
                    "device_id": "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b01",
                }}),
            ),
            ("GET", "/api/v1/info") => Resp::Json(200, json!({"features": {}})),
            _ => Resp::Json(
                404,
                json!({"error": {"code": "not_found", "message": "not here"}}),
            ),
        }
    });
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let (handler, log) = (handler.clone(), log.clone());
            std::thread::spawn(move || serve(stream, handler, log));
        }
    });
    Fake { url, seen }
}

fn serve(stream: TcpStream, handler: Handler, log: Arc<Mutex<Vec<Req>>>) {
    let mut out = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((name, value)) = h.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0; len];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let req = Req { method, path, body };
        let resp = handler(&req);
        log.lock().push(req);
        let (status, ctype, bytes, stall) = match resp {
            Resp::Json(s, v) => (s, "application/json", v.to_string().into_bytes(), None),
            Resp::Bytes(b) => (200, "application/octet-stream", b, None),
            Resp::Stall(n) => (200, "application/octet-stream", vec![b'x'; 1024], Some(n)),
        };
        let head = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\n\r\n",
            stall.unwrap_or(bytes.len())
        );
        if out.write_all(head.as_bytes()).is_err() || out.write_all(&bytes).is_err() {
            return;
        }
        let _ = out.flush();
        if stall.is_some() {
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
    }
}

fn signed_in(fake: &Fake) -> (tempfile::TempDir, Arc<TermoakCore>) {
    let dir = tempfile::tempdir().unwrap();
    let core = TermoakCore::new(
        dir.path().to_string_lossy().into_owned(),
        generate_vault_key(),
    )
    .unwrap();
    block_on(core.login(
        fake.url.clone(),
        "ana@example.com".into(),
        "pw".into(),
        None,
    ))
    .unwrap();
    (dir, core)
}

const TASK: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b10";
const APPROVAL: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b11";
const HOST: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b12";
const GROUP: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b13";
const TEAM: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b14";
const SNIPPET: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b15";

fn task_json() -> Value {
    json!({
        "id": TASK, "title": "Disk", "prompt": "free space", "status": "waiting_approval",
        "mode": "ask", "provider": "claude", "host_ids": [HOST], "created_at": 1,
        "updated_at": 2, "cost_micros": 5, "fan_out": true, "plan_first": true,
        "group_id": GROUP, "tag": "web", "parent_id": null,
        "plan": {"text": "1. look\n2. clean", "approved": true, "edited": true},
        "steps": [{"call_id": "c1", "tool": "run_command", "host": "web-1",
                   "command": "df -h", "ok": true, "at": 9}],
        "hosts": [{"host_id": HOST, "label": "web-1", "task_id": TASK, "status": "running",
                   "summary": "ok", "duration_ms": 1200, "cost_micros": 3,
                   "pending_approvals": 1}],
        "pending_approvals": [{
            "id": APPROVAL, "task_id": TASK, "tool": "run_command",
            "input": {"command": "rm -rf /var/cache/app/*"}, "summary": "rm",
            "status": "pending", "created_at": 3,
            "preview": {"kind": "command", "host": "web-1", "command": "rm -rf /var/cache/app/*",
                        "risk": "high", "reasons": [{"code": "rm_rf", "text": "recursive forced delete"}],
                        "explanation": "Free disk space", "editable": true}
        }, {
            "id": APPROVAL, "task_id": TASK, "tool": "write_file", "input": {},
            "summary": "write", "status": "pending", "created_at": 4,
            "preview": {"kind": "file", "path": "/etc/app.conf", "diff": "--- a\n+++ b\n",
                        "diff_truncated": true, "added": 3, "removed": 1, "new_file": false,
                        "risk": "medium"}
        }, {
            "id": APPROVAL, "task_id": TASK, "tool": "run_command", "input": {},
            "summary": "old server", "status": "pending", "created_at": 5
        }],
    })
}

#[test]
fn typed_ai_calls() {
    let fake = fake_server(|r| {
        Some(match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/api/v1/ai/tasks") => Resp::Json(200, task_json()),
            ("GET", p) if p == format!("/api/v1/ai/tasks/{TASK}") => Resp::Json(200, task_json()),
            ("DELETE", p) if p == format!("/api/v1/ai/tasks/{TASK}") => {
                Resp::Json(200, json!({"ok": true}))
            }
            ("POST", p) if p.contains("/approvals/") => Resp::Json(200, json!({"ok": true})),
            ("GET", p) if p.ends_with("/runbook") => Resp::Json(
                200,
                json!({"name": "Disk", "description": "d", "script": "df -h {{host}}",
                       "variables": ["host"], "steps": 2}),
            ),
            ("POST", p) if p.ends_with("/runbook") => Resp::Json(
                200,
                json!({"id": SNIPPET, "name": "Disk", "script": "df -h", "description": "",
                       "tags": ["ai", "runbook"], "owner_id": USER_ID, "rev": 1,
                       "updated_at": 7, "deleted": false, "has_secret": false,
                       "sync_mode": "synced"}),
            ),
            ("GET", "/api/v1/ai/providers") => Resp::Json(
                200,
                json!({"default": "claude", "fallback": ["gpt"], "default_mode": "confirm",
                       "providers": [{"key": "claude", "label": "Claude", "driver": "anthropic",
                         "available": false, "hidden": false, "default_model": "claude-opus-5",
                         "models": ["claude-opus-5"], "subscription": false,
                         "reason": "add your key", "reason_code": "own_key_required",
                         "accepts_own_key": true, "uses_own_key": false}],
                       "profiles": [{"id": "web_logs", "label": "Web logs", "description": "d",
                         "default_mode": "read_only", "system_hint": "h",
                         "starter_prompt": "Check the logs"}]}),
            ),
            ("POST", p) if p.ends_with("/messages") || p.ends_with("/retry") => {
                let mut task = task_json();
                task["effort"] = json!("high");
                Resp::Json(200, task)
            }
            ("POST", "/api/v1/ai/suggest") => Resp::Json(
                200,
                json!({"command": "df -h", "explanation": "disk", "risk": "read",
                       "provider": "claude"}),
            ),
            ("POST", "/api/v1/ai/explain") => {
                Resp::Json(200, json!({"answer": "**full**", "provider": "gpt"}))
            }
            _ => return None,
        })
    });
    let (_dir, core) = signed_in(&fake);

    // New request fields, sent only when set.
    let task = block_on(core.create_ai_task(AiTaskRequest {
        prompt: "free space".into(),
        title: None,
        mode: None,
        provider: None,
        host_ids: vec![],
        session_id: None,
        effort: None,
        plan_first: true,
        group_id: Some(GROUP.into()),
        tag: Some(" web ".into()),
        fan_out: true,
        profile: Some(" web_logs ".into()),
    }))
    .unwrap();
    let body = fake.last("POST", "/api/v1/ai/tasks").json();
    assert_eq!(body["plan_first"], true);
    assert_eq!(body["fan_out"], true);
    assert_eq!(body["group_id"], GROUP);
    assert_eq!(body["tag"], "web");
    assert_eq!(body["profile"], "web_logs");
    block_on(core.create_ai_task(AiTaskRequest {
        prompt: "p".into(),
        title: None,
        mode: None,
        provider: None,
        host_ids: vec![],
        session_id: None,
        effort: None,
        plan_first: false,
        group_id: None,
        tag: None,
        fan_out: false,
        profile: None,
    }))
    .unwrap();
    let body = fake.last("POST", "/api/v1/ai/tasks").json();
    assert!(body.get("plan_first").is_none() && body.get("fan_out").is_none());
    assert!(body.get("group_id").is_none() && body.get("tag").is_none());
    assert!(body.get("profile").is_none());

    // The task: plan, steps, hosts and previews.
    assert!(task.fan_out && task.plan_first);
    assert_eq!(task.group_id.as_deref(), Some(GROUP));
    assert_eq!(task.tag.as_deref(), Some("web"));
    assert_eq!(task.parent_id, None);
    let plan = task.plan.clone().unwrap();
    assert!(plan.approved && plan.edited);
    assert_eq!(task.steps.len(), 1);
    assert_eq!(task.steps[0].command.as_deref(), Some("df -h"));
    assert!(task.steps[0].ok);
    assert_eq!(task.hosts.len(), 1);
    assert_eq!(task.hosts[0].status, AiTaskStatus::Running);
    assert_eq!(task.hosts[0].pending_approvals, 1);
    assert_eq!(task.hosts[0].duration_ms, Some(1200));
    let p = task.pending_approvals[0].preview.clone().unwrap();
    assert_eq!(p.kind, "command");
    assert_eq!(p.risk, AiRiskLevel::High);
    assert_eq!(p.reasons[0].code, "rm_rf");
    assert!(p.editable);
    assert_eq!(p.explanation.as_deref(), Some("Free disk space"));
    let f = task.pending_approvals[1].preview.clone().unwrap();
    assert_eq!(f.kind, "file");
    assert!(f.truncated && !f.new_file);
    assert_eq!((f.added, f.removed), (Some(3), Some(1)));
    assert_eq!(f.risk, AiRiskLevel::Medium);
    assert_eq!(task.pending_approvals[2].preview, None);

    // Going on with the same AI, with another one, and asking again.
    assert_eq!(task.effort, None);
    let next = block_on(core.send_ai_message(TASK.into(), "go on".into())).unwrap();
    assert_eq!(next.effort.as_deref(), Some("high"));
    let path = format!("/api/v1/ai/tasks/{TASK}/messages");
    assert_eq!(fake.last("POST", &path).json(), json!({"text": "go on"}));
    let choice = AiChoice {
        provider: Some("gpt::gpt-5".into()),
        effort: None,
    };
    block_on(core.send_ai_message_with(TASK.into(), "why?".into(), choice)).unwrap();
    assert_eq!(
        fake.last("POST", &path).json(),
        json!({"text": "why?", "provider": "gpt::gpt-5"})
    );
    let choice = AiChoice {
        provider: None,
        effort: Some(String::new()),
    };
    block_on(core.retry_ai_task(TASK.into(), choice)).unwrap();
    let path = format!("/api/v1/ai/tasks/{TASK}/retry");
    assert_eq!(fake.last("POST", &path).json(), json!({"effort": ""}));

    // Answering with an edit and a reason.
    block_on(core.decide_approval_with(
        TASK.into(),
        APPROVAL.into(),
        AiDecision {
            approve: true,
            always: false,
            edited: Some("  rm -rf /var/cache/app/tmp  ".into()),
            reason: Some("narrower".into()),
        },
    ))
    .unwrap();
    let d = fake.last("POST", "/api/v1/ai/tasks/").json();
    assert_eq!(
        d,
        json!({"approve": true, "always": false, "edited": "rm -rf /var/cache/app/tmp",
               "reason": "narrower"})
    );
    // A denial never carries an edit; empty texts are left out.
    let acc = core.account(core.current_account().unwrap().id).unwrap();
    block_on(acc.decide_approval_with(
        TASK.into(),
        APPROVAL.into(),
        AiDecision {
            approve: false,
            always: false,
            edited: Some("ls".into()),
            reason: Some("  ".into()),
        },
    ))
    .unwrap();
    let d = fake.last("POST", "/api/v1/ai/tasks/").json();
    assert_eq!(d, json!({"approve": false, "always": false}));

    // Runbooks.
    let rb = block_on(core.get_runbook(TASK.into())).unwrap();
    assert_eq!(rb.variables, vec!["host".to_string()]);
    assert_eq!(rb.steps, 2);
    let snippet = block_on(acc.save_runbook(TASK.into(), None, Some(" Disk ".into()))).unwrap();
    assert_eq!(snippet.id, SNIPPET);
    assert_eq!(snippet.tags, vec!["ai".to_string(), "runbook".to_string()]);
    assert_eq!(snippet.account_id, Some(acc.id()));
    assert_eq!(
        fake.last("POST", &format!("/api/v1/ai/tasks/{TASK}/runbook"))
            .json(),
        json!({"name": "Disk"})
    );
    assert!(matches!(
        block_on(core.save_runbook(TASK.into(), Some("nope".into()), None)),
        Err(TermoakError::Invalid(_))
    ));
    block_on(core.delete_ai_task(TASK.into())).unwrap();
    fake.last("DELETE", &format!("/api/v1/ai/tasks/{TASK}"));

    // Providers.
    let providers = block_on(acc.list_ai_providers()).unwrap();
    assert_eq!(providers.profiles[0].id, "web_logs");
    assert_eq!(
        providers.profiles[0].default_mode,
        AiPermissionMode::ReadOnly
    );
    assert_eq!(providers.default_provider.as_deref(), Some("claude"));
    assert_eq!(providers.fallback, vec!["gpt".to_string()]);
    assert_eq!(providers.default_mode, Some(AiPermissionMode::Confirm));
    assert_eq!(
        providers.providers[0].reason_code.as_deref(),
        Some("own_key_required")
    );
    assert!(providers.providers[0].accepts_own_key && !providers.providers[0].available);

    // Quick assistant: the screen's secrets stay on the device.
    let s = block_on(core.ai_suggest(
        "free disk".into(),
        Some(AiAssistContext {
            os: Some("ubuntu".into()),
            screen: Some("$ export API_TOKEN=supersecretvalue123\n$ df\n".into()),
            cwd: None,
        }),
        None,
    ))
    .unwrap();
    assert_eq!((s.command.as_str(), s.risk.as_str()), ("df -h", "read"));
    let sent = fake.last("POST", "/api/v1/ai/suggest").json();
    let screen = sent["context"]["screen"].as_str().unwrap();
    assert!(!screen.contains("supersecretvalue123"), "{screen}");
    assert!(screen.contains("[redacted]"));
    assert_eq!(sent["context"]["os"], "ubuntu");
    assert!(matches!(
        block_on(core.ai_suggest("  ".into(), None, None)),
        Err(TermoakError::Invalid(_))
    ));
    let e = block_on(acc.ai_explain("error 42".into(), Some("why?".into()), None, None)).unwrap();
    assert_eq!(
        (e.answer.as_str(), e.provider.as_str()),
        ("**full**", "gpt")
    );
    let sent = fake.last("POST", "/api/v1/ai/explain").json();
    assert_eq!(sent["question"], "why?");
    assert_eq!(sent["context"], Value::Null);
}

#[test]
fn account_calls_per_account() {
    let fake = fake_server(|r| {
        let team = json!({"id": TEAM, "name": "Ops", "role": "owner", "member_count": 1,
                          "created_at": 1, "created_by": USER_ID, "plan": "free"});
        let member = json!({"user_id": USER_ID, "email": "ana@example.com", "name": "Ana",
                            "role": "owner", "added_at": 1});
        Some(match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/v1/me") => Resp::Json(200, json!({"user": user("en")})),
            ("PATCH", "/api/v1/me") => Resp::Json(200, user("es")),
            ("GET", "/api/v1/me/2fa") => {
                Resp::Json(200, json!({"enabled": true, "recovery_codes_left": 7}))
            }
            ("POST", "/api/v1/push/register") => {
                Resp::Json(200, json!({"ok": true, "server_enabled": true}))
            }
            ("DELETE", "/api/v1/push/register") => Resp::Json(200, json!({"ok": true})),
            ("GET", "/api/v1/push") => Resp::Json(
                200,
                json!({"registered": true, "platform": "webpush", "endpoint": "https://ntfy.example/upX?up=1",
                       "preferences": {"kinds": {"ai_finished": false}, "when_online": false},
                       "server": {"webpush": true, "apns": false, "fcm": false, "vapid_public_key": "BKey"},
                       "kinds": ["ai_approval", "ai_finished"]}),
            ),
            ("PUT", "/api/v1/push/preferences") => {
                Resp::Json(200, json!({"preferences": r.json()}))
            }
            ("GET", "/api/v1/teams") => Resp::Json(200, json!([team])),
            ("GET", p) if p.ends_with("/invites") => Resp::Json(
                200,
                json!([{"id": GROUP, "email": "beto@example.com", "is_admin": false,
                        "team_id": TEAM, "team_role": "admin", "created_by": USER_ID,
                        "created_at": 1, "expires_at": 9, "used_by": null, "used_at": null,
                        "revoked": false}]),
            ),
            ("POST", p) if p.ends_with("/invites") => {
                if r.json()["email"] == "ana@example.com" {
                    Resp::Json(200, json!({"added": true, "members": [member]}))
                } else {
                    Resp::Json(
                        200,
                        json!({"added": false, "token": "aks_inv_x", "server": "https://s",
                               "url": "termoak://invite?server=https%3A%2F%2Fs&token=aks_inv_x",
                               "emailed": true,
                               "invite": {"id": GROUP, "email": "beto@example.com",
                                          "is_admin": false, "team_id": TEAM,
                                          "team_role": "member", "created_by": USER_ID,
                                          "created_at": 1, "expires_at": 9, "used_by": null,
                                          "used_at": null, "revoked": false}}),
                    )
                }
            }
            ("DELETE", p) if p.contains("/invites/") => Resp::Json(200, json!({"ok": true})),
            _ => return None,
        })
    });
    let (_dir, core) = signed_in(&fake);
    let acc = core.account(core.current_account().unwrap().id).unwrap();

    assert_eq!(
        block_on(acc.current_user()).unwrap().email,
        "ana@example.com"
    );
    assert_eq!(block_on(acc.set_locale("es".into())).unwrap().locale, "es");
    assert_eq!(fake.last("PATCH", "/api/v1/me").json()["locale"], "es");
    let tf = block_on(acc.two_factor_status()).unwrap();
    assert!(tf.enabled);
    assert_eq!(tf.recovery_codes_left, 7);
    assert!(block_on(acc.register_push_token(PushPlatform::Fcm, " tok ".into(), false)).unwrap());
    assert_eq!(
        fake.last("POST", "/api/v1/push/register").json(),
        json!({"platform": "fcm", "token": "tok", "sandbox": false})
    );
    block_on(acc.unregister_push_token()).unwrap();
    fake.last("DELETE", "/api/v1/push/register");
    // UnifiedPush: the endpoint with its Web Push keys.
    let keys = webpush_generate_keys();
    assert!(
        block_on(acc.register_web_push(
            " https://ntfy.example/upX?up=1 ".into(),
            keys.p256dh.clone(),
            keys.auth.clone()
        ))
        .unwrap()
    );
    assert_eq!(
        fake.last("POST", "/api/v1/push/register").json(),
        json!({"platform": "webpush", "endpoint": "https://ntfy.example/upX?up=1",
               "keys": {"p256dh": keys.p256dh, "auth": keys.auth}})
    );
    assert!(
        block_on(acc.register_web_push("x".into(), keys.p256dh.clone(), keys.auth.clone()))
            .is_err()
    );
    let st = block_on(acc.push_status()).unwrap();
    assert!(st.registered && st.server_webpush);
    assert_eq!(st.platform.as_deref(), Some("webpush"));
    assert!(!st.preferences.kinds["ai_finished"]);
    assert!(st.preferences.kinds["ai_approval"]);
    let mut prefs = st.preferences.clone();
    prefs.kinds.insert("team_added".into(), false);
    prefs.when_online = true;
    let saved = block_on(acc.set_push_preferences(prefs)).unwrap();
    assert!(!saved.kinds["team_added"] && saved.when_online);
    let sent = fake.last("PUT", "/api/v1/push/preferences").json();
    assert_eq!(sent["kinds"]["team_added"], false);
    assert_eq!(sent["when_online"], true);
    let teams = block_on(acc.list_teams()).unwrap();
    assert_eq!(teams[0].role, Some(TeamRole::Owner));

    let invites = block_on(acc.list_team_invites(TEAM.into())).unwrap();
    assert_eq!(invites[0].team_role, Some(TeamRole::Admin));
    let added =
        block_on(acc.invite_to_team(TEAM.into(), "ana@example.com".into(), TeamRole::Member))
            .unwrap();
    assert!(added.added && added.invite.is_none());
    assert_eq!(added.members.len(), 1);
    let invited =
        block_on(core.invite_to_team(TEAM.into(), " beto@example.com ".into(), TeamRole::Admin))
            .unwrap();
    assert!(!invited.added && invited.emailed && invited.members.is_empty());
    let inv = invited.invite.unwrap();
    assert_eq!(inv.token, "aks_inv_x");
    assert!(inv.app_link.starts_with("termoak://invite"));
    assert_eq!(
        fake.last("POST", &format!("/api/v1/teams/{TEAM}/invites"))
            .json(),
        json!({"email": "beto@example.com", "role": "admin"})
    );
    block_on(acc.revoke_team_invite(TEAM.into(), GROUP.into())).unwrap();
    fake.last("DELETE", &format!("/api/v1/teams/{TEAM}/invites/{GROUP}"));

    // A signed-out account answers `NotLoggedIn` per account too.
    let dir = tempfile::tempdir().unwrap();
    let alone = TermoakCore::new(
        dir.path().to_string_lossy().into_owned(),
        generate_vault_key(),
    )
    .unwrap();
    assert!(matches!(
        block_on(alone.two_factor_status()),
        Err(TermoakError::NotLoggedIn(_))
    ));
}

#[test]
fn server_sftp_parity_and_cancel() {
    let fake = fake_server(|r| {
        let path = r.path.as_str();
        Some(match r.method.as_str() {
            "GET" if path.contains("/sftp/stat?") => Resp::Json(
                200,
                json!({"name": "app.conf", "path": "/etc/app.conf", "kind": "file",
                       "size": 12, "mode": 420, "mode_string": "-rw-r--r--",
                       "modified": 100}),
            ),
            "GET" if path.contains("big.bin") => Resp::Bytes(vec![1; 64]),
            "GET" if path.contains("slow.bin") => Resp::Stall(10 * 1024 * 1024),
            "GET" if path.contains("/sftp/download?") => Resp::Bytes(b"hello world\n".to_vec()),
            "POST" if path.contains("/sftp/upload?") => {
                Resp::Json(200, json!({"ok": true, "bytes": r.body.len()}))
            }
            "POST" if path.ends_with("/sftp/chmod") => Resp::Json(200, json!({"ok": true})),
            _ => return None,
        })
    });
    let (dir, core) = signed_in(&fake);
    let acc = core.account(core.current_account().unwrap().id).unwrap();

    let st = block_on(acc.server_sftp_stat(HOST.into(), "/etc/app.conf".into())).unwrap();
    assert_eq!((st.size, st.mode), (12, Some(0o644)));
    assert_eq!(st.kind, RemoteFileKind::File);
    assert!(
        fake.last("GET", &format!("/api/v1/hosts/{HOST}/sftp/stat"))
            .path
            .ends_with("path=%2Fetc%2Fapp.conf")
    );

    block_on(acc.server_sftp_chmod(HOST.into(), "/etc/app.conf".into(), 0o640)).unwrap();
    assert_eq!(
        fake.last("POST", &format!("/api/v1/hosts/{HOST}/sftp/chmod"))
            .json(),
        json!({"path": "/etc/app.conf", "mode": "640"})
    );
    assert!(matches!(
        block_on(acc.server_sftp_chmod(HOST.into(), "/x".into(), 0o17777)),
        Err(TermoakError::Invalid(_))
    ));

    let data = block_on(acc.server_sftp_read(HOST.into(), "/etc/app.conf".into(), 0)).unwrap();
    assert_eq!(data, b"hello world\n");
    assert!(matches!(
        block_on(acc.server_sftp_read(HOST.into(), "/big.bin".into(), 10)),
        Err(TermoakError::Invalid(_))
    ));
    let n = block_on(core.server_sftp_write(
        HOST.into(),
        "/etc/app.conf".into(),
        b"new content".to_vec(),
        None,
    ))
    .unwrap();
    assert_eq!(n, 11);
    let up = fake.last("POST", &format!("/api/v1/hosts/{HOST}/sftp/upload"));
    assert_eq!(up.body, b"new content");
    assert!(up.path.ends_with("path=%2Fetc%2Fapp.conf"));

    // Download with progress, then a slow one cancelled half way: no file,
    // no `.part`.
    let local = dir.path().join("got.txt");
    let n = block_on(acc.server_sftp_download(
        HOST.into(),
        "/etc/app.conf".into(),
        local.to_string_lossy().into_owned(),
        None,
        None,
    ))
    .unwrap();
    assert_eq!(n, 12);
    assert_eq!(std::fs::read(&local).unwrap(), b"hello world\n");

    struct CancelOnProgress(Arc<TransferHandle>);
    impl TransferListener for CancelOnProgress {
        fn on_progress(&self, _transferred: u64, _total: Option<u64>) {
            self.0.cancel();
        }
    }
    let cancel = TransferHandle::new();
    let slow = dir.path().join("slow.bin");
    let started = std::time::Instant::now();
    let err = block_on(core.server_sftp_download(
        HOST.into(),
        "/slow.bin".into(),
        slow.to_string_lossy().into_owned(),
        Some(Arc::new(CancelOnProgress(cancel.clone()))),
        None,
        Some(cancel.clone()),
    ))
    .err()
    .unwrap();
    assert!(matches!(err, TermoakError::Cancelled(_)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(cancel.is_cancelled());
    assert!(!slow.exists());
    assert!(!dir.path().join("slow.bin.part").exists());
}

#[test]
fn private_networks_live_in_accounts_and_hosts_keep_their_network() {
    let fake = fake_server(|r| {
        Some(match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/v1/me") => Resp::Json(200, json!({"user": user("en")})),
            ("DELETE", "/api/v1/me") => Resp::Json(
                409,
                json!({"error": {"code": "shared_vaults", "message": "you own shared vaults",
                                 "vaults": [{"id": GROUP, "name": "Ops", "members": 2}]}}),
            ),
            _ => return None,
        })
    });
    // Not signed in: networks cannot be saved on This device.
    let dir = tempfile::tempdir().unwrap();
    let alone = TermoakCore::new(
        dir.path().to_string_lossy().into_owned(),
        generate_vault_key(),
    )
    .unwrap();
    let net = PrivateNetwork {
        name: "Office".into(),
        kind: "wireguard".into(),
        wireguard: Some(WireguardSettings {
            addresses: vec![" 10.9.0.2/32 ".into()],
            peers: vec![WireguardPeer {
                public_key: "cGVlcg==".into(),
                endpoint: Some("vpn.example.com:51820".into()),
                allowed_ips: vec!["10.9.0.0/24".into()],
                persistent_keepalive: Some(25),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(matches!(
        alone.save_network(net.clone(), None),
        Err(TermoakError::Invalid(_))
    ));

    let (_dir, core) = signed_in(&fake);
    let saved = core
        .save_network(
            net,
            Some(NetworkSecrets {
                private_key: Some("cHJpdmF0ZQ==".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    assert!(saved.has_secrets);
    assert!(saved.account_id.is_some());
    assert_eq!(
        saved.wireguard.as_ref().unwrap().addresses,
        vec!["10.9.0.2/32".to_string()]
    );
    assert_eq!(core.list_networks(None).unwrap().len(), 1);
    let secrets = core.network_secrets(saved.id.clone(), None).unwrap();
    assert_eq!(secrets.private_key.as_deref(), Some("cHJpdmF0ZQ=="));
    // Keep the secrets on a plain edit.
    let mut renamed = saved.clone();
    renamed.name = "Office VPN".into();
    let renamed = core.save_network(renamed, None).unwrap();
    assert!(renamed.has_secrets);

    // Tailscale/Headscale: settings round trip (ephemeral included), bad
    // tags and bad auth keys are refused without echoing the key.
    let tail = PrivateNetwork {
        name: "Tailnet".into(),
        kind: "tailscale".into(),
        tailscale: Some(TailscaleSettings {
            control_url: Some("https://hs.example.com".into()),
            hostname: Some("termoak-office".into()),
            tags: vec![" tag:termoak ".into()],
            ephemeral: Some(false),
        }),
        ..Default::default()
    };
    let saved_tail = core
        .save_network(
            tail.clone(),
            Some(NetworkSecrets {
                auth_key: Some("hskey-auth-ok".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    let ts = saved_tail.tailscale.clone().unwrap();
    assert_eq!(ts.ephemeral, Some(false));
    assert_eq!(ts.tags, vec!["tag:termoak".to_string()]);
    let mut bad_tags = tail.clone();
    bad_tags.tailscale.as_mut().unwrap().tags = vec!["termoak".into()];
    assert!(matches!(
        core.save_network(bad_tags, None),
        Err(TermoakError::Invalid(_))
    ));
    match core.save_network(
        tail,
        Some(NetworkSecrets {
            auth_key: Some("hskey SECRET".into()),
            ..Default::default()
        }),
    ) {
        Err(TermoakError::Invalid(m)) => assert!(!m.contains("SECRET"), "{m}"),
        other => panic!("{other:?}"),
    }
    core.delete_network(saved_tail.id.clone(), None).unwrap();

    // A host in the same account with the network.
    let host = core
        .save_host(
            SshHost {
                id: String::new(),
                label: "nas".into(),
                address: "10.9.0.5".into(),
                group_id: None,
                tags: vec![],
                settings: HostSettings {
                    username: Some("root".into()),
                    network_id: Some(saved.id.clone()),
                    ..Default::default()
                },
                notes: String::new(),
                color: None,
                os: None,
                os_version: None,
                favorite: false,
                protocol: "ssh".into(),
                icon: None,
                sync_mode: None,
                has_password: false,
                updated_at: 0,
                account_id: saved.account_id.clone(),
                vault_id: None,
                access: None,
                secret_hidden: false,
                e2ee_locked: false,
            },
            SecretChange::Keep,
        )
        .unwrap();
    assert_eq!(host.settings.network_id.as_deref(), Some(saved.id.as_str()));
    // The fake server has no `networks` feature: never a direct connection.
    let auth: Arc<dyn AuthHandler> = Arc::new(NoAuth);
    let err = block_on(core.connect(host.id.clone(), auth, None, None))
        .err()
        .unwrap();
    assert!(
        matches!(err, TermoakError::NetworkUnavailable(_)),
        "{err:?}"
    );
    assert_eq!(
        api_error_info(err.to_string()).unwrap().code,
        "network_unavailable"
    );

    // This device cannot hold networks: a host moved there loses its
    // network (the network stays in the account), and a network cannot be
    // moved there.
    let moved = block_on(core.transfer(
        vec![ItemRef {
            account_id: host.account_id.clone(),
            id: host.id.clone(),
        }],
        None,
        None,
        TransferMode::Move,
        false,
    ))
    .unwrap();
    assert!(moved.moved.iter().all(|m| m.kind != "network"), "{moved:?}");
    assert!(
        moved
            .detached
            .iter()
            .any(|d| d.field == "settings.network_id"),
        "{moved:?}"
    );
    let local = core.get_host(host.id.clone(), None).unwrap();
    assert!(local.account_id.is_none());
    assert_eq!(local.settings.network_id, None);
    assert_eq!(core.list_networks(None).unwrap().len(), 1);
    assert!(matches!(
        block_on(core.transfer(
            vec![ItemRef {
                account_id: saved.account_id.clone(),
                id: saved.id.clone(),
            }],
            None,
            None,
            TransferMode::Move,
            false,
        )),
        Err(TermoakError::Invalid(_))
    ));

    core.delete_network(saved.id.clone(), None).unwrap();
    assert!(core.list_networks(None).unwrap().is_empty());

    // API errors carry status, code and details.
    let acc = core.account(core.current_account().unwrap().id).unwrap();
    let err = block_on(acc.api_delete("/api/v1/me".into())).err().unwrap();
    assert!(matches!(err, TermoakError::Conflict(_)), "{err:?}");
    let info = api_error_info(err.to_string()).unwrap();
    assert_eq!((info.status, info.code.as_str()), (409, "shared_vaults"));
    let details: Value = serde_json::from_str(&info.details_json).unwrap();
    assert_eq!(details["vaults"][0]["name"], "Ops");
}

/// Refuses every prompt.
struct NoAuth;

impl AuthHandler for NoAuth {
    fn on_host_key(&self, _: String, _: u32, _: String, _: String) -> bool {
        false
    }

    fn on_prompt(&self, _request: AuthRequest) -> Option<Vec<String>> {
        None
    }
}

#[test]
fn vault_recordings_download_and_forget_access() {
    const VAULT: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b11";
    const SESSION: &str = "0190a3a4-7b1c-7cc0-9c1b-6d5f3e2a1b22";
    let cast = b"{\"version\":2,\"width\":80,\"height\":24}\n[0.5,\"o\",\"hi\"]\n".to_vec();
    let body = cast.clone();
    let fake = fake_server(move |r| {
        Some(match (r.method.as_str(), r.path.as_str()) {
            ("GET", p) if p == format!("/api/v1/vaults/{VAULT}/recordings/{SESSION}") => {
                Resp::Bytes(body.clone())
            }
            _ => return None,
        })
    });
    let (dir, core) = signed_in(&fake);
    let acc = core.account(core.current_account().unwrap().id).unwrap();
    // An asciicast is not one JSON document: it is streamed to a file, not read with api_request.
    let local = dir.path().join("rec.cast");
    let n = block_on(acc.download_vault_recording(
        VAULT.into(),
        SESSION.into(),
        local.to_string_lossy().into_owned(),
        None,
        None,
    ))
    .unwrap();
    assert_eq!(n as usize, cast.len());
    assert_eq!(std::fs::read(&local).unwrap(), cast);
    fake.last(
        "GET",
        &format!("/api/v1/vaults/{VAULT}/recordings/{SESSION}"),
    );
    assert!(matches!(
        block_on(acc.download_vault_recording(
            "x".into(),
            SESSION.into(),
            "/tmp/x".into(),
            None,
            None
        )),
        Err(TermoakError::Invalid(_))
    ));
    // Forgetting the cached host answers and certificates never fails.
    acc.forget_access();
    core.forget_access();
}

#[test]
fn test_host_unlocked_sends_the_credentials() {
    let fake = fake_server(|r| {
        Some(match (r.method.as_str(), r.path.as_str()) {
            ("POST", p) if p.starts_with("/api/v1/hosts/") && p.contains("/test") => Resp::Json(
                200,
                json!({"ok": true, "latency_ms": 12, "fingerprint": "SHA256:x", "key_type": "ssh-ed25519",
                       "os": null, "banner": null, "error": null, "error_code": null}),
            ),
            _ => return None,
        })
    });
    let (_dir, core) = signed_in(&fake);
    let account = core.current_account().unwrap().id;
    let mut h = crate::tests::host("db", "10.0.0.7");
    h.account_id = Some(account.clone());
    h.settings.username = Some("qa".into());
    let saved = core
        .save_host(
            h,
            SecretChange::Set {
                value: "s3cr3t".into(),
            },
        )
        .unwrap();
    let acc = core.account(account).unwrap();
    let answer = block_on(acc.test_host_unlocked(saved.id.clone(), true)).unwrap();
    let v: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["latency_ms"], 12);
    let req = fake.last("POST", &format!("/api/v1/hosts/{}/test", saved.id));
    assert!(req.path.ends_with("?trust=true"), "{}", req.path);
    let hops = req.json()["unlock"]["hops"].clone();
    assert_eq!(hops.as_array().unwrap().len(), 1);
    assert_eq!(hops[0]["host_id"], saved.id);
    assert_eq!(hops[0]["password"], "s3cr3t");
    // Without trust: no query.
    block_on(core.test_host_unlocked(saved.id.clone(), false)).unwrap();
    let req = fake.last("POST", &format!("/api/v1/hosts/{}/test", saved.id));
    assert!(!req.path.contains('?'), "{}", req.path);
    assert!(matches!(
        block_on(core.test_host_unlocked("nope".into(), false)),
        Err(TermoakError::Invalid(_))
    ));
}
