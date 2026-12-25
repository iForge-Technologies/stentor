//! Phase 11 integration tests for the metadata-only Plugin API,
//! SSRF-hardened HMAC-signed webhooks, blind-server invariants, and
//! cross-source unified audit hash-chain verification.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use stentor::core::{
    AccountId, Clock, ConversationId, FakeClock, OsRngSource, StentorConfig,
    config::{PluginsConfig, RegistrationMode, WebhookEndpointConfig},
    plugins::{PluginError, PluginEvent, PluginFuture, PluginHook, WebhookDeliveryStatus},
};
use stentor::crypto::hash_password;
use stentor::server::{
    Stentor,
    admin::hash_audit_entry,
    auth::issue_device_token,
    observability::init_metrics,
    plugins::{PluginRegistry, abuse_report_filed_event, room_created_event},
    privacy::{GENESIS_AUDIT_HASH, append_audit_event, verify_audit_chain_newest_first},
    webhooks::{WebhookDispatcher, WebhookError, sign_webhook_payload, verify_webhook_signature},
};
use stentor::storage::{AccountRecord, AuditLogRecord, AuditStore, AuthStore, SqliteStorage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WEBHOOK_SECRET: &str = "whsec_phase11_integration_secret_0001";
const PLAINTEXT_CANARY: &str = "CANARY_TOP_SECRET_MESSAGE_BODY_9911";

#[derive(Debug, Clone)]
struct CapturedRequest {
    headers: HashMap<String, String>,
    body: String,
}

async fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf).await {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_end = (body_start + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end]).to_string();
    Some(CapturedRequest { headers, body })
}

async fn spawn_mock_receiver<F>(
    handler: F,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedRequest>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
)
where
    F: Fn(usize) -> (u16, Vec<(&'static str, &'static str)>, &'static str) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let captured_c = captured.clone();
    let hits_c = hits.clone();
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured_i = captured_c.clone();
            let hits_i = hits_c.clone();
            let handler_i = handler.clone();
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut stream).await {
                    let idx = hits_i.fetch_add(1, Ordering::SeqCst);
                    captured_i.lock().unwrap().push(req);
                    let (status, extra_headers, resp_body) = handler_i(idx);
                    let reason = match status {
                        200 => "OK",
                        302 => "Found",
                        500 => "Internal Server Error",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let mut hdrs = String::new();
                    for (k, v) in extra_headers {
                        hdrs.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    (addr, captured, hits, task)
}

fn base_plugins_config(
    url: String,
    allow_private_endpoints: bool,
    max_retries: u32,
    dead_letter_capacity: usize,
) -> PluginsConfig {
    PluginsConfig {
        enabled: true,
        max_webhooks: 8,
        webhook_timeout_secs: 5,
        webhook_max_retries: max_retries,
        webhook_backoff_base_ms: 5,
        dead_letter_capacity,
        allow_private_endpoints,
        webhooks: vec![WebhookEndpointConfig {
            id: "hook-1".into(),
            url,
            secret: WEBHOOK_SECRET.into(),
            events: Vec::new(),
            enabled: true,
        }],
    }
}

#[tokio::test]
async fn signed_webhook_delivery_verifies_hmac_and_metadata_body() {
    let (addr, captured, hits, task) = spawn_mock_receiver(|_| (200, vec![], "ok")).await;
    let clock = Arc::new(FakeClock::new(1_730_000_000_500));
    let cfg = base_plugins_config(format!("http://{addr}/hooks/stentor"), true, 1, 16);
    let dispatcher = WebhookDispatcher::from_config(cfg, clock);

    let room_id = ConversationId::new_v7();
    let actor = AccountId::new_v7();
    let mut ev = room_created_event(1_730_000_000_123, Some(actor), room_id, 5);
    ev.metadata.insert("room_tier".into(), "standard".into());

    let results = dispatcher.dispatch(&ev).await.expect("dispatch");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].status, WebhookDeliveryStatus::Delivered);
    assert_eq!(results[0].attempts, 1);
    assert_eq!(results[0].http_status, Some(200));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    let ts_str = req.headers.get("x-stentor-timestamp").expect("timestamp");
    let ts: u64 = ts_str.parse().expect("u64 timestamp");
    assert_eq!(ts, 1_730_000_000);
    let ev_id = req.headers.get("x-stentor-event-id").expect("event id");
    assert_eq!(ev_id, &ev.event_id.to_string());
    let ev_kind = req.headers.get("x-stentor-event-kind").expect("event kind");
    assert_eq!(ev_kind, "room_created");
    let sig = req
        .headers
        .get("x-stentor-signature-256")
        .expect("signature");
    let expected_sig = sign_webhook_payload(WEBHOOK_SECRET, ts, ev_id, &req.body);
    assert_eq!(sig, &expected_sig);
    assert!(verify_webhook_signature(
        WEBHOOK_SECRET,
        ts,
        ev_id,
        &req.body,
        sig
    ));
    assert!(req.body.contains("\"kind\":\"room_created\""));
    assert!(req.body.contains("\"member_count\":5"));
    assert!(req.body.contains("\"room_tier\":\"standard\""));

    task.abort();
}

#[tokio::test]
async fn webhook_retries_transient_503_and_dead_letters_persistent_500() {
    // Transient 503 -> 503 -> 200 succeeds on attempt 3.
    let (addr_ok, _, hits_ok, task_ok) = spawn_mock_receiver(|idx| {
        if idx < 2 {
            (503, vec![], "busy")
        } else {
            (200, vec![], "ok")
        }
    })
    .await;

    let clock = Arc::new(FakeClock::new(1_730_000_001_000));
    let d_ok = WebhookDispatcher::from_config(
        base_plugins_config(format!("http://{addr_ok}/hook"), true, 3, 2),
        clock.clone(),
    );
    let ev1 = room_created_event(1_730_000_001_000, None, ConversationId::new_v7(), 2);
    let res_ok = d_ok.dispatch(&ev1).await.expect("dispatch ok");
    assert_eq!(res_ok[0].status, WebhookDeliveryStatus::Delivered);
    assert_eq!(res_ok[0].attempts, 3);
    assert_eq!(hits_ok.load(Ordering::SeqCst), 3);
    assert!(d_ok.dead_letters().is_empty());

    // Persistent 500 exhausts retries and respects bounded dead-letter capacity (= 2).
    let (addr_fail, _, hits_fail, task_fail) = spawn_mock_receiver(|_| (500, vec![], "boom")).await;
    let d_fail = WebhookDispatcher::from_config(
        base_plugins_config(format!("http://{addr_fail}/hook"), true, 2, 2),
        clock,
    );

    let e_a = room_created_event(1_730_000_002_000, None, ConversationId::new_v7(), 1);
    let e_b = room_created_event(1_730_000_003_000, None, ConversationId::new_v7(), 1);
    let e_c = room_created_event(1_730_000_004_000, None, ConversationId::new_v7(), 1);
    for ev in [&e_a, &e_b, &e_c] {
        let res = d_fail.dispatch(ev).await.expect("dispatch fail");
        assert_eq!(res[0].status, WebhookDeliveryStatus::DeadLettered);
        assert_eq!(res[0].attempts, 3);
        assert_eq!(res[0].http_status, Some(500));
    }
    assert_eq!(hits_fail.load(Ordering::SeqCst), 9);
    let dls = d_fail.dead_letters();
    assert_eq!(
        dls.len(),
        2,
        "dead-letter buffer must be bounded at capacity"
    );
    assert_eq!(dls[0].event_id, e_b.event_id);
    assert_eq!(dls[1].event_id, e_c.event_id);
    assert_eq!(dls[1].last_error, "http_status_500");

    task_ok.abort();
    task_fail.abort();
}

#[tokio::test]
async fn ssrf_blocks_forbidden_targets_and_metadata_redirects_before_connecting() {
    let (local_addr, _, local_hits, local_task) =
        spawn_mock_receiver(|_| (200, vec![], "should-never-hit")).await;
    let clock = Arc::new(FakeClock::new(1_730_000_010_000));

    let blocked_urls = [
        format!("http://{local_addr}/hook"),
        "http://127.0.0.1:1/hook".to_string(),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "http://10.0.0.1/hook".to_string(),
        "http://[::1]:8080/hook".to_string(),
        "http://[::ffff:127.0.0.1]/hook".to_string(),
    ];

    let cfg = PluginsConfig {
        enabled: true,
        max_webhooks: 16,
        webhook_timeout_secs: 2,
        webhook_max_retries: 2,
        webhook_backoff_base_ms: 5,
        dead_letter_capacity: 16,
        allow_private_endpoints: false,
        webhooks: blocked_urls
            .iter()
            .enumerate()
            .map(|(i, url)| WebhookEndpointConfig {
                id: format!("blocked-{i}"),
                url: url.clone(),
                secret: WEBHOOK_SECRET.into(),
                events: Vec::new(),
                enabled: true,
            })
            .collect(),
    };
    let dispatcher = WebhookDispatcher::from_config(cfg, clock.clone());
    let ev = room_created_event(1_730_000_010_000, None, ConversationId::new_v7(), 1);
    let results = dispatcher.dispatch(&ev).await.expect("dispatch");
    assert_eq!(results.len(), blocked_urls.len());
    for res in &results {
        assert_eq!(
            res.status,
            WebhookDeliveryStatus::Blocked,
            "expected {} to be blocked",
            res.webhook_id
        );
        assert_eq!(res.attempts, 0, "must block before connecting");
    }
    assert_eq!(
        local_hits.load(Ordering::SeqCst),
        0,
        "SSRF-blocked loopback mock must receive zero connections"
    );

    // 302 redirect targeting 169.254.169.254 must be blocked and never followed.
    let (redir_addr, _, redir_hits, redir_task) = spawn_mock_receiver(|_| {
        (
            302,
            vec![("Location", "http://169.254.169.254/latest/meta-data/")],
            "",
        )
    })
    .await;
    let redir_dispatcher = WebhookDispatcher::from_config(
        base_plugins_config(format!("http://{redir_addr}/redir"), true, 2, 8),
        clock,
    );
    let redir_res = redir_dispatcher
        .dispatch(&ev)
        .await
        .expect("dispatch redir");
    assert_eq!(redir_res[0].status, WebhookDeliveryStatus::Blocked);
    assert_eq!(redir_res[0].http_status, Some(302));
    assert_eq!(
        redir_hits.load(Ordering::SeqCst),
        1,
        "must not retry redirects"
    );
    let dls = redir_dispatcher.dead_letters();
    assert_eq!(dls.len(), 1);
    assert!(dls[0].last_error.contains("redirect_to_link_local_blocked"));

    local_task.abort();
    redir_task.abort();
}

struct RecordingPlugin {
    seen: Arc<AtomicUsize>,
}

impl PluginHook for RecordingPlugin {
    fn name(&self) -> &str {
        "recording"
    }

    fn on_event<'a>(
        &'a self,
        _event: &'a PluginEvent,
    ) -> PluginFuture<'a, Result<(), PluginError>> {
        self.seen.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn blind_server_rejects_forbidden_keys_and_leaks_no_canary() {
    let metrics_handle = init_metrics().expect("metrics handle");
    let (addr, captured, hits, task) = spawn_mock_receiver(|_| (200, vec![], "ok")).await;
    let clock = Arc::new(FakeClock::new(1_730_000_020_000));

    let registry = PluginRegistry::new(true, 8);
    let seen = Arc::new(AtomicUsize::new(0));
    registry
        .register(Arc::new(RecordingPlugin { seen: seen.clone() }))
        .await
        .expect("register");

    let dispatcher = WebhookDispatcher::from_config(
        base_plugins_config(format!("http://{addr}/hook"), true, 1, 8),
        clock,
    );

    for bad_key in ["plaintext", "content", "secret", "token", "private_key"] {
        let mut ev =
            abuse_report_filed_event(1_730_000_020_000, None, ConversationId::new_v7(), "abuse");
        ev.metadata.insert(bad_key.into(), PLAINTEXT_CANARY.into());

        let reg_err = registry
            .dispatch(&ev)
            .await
            .expect_err("registry must reject");
        assert!(matches!(reg_err, PluginError::ForbiddenMetadataKey(_)));

        let wh_err = dispatcher
            .dispatch(&ev)
            .await
            .expect_err("webhook dispatcher must reject");
        assert!(matches!(wh_err, WebhookError::ForbiddenMetadataKey(_)));
    }

    assert_eq!(seen.load(Ordering::SeqCst), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(captured.lock().unwrap().is_empty());
    assert!(dispatcher.dead_letters().is_empty());

    let metrics_text = metrics_handle.render();
    assert!(
        !metrics_text.contains(PLAINTEXT_CANARY),
        "plaintext canary leaked into Prometheus metrics"
    );
    assert!(metrics_text.contains("stentor_plugin_events_total"));

    task.abort();
}

async fn http_get(addr: SocketAddr, path: &str, bearer: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect server");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let txt = String::from_utf8_lossy(&buf).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let body = txt
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_string();
    (status, body)
}

#[tokio::test]
async fn unified_audit_hash_chain_links_admin_privacy_lifecycle_and_plugins() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("unified_audit.db");
    let blobs_dir = dir.path().join("blobs");

    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.storage.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.blobs.path = blobs_dir.display().to_string();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.calls.turn_enabled = false;
    cfg.sfu.enabled = false;

    let clock = Arc::new(FakeClock::new(1_730_000_030_000));
    let storage = Arc::new(
        SqliteStorage::connect(&cfg.storage.url, 4)
            .await
            .expect("sqlite"),
    );

    // 1. Write an entry via `privacy::append_audit_event`.
    let e_privacy = append_audit_event(
        storage.as_ref(),
        "system",
        "privacy-test",
        "privacy.checked",
        "server",
        "node-1",
        r#"{"ok":true}"#,
        clock.as_ref(),
    )
    .await
    .expect("privacy audit");
    assert_eq!(e_privacy.prev_hash, GENESIS_AUDIT_HASH);

    // 2. Write an entry whose hash is computed via `admin::hash_audit_entry`.
    let mut e_admin = AuditLogRecord {
        id: stentor::core::MessageId::new_v7(),
        actor_kind: "admin".into(),
        actor_id: "admin:001122334455".into(),
        action: "admin.stats_read".into(),
        target_kind: "server".into(),
        target_id: "global".into(),
        detail_json: r#"{"scope":"summary"}"#.into(),
        prev_hash: storage
            .latest_audit_hash()
            .await
            .expect("latest")
            .expect("some"),
        entry_hash: String::new(),
        created_at_ms: clock.now_ms(),
    };
    e_admin.entry_hash = hash_audit_entry(&e_admin);
    storage
        .append_audit_entry(&e_admin)
        .await
        .expect("admin append");

    // 3. Write an entry via `PluginRegistry` with audit sink attached.
    let reg = PluginRegistry::new(true, 4).with_audit(storage.clone(), clock.clone());
    let seen = Arc::new(AtomicUsize::new(0));
    reg.register(Arc::new(RecordingPlugin { seen }))
        .await
        .expect("plugin register");

    // 4. Write an entry via real `account_lifecycle` endpoint (`GET /v1/account/export`).
    let account_id = AccountId::new_v7();
    let pw_hash = hash_password("Phase11TestPass!", &OsRngSource).expect("hash pw");
    storage
        .create_account(&AccountRecord {
            id: account_id,
            username: "audituser".into(),
            password_hash: pw_hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: clock.now_ms(),
        })
        .await
        .expect("create account");

    let handle = Stentor::builder()
        .config(cfg)
        .storage(storage.as_ref().clone())
        .clock(clock.as_ref().clone())
        .rng(OsRngSource)
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");

    let (_device_id, raw_token, _exp) = issue_device_token(&handle.state, account_id, "audit-cli")
        .await
        .expect("issue token");

    let (status, _body) = http_get(handle.addr, "/v1/account/export", &raw_token).await;
    assert_eq!(status, 200);

    let entries = storage
        .list_audit_entries(50, None)
        .await
        .expect("list audit");
    assert_eq!(entries.len(), 4, "expected 4 cross-source audit entries");

    assert_eq!(verify_audit_chain_newest_first(&entries), Ok(()));
    for entry in &entries {
        assert_eq!(
            hash_audit_entry(entry),
            entry.entry_hash,
            "admin::hash_audit_entry must agree with unified chain hash for {}",
            entry.action
        );
    }

    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"privacy.checked"));
    assert!(actions.contains(&"admin.stats_read"));
    assert!(actions.contains(&"plugin.registered"));
    assert!(actions.contains(&"account.export"));

    handle.stop().await;
}
