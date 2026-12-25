//! Phase 10 integration tests for S3 SigV4 blob storage, encrypted backup/restore,
//! self-service account export/deletion lifecycle, tamper-evident audit hash chains,
//! sealed sender, message franking, and blind-server guarantees.
//!
//! Uses only crates already present in `stentor-testkit/Cargo.toml` (raw `tokio`
//! HTTP/1.1 mock S3 server and client helpers matching `push_phase9.rs`).
//!
//! Wave 3 wiring required in `crates/stentor/src/server/mod.rs`:
//! - `pub mod account_lifecycle;`
//! - `pub mod backup;`
//! - `pub mod privacy;`
//! - `pub mod s3_blob;`
//! - `.nest("/v1/account", account_lifecycle::account_lifecycle_router())`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use stentor::core::{
    AccountId, ConversationId, DeviceId, FakeClock, MessageId, SeededRng, StentorConfig,
    config::{BlobsConfig, RegistrationMode},
};
use stentor::proto::Deliver;
use stentor::server::{
    Stentor,
    backup::{
        BackupError, create_encrypted_backup, restore_encrypted_backup, validate_archive_rel_path,
        verify_encrypted_backup,
    },
    media::{BlobStore, BlobStoreError, DiskBlobStore},
    privacy::{
        FrankingKey, GENESIS_AUDIT_HASH, PrivacyError, append_audit_event, apply_sealed_sender,
        compute_franking_commitment, compute_franking_tag, redacted_routing_sender,
        verify_abuse_report, verify_audit_chain, verify_audit_chain_newest_first,
        verify_franking_tag,
    },
    s3_blob::{
        S3BlobConfig, S3ProtocolBlobStore, derive_sigv4_signing_key, format_amz_date,
        parse_list_objects_v2_xml, sign_sigv4_request, sigv4_uri_encode,
    },
};
use stentor::storage::{
    AccountRecord, AuditStore, AuthStore, BlobRecord, BlobRefRecord, EnqueueMessage,
    PushRegistrationRecord, RetentionKind, SqliteStorage,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[(b >> 4) as usize]));
        out.push(char::from(DIGITS[(b & 0x0f) as usize]));
    }
    out
}

fn json_str_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn http_req_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    json_body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let body = json_body.unwrap_or("");
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    if json_body.is_some() {
        hdrs.push_str("Content-Type: application/json\r\n");
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");
    let txt = String::from_utf8_lossy(&buf).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = txt
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_string());
    (status, body_out)
}

#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
    headers: HashMap<String, String>,
}

#[derive(Default)]
struct MockS3State {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    requests: Mutex<Vec<CapturedReq>>,
    list_xml_page1: Mutex<Option<String>>,
    list_xml_page2: Mutex<Option<String>>,
}

struct MockS3Server {
    endpoint: String,
    state: Arc<MockS3State>,
    task: tokio::task::JoinHandle<()>,
}

impl MockS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock s3");
        let addr = listener.local_addr().expect("mock s3 addr");
        let state = Arc::new(MockS3State::default());
        let bg = state.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = bg.clone();
                tokio::spawn(async move {
                    handle_mock_s3_conn(&mut sock, st).await;
                });
            }
        });

        Self {
            endpoint: format!("http://{addr}"),
            state,
            task,
        }
    }
}

async fn handle_mock_s3_conn(sock: &mut TcpStream, state: Arc<MockS3State>) {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let Ok(n) = sock.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let Ok(n) = sock.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    state.requests.lock().expect("lock").push(CapturedReq {
        method: method.clone(),
        headers: headers.clone(),
    });

    let (path, query) = target
        .split_once('?')
        .map_or((target.as_str(), ""), |(p, q)| (p, q));

    if method == "GET" && query.contains("list-type=2") {
        let xml = if query.contains("continuation-token=") {
            state
                .list_xml_page2
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_default()
        } else {
            state
                .list_xml_page1
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_default()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        return;
    }

    let key = path.trim_start_matches('/').to_string();
    let head_resp_len: Option<usize>;
    let (status_line, resp_body) = {
        let mut map = state.objects.lock().expect("lock");
        let mut head_len = None;
        let out = match method.as_str() {
            "PUT" => {
                map.insert(key, body);
                ("200 OK", Vec::new())
            }
            "HEAD" => match map.get(&key) {
                Some(data) => {
                    head_len = Some(data.len());
                    ("200 OK", Vec::new())
                }
                None => ("404 Not Found", Vec::new()),
            },
            "GET" => match map.get(&key) {
                None => ("404 Not Found", Vec::new()),
                Some(data) => {
                    if let Some(range_val) = headers.get("range") {
                        let spec = range_val.strip_prefix("bytes=").unwrap_or("");
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                        let s: usize = s_str.parse().unwrap_or(0);
                        let e: usize = e_str.parse().unwrap_or(0);
                        if data.is_empty() {
                            ("206 Partial Content", Vec::new())
                        } else if s > e || e >= data.len() {
                            ("416 Range Not Satisfiable", Vec::new())
                        } else {
                            ("206 Partial Content", data[s..=e].to_vec())
                        }
                    } else {
                        ("200 OK", data.clone())
                    }
                }
            },
            "DELETE" => {
                if map.remove(&key).is_some() {
                    ("204 No Content", Vec::new())
                } else {
                    ("404 Not Found", Vec::new())
                }
            }
            _ => ("405 Method Not Allowed", Vec::new()),
        };
        head_resp_len = head_len;
        out
    };
    if let Some(len) = head_resp_len {
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
        return;
    }

    let head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    if !resp_body.is_empty() {
        let _ = sock.write_all(&resp_body).await;
    }
}

fn test_s3_blobs_config(endpoint: &str, allow_private: bool) -> BlobsConfig {
    BlobsConfig {
        backend: "s3".into(),
        s3_endpoint: Some(endpoint.into()),
        s3_bucket: Some("stentor-blobs".into()),
        s3_region: "garage".into(),
        s3_access_key: Some("STENTOR_TEST_KEY".into()),
        s3_secret_key: Some("STENTOR_TEST_SECRET".into()),
        s3_path_style: true,
        s3_allow_private_endpoints: allow_private,
        ..BlobsConfig::default()
    }
}

#[test]
fn sigv4_helpers_and_signing_are_deterministic_and_sensitive() {
    let (amz_dt, date_stamp) = format_amz_date(1_700_000_000);
    assert_eq!(amz_dt, "20231114T221320Z");
    assert_eq!(date_stamp, "20231114");

    assert_eq!(sigv4_uri_encode("/a b/c~d", false), "/a%20b/c~d");
    assert_eq!(sigv4_uri_encode("a/b=c", true), "a%2Fb%3Dc");

    let k1 = derive_sigv4_signing_key("secret-a", "20231114", "us-east-1", "s3");
    let k2 = derive_sigv4_signing_key("secret-b", "20231114", "us-east-1", "s3");
    assert_ne!(k1.as_slice(), k2.as_slice());

    let h1 = sign_sigv4_request(
        "PUT",
        "/stentor-blobs/staging/0123456789abcdef0123456789abcdef",
        &[],
        &[
            ("host", "s3.example.com"),
            ("content-type", "application/octet-stream"),
        ],
        b"ciphertext-1",
        "AKIA_TEST",
        "SECRET_TEST",
        "garage",
        1_700_000_000,
    );
    let h2 = sign_sigv4_request(
        "PUT",
        "/stentor-blobs/staging/0123456789abcdef0123456789abcdef",
        &[],
        &[
            ("host", "s3.example.com"),
            ("content-type", "application/octet-stream"),
        ],
        b"ciphertext-2",
        "AKIA_TEST",
        "SECRET_TEST",
        "garage",
        1_700_000_000,
    );
    assert!(h1.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIA_TEST/20231114/garage/s3/aws4_request, SignedHeaders="
    ));
    assert_eq!(h1.x_amz_date, "20231114T221320Z");
    assert_ne!(h1.authorization, h2.authorization);
    assert_ne!(h1.x_amz_content_sha256, h2.x_amz_content_sha256);
    assert!(h1.signed_headers.contains("host"));
    assert!(h1.signed_headers.contains("x-amz-content-sha256"));
    assert!(h1.signed_headers.contains("x-amz-date"));
}

#[test]
fn s3_ssrf_blocks_private_and_loopback_endpoints() {
    for bad in [
        "http://127.0.0.1:9000",
        "http://169.254.169.254",
        "http://10.0.0.5:9000",
        "http://192.168.1.10:9000",
        "http://[::1]:9000",
        "http://localhost:9000",
        "ftp://s3.example.com",
        "https://user:pass@s3.example.com",
    ] {
        let cfg = S3BlobConfig::from_blobs_config(&test_s3_blobs_config(bad, false)).expect("cfg");
        assert!(
            S3ProtocolBlobStore::new(cfg).is_err(),
            "expected SSRF guard to reject {bad}"
        );
    }

    let ok_cfg =
        S3BlobConfig::from_blobs_config(&test_s3_blobs_config("http://127.0.0.1:9000", true))
            .expect("cfg");
    let dbg = format!("{ok_cfg:?}");
    assert!(!dbg.contains("STENTOR_TEST_SECRET"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(S3ProtocolBlobStore::new(ok_cfg).is_ok());
}

#[tokio::test]
async fn s3_blob_store_full_lifecycle_sigv4_and_ciphertext_only() {
    let mock = MockS3Server::start().await;
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let cfg = S3BlobConfig::from_blobs_config(&test_s3_blobs_config(&mock.endpoint, true))
        .expect("s3 cfg");
    let store = S3ProtocolBlobStore::with_clock(cfg, clock).expect("s3 store");

    let blob_id = "0123456789abcdef0123456789abcdef";
    let old_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let fresh_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    assert!(matches!(
        store.begin("../evil").await,
        Err(BlobStoreError::InvalidId(_))
    ));

    store.begin(blob_id).await.expect("begin");
    assert_eq!(store.put_chunk(blob_id, 0, b"hello ").await.expect("c1"), 6);
    assert!(matches!(
        store.put_chunk(blob_id, 99, b"gap").await,
        Err(BlobStoreError::Conflict(_))
    ));
    assert_eq!(
        store
            .put_chunk(blob_id, 6, b"ciphertext!")
            .await
            .expect("c2"),
        17
    );

    let st_part = store.stat(blob_id).await.expect("stat").expect("exists");
    assert_eq!(st_part.size_bytes, 17);
    assert!(!st_part.finalized);

    assert!(matches!(
        store.finalize(blob_id, 999).await,
        Err(BlobStoreError::Conflict(_))
    ));
    assert_eq!(store.finalize(blob_id, 17).await.expect("finalize"), 17);

    let st_fin = store.stat(blob_id).await.expect("stat").expect("exists");
    assert_eq!(st_fin.size_bytes, 17);
    assert!(st_fin.finalized);

    assert_eq!(
        store.get_range(blob_id, 0, 4).await.expect("range1"),
        b"hello"
    );
    assert_eq!(
        store.get_range(blob_id, 6, 16).await.expect("range2"),
        b"ciphertext!"
    );
    assert!(matches!(
        store.get_range(blob_id, 10, 5).await,
        Err(BlobStoreError::Conflict(_))
    ));
    assert!(matches!(
        store.get_range(blob_id, 0, 99).await,
        Err(BlobStoreError::Conflict(_))
    ));

    let p1 = format!(
        "<ListBucketResult>\
            <IsTruncated>true</IsTruncated>\
            <NextContinuationToken>page2</NextContinuationToken>\
            <Contents><Key>blobs/aa/aa/{old_id}</Key><LastModified>2020-01-01T00:00:00.000Z</LastModified></Contents>\
            <Contents><Key>blobs/bb/bb/{fresh_id}</Key><LastModified>2023-11-14T22:00:00Z</LastModified></Contents>\
         </ListBucketResult>"
    );
    let p2 = format!(
        "<ListBucketResult>\
            <IsTruncated>false</IsTruncated>\
            <Contents><Key>staging/{blob_id}</Key><LastModified>2019-06-01T00:00:00Z</LastModified></Contents>\
         </ListBucketResult>"
    );
    let (parsed, next) = parse_list_objects_v2_xml(&p1);
    assert_eq!(parsed.len(), 2);
    assert_eq!(next.as_deref(), Some("page2"));
    *mock.state.list_xml_page1.lock().expect("lock") = Some(p1);
    *mock.state.list_xml_page2.lock().expect("lock") = Some(p2);

    let expired = store
        .iter_expired(1_700_000_000_000, 86_400_000)
        .await
        .expect("iter_expired");
    assert_eq!(expired, vec![blob_id.to_string(), old_id.to_string()]);

    assert!(store.delete(blob_id).await.expect("delete"));
    assert!(store.stat(blob_id).await.expect("stat").is_none());

    let reqs = mock.state.requests.lock().expect("lock").clone();
    assert!(!reqs.is_empty());
    for r in &reqs {
        let auth = r
            .headers
            .get("authorization")
            .expect("authorization header");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
        assert!(auth.contains("STENTOR_TEST_KEY/20231114/garage/s3/aws4_request"));
        assert!(r.headers.contains_key("x-amz-date"));
        assert!(r.headers.contains_key("x-amz-content-sha256"));
        if r.method == "PUT" {
            assert_eq!(
                r.headers.get("content-type").map(String::as_str),
                Some("application/octet-stream")
            );
        }
        for k in r.headers.keys() {
            assert!(
                !k.starts_with("x-amz-meta-"),
                "unexpected metadata header {k}"
            );
            assert_ne!(k, "content-disposition");
        }
    }

    mock.task.abort();
}

#[tokio::test]
async fn encrypted_backup_verify_restore_tamper_and_traversal_guards() {
    let tmp = TempDir::new().expect("tmp");
    let db_path = tmp.path().join("stentor.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let storage = SqliteStorage::connect(&db_url, 2).await.expect("sqlite");
    let acc_id = AccountId::new_v7();
    storage
        .create_account(&AccountRecord {
            id: acc_id,
            username: "backup-alice".into(),
            password_hash: "argon2-hash-placeholder".into(),
            totp_secret: None,
            disabled: false,
            created_at_ms: 1_700_000_000_000,
        })
        .await
        .expect("create account");
    storage.checkpoint_wal_passive().await.expect("checkpoint");
    storage.pool().close().await;

    let blob_dir = tmp.path().join("blobs");
    let shard_dir = blob_dir.join("ab").join("cd");
    fs::create_dir_all(&shard_dir).expect("mkdir");
    let secret_blob_bytes = b"SUPER_SECRET_CIPHERTEXT_BLOB_PAYLOAD_12345";
    fs::write(
        shard_dir.join("abcd0123456789abcdef0123456789ab"),
        secret_blob_bytes,
    )
    .expect("write blob");

    let archive_path = tmp.path().join("snapshot.sbak");
    let clock = FakeClock::new(1_700_000_123_000);
    let rng = SeededRng::new(42);
    let pass = "correct-horse-battery-staple!";

    let manifest = create_encrypted_backup(
        &db_path,
        &blob_dir,
        &archive_path,
        pass,
        &clock,
        &rng,
        false,
    )
    .expect("create backup");
    assert_eq!(manifest.blob_count, 1);
    assert_eq!(manifest.total_blob_bytes, secret_blob_bytes.len() as u64);

    assert!(matches!(
        create_encrypted_backup(
            &db_path,
            &blob_dir,
            &archive_path,
            pass,
            &clock,
            &rng,
            false
        ),
        Err(BackupError::AlreadyExists(_))
    ));

    let raw_archive = fs::read(&archive_path).expect("read archive");
    assert!(!raw_archive.windows(12).any(|w| w == b"backup-alice"));
    assert!(!raw_archive.windows(12).any(|w| w == b"SUPER_SECRET"));
    assert!(
        !raw_archive
            .windows(32)
            .any(|w| w == b"abcd0123456789abcdef0123456789ab")
    );

    let verified = verify_encrypted_backup(&archive_path, pass).expect("verify");
    assert_eq!(verified, manifest);
    assert!(matches!(
        verify_encrypted_backup(&archive_path, "wrong-passphrase"),
        Err(BackupError::Integrity(_))
    ));

    let mut tampered = raw_archive.clone();
    tampered[80] ^= 0x01;
    let tampered_path = tmp.path().join("tampered.sbak");
    fs::write(&tampered_path, &tampered).expect("write tampered");
    assert!(matches!(
        verify_encrypted_backup(&tampered_path, pass),
        Err(BackupError::ChecksumMismatch)
    ));

    let trunc_path = tmp.path().join("trunc.sbak");
    fs::write(&trunc_path, &raw_archive[..20]).expect("write trunc");
    assert!(matches!(
        verify_encrypted_backup(&trunc_path, pass),
        Err(BackupError::MalformedArchive(_))
    ));

    let restore_db = tmp.path().join("restored/stentor.db");
    let restore_blobs = tmp.path().join("restored/blobs");
    let restored_manifest =
        restore_encrypted_backup(&archive_path, &restore_db, &restore_blobs, pass, false)
            .expect("restore");
    assert_eq!(restored_manifest, manifest);
    assert!(matches!(
        restore_encrypted_backup(&archive_path, &restore_db, &restore_blobs, pass, false),
        Err(BackupError::AlreadyExists(_))
    ));
    let restored_blob = fs::read(
        restore_blobs
            .join("ab")
            .join("cd")
            .join("abcd0123456789abcdef0123456789ab"),
    )
    .expect("read restored blob");
    assert_eq!(restored_blob, secret_blob_bytes);

    let restored_storage =
        SqliteStorage::connect(&format!("sqlite://{}?mode=rw", restore_db.display()), 2)
            .await
            .expect("open restored db");
    let acc = restored_storage
        .get_account_by_id(acc_id)
        .await
        .expect("query")
        .expect("account present");
    assert_eq!(acc.username, "backup-alice");

    for bad in [
        "",
        "../evil",
        "ab/../../evil",
        "/etc/passwd",
        "ab\\cd\\file",
        "C:/secret",
        "ab/cd\0bad",
    ] {
        assert!(
            validate_archive_rel_path(bad).is_err(),
            "expected unsafe path rejection for {bad:?}"
        );
    }
    assert!(validate_archive_rel_path("ab/cd/0123456789abcdef0123456789ab").is_ok());
}

#[tokio::test]
async fn privacy_audit_chain_sealed_sender_and_message_franking() {
    let storage = SqliteStorage::connect("sqlite::memory:", 1)
        .await
        .expect("sqlite");
    let clock = FakeClock::new(1_700_000_000_000);

    for bad_json in [
        r#"{"password":"x"}"#,
        r#"{"bearer_token":"x"}"#,
        r#"{"plaintext_body":"x"}"#,
        r#"{"nested":{"private_key":"x"}}"#,
        r#"[{"totp_secret":"x"}]"#,
    ] {
        assert!(matches!(
            append_audit_event(
                &storage, "admin", "a1", "test", "account", "u1", bad_json, &clock
            )
            .await,
            Err(PrivacyError::ForbiddenDetailKey(_))
        ));
    }
    assert!(matches!(
        append_audit_event(
            &storage, "admin", "bad|id", "test", "account", "u1", "{}", &clock
        )
        .await,
        Err(PrivacyError::InvalidDelimiter("actor_id"))
    ));

    let mut entries = Vec::new();
    for i in 0..4u64 {
        clock.set_ms(1_700_000_000_000 + i * 1_000);
        let rec = append_audit_event(
            &storage,
            "admin",
            "admin-1",
            &format!("action.{i}"),
            "account",
            "acc-1",
            &format!(r#"{{"step":{i}}}"#),
            &clock,
        )
        .await
        .expect("append");
        if i == 0 {
            assert_eq!(rec.prev_hash, GENESIS_AUDIT_HASH);
        }
        entries.push(rec);
    }
    assert_eq!(verify_audit_chain(&entries), Ok(()));
    let newest_first = storage.list_audit_entries(10, None).await.expect("list");
    assert_eq!(verify_audit_chain_newest_first(&newest_first), Ok(()));

    let mut tampered_detail = entries.clone();
    tampered_detail[1].detail_json = r#"{"step":999}"#.into();
    assert_eq!(verify_audit_chain(&tampered_detail), Err(1));

    let mut tampered_link = entries.clone();
    tampered_link[2].prev_hash = "deadbeef".into();
    assert_eq!(verify_audit_chain(&tampered_link), Err(2));

    let acc_id = AccountId::new_v7();
    let mut deliver = Deliver {
        mailbox_seq: 1,
        client_msg_id: vec![1u8; 16].into(),
        conversation_id: vec![2u8; 16].into(),
        sender_account: acc_id.as_bytes().to_vec().into(),
        sender_device: vec![3u8; 16].into(),
        ciphertext: vec![9u8; 32].into(),
        server_ts_ms: 1_700_000_000_000,
        retention: 1,
        franking_tag: Vec::new().into(),
    };
    apply_sealed_sender(&mut deliver, false, false);
    assert_eq!(deliver.sender_device.len(), 16);
    assert_eq!(deliver.sender_account.len(), 16);

    apply_sealed_sender(&mut deliver, true, false);
    assert!(deliver.sender_device.is_empty());
    assert_eq!(deliver.sender_account.len(), 16);
    assert_eq!(redacted_routing_sender(&acc_id, true), "[sealed]");
    assert_ne!(redacted_routing_sender(&acc_id, false), "[sealed]");

    apply_sealed_sender(&mut deliver, true, true);
    assert!(deliver.sender_account.is_empty());

    let rng = SeededRng::new(77);
    let key = FrankingKey::generate(&rng).expect("key");
    let wrong_key = FrankingKey::generate(&rng).expect("wrong key");
    assert_eq!(format!("{key:?}"), "FrankingKey([REDACTED])");
    let key_roundtrip = FrankingKey::from_hex(&to_hex(key.as_bytes())).expect("from_hex");
    assert_eq!(key_roundtrip.as_bytes(), key.as_bytes());
    assert!(FrankingKey::from_hex("abcd").is_err());

    let plaintext = b"abusive-message-plaintext-for-report";
    let opening_nonce = [0x5Au8; 32];
    let conv_id = b"conv-1234567890ab";
    let ts_ms = 1_700_000_005_000u64;
    let commitment = compute_franking_commitment(plaintext, &opening_nonce);
    let tag = compute_franking_tag(&key, &commitment, conv_id, ts_ms);

    assert!(verify_franking_tag(&key, &commitment, conv_id, ts_ms, &tag));
    assert!(!verify_franking_tag(
        &wrong_key,
        &commitment,
        conv_id,
        ts_ms,
        &tag
    ));
    assert!(!verify_franking_tag(
        &key,
        &commitment,
        conv_id,
        ts_ms + 1,
        &tag
    ));
    assert!(!verify_franking_tag(
        &key,
        &commitment,
        b"other-conv",
        ts_ms,
        &tag
    ));
    assert!(!verify_franking_tag(
        &key,
        &commitment,
        conv_id,
        ts_ms,
        &tag[..31]
    ));

    assert!(verify_abuse_report(
        &key,
        plaintext,
        &opening_nonce,
        &commitment,
        &tag,
        conv_id,
        ts_ms
    ));
    assert!(!verify_abuse_report(
        &key,
        b"altered-message",
        &opening_nonce,
        &commitment,
        &tag,
        conv_id,
        ts_ms
    ));
    let mut bad_nonce = opening_nonce;
    bad_nonce[0] ^= 1;
    assert!(!verify_abuse_report(
        &key,
        plaintext,
        &bad_nonce,
        &commitment,
        &tag,
        conv_id,
        ts_ms
    ));
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    assert!(!verify_abuse_report(
        &key,
        plaintext,
        &opening_nonce,
        &commitment,
        &bad_tag,
        conv_id,
        ts_ms
    ));
}

#[tokio::test]
async fn account_lifecycle_export_delete_and_blind_server_scan() {
    let tmp = TempDir::new().expect("tmp");
    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.storage.url = format!("sqlite://{}?mode=rwc", tmp.path().join("srv.db").display());
    cfg.blobs.path = tmp.path().join("blobs").display().to_string();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.calls.turn_enabled = false;
    cfg.sfu.enabled = false;

    let blob_store = DiskBlobStore::new(&cfg.blobs.path, false);
    let handle = Stentor::builder()
        .config(cfg)
        .blob_store(blob_store.clone())
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");
    let addr = handle.addr;
    let state = handle.state.clone();

    let secret_password = "VERY_SECRET_PASSWORD_MARKER_999";
    let secret_push_token = "SECRET_PUSH_ENDPOINT_TOKEN_888";
    let secret_msg_marker = "SECRET_PLAINTEXT_MSG_MARKER_777";

    let reg_body = format!(
        r#"{{"username":"gdpr-alice","password":"{secret_password}","device_label":"Alice Laptop"}}"#
    );
    let (reg_status, reg_json) =
        http_req_raw(addr, "POST", "/v1/auth/register", &[], Some(&reg_body)).await;
    assert_eq!(reg_status, 201);
    let account_id =
        AccountId::parse_str(json_str_field(&reg_json, "account_id").expect("account_id"))
            .expect("uuid");
    let device_id = DeviceId::parse_str(json_str_field(&reg_json, "device_id").expect("device_id"))
        .expect("uuid");
    let bearer_token = json_str_field(&reg_json, "device_token")
        .expect("device_token")
        .to_string();
    let auth_hdr = format!("Bearer {bearer_token}");

    state
        .storage
        .upsert_push_registration(&PushRegistrationRecord {
            device_id,
            account_id,
            provider: "unifiedpush".into(),
            endpoint_payload: secret_push_token.as_bytes().to_vec(),
            updated_at_ms: state.clock.now_ms(),
            created_at_ms: state.clock.now_ms(),
        })
        .await
        .expect("push reg");

    let blob_id = [0x44u8; 16];
    let blob_hex = to_hex(&blob_id);
    blob_store.begin(&blob_hex).await.expect("begin");
    blob_store
        .put_chunk(&blob_hex, 0, b"opaque-ciphertext")
        .await
        .expect("chunk");
    blob_store.finalize(&blob_hex, 17).await.expect("finalize");
    state
        .storage
        .create_blob(&BlobRecord {
            id: blob_id,
            owner_account: account_id,
            expected_size: 17,
            uploaded_size: 17,
            finalized: true,
            sha256_root: None,
            ref_count: 1,
            soft_deleted_at_ms: None,
            expires_at_ms: state.clock.now_ms() + 100_000,
            created_at_ms: state.clock.now_ms(),
            updated_at_ms: state.clock.now_ms(),
        })
        .await
        .expect("create blob");
    state
        .storage
        .add_blob_ref(
            &BlobRefRecord {
                blob_id,
                ref_id: b"msg-ref-1".to_vec(),
                conversation_id: None,
                account_id,
                created_at_ms: state.clock.now_ms(),
            },
            state.clock.now_ms(),
        )
        .await
        .expect("blob ref");

    let conv_id = ConversationId::new_v7();
    state
        .storage
        .add_conversation_member(conv_id, account_id, state.clock.now_ms())
        .await
        .expect("member");
    state
        .storage
        .enqueue_message(&EnqueueMessage {
            client_msg_id: MessageId::new_v7(),
            conversation_id: conv_id,
            sender_account: account_id,
            sender_device: device_id,
            target_devices: vec![device_id],
            ciphertext: secret_msg_marker.as_bytes().to_vec(),
            retention: RetentionKind::Application,
            server_ts_ms: state.clock.now_ms(),
            expires_at_ms: state.clock.now_ms() + 100_000,
        })
        .await
        .expect("enqueue");

    // 1. Unauthenticated requests rejected.
    assert_eq!(
        http_req_raw(addr, "GET", "/v1/account/export", &[], None)
            .await
            .0,
        401
    );
    assert_eq!(
        http_req_raw(addr, "DELETE", "/v1/account", &[], None)
            .await
            .0,
        401
    );

    // 2. Account export succeeds and leaks ZERO secrets/tokens/plaintext.
    let (export_status, export_text) = http_req_raw(
        addr,
        "GET",
        "/v1/account/export",
        &[("Authorization", &auth_hdr)],
        None,
    )
    .await;
    assert_eq!(export_status, 200);
    assert!(export_text.contains("\"username\":\"gdpr-alice\""));
    assert!(export_text.contains("\"unifiedpush\""));
    assert!(export_text.contains("\"blob_count\":1"));
    assert!(export_text.contains("\"blob_bytes\":17"));
    for forbidden in [
        secret_password,
        secret_push_token,
        secret_msg_marker,
        bearer_token.as_str(),
        "password_hash",
        "totp_secret",
        "token_hash",
    ] {
        assert!(
            !export_text.contains(forbidden),
            "export leaked forbidden marker: {forbidden}"
        );
    }

    // 3. Delete without confirmation is rejected.
    assert_eq!(
        http_req_raw(
            addr,
            "DELETE",
            "/v1/account",
            &[("Authorization", &auth_hdr)],
            None,
        )
        .await
        .0,
        400
    );

    // 4. Delete with explicit confirmation header cascades & cleans up physical blob.
    let (del_status, del_text) = http_req_raw(
        addr,
        "DELETE",
        "/v1/account",
        &[
            ("Authorization", &auth_hdr),
            ("X-Stentor-Confirm-Delete", "DELETE"),
        ],
        None,
    )
    .await;
    assert_eq!(del_status, 200);
    assert!(del_text.contains("\"account_deleted\":true"));
    assert!(del_text.contains("\"devices_deleted\":1"));
    assert!(del_text.contains("\"push_tokens_deleted\":1"));
    assert!(blob_store.stat(&blob_hex).await.expect("stat").is_none());

    // Subsequent auth with deleted account token fails.
    assert_eq!(
        http_req_raw(
            addr,
            "GET",
            "/v1/account/export",
            &[("Authorization", &auth_hdr)],
            None,
        )
        .await
        .0,
        401
    );

    // Audit chain is intact and contains zero secret markers.
    let audit = state
        .storage
        .list_audit_entries(20, None)
        .await
        .expect("audit");
    assert!(audit.len() >= 2);
    assert_eq!(verify_audit_chain_newest_first(&audit), Ok(()));
    let audit_dbg = format!("{audit:?}");
    for forbidden in [
        secret_password,
        secret_push_token,
        secret_msg_marker,
        bearer_token.as_str(),
    ] {
        assert!(!audit_dbg.contains(forbidden));
    }

    handle.stop().await;
}
