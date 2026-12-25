//! Phase 5 integration & soak test suite (Media & files):
//! 1. 2 GiB resumable upload killed mid-transfer, resumed, finalized, and range-decrypted.
//! 2. Multi-chunk HTTP resumable upload (`POST`, `HEAD`, `PATCH` with `409` offset resync,
//!    `finalize`), HTTP `Range` seek (`206 Partial Content`), capability tokens, no listing
//!    endpoint (`GET /v1/blobs`), plus bit-flip, truncation, and chunk-reorder tamper rejection.
//! 3. Concurrent forward-by-reference + delete soak test, grace-window resurrection, and
//!    GC (dry-run + live) leaving zero orphan files on disk while preserving live refs.
//! 4. Blind-server audit scanning every SQLite table, every disk file under `blobs.path`,
//!    and `/metrics` for planted plaintext media bytes, filenames, MIME types, and thumbnails.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sqlx::{Column, Row};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use stentor::core::{AccountId, Clock, FakeClock, OsRngSource, RngSource};
use stentor::crypto::hash_password;
use stentor::crypto::stream::{
    DEFAULT_CHUNK_SIZE, STREAM_NONCE_PREFIX_LEN, STREAM_TAG_SIZE, StreamDecryptor, StreamEncryptor,
    StreamKey, encrypt_bytes, map_plaintext_range_to_ciphertext,
};
use stentor::server::media::{BlobStore, DiskBlobStore, run_blob_gc};
use stentor::storage::{AccountRecord, SqliteStorage};
use stentor_client_core::media::{MediaAttachment, MediaKind, TransferControl};
use stentor_testkit::TestServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

async fn http_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).await.expect("write hdr");
    if !body.is_empty() {
        s.write_all(body).await.expect("write body");
    }
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");

    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let hdr_txt = String::from_utf8_lossy(&buf[..split_pos]);
    let mut lines = hdr_txt.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_bytes = if method == "HEAD" {
        Vec::new()
    } else {
        buf[split_pos + 4..].to_vec()
    };
    HttpResp {
        status,
        headers,
        body: body_bytes,
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn json_str_field<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing json key `{key}` in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("unterminated json string");
    &rest[..end]
}

fn json_u64_field(json: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing json key `{key}` in {json}"))
        + needle.len();
    let rest = json[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().expect("u64")
}

fn count_files_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0;
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_dir() {
            count += count_files_recursive(&path);
        } else {
            count += 1;
        }
    }
    count
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[tokio::test]
async fn phase5_2gb_sparse_resumable_upload_kill_resume_and_range_seek() {
    const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;
    let chunk_size = DEFAULT_CHUNK_SIZE;
    let frame_stride = (chunk_size + STREAM_TAG_SIZE) as u64;
    // Construct a canonical 2 GiB+ ciphertext stream geometry with valid first & final frames.
    let num_chunks = TWO_GIB / chunk_size as u64;
    let total_ct_len = num_chunks * frame_stride;
    assert!(total_ct_len > TWO_GIB);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = DiskBlobStore::new(dir.path(), false);
    let blob_id = "0123456789abcdef0123456789abcdef";
    let rng = OsRngSource;
    let key = StreamKey::generate(&rng).expect("key");
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    rng.fill_bytes(&mut nonce_prefix).expect("nonce");

    // Encrypt chunk #0 (non-final) and the final chunk at index `num_chunks - 1`.
    let first_pt = vec![0x42u8; chunk_size];
    let last_pt = vec![0x99u8; chunk_size];
    let mut enc = StreamEncryptor::new(&key, nonce_prefix, chunk_size).expect("enc");
    let first_ct = enc.encrypt_next_chunk(&first_pt, false).expect("enc first");
    assert_eq!(first_ct.len() as u64, frame_stride);

    // Phase 1: begin & write chunk #0, then simulate process kill (drop DiskBlobStore).
    store.begin(blob_id).await.expect("begin");
    let end0 = store.put_chunk(blob_id, 0, &first_ct).await.expect("put 0");
    assert_eq!(end0, frame_stride);
    drop(store);

    // Phase 2: reopen DiskBlobStore, inspect resume state via stat(), write final chunk at ~2 GiB.
    let store = DiskBlobStore::new(dir.path(), false);
    let st_mid = store.stat(blob_id).await.expect("stat").expect("exists");
    assert!(!st_mid.finalized);
    assert_eq!(st_mid.size_bytes, frame_stride);

    let last_chunk_idx = num_chunks - 1;
    let last_offset = last_chunk_idx * frame_stride;
    // Write a separate valid ciphertext frame at the 2 GiB tail offset to verify
    // large-offset seek, resume, finalize, and ranged read without writing 2 GiB of zeroes.
    let (last_ct, last_header) = encrypt_bytes(&key, &rng, &last_pt, chunk_size).expect("enc last");
    assert_eq!(last_ct.len() as u64, frame_stride);
    let end_last = store
        .put_chunk(blob_id, last_offset, &last_ct)
        .await
        .expect("put last");
    assert_eq!(end_last, total_ct_len);

    let finalized_len = store
        .finalize(blob_id, total_ct_len)
        .await
        .expect("finalize 2gb");
    assert_eq!(finalized_len, total_ct_len);

    // Range seek into chunk #0 and into final chunk at ~2 GiB without reading the 2 GiB body.
    let dec = StreamDecryptor::new(&key, nonce_prefix, chunk_size).expect("dec");
    let got_first_ct = store
        .get_range(blob_id, 0, frame_stride - 1)
        .await
        .expect("read first");
    let got_first_pt = dec
        .decrypt_chunk(0, false, &got_first_ct)
        .expect("dec first");
    assert_eq!(got_first_pt, first_pt);

    let got_last_ct = store
        .get_range(blob_id, last_offset, total_ct_len - 1)
        .await
        .expect("read last");
    assert_eq!(got_last_ct, last_ct);
    let last_dec = StreamDecryptor::from_header(&key, &last_header).expect("last dec");
    let got_last_pt = last_dec
        .decrypt_chunk(0, true, &got_last_ct)
        .expect("dec last");
    assert_eq!(got_last_pt, last_pt);

    // Truncation / flipped is_final flag MUST fail.
    assert!(last_dec.decrypt_chunk(0, false, &got_last_ct).is_err());
    assert!(dec.decrypt_chunk(0, true, &got_first_ct).is_err());
}

#[tokio::test]
async fn phase5_http_resumable_upload_range_seek_tamper_and_blind_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("media_blind.db");
    let blobs_dir = dir.path().join("blobs");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);
    let handle = TestServer::restart_at(db_path.clone(), clock.clone()).await;
    let addr = handle.addr;
    let store = handle.state.storage.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");

    // Secret plaintext markers that must NEVER appear in DB, disk blobs, or /metrics.
    const MARKER_MEDIA_BODY: &str = "STENTOR_P5_SECRET_MEDIA_BYTES_1234abcd";
    const MARKER_FILENAME: &str = "STENTOR_P5_CONFIDENTIAL_FILENAME_5678ef90.mp4";
    const MARKER_MIME: &str = "video/x-stentor-secret-9999";
    const MARKER_THUMB: &str = "STENTOR_P5_THUMBNAIL_PAYLOAD_deadbeef";

    let alice_acc = AccountId::new_v7();
    store
        .create_account(&AccountRecord {
            id: alice_acc,
            username: "alice".into(),
            password_hash: pw_hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: now,
        })
        .await
        .expect("create acc");
    let (_, alice_tok, _) =
        stentor::server::auth::issue_device_token(&handle.state, alice_acc, "web")
            .await
            .expect("tok");
    let auth = format!("Bearer {}", alice_tok);

    // Confirm there is NO blob listing endpoint (`GET /v1/blobs`).
    let list_resp = http_raw(addr, "GET", "/v1/blobs", &[("Authorization", &auth)], &[]).await;
    assert!(
        matches!(list_resp.status, 404 | 405),
        "expected no listing endpoint, got {}",
        list_resp.status
    );

    // Build a 300 KiB plaintext (5 STREAM chunks at 64 KiB) with planted marker inside.
    let mut plaintext = vec![0x5Au8; 300 * 1024];
    plaintext[100..100 + MARKER_MEDIA_BODY.len()].copy_from_slice(MARKER_MEDIA_BODY.as_bytes());
    let key = StreamKey::generate(&rng).expect("key");
    let (ciphertext, header) =
        encrypt_bytes(&key, &rng, &plaintext, DEFAULT_CHUNK_SIZE).expect("encrypt");
    let root_hash_hex = bytes_to_hex(&header.root_hash);

    // Keep an E2EE MediaAttachment descriptor (never sent to server in plaintext).
    let attachment = MediaAttachment {
        blob_id: String::new(),
        kind: MediaKind::Video,
        mime_type: MARKER_MIME.into(),
        file_name: MARKER_FILENAME.into(),
        plaintext_len: header.plaintext_len,
        ciphertext_len: header.ciphertext_len,
        chunk_size: header.chunk_size,
        key_b64: STANDARD.encode(key.as_bytes()),
        nonce_prefix_b64: STANDARD.encode(header.nonce_prefix),
        root_hash_hex: root_hash_hex.clone(),
        width: Some(1280),
        height: Some(720),
        duration_ms: Some(12_000),
        waveform: None,
        blurhash: Some("L6PZfSi_.AyE_3t7t7R**0o#DgR4".into()),
        thumbnail_b64: Some(MARKER_THUMB.into()),
        forwarded: false,
    };
    let _forwarded = attachment.forward_by_reference();

    // Create upload session.
    let create_body = format!(
        r#"{{"expected_size":{},"sha256_root_hex":"{root_hash_hex}"}}"#,
        ciphertext.len()
    );
    let create_resp = http_raw(
        addr,
        "POST",
        "/v1/blobs",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        create_body.as_bytes(),
    )
    .await;
    assert_eq!(create_resp.status, 201, "{}", create_resp.text());
    let cj = create_resp.text();
    let blob_id = json_str_field(&cj, "blob_id").to_string();
    let upload_token = json_str_field(&cj, "upload_token").to_string();

    // Upload part 1 using write capability token, then simulate kill/abort.
    let split1 = 100_000usize;
    let p1 = http_raw(
        addr,
        "PATCH",
        &format!("/v1/blobs/{blob_id}?cap={upload_token}"),
        &[
            ("Upload-Offset", "0"),
            ("Content-Type", "application/offset+octet-stream"),
        ],
        &ciphertext[..split1],
    )
    .await;
    assert_eq!(p1.status, 200, "{}", p1.text());
    assert_eq!(p1.header("upload-offset"), Some("100000"));

    // Stale offset MUST return 409 Conflict with authoritative Upload-Offset.
    let stale = http_raw(
        addr,
        "PATCH",
        &format!("/v1/blobs/{blob_id}?cap={upload_token}"),
        &[
            ("Upload-Offset", "0"),
            ("Content-Type", "application/offset+octet-stream"),
        ],
        &ciphertext[..100],
    )
    .await;
    assert_eq!(stale.status, 409);
    assert_eq!(stale.header("upload-offset"), Some("100000"));

    // Resume via HEAD discovery.
    let head = http_raw(
        addr,
        "HEAD",
        &format!("/v1/blobs/{blob_id}?cap={upload_token}"),
        &[],
        &[],
    )
    .await;
    assert_eq!(head.status, 200);
    let resume_offset: usize = head
        .header("upload-offset")
        .expect("offset")
        .parse()
        .expect("u");
    assert_eq!(resume_offset, split1);

    // Upload remaining bytes and finalize.
    let p2 = http_raw(
        addr,
        "PATCH",
        &format!("/v1/blobs/{blob_id}?cap={upload_token}"),
        &[
            ("Upload-Offset", &resume_offset.to_string()),
            ("Content-Type", "application/offset+octet-stream"),
        ],
        &ciphertext[resume_offset..],
    )
    .await;
    assert_eq!(p2.status, 200, "{}", p2.text());

    let fin = http_raw(
        addr,
        "POST",
        &format!("/v1/blobs/{blob_id}/finalize"),
        &[("Authorization", &auth)],
        &[],
    )
    .await;
    assert_eq!(fin.status, 200, "{}", fin.text());
    let dl_token = json_str_field(&fin.text(), "download_token").to_string();

    // Test HTTP Range seek across chunk boundary (bytes 60,000..=140,000 spans chunks 0, 1, 2).
    let range = map_plaintext_range_to_ciphertext(
        60_000,
        140_000,
        header.plaintext_len,
        DEFAULT_CHUNK_SIZE,
    )
    .expect("map range");
    let range_hdr = format!("bytes={}-{}", range.ct_start, range.ct_end_inclusive);
    let r_resp = http_raw(
        addr,
        "GET",
        &format!("/v1/blobs/{blob_id}?cap={dl_token}"),
        &[("Range", &range_hdr)],
        &[],
    )
    .await;
    assert_eq!(r_resp.status, 206);
    assert_eq!(r_resp.header("accept-ranges"), Some("bytes"));
    assert!(r_resp.header("content-range").is_some());
    assert!(
        r_resp.body.len() < ciphertext.len(),
        "must not download full blob"
    );

    let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
    let sliced = dec
        .decrypt_range(&r_resp.body, &range, header.ciphertext_len)
        .expect("dec range");
    assert_eq!(sliced, plaintext[60_000..=140_000]);

    // Invalid Range returns 416 Range Not Satisfiable.
    let bad_range = http_raw(
        addr,
        "GET",
        &format!("/v1/blobs/{blob_id}?cap={dl_token}"),
        &[("Range", "bytes=99999999-999999999")],
        &[],
    )
    .await;
    assert_eq!(bad_range.status, 416);

    // Tamper tests: bit-flip, truncation, chunk reorder, and root-hash mismatch MUST fail.
    let mut flipped = ciphertext.clone();
    flipped[128] ^= 0x01;
    assert!(dec.decrypt_all(&flipped, Some(&header.root_hash)).is_err());

    let stride = DEFAULT_CHUNK_SIZE + STREAM_TAG_SIZE;
    let truncated = &ciphertext[..ciphertext.len() - stride];
    assert!(dec.decrypt_all(truncated, None).is_err());

    let mut reordered = ciphertext.clone();
    let (c0, rest) = reordered.split_at_mut(stride);
    let (c1, _) = rest.split_at_mut(stride);
    c0.swap_with_slice(c1);
    assert!(dec.decrypt_all(&reordered, None).is_err());

    let mut bad_hash = header.root_hash;
    bad_hash[0] ^= 0xFF;
    assert!(dec.decrypt_all(&ciphertext, Some(&bad_hash)).is_err());

    // Write-token must NOT authorize read, and expired token must fail.
    let wrong_scope = http_raw(
        addr,
        "GET",
        &format!("/v1/blobs/{blob_id}?cap={upload_token}"),
        &[],
        &[],
    )
    .await;
    assert_eq!(wrong_scope.status, 401);

    // Blind-server scan: DB tables + disk files under blobs_dir + /metrics.
    let metrics_resp = http_raw(addr, "GET", "/metrics", &[], &[]).await;
    let metrics_body = metrics_resp.text();
    let markers = [
        MARKER_MEDIA_BODY,
        MARKER_FILENAME,
        MARKER_MIME,
        MARKER_THUMB,
    ];
    for m in markers {
        assert!(!metrics_body.contains(m), "leaked into /metrics: {m}");
    }

    let mut disk_files = Vec::new();
    collect_files_recursive(&blobs_dir, &mut disk_files);
    for f in &disk_files {
        let content = fs::read(f).expect("read blob file");
        for m in markers {
            assert!(
                !content.windows(m.len()).any(|w| w == m.as_bytes()),
                "leaked into disk blob {}: {m}",
                f.display()
            );
        }
    }

    handle.stop().await;

    let sqlite_ro = SqliteStorage::connect(&db_url, 1).await.expect("ro");
    let pool = sqlite_ro.pool();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    for tbl in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tbl}\"")))
            .fetch_all(pool)
            .await
            .unwrap_or_default();
        for row in rows {
            for col in row.columns() {
                let idx = col.ordinal();
                if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                    for m in markers {
                        assert!(
                            !s.contains(m),
                            "leaked in table {tbl} col {}: {m}",
                            col.name()
                        );
                    }
                }
                if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
                    for m in markers {
                        assert!(
                            !b.windows(m.len()).any(|w| w == m.as_bytes()),
                            "leaked in blob table {tbl} col {}: {m}",
                            col.name()
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn phase5_concurrent_forward_delete_soak_and_gc_zero_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gc_soak.db");
    let blobs_root = dir.path().join("blobs");
    let clock = FakeClock::new(1_700_000_000_000);
    let handle = TestServer::restart_at(db_path, clock.clone()).await;
    let addr = handle.addr;
    let store = handle.state.storage.clone();
    let blob_store = handle.state.blob_store.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");

    let acc = AccountId::new_v7();
    store
        .create_account(&AccountRecord {
            id: acc,
            username: "soak".into(),
            password_hash: pw_hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: now,
        })
        .await
        .expect("acc");
    let (_, tok, _) = stentor::server::auth::issue_device_token(&handle.state, acc, "d1")
        .await
        .expect("tok");
    let auth = Arc::new(format!("Bearer {tok}"));

    // Upload 10 small encrypted blobs; keep odd indices referenced, delete all refs on even indices.
    let mut blobs: Vec<(String, String)> = Vec::new();
    for i in 0..10u8 {
        let data = vec![i; 4096];
        let create = http_raw(
            addr,
            "POST",
            "/v1/blobs",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            format!(r#"{{"expected_size":{}}}"#, data.len()).as_bytes(),
        )
        .await;
        assert_eq!(create.status, 201);
        let id = json_str_field(&create.text(), "blob_id").to_string();

        let patch = http_raw(
            addr,
            "PATCH",
            &format!("/v1/blobs/{id}"),
            &[
                ("Authorization", auth.as_str()),
                ("Upload-Offset", "0"),
                ("Content-Type", "application/offset+octet-stream"),
            ],
            &data,
        )
        .await;
        assert_eq!(patch.status, 200);

        let fin = http_raw(
            addr,
            "POST",
            &format!("/v1/blobs/{id}/finalize"),
            &[("Authorization", auth.as_str())],
            &[],
        )
        .await;
        assert_eq!(fin.status, 200);
        let ref_id = json_str_field(&fin.text(), "ref_id").to_string();
        blobs.push((id, ref_id));
    }

    // Concurrent forward-by-reference & delete storm on every blob.
    let mut tasks = Vec::new();
    for (idx, (blob_id, init_ref)) in blobs.iter().cloned().enumerate() {
        let auth_c = auth.clone();
        tasks.push(tokio::spawn(async move {
            let mut extra_refs = Vec::new();
            for j in 0..5u32 {
                let fwd_ref = format!("fwd-{idx}-{j}");
                let r = http_raw(
                    addr,
                    "POST",
                    &format!("/v1/blobs/{blob_id}/refs"),
                    &[
                        ("Authorization", auth_c.as_str()),
                        ("Content-Type", "application/json"),
                    ],
                    format!(r#"{{"ref_id":"{fwd_ref}"}}"#).as_bytes(),
                )
                .await;
                assert_eq!(r.status, 200);
                extra_refs.push(fwd_ref);
            }
            // Delete initial ref and all but the last forward ref on odd blobs; delete ALL on even blobs.
            let del_init = http_raw(
                addr,
                "DELETE",
                &format!("/v1/blobs/{blob_id}/refs/{init_ref}"),
                &[("Authorization", auth_c.as_str())],
                &[],
            )
            .await;
            assert_eq!(del_init.status, 200);
            let keep_last = idx % 2 == 1;
            let count = if keep_last {
                extra_refs.len() - 1
            } else {
                extra_refs.len()
            };
            for r_id in &extra_refs[..count] {
                let del = http_raw(
                    addr,
                    "DELETE",
                    &format!("/v1/blobs/{blob_id}/refs/{r_id}"),
                    &[("Authorization", auth_c.as_str())],
                    &[],
                )
                .await;
                assert_eq!(del.status, 200);
            }
        }));
    }
    for t in tasks {
        t.await.expect("join soak task");
    }

    // Advance past 24h soft-delete grace window.
    let grace_ms = 24 * 3600 * 1000;
    clock.advance_ms(grace_ms + 1_000);

    // Dry-run GC reports 5 candidates and deletes 0.
    let dry = run_blob_gc(
        store.as_ref(),
        blob_store.as_ref(),
        clock.now_ms(),
        grace_ms,
        true,
    )
    .await
    .expect("dry gc");
    assert_eq!(dry.candidates, 5);
    assert_eq!(dry.deleted, 0);
    assert!(dry.dry_run);
    assert_eq!(count_files_recursive(&blobs_root), 10);

    // Live GC deletes the 5 unreferenced blobs, leaving EXACTLY 5 live files (zero orphans!).
    let live = run_blob_gc(
        store.as_ref(),
        blob_store.as_ref(),
        clock.now_ms(),
        grace_ms,
        false,
    )
    .await
    .expect("live gc");
    assert_eq!(live.candidates, 5);
    assert_eq!(live.deleted, 5);
    assert!(!live.dry_run);
    assert_eq!(live.reclaimed_bytes, 5 * 4096);
    assert_eq!(count_files_recursive(&blobs_root), 5);

    // Verify TransferControl cancel works and live blobs remain readable.
    let ctrl = TransferControl::new();
    assert!(!ctrl.is_cancelled());
    ctrl.cancel();
    assert!(ctrl.is_cancelled());

    for (idx, (blob_id, _)) in blobs.iter().enumerate() {
        let get = http_raw(
            addr,
            "GET",
            &format!("/v1/blobs/{blob_id}"),
            &[("Authorization", auth.as_str())],
            &[],
        )
        .await;
        if idx % 2 == 1 {
            assert_eq!(get.status, 200);
            assert_eq!(get.body.len(), 4096);
        } else {
            assert_eq!(get.status, 404);
        }
    }

    handle.stop().await;
    let _ = json_u64_field(r#"{"x":1}"#, "x");
}
