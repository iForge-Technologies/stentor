//! Round-trip tests exercising every exported UniFFI boundary in `stentor-client-ffi`.

use serde_json::json;
use stentor_client_ffi::*;

#[test]
fn protocol_and_direct_conversation_id() {
    assert_eq!(protocol_version(), stentor_proto::PROTOCOL_VERSION);
    let a = new_uuid_v7();
    let b = new_uuid_v7();
    assert_ne!(a, b);
    let c1 = direct_conversation_id(a.clone(), b.clone()).expect("c1");
    let c2 = direct_conversation_id(b, a).expect("c2");
    assert_eq!(c1, c2);
    assert!(direct_conversation_id("not-a-uuid".into(), c1).is_err());
}

#[test]
fn identity_certs_safety_numbers_recovery_and_pinning() {
    let acc_a = new_uuid_v7();
    let acc_b = new_uuid_v7();
    let dev_a = new_uuid_v7();

    let id_a = FfiAccountIdentity::generate(acc_a.clone()).expect("id_a");
    let id_b = FfiAccountIdentity::generate(acc_b.clone()).expect("id_b");
    let pk_a = id_a.public_key();
    let pk_b = id_b.public_key();
    assert_eq!(pk_a.len(), 32);

    // Seed roundtrip
    let seed = id_a.export_secret_seed();
    let rebuilt = FfiAccountIdentity::from_seed(acc_a.clone(), seed).expect("rebuilt");
    assert_eq!(rebuilt.public_key(), pk_a);

    // Device certificate sign & verify
    let cert = id_a
        .sign_device_certificate(dev_a, vec![0x42u8; 32], 1_000, 10_000)
        .expect("sign cert");
    verify_device_certificate(cert.clone(), acc_a.clone(), Some(pk_a.clone()), 5_000)
        .expect("valid cert");
    assert!(
        verify_device_certificate(cert.clone(), acc_a.clone(), Some(pk_a.clone()), 10_001).is_err()
    );
    assert!(verify_device_certificate(cert, acc_a.clone(), Some(pk_b.clone()), 5_000).is_err());

    // Safety number symmetry + verification
    let sn_ab = id_a
        .safety_number_with(acc_b.clone(), pk_b.clone())
        .expect("sn_ab");
    let sn_ba =
        compute_safety_number_record(acc_b.clone(), pk_b.clone(), acc_a.clone(), pk_a.clone())
            .expect("sn_ba");
    assert_eq!(sn_ab, sn_ba);
    assert!(
        verify_safety_number(
            acc_a.clone(),
            pk_a.clone(),
            acc_b.clone(),
            pk_b.clone(),
            sn_ab.formatted.replace(' ', "-"),
        )
        .expect("verify formatted")
    );
    assert!(
        verify_safety_number(
            acc_a.clone(),
            pk_a.clone(),
            acc_b.clone(),
            pk_b.clone(),
            sn_ab.qr_uri.clone(),
        )
        .expect("verify qr")
    );
    assert!(
        !verify_safety_number(
            acc_a.clone(),
            pk_a.clone(),
            acc_b.clone(),
            pk_b.clone(),
            "00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000 00000".into(),
        )
        .expect("verify wrong")
    );

    // Recovery backup roundtrip
    let backup = id_a
        .export_recovery_backup("correct horse battery staple".into())
        .expect("backup");
    let restored = FfiAccountIdentity::restore_from_recovery_backup(
        acc_a.clone(),
        "correct horse battery staple".into(),
        backup.clone(),
    )
    .expect("restore");
    assert_eq!(restored.public_key(), pk_a);
    assert!(
        FfiAccountIdentity::restore_from_recovery_backup(acc_a, "wrong-pass".into(), backup)
            .is_err()
    );

    // TOFU pin store
    let pins = FfiIdentityPinStore::new();
    assert_eq!(
        pins.check_and_pin(acc_b.clone(), pk_b.clone())
            .expect("pin 1"),
        FfiPinOutcome::FirstTrust
    );
    assert_eq!(
        pins.check_and_pin(acc_b.clone(), pk_b.clone())
            .expect("pin 2"),
        FfiPinOutcome::VerifiedMatch
    );
    let rotated = vec![0x99u8; 32];
    assert_eq!(
        pins.check_and_pin(acc_b.clone(), rotated.clone())
            .expect("pin 3"),
        FfiPinOutcome::KeyChanged
    );
    pins.accept_key_change(acc_b.clone(), rotated.clone())
        .expect("accept rotation");
    assert_eq!(pins.pinned_key(acc_b).expect("pinned key"), Some(rotated));
}

#[test]
fn mls_group_roundtrip_snapshot_external_commit_and_sframe_export() {
    let conv = new_uuid_v7();
    let alice_acc = new_uuid_v7();
    let alice_dev = new_uuid_v7();
    let bob_acc = new_uuid_v7();
    let bob_dev = new_uuid_v7();
    let carol_acc = new_uuid_v7();
    let carol_dev = new_uuid_v7();

    let alice = FfiMlsSession::new(alice_acc, alice_dev.clone()).expect("alice");
    let bob = FfiMlsSession::new(bob_acc, bob_dev.clone()).expect("bob");
    let carol = FfiMlsSession::new(carol_acc, carol_dev.clone()).expect("carol");

    // KeyPackage + last_resort KeyPackage
    let bob_kp = bob.generate_key_package().expect("bob kp");
    let bob_last_resort = bob.generate_last_resort_key_package().expect("bob lr kp");
    assert!(!bob_kp.is_empty() && !bob_last_resort.is_empty());

    // Alice creates group & adds Bob
    alice.create_group(conv.clone()).expect("create group");
    let add_bob = alice
        .add_member_key_packages(conv.clone(), vec![bob_kp])
        .expect("add bob");
    let epoch_a = alice.merge_pending_commit(conv.clone()).expect("merge");
    let welcome = add_bob.welcome_bytes.expect("welcome");
    let epoch_b = bob.join_from_welcome(conv.clone(), welcome).expect("join");
    assert_eq!(epoch_a, epoch_b);

    // Encrypted message roundtrip (no plaintext leakage)
    let pt = b"mobile-e2ee-hello-stentor".to_vec();
    let ct = alice
        .encrypt_message(conv.clone(), pt.clone())
        .expect("enc");
    assert!(!ct.windows(pt.len()).any(|w| w == pt.as_slice()));
    let dec = bob.process_incoming(conv.clone(), ct).expect("dec");
    assert_eq!(dec.kind, FfiMlsIncomingKind::Application);
    assert_eq!(dec.plaintext, pt);
    assert_eq!(dec.sender_device_id, Some(alice_dev.clone()));

    // SFrame exporter secret matches across group members
    let s_alice = alice.export_sframe_secret(conv.clone()).expect("sf alice");
    let s_bob = bob.export_sframe_secret(conv.clone()).expect("sf bob");
    assert_eq!(s_alice, s_bob);
    assert_eq!(s_alice.secret.len(), 32);

    // SFrame frame encrypt/decrypt via FfiSframeKey::from_mls_group
    let sf_a = FfiSframeKey::from_mls_group(alice.clone(), conv.clone(), 1, 5_000).expect("sfa");
    let sf_b = FfiSframeKey::from_mls_group(bob.clone(), conv.clone(), 2, 5_000).expect("sfb");
    sf_b.register_remote_sender(1).expect("reg remote");
    let media_ct = sf_a
        .encrypt_frame(b"opus-frame".to_vec())
        .expect("enc media");
    let media_pt = sf_b
        .decrypt_frame(media_ct.clone(), 100)
        .expect("dec media");
    assert_eq!(media_pt, b"opus-frame");
    // Replay rejected
    assert!(sf_b.decrypt_frame(media_ct, 101).is_err());

    // Encrypted state snapshot export & restore
    let key = vec![0x5Au8; 32];
    let snapshot = bob.export_encrypted_state(key.clone()).expect("export");
    let bob_restored = FfiMlsSession::from_encrypted_state(key, snapshot).expect("restore");
    assert_eq!(
        bob_restored.group_epoch(conv.clone()).expect("epoch"),
        Some(epoch_b)
    );
    let ct_after = alice
        .encrypt_message(conv.clone(), b"after-restore".to_vec())
        .expect("enc after");
    let dec_after = bob_restored
        .process_incoming(conv.clone(), ct_after)
        .expect("dec after");
    assert_eq!(dec_after.plaintext, b"after-restore");

    // Carol joins via External Commit & is later removed
    let gi = alice.export_group_info(conv.clone()).expect("gi");
    let ext = carol
        .join_by_external_commit(conv.clone(), gi)
        .expect("ext commit");
    let m_a = alice
        .process_incoming(conv.clone(), ext.commit_bytes.clone())
        .expect("alice merge ext");
    assert_eq!(m_a.kind, FfiMlsIncomingKind::CommitMerged);
    bob_restored
        .process_incoming(conv.clone(), ext.commit_bytes)
        .expect("bob merge ext");
    let rem = alice
        .remove_member_device(conv.clone(), carol_dev)
        .expect("remove carol");
    alice.merge_pending_commit(conv.clone()).expect("merge rem");
    let carol_rem = carol
        .process_incoming(conv.clone(), rem.commit_bytes)
        .expect("carol sees removal");
    assert!(carol_rem.self_removed);
    let post_rem = alice
        .encrypt_message(conv.clone(), b"secret-after-removal".to_vec())
        .expect("enc post rem");
    assert!(carol.process_incoming(conv, post_rem).is_err());

    sf_a.zeroize().expect("zeroize");
    assert_eq!(sf_a.current_epoch().expect("epoch 0"), 0);
}

#[test]
fn rich_messaging_codecs_and_conflict_resolution() {
    assert_eq!(default_edit_window_ms(), 900_000);
    assert_eq!(group_receipt_cap(), 64);

    // Safe markdown blocks raw HTML tags as text
    let md =
        parse_safe_markdown_json("Hi @alice <script>alert(1)</script> **ok**".into()).expect("md");
    assert!(md.contains("\"kind\":\"mention\""));
    assert!(md.contains("\"kind\":\"text\""));
    assert!(!md.contains("\"kind\":\"html\""));
    assert_eq!(
        extract_mentions_from_markdown("ping @bob and @alice".into()),
        vec!["alice", "bob"]
    );
    assert!(extract_plain_text_from_markdown("**hello** world".into()).contains("hello world"));

    // SSRF preview URL checks
    assert!(validate_preview_url_json("https://example.com/post".into()).is_ok());
    assert!(validate_preview_url_json("http://127.0.0.1/admin".into()).is_err());
    assert!(validate_preview_url_json("http://169.254.169.254/latest/meta-data".into()).is_err());

    // Receipt cap enforcement
    let info_large = build_message_info_json(
        "m1".into(),
        65,
        json!([{"account_id": "bob", "delivered_at_ms": 10, "read_at_ms": 20}]).to_string(),
    )
    .expect("info large");
    assert!(info_large.contains("\"receipts_enabled\":false"));
    assert!(info_large.contains("\"receipts\":[]"));

    let engine = FfiRichTimelineEngine::new(0);
    // Base text message with 10s disappearing TTL
    let send = json!({
        "msg_id": "m1",
        "conversation_id": "c1",
        "sender_account": "alice",
        "sender_seq": 1,
        "client_ts_ms": 1000,
        "payload": {
            "type": "text",
            "body": "initial body",
            "disappearing_ttl_ms": 10000
        }
    });
    assert!(
        engine
            .apply_envelope_json(send.to_string())
            .expect("send")
            .contains("\"status\":\"applied\"")
    );

    // LWW reaction: add seq 2, stale remove seq 1 ignored, newer remove seq 3 wins
    let r_add = json!({
        "msg_id": "r1", "conversation_id": "c1", "sender_account": "bob",
        "sender_seq": 2, "client_ts_ms": 1100,
        "payload": { "type": "reaction", "target_msg_id": "m1", "emoji": "👍", "remove": false }
    });
    let r_stale = json!({
        "msg_id": "r2", "conversation_id": "c1", "sender_account": "bob",
        "sender_seq": 1, "client_ts_ms": 1050,
        "payload": { "type": "reaction", "target_msg_id": "m1", "emoji": "👍", "remove": true }
    });
    assert!(
        engine
            .apply_envelope_json(r_add.to_string())
            .expect("r_add")
            .contains("updated")
    );
    assert!(
        engine
            .apply_envelope_json(r_stale.to_string())
            .expect("r_stale")
            .contains("stale_reaction")
    );

    // Valid edit within 15-min window
    let edit_ok = json!({
        "msg_id": "e1", "conversation_id": "c1", "sender_account": "alice",
        "sender_seq": 3, "client_ts_ms": 2000,
        "payload": { "type": "edit", "target_msg_id": "m1", "new_body": "edited body" }
    });
    assert!(
        engine
            .apply_envelope_json(edit_ok.to_string())
            .expect("edit_ok")
            .contains("updated")
    );

    // Expired edit rejected
    let edit_late = json!({
        "msg_id": "e2", "conversation_id": "c1", "sender_account": "alice",
        "sender_seq": 4, "client_ts_ms": 1000 + 900_001,
        "payload": { "type": "edit", "target_msg_id": "m1", "new_body": "too late" }
    });
    assert!(
        engine
            .apply_envelope_json(edit_late.to_string())
            .expect("edit_late")
            .contains("edit_window_expired")
    );

    // Tombstone overrides future edit and forward
    let tomb = json!({
        "msg_id": "t1", "conversation_id": "c1", "sender_account": "alice",
        "sender_seq": 5, "client_ts_ms": 3000,
        "payload": { "type": "delete_for_everyone", "target_msg_id": "m1", "signature_b64": "c2ln" }
    });
    assert!(
        engine
            .apply_envelope_json(tomb.to_string())
            .expect("tomb")
            .contains("tombstoned")
    );
    assert!(engine.is_tombstoned("m1".into()).expect("is tomb"));
    let edit_after = json!({
        "msg_id": "e3", "conversation_id": "c1", "sender_account": "alice",
        "sender_seq": 99, "client_ts_ms": 4000,
        "payload": { "type": "edit", "target_msg_id": "m1", "new_body": "revive" }
    });
    assert!(
        engine
            .apply_envelope_json(edit_after.to_string())
            .expect("edit_after")
            .contains("target_tombstoned")
    );
    assert!(
        engine
            .apply_forward_json("m1".into(), send.to_string())
            .expect("fwd")
            .contains("source_tombstoned")
    );

    // Poll vote deduplication
    let poll = json!({
        "msg_id": "p1", "conversation_id": "c1", "sender_account": "alice",
        "sender_seq": 10, "client_ts_ms": 5000,
        "payload": {
            "type": "poll_create", "question": "Tea?",
            "options": [{"id": "a", "label": "Green"}, {"id": "b", "label": "Black"}],
            "allows_multiple": false
        }
    });
    engine.apply_envelope_json(poll.to_string()).expect("poll");
    let v1 = json!({
        "msg_id": "v1", "conversation_id": "c1", "sender_account": "bob",
        "sender_seq": 1, "client_ts_ms": 5100,
        "payload": { "type": "poll_vote", "poll_msg_id": "p1", "option_ids": ["a"] }
    });
    let v2 = json!({
        "msg_id": "v2", "conversation_id": "c1", "sender_account": "bob",
        "sender_seq": 2, "client_ts_ms": 5200,
        "payload": { "type": "poll_vote", "poll_msg_id": "p1", "option_ids": ["b", "b"] }
    });
    engine.apply_envelope_json(v1.to_string()).expect("v1");
    engine.apply_envelope_json(v2.to_string()).expect("v2");
    let timeline = engine.timeline_json("c1".into(), 6000).expect("timeline");
    assert!(timeline.contains("\"id\":\"b\",\"label\":\"Black\",\"voters\":[\"bob\"]"));
    assert!(timeline.contains("\"id\":\"a\",\"label\":\"Green\",\"voters\":[]"));

    // Disappearing TTL pruning
    let pruned = engine.prune_expired_json(11_000).expect("prune");
    assert_eq!(pruned, "[\"m1\"]");
}

#[test]
fn local_search_index_roundtrip() {
    let idx = FfiLocalSearchIndex::new();
    let d1 = json!({
        "msg_id": "m1", "conversation_id": "c1", "sender_account": "alice",
        "body_text": "Android UniFFI encrypted search", "client_ts_ms": 100
    });
    idx.upsert_json(d1.to_string()).expect("upsert");
    assert_eq!(idx.doc_count().expect("count"), 1);
    let hits = idx
        .query_json("uniffi".into(), Some("c1".into()), 10)
        .expect("query");
    assert!(hits.contains("\"msg_id\":\"m1\""));
    let snap = idx.export_snapshot_json().expect("export");
    idx.remove("m1".into()).expect("remove");
    assert_eq!(idx.doc_count().expect("count 0"), 0);
    idx.import_snapshot_json(snap).expect("import");
    assert_eq!(idx.doc_count().expect("count 1"), 1);
}

#[test]
fn stream_media_encrypt_range_seek_and_tamper_rejection() {
    assert_eq!(stream_default_chunk_size(), 65_536);
    let key = vec![0x33u8; 32];
    let pt: Vec<u8> = (0..260u32).map(|i| (i & 0xFF) as u8).collect();
    let enc = encrypt_media_bytes(pt.clone(), key.clone(), 64).expect("encrypt");
    assert_eq!(
        decrypt_media_bytes(enc.ciphertext.clone(), key.clone(), enc.header.clone())
            .expect("decrypt"),
        pt
    );

    // Cross-boundary range seek
    let range = map_plaintext_range_to_ciphertext(50, 150, pt.len() as u64, 64).expect("range");
    let slice = enc.ciphertext[range.ct_start as usize..=range.ct_end_inclusive as usize].to_vec();
    let sliced =
        decrypt_media_range(slice, key.clone(), enc.header.clone(), range).expect("range dec");
    assert_eq!(sliced, &pt[50..=150]);

    // Tamper rejected
    let mut bad = enc.ciphertext;
    if let Some(b) = bad.last_mut() {
        *b ^= 0xFF;
    }
    assert!(decrypt_media_bytes(bad.clone(), key, enc.header.clone()).is_err());
    // Wrong key rejected
    assert!(decrypt_media_bytes(bad, vec![0x99u8; 32], enc.header).is_err());
}

#[test]
fn push_wake_validation_and_mls_decrypt() {
    let conv = new_uuid_v7();
    let alice = FfiMlsSession::new(new_uuid_v7(), new_uuid_v7()).expect("alice");
    let bob = FfiMlsSession::new(new_uuid_v7(), new_uuid_v7()).expect("bob");
    alice.create_group(conv.clone()).expect("create");
    let bob_kp = bob.generate_key_package().expect("kp");
    let add = alice
        .add_member_key_packages(conv.clone(), vec![bob_kp])
        .expect("add");
    alice.merge_pending_commit(conv.clone()).expect("merge");
    bob.join_from_welcome(conv.clone(), add.welcome_bytes.expect("welcome"))
        .expect("join");

    // Rejects unexpected plaintext fields
    let bad_wake = json!({
        "type": "wake", "kind": "message_wake",
        "expires_in_secs": 60, "high_priority": false, "body": "leak!"
    });
    assert!(process_background_push_wake(bad_wake.to_string(), None, None, None, true).is_err());

    // Valid content-free wake decrypts fetched MLS ciphertext
    let wake = json!({
        "type": "wake", "kind": "message_wake",
        "expires_in_secs": 60, "high_priority": false
    });
    let ct = alice
        .encrypt_message(conv.clone(), b"Hello\nfrom\tmobile!".to_vec())
        .expect("enc");
    let res = process_background_push_wake(
        wake.to_string(),
        Some(conv.clone()),
        Some(ct),
        Some(bob.clone()),
        true,
    )
    .expect("wake dec");
    assert_eq!(res.kind, FfiWakeKind::MessageWake);
    assert!(res.decrypted);
    assert_eq!(
        res.notification_preview.as_deref(),
        Some("Hello from mobile!")
    );

    // Privacy mode suppresses preview text
    let ct2 = alice
        .encrypt_message(conv.clone(), b"Top secret".to_vec())
        .expect("enc2");
    let hidden =
        process_background_push_wake(wake.to_string(), Some(conv), Some(ct2), Some(bob), false)
            .expect("wake hidden");
    assert!(hidden.decrypted);
    assert_eq!(
        hidden.notification_preview.as_deref(),
        Some("New encrypted message")
    );

    // Call ring & cancel validation
    let call_id = new_uuid_v7();
    let ring = json!({
        "type": "wake", "kind": "call_ring",
        "call_id": call_id, "expires_in_secs": 45, "high_priority": true
    });
    let ring_res =
        process_background_push_wake(ring.to_string(), None, None, None, false).expect("ring");
    assert_eq!(ring_res.kind, FfiWakeKind::CallRing);
    assert_eq!(ring_res.call_id.as_deref(), Some(call_id.as_str()));
    assert!(ring_res.high_priority);

    // message_wake with call_id rejected
    let invalid_combo = json!({
        "type": "wake", "kind": "message_wake",
        "call_id": call_id, "expires_in_secs": 60, "high_priority": false
    });
    assert!(
        process_background_push_wake(invalid_combo.to_string(), None, None, None, false).is_err()
    );
}

#[test]
fn call_state_machine_and_glare_resolution() {
    let a_acc = "00000000-0000-7000-8000-000000000001".to_string();
    let a_dev = "00000000-0000-7000-8000-000000000010".to_string();
    let b_acc = "00000000-0000-7000-8000-000000000002".to_string();
    let b_dev = "00000000-0000-7000-8000-000000000020".to_string();
    let call_id = new_uuid_v7();

    assert_eq!(
        resolve_call_glare(a_acc.clone(), a_dev.clone(), b_acc.clone(), b_dev.clone())
            .expect("glare a"),
        FfiGlareDecision::KeepLocalOffer
    );
    assert_eq!(
        resolve_call_glare(b_acc.clone(), b_dev.clone(), a_acc.clone(), a_dev.clone())
            .expect("glare b"),
        FfiGlareDecision::YieldToRemoteOffer
    );

    let caller = FfiCallStateMachine::new(a_acc.clone(), a_dev.clone()).expect("caller");
    let callee = FfiCallStateMachine::new(b_acc.clone(), b_dev.clone()).expect("callee");
    assert!(caller.is_idle().expect("idle"));

    caller
        .start_outgoing(call_id.clone(), b_acc.clone(), b"ring".to_vec(), 100)
        .expect("ring");
    assert_eq!(
        caller.state_kind().expect("state"),
        FfiCallStateKind::OutgoingRinging
    );

    callee
        .on_incoming_ring(call_id.clone(), a_acc.clone(), a_dev.clone(), 120)
        .expect("incoming");
    assert_eq!(
        callee.state_kind().expect("state"),
        FfiCallStateKind::IncomingRinging
    );

    callee.accept_incoming(200).expect("accept");
    caller
        .on_peer_accept(b_acc, b_dev, b"sdp-offer".to_vec())
        .expect("peer accept");
    caller.on_ice_connected(300).expect("ice caller");
    callee.on_ice_connected(310).expect("ice callee");
    assert_eq!(
        caller.state_kind().expect("active"),
        FfiCallStateKind::Active
    );
    assert_eq!(
        callee.state_kind().expect("active"),
        FfiCallStateKind::Active
    );

    caller.hangup().expect("hangup");
    callee.on_peer_hangup(call_id).expect("peer hangup");
    assert_eq!(caller.state_kind().expect("ended"), FfiCallStateKind::Ended);
    caller.reset().expect("reset");
    assert!(caller.is_idle().expect("idle again"));
}
