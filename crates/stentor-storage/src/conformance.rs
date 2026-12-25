//! Shared backend conformance test suite run against every [`Storage`] implementation.

#![allow(clippy::expect_used)]

use stentor_core::{AccountId, ConversationId, DeviceId, InviteId, MessageId};

use crate::error::StorageError;
use crate::models::{
    AccountRecord, BlobRecord, BlobRefRecord, DeviceCertRecord, DeviceRecord, EnqueueMessage,
    GroupCommitRecord, GroupInviteLinkRecord, GroupJoinRequestRecord, InviteRecord,
    JoinRequestStatus, KeyPackageRecord, RatchetTreeRecord, RetentionKind, TokenRecord,
};
use crate::traits::Storage;

/// Run the full repository conformance suite against `store`.
pub async fn run_conformance_suite<S: Storage>(store: &S) {
    let now = 1_700_000_000_000u64;

    // 1. Account CRUD + duplicate username conflict
    let alice = AccountRecord {
        id: AccountId::new_v7(),
        username: "alice".into(),
        password_hash: "$argon2id$dummy".into(),
        totp_secret: None,
        disabled: false,
        created_at_ms: now,
    };
    store.create_account(&alice).await.expect("create alice");
    assert!(matches!(
        store.create_account(&alice).await,
        Err(StorageError::Conflict(_))
    ));
    let fetched = store
        .get_account_by_username("alice")
        .await
        .expect("fetch")
        .expect("exists");
    assert_eq!(fetched.id, alice.id);

    // 2. Device registration, token rotation, revocation
    let dev = DeviceRecord {
        id: DeviceId::new_v7(),
        account_id: alice.id,
        label: "Laptop".into(),
        revoked: false,
        last_seen_ms: now,
        created_at_ms: now,
    };
    store.create_device(&dev).await.expect("create dev");
    let t1 = TokenRecord {
        token_hash: "hash_1".into(),
        account_id: alice.id,
        device_id: dev.id,
        expires_at_ms: now + 60_000,
        revoked: false,
        created_at_ms: now,
    };
    let t2 = TokenRecord {
        token_hash: "hash_2".into(),
        ..t1.clone()
    };
    store.create_token(&t1).await.expect("create t1");
    store.rotate_token("hash_1", &t2).await.expect("rotate");
    assert!(
        store
            .get_token("hash_1")
            .await
            .expect("get t1")
            .expect("exists")
            .revoked
    );
    assert!(
        !store
            .get_token("hash_2")
            .await
            .expect("get t2")
            .expect("exists")
            .revoked
    );

    // 3. Invites
    let inv = InviteRecord {
        id: InviteId::new_v7(),
        code_hash: "inv_hash".into(),
        max_uses: 1,
        uses: 0,
        expires_at_ms: now + 60_000,
        created_at_ms: now,
    };
    store.create_invite(&inv).await.expect("create invite");
    store.consume_invite("inv_hash", now).await.expect("use 1");
    assert!(store.consume_invite("inv_hash", now).await.is_err());

    // 4. Mailbox idempotency, monotonic seq, pagination, retention purge, ack
    let conv = ConversationId::new_v7();
    let msg_id = MessageId::new_v7();
    let msg = EnqueueMessage {
        client_msg_id: msg_id,
        conversation_id: conv,
        sender_account: alice.id,
        sender_device: dev.id,
        target_devices: vec![dev.id],
        ciphertext: b"opaque-1".to_vec(),
        retention: RetentionKind::Application,
        server_ts_ms: now,
        expires_at_ms: now + 1_000,
    };
    let first = store.enqueue_message(&msg).await.expect("enqueue 1");
    assert!(!first.deduplicated);
    assert_eq!(first.delivered_to.len(), 1);
    assert_eq!(first.delivered_to[0].1, 1);

    let dup = store.enqueue_message(&msg).await.expect("enqueue dup");
    assert!(dup.deduplicated);

    let hs = EnqueueMessage {
        client_msg_id: MessageId::new_v7(),
        retention: RetentionKind::Handshake,
        expires_at_ms: now + 100_000,
        ciphertext: b"hs-1".to_vec(),
        ..msg
    };
    let hs_out = store.enqueue_message(&hs).await.expect("enqueue hs");
    assert_eq!(hs_out.delivered_to[0].1, 2);

    let (page1, has_more) = store
        .fetch_mailbox(dev.id, 0, 1, 1024)
        .await
        .expect("page 1");
    assert_eq!(page1.len(), 1);
    assert!(has_more);
    assert_eq!(page1[0].mailbox_seq, 1);

    // Expired application message purged while handshake stays retained.
    let purged = store.purge_expired(now + 5_000).await.expect("purge");
    assert_eq!(purged, 1);
    let (remaining, more) = store
        .fetch_mailbox(dev.id, 0, 10, 4096)
        .await
        .expect("remaining");
    assert!(!more);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].retention, RetentionKind::Handshake);

    assert_eq!(store.ack_mailbox(dev.id, 2).await.expect("ack"), 1);
    assert_eq!(store.highest_mailbox_seq(dev.id).await.expect("seq"), 2);

    // 5. MLS epoch CAS invariant
    assert_eq!(
        store
            .cas_advance_group_epoch(conv, 0, now)
            .await
            .expect("cas 0->1"),
        1
    );
    store
        .add_conversation_member(conv, alice.id, now)
        .await
        .expect("add member");
    assert_eq!(
        store
            .list_conversation_members(conv)
            .await
            .expect("list members"),
        vec![alice.id]
    );
    assert!(
        store
            .remove_conversation_member(conv, alice.id)
            .await
            .expect("remove member")
    );
    assert!(
        !store
            .remove_conversation_member(conv, alice.id)
            .await
            .expect("remove missing member")
    );
    assert!(
        store
            .list_conversation_members(conv)
            .await
            .expect("list empty members")
            .is_empty()
    );
    assert!(matches!(
        store.cas_advance_group_epoch(conv, 0, now).await,
        Err(StorageError::EpochConflict {
            expected: 0,
            actual: 1
        })
    ));

    // 6. E2EE KeyPackages (single-use + last_resort fallback), certs, CAS commits, truncated_gap
    let kp_single = KeyPackageRecord {
        id: MessageId::new_v7(),
        account_id: alice.id,
        device_id: dev.id,
        key_package_bytes: b"kp-single-1".to_vec(),
        is_last_resort: false,
        created_at_ms: now,
    };
    let kp_last = KeyPackageRecord {
        id: MessageId::new_v7(),
        account_id: alice.id,
        device_id: dev.id,
        key_package_bytes: b"kp-last-resort".to_vec(),
        is_last_resort: true,
        created_at_ms: now,
    };
    store
        .upload_key_packages(&[kp_single, kp_last])
        .await
        .expect("upload kps");
    assert_eq!(
        store
            .count_single_use_key_packages(dev.id)
            .await
            .expect("count"),
        1
    );
    let c1 = store
        .claim_account_key_packages(alice.id)
        .await
        .expect("claim 1");
    assert_eq!(c1.len(), 1);
    assert!(!c1[0].last_resort_used);
    assert_eq!(c1[0].key_package_bytes, b"kp-single-1");
    let c2 = store
        .claim_account_key_packages(alice.id)
        .await
        .expect("claim 2 fallback");
    assert_eq!(c2.len(), 1);
    assert!(c2[0].last_resort_used);
    assert_eq!(c2[0].key_package_bytes, b"kp-last-resort");

    let cert = DeviceCertRecord {
        device_id: dev.id,
        account_id: alice.id,
        identity_pk: vec![1u8; 32],
        device_signing_pk: vec![2u8; 32],
        certificate_json: "{}".into(),
        expires_at_ms: now + 60_000,
        created_at_ms: now,
    };
    store.put_device_certificate(&cert).await.expect("cert");
    assert_eq!(
        store
            .list_device_certificates(alice.id)
            .await
            .expect("certs")
            .len(),
        1
    );

    let g2 = ConversationId::new_v7();
    let gc1 = GroupCommitRecord {
        group_id: g2,
        epoch: 0,
        sender_account: alice.id,
        sender_device: dev.id,
        commit_bytes: b"c1".to_vec(),
        welcome_bytes: None,
        group_info_bytes: Some(b"gi-1".to_vec()),
        server_ts_ms: now,
        expires_at_ms: now + 100,
    };
    assert_eq!(
        store.commit_group_epoch(0, &gc1).await.expect("commit 1"),
        1
    );
    assert!(matches!(
        store.commit_group_epoch(0, &gc1).await,
        Err(StorageError::EpochConflict {
            expected: 0,
            actual: 1
        })
    ));
    let gc2 = GroupCommitRecord {
        commit_bytes: b"c2".to_vec(),
        group_info_bytes: Some(b"gi-2".to_vec()),
        expires_at_ms: now + 50_000,
        ..gc1
    };
    assert_eq!(
        store.commit_group_epoch(1, &gc2).await.expect("commit 2"),
        2
    );
    assert_eq!(
        store
            .purge_expired_group_commits(now + 1_000)
            .await
            .expect("purge commits"),
        1
    );
    let sync = store.fetch_group_commits(g2, 0).await.expect("sync");
    assert!(sync.truncated_gap);
    assert_eq!(sync.latest_group_info.as_deref(), Some(b"gi-2".as_slice()));

    store
        .put_recovery_blob(alice.id, b"encrypted-recovery", now)
        .await
        .expect("put recovery");
    assert_eq!(
        store
            .get_recovery_blob(alice.id)
            .await
            .expect("get recovery")
            .as_deref(),
        Some(b"encrypted-recovery".as_slice())
    );

    // 7. GroupStore: RatchetTree snapshots, invite links, join requests
    let g3 = ConversationId::new_v7();
    let rt1 = RatchetTreeRecord {
        group_id: g3,
        epoch: 1,
        tree_bytes: b"tree-v1".to_vec(),
        tree_hash: vec![0xAA; 32],
        created_at_ms: now,
    };
    let rt2 = RatchetTreeRecord {
        epoch: 2,
        tree_bytes: b"tree-v2".to_vec(),
        tree_hash: vec![0xBB; 32],
        ..rt1.clone()
    };
    store.put_ratchet_tree(&rt1).await.expect("put rt1");
    store.put_ratchet_tree(&rt2).await.expect("put rt2");
    assert_eq!(
        store
            .get_ratchet_tree(g3, Some(1))
            .await
            .expect("get rt1")
            .expect("exists")
            .tree_bytes,
        b"tree-v1"
    );
    assert_eq!(
        store
            .get_ratchet_tree(g3, None)
            .await
            .expect("get latest rt")
            .expect("exists")
            .epoch,
        2
    );

    let glink = GroupInviteLinkRecord {
        id: InviteId::new_v7(),
        group_id: g3,
        token_hash: "group_tok_hash_1".into(),
        created_by_account: alice.id,
        requires_approval: true,
        expires_at_ms: now + 60_000,
        max_uses: 1,
        uses: 0,
        revoked: false,
        created_at_ms: now,
    };
    store
        .create_group_invite_link(&glink)
        .await
        .expect("create group invite");
    assert!(
        store
            .get_group_invite_link_by_hash("group_tok_hash_1")
            .await
            .expect("lookup")
            .is_some()
    );
    let consumed = store
        .consume_group_invite_link("group_tok_hash_1", now)
        .await
        .expect("consume 1");
    assert_eq!(consumed.uses, 1);
    assert!(
        store
            .consume_group_invite_link("group_tok_hash_1", now)
            .await
            .is_err()
    );
    store
        .revoke_group_invite_link(g3, glink.id)
        .await
        .expect("revoke group invite");

    let jreq = GroupJoinRequestRecord {
        id: MessageId::new_v7(),
        group_id: g3,
        invite_id: glink.id,
        applicant_account: alice.id,
        applicant_device: dev.id,
        key_package_bytes: b"applicant-kp".to_vec(),
        status: JoinRequestStatus::Pending,
        created_at_ms: now,
    };
    store.create_join_request(&jreq).await.expect("create jreq");
    let pending = store
        .list_pending_join_requests(g3)
        .await
        .expect("list pending");
    assert_eq!(pending.len(), 1);
    let approved = store
        .resolve_join_request(g3, jreq.id, JoinRequestStatus::Approved)
        .await
        .expect("resolve")
        .expect("updated");
    assert_eq!(approved.status, JoinRequestStatus::Approved);
    assert!(
        store
            .list_pending_join_requests(g3)
            .await
            .expect("list empty")
            .is_empty()
    );

    // 8. BlobMetaStore: create, chunk offset, finalize, quota, refcount, soft-delete, resurrect, GC
    let blob_id = [0xABu8; 16];
    let grace_ms = 24 * 60 * 60 * 1000u64;
    let blob_ttl_ms = 30 * 24 * 60 * 60 * 1000u64;
    let blob = BlobRecord {
        id: blob_id,
        owner_account: alice.id,
        expected_size: 1024,
        uploaded_size: 0,
        finalized: false,
        sha256_root: None,
        ref_count: 0,
        soft_deleted_at_ms: None,
        expires_at_ms: now + blob_ttl_ms,
        created_at_ms: now,
        updated_at_ms: now,
    };
    store.create_blob(&blob).await.expect("create blob");
    assert_eq!(
        store
            .account_blob_usage_bytes(alice.id)
            .await
            .expect("quota reserved"),
        1024
    );
    store
        .set_blob_uploaded_size(&blob_id, 512, now + 1)
        .await
        .expect("partial offset");
    assert!(
        store
            .finalize_blob(&blob_id, Some(&[0x11; 32]), now + 2)
            .await
            .is_err()
    );
    store
        .set_blob_uploaded_size(&blob_id, 1024, now + 3)
        .await
        .expect("full offset");
    let fin = store
        .finalize_blob(&blob_id, Some(&[0x11; 32]), now + 4)
        .await
        .expect("finalize blob");
    assert!(fin.finalized);
    assert_eq!(fin.sha256_root.as_deref(), Some([0x11u8; 32].as_slice()));

    // Initial ref + forward-by-reference refcount bump
    let ref1 = BlobRefRecord {
        blob_id,
        ref_id: b"msg-ref-1".to_vec(),
        conversation_id: Some(g3),
        account_id: alice.id,
        created_at_ms: now + 5,
    };
    let ref2 = BlobRefRecord {
        ref_id: b"msg-ref-2".to_vec(),
        ..ref1.clone()
    };
    let (b1, ins1) = store.add_blob_ref(&ref1, now + 5).await.expect("add ref1");
    assert!(ins1);
    assert_eq!(b1.ref_count, 1);
    let (b1_dup, ins1_dup) = store.add_blob_ref(&ref1, now + 6).await.expect("dup ref1");
    assert!(!ins1_dup);
    assert_eq!(b1_dup.ref_count, 1);
    let (b2, ins2) = store.add_blob_ref(&ref2, now + 7).await.expect("add ref2");
    assert!(ins2);
    assert_eq!(b2.ref_count, 2);

    // Removing one ref keeps blob live; removing last ref starts soft-delete grace window.
    let (after_r1, rem1) = store
        .remove_blob_ref(&blob_id, b"msg-ref-1", now + 10, grace_ms)
        .await
        .expect("remove ref1");
    assert!(rem1);
    assert_eq!(after_r1.ref_count, 1);
    assert!(after_r1.soft_deleted_at_ms.is_none());

    let (soft, rem2) = store
        .remove_blob_ref(&blob_id, b"msg-ref-2", now + 20, grace_ms)
        .await
        .expect("remove ref2");
    assert!(rem2);
    assert_eq!(soft.ref_count, 0);
    assert_eq!(soft.soft_deleted_at_ms, Some(now + 20));
    assert_eq!(soft.expires_at_ms, now + 20 + grace_ms);

    // Not yet GC-eligible inside grace window.
    assert!(
        store
            .list_gc_eligible_blobs(now + 20 + grace_ms - 1, grace_ms, 10)
            .await
            .expect("gc before grace")
            .is_empty()
    );

    // Forward within grace window resurrects the blob and clears soft_deleted_at_ms.
    let ref3 = BlobRefRecord {
        ref_id: b"msg-ref-3".to_vec(),
        ..ref1.clone()
    };
    let (resurrected, ins3) = store
        .add_blob_ref(&ref3, now + 1_000)
        .await
        .expect("resurrect");
    assert!(ins3);
    assert_eq!(resurrected.ref_count, 1);
    assert!(resurrected.soft_deleted_at_ms.is_none());
    assert!(resurrected.expires_at_ms > now + 20 + grace_ms);

    // Drop last ref again and confirm GC eligibility after grace window elapses.
    let (soft2, _) = store
        .remove_blob_ref(&blob_id, b"msg-ref-3", now + 2_000, grace_ms)
        .await
        .expect("remove ref3");
    assert_eq!(soft2.ref_count, 0);
    let eligible = store
        .list_gc_eligible_blobs(now + 2_000 + grace_ms, grace_ms, 10)
        .await
        .expect("gc after grace");
    assert_eq!(eligible.len(), 1);
    assert_eq!(eligible[0].id, blob_id);

    assert!(
        store
            .delete_blob_record(&blob_id)
            .await
            .expect("delete blob")
    );
    assert!(store.get_blob(&blob_id).await.expect("gone").is_none());
    assert_eq!(
        store
            .account_blob_usage_bytes(alice.id)
            .await
            .expect("quota zero"),
        0
    );

    // 9. Revoking device revokes its tokens
    store
        .revoke_device(alice.id, dev.id)
        .await
        .expect("revoke dev");
    assert!(
        store
            .get_token("hash_2")
            .await
            .expect("get t2")
            .expect("exists")
            .revoked
    );
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod tests {
    use super::*;
    use crate::sqlite::SqliteStorage;

    #[tokio::test]
    async fn sqlite_passes_conformance_suite() {
        let store = SqliteStorage::in_memory().await.expect("sqlite");
        run_conformance_suite(&store).await;
    }
}
