import Foundation

/// Integration glue connecting Stentor's UniFFI Rust engine to iOS platform extensions:
///
/// - `UNNotificationServiceExtension`: validates strictly content-free APNs wake payloads
///   and decrypts fetched MLS ciphertext locally before populating notification content.
/// - PushKit (`PKPushRegistry`) + CallKit (`CXProvider`): handles `call_ring` / `call_cancel`
///   VoIP pushes while driving call state via `FfiCallStateMachine`.
/// - WebRTC encoded-frame transform: binds `FfiSframeKey` to `FfiMlsSession` epoch secrets.
///
/// Honest platform limit: Apple iOS suspends background sockets aggressively, so APNs is
/// required for reliable background message wakes and incoming VoIP calls. Stentor keeps
/// the APNs payload strictly content-free; plaintext never traverses Apple servers.
public enum StentorMobileIntegration {
    /// Validate a content-free APNs/VoIP wake JSON envelope and optionally decrypt fetched
    /// MLS ciphertext bytes inside `UNNotificationServiceExtension`.
    public static func handleWakePayload(
        wakeJson: String,
        groupId: String? = nil,
        fetchedCiphertext: Data? = nil,
        mlsSession: FfiMlsSession? = nil,
        showPreview: Bool = true
    ) throws -> FfiPushWakeResult {
        try processBackgroundPushWake(
            wakeJson: wakeJson,
            groupId: groupId,
            ciphertextBytes: fetchedCiphertext,
            mlsSession: mlsSession,
            showPreview: showPreview
        )
    }

    /// Route a validated wake result to `UNMutableNotificationContent` or CallKit (`CXProvider`).
    public static func dispatchWake(
        _ result: FfiPushWakeResult,
        onMessageNotification: (_ preview: String) -> Void,
        onIncomingCall: (_ callId: String) -> Void,
        onCancelCall: (_ callId: String) -> Void
    ) {
        switch result.kind {
        case .messageWake:
            if let preview = result.notificationPreview {
                onMessageNotification(preview)
            }
        case .callRing:
            if let callId = result.callId {
                onIncomingCall(callId)
            }
        case .callCancel:
            if let callId = result.callId {
                onCancelCall(callId)
            }
        }
    }

    /// Construct an `FfiSframeKey` transform handle from the current MLS group epoch for
    /// iOS WebRTC frame cryptor wiring. Call `zeroize()` on teardown.
    public static func createWebRtcSframeTransform(
        mlsSession: FfiMlsSession,
        groupId: String,
        localSenderId: UInt64,
        graceWindowMs: UInt64 = 5_000
    ) throws -> FfiSframeKey {
        try FfiSframeKey.fromMlsGroup(
            mlsSession: mlsSession,
            groupId: groupId,
            localSenderId: localSenderId,
            graceWindowMs: graceWindowMs
        )
    }

    /// Rotate an active `FfiSframeKey` to the latest MLS epoch after merging a commit.
    @discardableResult
    public static func rotateWebRtcSframeEpoch(
        sframeKey: FfiSframeKey,
        mlsSession: FfiMlsSession,
        groupId: String,
        nowMs: UInt64
    ) throws -> UInt64 {
        let exported = try mlsSession.exportSframeSecret(groupId: groupId)
        try sframeKey.rotateEpoch(
            newEpoch: exported.epoch,
            exporterSecret: exported.secret,
            nowMs: nowMs
        )
        return exported.epoch
    }
}
