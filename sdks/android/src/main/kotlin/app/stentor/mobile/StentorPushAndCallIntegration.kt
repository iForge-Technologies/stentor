package app.stentor.mobile

import uniffi.stentor_client_ffi.FfiCallStateMachine
import uniffi.stentor_client_ffi.FfiMlsSession
import uniffi.stentor_client_ffi.FfiPushWakeResult
import uniffi.stentor_client_ffi.FfiSframeKey
import uniffi.stentor_client_ffi.FfiWakeKind
import uniffi.stentor_client_ffi.StentorFfiException
import uniffi.stentor_client_ffi.processBackgroundPushWake

/**
 * Integration glue connecting Stentor's UniFFI Rust engine to Android platform APIs:
 *
 * - Optional FCM `FirebaseMessagingService` (content-free wake validation + local decrypt).
 * - Optional de-Googled persistent WebSocket `Service` (Foreground Service) or UnifiedPush.
 * - Android Telecom `ConnectionService` driven by [FfiCallStateMachine].
 * - WebRTC `FrameEncryptor` / `FrameDecryptor` backed by [FfiSframeKey].
 *
 * Note: This file ships as integration scaffolding without hard-coding Firebase dependencies
 * so self-hosted/de-Googled Android builds remain dependency-free by default.
 */
object StentorPushAndCallIntegration {

    /**
     * Validate a strictly content-free push wake JSON string received from FCM, UnifiedPush,
     * or a persistent foreground WebSocket, and optionally decrypt a fetched MLS ciphertext frame.
     *
     * Throws [StentorFfiException] if the server payload contains unexpected plaintext fields.
     */
    @Throws(StentorFfiException::class)
    fun handleWakePayload(
        wakeJson: String,
        groupId: String?,
        fetchedCiphertext: ByteArray?,
        mlsSession: FfiMlsSession?,
        showPreview: Boolean,
    ): FfiPushWakeResult = processBackgroundPushWake(
        wakeJson = wakeJson,
        groupId = groupId,
        ciphertextBytes = fetchedCiphertext,
        mlsSession = mlsSession,
        showPreview = showPreview,
    )

    /**
     * Route a validated wake result to either local notification display or Android Telecom
     * `ConnectionService` call presentation.
     */
    fun dispatchWake(
        result: FfiPushWakeResult,
        onMessageNotification: (preview: String) -> Unit,
        onIncomingCall: (callId: String) -> Unit,
        onCancelCall: (callId: String) -> Unit,
    ) {
        when (result.kind) {
            FfiWakeKind.MESSAGE_WAKE -> {
                val preview = result.notificationPreview ?: return
                onMessageNotification(preview)
            }
            FfiWakeKind.CALL_RING -> {
                val callId = result.callId ?: return
                onIncomingCall(callId)
            }
            FfiWakeKind.CALL_CANCEL -> {
                val callId = result.callId ?: return
                onCancelCall(callId)
            }
        }
    }

    /**
     * Derive an [FfiSframeKey] transform handle bound to the current MLS group epoch for
     * Android WebRTC encoded-frame encryption (`org.webrtc.FrameEncryptor` / `FrameDecryptor`).
     *
     * Always call [FfiSframeKey.zeroize] when the participant leaves the call.
     */
    @Throws(StentorFfiException::class)
    fun createWebRtcSframeTransform(
        mlsSession: FfiMlsSession,
        groupId: String,
        localSenderId: ULong,
        graceWindowMs: ULong = 5_000uL,
    ): FfiSframeKey = FfiSframeKey.fromMlsGroup(
        mlsSession = mlsSession,
        groupId = groupId,
        localSenderId = localSenderId,
        graceWindowMs = graceWindowMs,
    )

    /**
     * Helper to refresh an active WebRTC [FfiSframeKey] after merging an MLS commit.
     */
    @Throws(StentorFfiException::class)
    fun rotateWebRtcSframeEpoch(
        sframeKey: FfiSframeKey,
        mlsSession: FfiMlsSession,
        groupId: String,
        nowMs: ULong,
    ): ULong {
        val exported = mlsSession.exportSframeSecret(groupId)
        sframeKey.rotateEpoch(exported.epoch, exported.secret, nowMs)
        return exported.epoch
    }
}
