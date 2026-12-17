package org.yzchat.data.ffi

import android.content.Context
import android.util.Log
import org.yzchat.CallConfig
import org.yzchat.CallEvent
import org.yzchat.CallInfo
import org.yzchat.CallManager
import org.yzchat.CallType
import org.yzchat.Contact
import org.yzchat.Conversation
import org.yzchat.CryptoManager
import org.yzchat.GroupManager
import org.yzchat.HybridKemCiphertext
import org.yzchat.HybridKemKeypair
import org.yzchat.HybridKemPublicKey
import org.yzchat.HybridKemSecretKey
import org.yzchat.HybridKemSharedSecret
import org.yzchat.HybridSignKeypair
import org.yzchat.IceCandidate
import org.yzchat.IdentityPublicKey
import org.yzchat.KeyBundle
import org.yzchat.MediaEvent
import org.yzchat.MediaManager
import org.yzchat.Message
import org.yzchat.MessageEvent
import org.yzchat.MessageManager
import org.yzchat.P2pEvent
import org.yzchat.P2pManager
import org.yzchat.Peer
import org.yzchat.SignalingEvent
import org.yzchat.SignalingManager
import org.yzchat.Yzchat
import org.yzchat.createYzchat

/**
 * Bridge between Android Kotlin code and the Rust UniFFI bindings.
 *
 * UniFFI Kotlin bindings are synchronous and throw typed exceptions
 * (CoreException, P2PException, ...); this bridge keeps that shape
 * and lets callers decide threading. Incoming chat envelopes are
 * decrypted and stored inside the Rust core; message events arrive
 * through the MessageEventCallback registered here.
 */
class RustBridge private constructor(context: Context) {

    private val tag = "RustBridge"

    private val yzchat: Yzchat = createYzchat()

    private val cryptoManager: CryptoManager = yzchat.crypto()
    private val p2pManager: P2pManager = yzchat.p2p()
    private val mediaManager: MediaManager = yzchat.media()
    private val callManager: CallManager = yzchat.calls()
    private val messageManager: MessageManager = yzchat.messages()
    private val groupManager: GroupManager = yzchat.groups()
    private val signalingManager: SignalingManager = yzchat.signaling()

    private val p2pEventCallback = object : org.yzchat.P2pEventCallback {
        override fun onEvent(event: P2pEvent) {
            when (event) {
                is P2pEvent.PeerConnected ->
                    Log.d(tag, "Peer connected: ${event.peer.nodeId.toHexString()}")
                is P2pEvent.PeerDisconnected ->
                    Log.d(tag, "Peer disconnected: ${event.nodeId.toHexString()}")
                is P2pEvent.IncomingStream ->
                    Log.d(tag, "Incoming stream from: ${event.from.toHexString()}")
                is P2pEvent.IncomingMessage ->
                    // Non-envelope payloads only: chat envelopes are
                    // handled inside the Rust core and surface as
                    // MessageEvents.
                    Log.d(
                        tag,
                        "Incoming raw message from: ${event.message.from.toHexString()}, " +
                            "size: ${event.message.payload.size}"
                    )
                is P2pEvent.Signaling ->
                    Log.d(tag, "Signaling event: ${event.event}")
                is P2pEvent.Error ->
                    Log.e(tag, "P2P error: ${event.error}")
            }
        }
    }

    private val mediaEventCallback = object : org.yzchat.MediaEventCallback {
        override fun onEvent(event: MediaEvent) {
            when (event) {
                is MediaEvent.AudioFrameReady ->
                    Log.d(tag, "Audio frame ready for call ${event.callId}")
                is MediaEvent.VideoFrameReady ->
                    Log.d(tag, "Video frame ready for call ${event.callId}")
                is MediaEvent.ScreenShareFrameReady ->
                    Log.d(tag, "Screen share frame ready for call ${event.callId}")
                is MediaEvent.AudioFrameDecoded ->
                    Log.d(tag, "Audio decoded for call ${event.callId}: ${event.samples.size} samples")
                is MediaEvent.Error ->
                    Log.e(tag, "Media error for call ${event.callId}: ${event.error}")
            }
        }
    }

    private val callEventCallback = object : org.yzchat.CallEventCallback {
        override fun onEvent(event: CallEvent) {
            when (event) {
                is CallEvent.StateChanged ->
                    Log.d(tag, "Call ${event.callId} state: ${event.state}")
                is CallEvent.IncomingCall ->
                    Log.d(tag, "Incoming call from: ${event.from.toHexString()}, type: ${event.callType}")
                is CallEvent.RemoteAnswered ->
                    Log.d(tag, "Remote answered call: ${event.callId}")
                is CallEvent.RemoteRejected ->
                    Log.d(tag, "Remote rejected call: ${event.callId}")
                is CallEvent.RemoteEnded ->
                    Log.d(tag, "Remote ended call: ${event.callId}")
                is CallEvent.MediaStarted ->
                    Log.d(tag, "Media started for call: ${event.callId}")
                is CallEvent.MediaStopped ->
                    Log.d(tag, "Media stopped for call: ${event.callId}")
                is CallEvent.Error ->
                    Log.e(tag, "Call error for ${event.callId}: ${event.error}")
            }
        }
    }

    private val signalingEventCallback = object : org.yzchat.SignalingEventCallback {
        override fun onEvent(event: SignalingEvent) {
            when (event) {
                is SignalingEvent.IncomingCall ->
                    Log.d(tag, "Incoming call: ${event.callInfo.callId} from ${event.callInfo.peerId.toHexString()}")
                is SignalingEvent.CallAccepted ->
                    Log.d(tag, "Call accepted: ${event.callId}")
                is SignalingEvent.CallRejected ->
                    Log.d(tag, "Call rejected: ${event.callId}, reason: ${event.reason}")
                is SignalingEvent.CallEnded ->
                    Log.d(tag, "Call ended: ${event.callId}")
                is SignalingEvent.CallStateChanged ->
                    Log.d(tag, "Call state changed: ${event.callId} -> ${event.state}")
                is SignalingEvent.IceCandidateReceived ->
                    Log.d(tag, "ICE candidate received: ${event.callId}")
                is SignalingEvent.SdpReceived ->
                    Log.d(tag, "SDP received: ${event.callId}")
                is SignalingEvent.Error ->
                    Log.e(tag, "Signaling error for ${event.callId}: ${event.error}")
            }
        }
    }

    private val messageEventCallback = object : org.yzchat.MessageEventCallback {
        override fun onEvent(event: MessageEvent) {
            when (event) {
                is MessageEvent.MessageReceived ->
                    Log.d(tag, "Message received in ${event.message.conversationId}")
                is MessageEvent.ConversationUpdated ->
                    Log.d(tag, "Conversation updated: ${event.conversation.id}")
                is MessageEvent.MessageStatusChanged ->
                    Log.d(tag, "Message ${event.messageId} status: ${event.status}")
                is MessageEvent.GroupUpdated ->
                    Log.d(tag, "Group updated: ${event.group.id}")
            }
        }
    }

    init {
        // Load (or create) the encrypted core store, register
        // callbacks, then start the P2P transport. Failures are
        // logged; managers throw typed exceptions on use if the
        // store is unavailable.
        try {
            yzchat.initialize(context.filesDir.absolutePath)
            setupCallbacks()
            p2pManager.start()
            Log.i(tag, "Rust library initialized, node ID: ${p2pManager.nodeId().toHexString()}")
        } catch (e: Exception) {
            Log.e(tag, "Failed to initialize Rust library", e)
        }
    }

    private fun setupCallbacks() {
        p2pManager.setEventCallback(p2pEventCallback)
        mediaManager.setEventCallback(mediaEventCallback)
        callManager.setEventCallback(callEventCallback)
        signalingManager.setEventCallback(signalingEventCallback)
        messageManager.setEventCallback(messageEventCallback)
    }

    companion object {
        @Volatile
        private var instance: RustBridge? = null

        fun getInstance(context: Context): RustBridge {
            return instance ?: synchronized(this) {
                instance ?: RustBridge(context.applicationContext).also { instance = it }
            }
        }
    }

    // Crypto operations (stateless primitives)
    fun generateIdentity(): HybridSignKeypair = cryptoManager.generateIdentity()

    fun generateKemKeypair(): HybridKemKeypair = cryptoManager.generateKemKeypair()

    fun kemEncapsulate(pk: HybridKemPublicKey): Pair<HybridKemCiphertext, HybridKemSharedSecret> {
        val encapsulation = cryptoManager.kemEncapsulate(pk)
        return Pair(encapsulation.ciphertext, encapsulation.sharedSecret)
    }

    fun kemDecapsulate(sk: HybridKemSecretKey, ct: HybridKemCiphertext): HybridKemSharedSecret =
        cryptoManager.kemDecapsulate(sk, ct)

    // Identity / session operations (core store)
    fun identityPublicKey(): IdentityPublicKey = messageManager.identityPublicKey()

    fun createKeyBundle(): KeyBundle = messageManager.createKeyBundle()

    fun establishSession(peerIdentity: IdentityPublicKey, bundle: KeyBundle): String =
        messageManager.establishSession(peerIdentity, bundle)

    // P2P operations
    fun getNodeId(): ByteArray = p2pManager.nodeId()

    fun connect(peerNodeId: ByteArray) {
        p2pManager.connect(peerNodeId)
    }

    fun sendRaw(peerNodeId: ByteArray, payload: ByteArray) {
        p2pManager.send(peerNodeId, payload)
    }

    fun getConnectedPeers(): List<Peer> = p2pManager.connectedPeers()

    // Call operations. SDP/ICE come from the platform WebRTC stack.
    fun initiateCall(
        peerId: ByteArray,
        callType: CallType,
        config: CallConfig,
        localSdp: String,
        localIceCandidates: List<IceCandidate>
    ): String = callManager.initiateCall(peerId, callType, config, localSdp, localIceCandidates)

    fun acceptCall(
        callId: String,
        config: CallConfig,
        localSdp: String,
        localIceCandidates: List<IceCandidate>
    ) {
        callManager.acceptCall(callId, config, localSdp, localIceCandidates)
    }

    fun rejectCall(callId: String, reason: String) {
        callManager.rejectCall(callId, reason)
    }

    fun endCall(callId: String) {
        callManager.endCall(callId)
    }

    // Media operations
    fun initAudio(sampleRate: Int = 48000, channels: Short = 2) {
        mediaManager.initAudio(sampleRate.toUInt(), channels.toUShort())
    }

    fun initVideoEncoder(width: Int, height: Int, bitrateKbps: Int) {
        mediaManager.initVideoEncoder(width.toUInt(), height.toUInt(), bitrateKbps.toUInt())
    }

    fun mediaManager(): MediaManager = mediaManager

    // Message operations
    fun sendMessage(conversationId: String, message: Message): Message =
        messageManager.sendMessage(conversationId, message)

    fun createConversation(peerIdentity: ByteArray): String =
        messageManager.createConversation(peerIdentity)

    fun getConversations(): List<Conversation> = messageManager.listConversations()

    fun getMessages(conversationId: String, limit: Int = 50): List<Message> =
        messageManager.getMessages(conversationId, limit.toUInt(), null)

    fun markRead(conversationId: String) {
        messageManager.markRead(conversationId)
    }

    // Contact operations
    fun addContact(contact: Contact) {
        messageManager.addContact(contact)
    }

    fun getContacts(): List<Contact> = messageManager.listContacts()

    // Signaling operations
    fun initiateCallSignaling(
        peerId: ByteArray,
        callType: CallType,
        localSdp: String,
        iceCandidates: List<IceCandidate>
    ): String = signalingManager.initiateCall(peerId, callType, localSdp, iceCandidates)

    fun acceptCallSignaling(callId: String, localSdp: String, iceCandidates: List<IceCandidate>) {
        signalingManager.acceptCall(callId, localSdp, iceCandidates)
    }

    fun rejectCallSignaling(callId: String, reason: String) {
        signalingManager.rejectCall(callId, reason)
    }

    fun endCallSignaling(callId: String) {
        signalingManager.endCall(callId)
    }

    fun holdCallSignaling(callId: String, hold: Boolean) {
        signalingManager.holdCall(callId, hold)
    }

    fun sendIceCandidate(callId: String, candidate: IceCandidate) {
        signalingManager.sendIceCandidate(callId, candidate)
    }

    fun renegotiateCall(callId: String, newSdp: String) {
        signalingManager.renegotiate(callId, newSdp)
    }

    fun getCallInfo(callId: String): CallInfo? = signalingManager.getCall(callId)

    fun getActiveCalls(): List<CallInfo> = signalingManager.activeCalls()

    fun shutdown() {
        yzchat.shutdown()
    }
}

/** Lowercase hex encoding for node/identity ids in logs. */
fun ByteArray.toHexString(): String =
    joinToString(separator = "") { byte -> "%02x".format(byte) }
