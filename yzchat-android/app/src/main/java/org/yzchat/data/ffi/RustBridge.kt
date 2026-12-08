package org.yzchat.data.ffi

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import org.yzchat.Yzchat
import org.yzchat.YzchatImpl
import org.yzchat.CryptoManager
import org.yzchat.P2PManager
import org.yzchat.MediaManager
import org.yzchat.CallManager
import org.yzchat.MessageManager
import org.yzchat.GroupManager
import org.yzchat.IdentityPublicKey
import org.yzchat.IdentitySecretKey
import org.yzchat.EncryptionPublicKey
import org.yzchat.PreKey
import org.yzchat.SignedPreKey
import org.yzchat.KeyBundle
import org.yzchat.HybridKemKeypair
import org.yzchat.HybridKemPublicKey
import org.yzchat.HybridKemSecretKey
import org.yzchat.HybridKemCiphertext
import org.yzchat.HybridKemSharedSecret
import org.yzchat.HybridSignKeypair
import org.yzchat.HybridVerifyKey
import org.yzchat.HybridSignature
import org.yzchat.RatchetState
import org.yzchat.RatchetHeader
import org.yzchat.RatchetMessage
import org.yzchat.SkippedMessageKey
import org.yzchat.MessageType
import org.yzchat.MessageStatus
import org.yzchat.Message
import org.yzchat.Conversation
import org.yzchat.PeerCapabilities
import org.yzchat.Contact
import org.yzchat.GroupRole
import org.yzchat.GroupMember
import org.yzchat.Group
import org.yzchat.CallType
import org.yzchat.CallState
import org.yzchat.CallConfig
import org.yzchat.MediaEvent
import org.yzchat.P2PEvent
import org.yzchat.CallEvent
import org.yzchat.AudioFrame
import org.yzchat.VideoFrame
import org.yzchat.ScreenShareFrame
import org.yzchat.Region
import org.yzchat.SignalingManager
import org.yzchat.SignalingEvent
import org.yzchat.CallInfo
import org.yzchat.IceCandidate
import java.util.concurrent.atomic.AtomicReference

/**
 * Bridge between Android Kotlin code and Rust UniFFI bindings.
 * 
 * This class provides a singleton instance of the yzchat Rust library
 * and exposes all the managers for crypto, P2P, media, calls, messages, and groups.
 */
class RustBridge private constructor(private val context: Context) {

    private val TAG = "RustBridge"
    
    // Singleton instance of the Rust library
    private val yzchat: YzchatImpl = YzchatImpl.create_yzchat()
    
    // Lazy-initialized managers
    private val cryptoManager: CryptoManager = yzchat.crypto()
    private val p2pManager: P2PManager = yzchat.p2p()
    private val mediaManager: MediaManager = yzchat.media()
    private val callManager: CallManager = yzchat.calls()
    private val messageManager: MessageManager = yzchat.messages()
    private val groupManager: GroupManager = yzchat.groups()
    private val signalingManager: SignalingManager = yzchat.signaling()

    // P2P event callback
    private val p2pEventCallback = object : org.yzchat.P2PEventCallback {
        override fun onEvent(event: P2PEvent) {
            when (event) {
                is P2PEvent.PeerConnected -> {
                    Log.d(TAG, "Peer connected: ${event.peer.nodeId.toHexString()}")
                    // Notify observers
                }
                is P2PEvent.PeerDisconnected -> {
                    Log.d(TAG, "Peer disconnected: ${event.nodeId.toHexString()}")
                }
                is P2PEvent.IncomingStream -> {
                    Log.d(TAG, "Incoming stream from: ${event.from.toHexString()}")
                }
                is P2PEvent.IncomingMessage -> {
                    Log.d(TAG, "Incoming message from: ${event.message.from.toHexString()}, size: ${event.message.payload.size}")
                    // Handle incoming message
                    CoroutineScope(Dispatchers.IO).launch {
                        handleIncomingMessage(event.message)
                    }
                }
                is P2PEvent.Error -> {
                    Log.e(TAG, "P2P error: ${event.error}")
                }
            }
        }
    }

    // Media event callback
    private val mediaEventCallback = object : org.yzchat.MediaEventCallback {
        override fun onEvent(event: MediaEvent) {
            when (event) {
                is MediaEvent.AudioFrameReady -> {
                    // Handle audio frame for playback
                }
                is MediaEvent.VideoFrameReady -> {
                    // Handle video frame for rendering
                }
                is MediaEvent.ScreenShareFrameReady -> {
                    // Handle screen share frame
                }
                is MediaEvent.AudioFrameDecoded -> {
                    // Handle decoded audio samples
                }
                is MediaEvent.VideoFrameDecoded -> {
                    // Handle decoded video frames
                }
                is MediaEvent.Error -> {
                    Log.e(TAG, "Media error for call ${event.callId}: ${event.error}")
                }
            }
        }
    }

    // Call event callback
    private val callEventCallback = object : org.yzchat.CallEventCallback {
        override fun onEvent(event: CallEvent) {
            when (event) {
                is CallEvent.StateChanged -> {
                    Log.d(TAG, "Call ${event.callId} state: ${event.state}")
                }
                is CallEvent.IncomingCall -> {
                    Log.d(TAG, "Incoming call from: ${event.from.toHexString()}, type: ${event.callType}")
                }
                is CallEvent.RemoteAnswered -> {
                    Log.d(TAG, "Remote answered call: ${event.callId}")
                }
                is CallEvent.RemoteRejected -> {
                    Log.d(TAG, "Remote rejected call: ${event.callId}")
                }
                is CallEvent.RemoteEnded -> {
                    Log.d(TAG, "Remote ended call: ${event.callId}")
                }
                is CallEvent.MediaStarted -> {
                    Log.d(TAG, "Media started for call: ${event.callId}")
                }
                is CallEvent.MediaStopped -> {
                    Log.d(TAG, "Media stopped for call: ${event.callId}")
                }
                is CallEvent.Error -> {
                    Log.e(TAG, "Call error for ${event.callId}: ${event.error}")
                }
            }
        }
    }

    init {
        // Initialize the Rust library with app data directory
        val dataDir = context.filesDir.absolutePath
        yzchat.initialize(dataDir) { result ->
            when (result) {
                is kotlin.Result.Success -> {
                    Log.i(TAG, "Rust library initialized successfully")
                    setupCallbacks()
                    startP2P()
                }
                is kotlin.Result.Failure -> {
                    Log.e(TAG, "Failed to initialize Rust library", result.exception)
                }
            }
        }
    }

    // Signaling event callback
    private val signalingEventCallback = object : org.yzchat.SignalingEventCallback {
        override fun onEvent(event: SignalingEvent) {
            when (event) {
                is SignalingEvent.IncomingCall -> {
                    Log.d(TAG, "Incoming call: ${event.callInfo.callId} from ${event.callInfo.peerId.toHexString()}")
                }
                is SignalingEvent.CallAccepted -> {
                    Log.d(TAG, "Call accepted: ${event.callId}")
                }
                is SignalingEvent.CallRejected -> {
                    Log.d(TAG, "Call rejected: ${event.callId}, reason: ${event.reason}")
                }
                is SignalingEvent.CallEnded -> {
                    Log.d(TAG, "Call ended: ${event.callId}")
                }
                is SignalingEvent.CallStateChanged -> {
                    Log.d(TAG, "Call state changed: ${event.callId} -> ${event.state}")
                }
                is SignalingEvent.IceCandidateReceived -> {
                    Log.d(TAG, "ICE candidate received: ${event.callId}")
                }
                is SignalingEvent.SdpReceived -> {
                    Log.d(TAG, "SDP received: ${event.callId}")
                }
                is SignalingEvent.Error -> {
                    Log.e(TAG, "Signaling error for ${event.callId}: ${event.error}")
                }
            }
        }
    }

    private fun setupCallbacks() {
        p2pManager.setEventCallback(p2pEventCallback)
        mediaManager.setEventCallback(mediaEventCallback)
        callManager.setEventCallback(callEventCallback)
        signalingManager.setEventCallback(signalingEventCallback)
    }

    private fun startP2P() {
        p2pManager.start { result ->
            when (result) {
                is kotlin.Result.Success -> {
                    Log.i(TAG, "P2P started, node ID: ${p2pManager.nodeId().toHexString()}")
                }
                is kotlin.Result.Failure -> {
                    Log.e(TAG, "Failed to start P2P", result.exception)
                }
            }
        }
    }

    private fun handleIncomingMessage(message: org.yzchat.IncomingMessage) {
        // Decrypt and process incoming message
        // This would use the message manager to decrypt and store
    }

    // ========================================================================
    // PUBLIC API
    // ========================================================================

    companion object {
        @Suppress("UNUSED_PARAMETER")
        private var INSTANCE: RustBridge? = null
        
        fun getInstance(context: Context): RustBridge {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: RustBridge(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    // Crypto operations
    fun generateIdentity(): HybridSignKeypair = cryptoManager.generateIdentity()
    
    fun generateKemKeypair(): HybridKemKeypair = cryptoManager.generateKemKeypair()
    
    fun kemEncapsulate(pk: HybridKemPublicKey): Pair<HybridKemCiphertext, HybridKemSharedSecret> {
        val (ct, ss) = cryptoManager.kemEncapsulate(pk)
        return Pair(ct, ss)
    }
    
    fun kemDecapsulate(sk: HybridKemSecretKey, ct: HybridKemCiphertext): HybridKemSharedSecret =
        cryptoManager.kemDecapsulate(sk, ct)

    // P2P operations
    fun getNodeId(): kotlin.ByteArray = p2pManager.nodeId().toByteArray()
    
    fun connect(peerNodeId: kotlin.ByteArray) {
        p2pManager.connect(peerNodeId) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Connected to peer")
                is kotlin.Result.Failure -> Log.e(TAG, "Connect failed", result.exception)
            }
        }
    }
    
    fun sendMessage(peerNodeId: kotlin.ByteArray, payload: kotlin.ByteArray) {
        p2pManager.send(peerNodeId, payload) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Message sent")
                is kotlin.Result.Failure -> Log.e(TAG, "Send failed", result.exception)
            }
        }
    }
    
    fun getConnectedPeers(): List<org.yzchat.Peer> = p2pManager.connectedPeers()

    // Call operations
    fun initiateCall(peerId: kotlin.ByteArray, callType: CallType, config: CallConfig): String {
        return callManager.initiateCall(peerId, callType, config) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call initiated: ${result.getOrNull()}")
                is kotlin.Result.Failure -> Log.e(TAG, "Initiate call failed", result.exception)
            }
        }?.getOrNull() ?: ""
    }
    
    fun acceptCall(callId: String) {
        callManager.acceptCall(callId) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call accepted")
                is kotlin.Result.Failure -> Log.e(TAG, "Accept call failed", result.exception)
            }
        }
    }
    
    fun endCall(callId: String) {
        callManager.endCall(callId) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call ended")
                is kotlin.Result.Failure -> Log.e(TAG, "End call failed", result.exception)
            }
        }
    }

    // Media operations
    fun initAudio(sampleRate: Int = 48000, channels: Short = 2) {
        mediaManager.initAudio(sampleRate, channels) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Audio initialized")
                is kotlin.Result.Failure -> Log.e(TAG, "Audio init failed", result.exception)
            }
        }
    }
    
    fun initVideoEncoder(width: Int, height: Int, bitrateKbps: Int) {
        mediaManager.initVideoEncoder(width, height, bitrateKbps) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Video encoder initialized")
                is kotlin.Result.Failure -> Log.e(TAG, "Video encoder init failed", result.exception)
            }
        }
    }

    // Message operations
    fun sendMessage(conversationId: String, message: Message) {
        messageManager.sendMessage(conversationId, message) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Message sent")
                is kotlin.Result.Failure -> Log.e(TAG, "Send message failed", result.exception)
            }
        }
    }
    
    fun createConversation(peerId: kotlin.ByteArray): String = messageManager.createConversation(peerId)
    
    fun getConversations(): List<Conversation> = messageManager.listConversations()
    
    fun getMessages(conversationId: String, limit: Int = 50): List<Message> {
        return messageManager.getMessages(conversationId, limit, null)
    }

    // Contact operations
    fun addContact(contact: Contact) {
        messageManager.addContact(contact)
    }
    
    fun getContacts(): List<Contact> = messageManager.listContacts()

    // Signaling operations
    fun initiateCallSignaling(peerId: kotlin.ByteArray, callType: CallType, localSdp: String, iceCandidates: List<IceCandidate>): String {
        return signalingManager.initiateCall(peerId, callType, localSdp, iceCandidates) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call signaling initiated: ${result.getOrNull()}")
                is kotlin.Result.Failure -> Log.e(TAG, "Initiate call signaling failed", result.exception)
            }
        }?.getOrNull() ?: ""
    }
    
    fun acceptCallSignaling(callId: String, localSdp: String, iceCandidates: List<IceCandidate>) {
        signalingManager.acceptCall(callId, localSdp, iceCandidates) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call signaling accepted")
                is kotlin.Result.Failure -> Log.e(TAG, "Accept call signaling failed", result.exception)
            }
        }
    }
    
    fun rejectCallSignaling(callId: String, reason: String) {
        signalingManager.rejectCall(callId, reason) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call signaling rejected")
                is kotlin.Result.Failure -> Log.e(TAG, "Reject call signaling failed", result.exception)
            }
        }
    }
    
    fun endCallSignaling(callId: String) {
        signalingManager.endCall(callId) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call signaling ended")
                is kotlin.Result.Failure -> Log.e(TAG, "End call signaling failed", result.exception)
            }
        }
    }
    
    fun holdCallSignaling(callId: String, hold: Boolean) {
        signalingManager.holdCall(callId, hold) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call hold: $hold")
                is kotlin.Result.Failure -> Log.e(TAG, "Hold call failed", result.exception)
            }
        }
    }
    
    fun sendIceCandidate(callId: String, candidate: IceCandidate) {
        signalingManager.sendIceCandidate(callId, candidate) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "ICE candidate sent")
                is kotlin.Result.Failure -> Log.e(TAG, "Send ICE candidate failed", result.exception)
            }
        }
    }
    
    fun renegotiateCall(callId: String, newSdp: String) {
        signalingManager.renegotiate(callId, newSdp) { result ->
            when (result) {
                is kotlin.Result.Success -> Log.d(TAG, "Call renegotiated")
                is kotlin.Result.Failure -> Log.e(TAG, "Renegotiate call failed", result.exception)
            }
        }
    }
    
    fun getCallInfo(callId: String): CallInfo? = signalingManager.getCall(callId)
    
    fun getActiveCalls(): List<CallInfo> = signalingManager.activeCalls()

    // Shutdown
    fun shutdown() {
        yzchat.shutdown()
    }
}
