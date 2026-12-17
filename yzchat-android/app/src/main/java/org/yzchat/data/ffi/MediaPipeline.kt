package org.yzchat.data.ffi

import android.content.Context
import android.graphics.SurfaceTexture
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.util.Log
import android.view.Surface
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.common.util.concurrent.ListenableFuture
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.yzchat.AudioFrame
import org.yzchat.CallConfig
import org.yzchat.MediaManager
import org.yzchat.VideoFrame
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Android media capture and render pipeline.
 * Bridges Android media APIs (CameraX, AudioRecord, AudioTrack) with Rust MediaManager.
 */
class MediaPipeline(
    private val context: Context,
    private val rustBridge: RustBridge,
    private val mediaManager: MediaManager
) {

    private val TAG = "MediaPipeline"
    
    // Camera
    private var cameraProvider: ProcessCameraProvider? = null
    private var cameraExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var imageAnalysis: ImageAnalysis? = null
    private var previewView: PreviewView? = null
    private var surfaceTexture: SurfaceTexture? = null
    private var previewSurface: Surface? = null
    
    // Audio
    private var audioRecord: AudioRecord? = null
    private var audioTrack: AudioTrack? = null
    private var audioCaptureExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var audioPlaybackExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private var isCapturingAudio = false
    private var isPlayingAudio = false
    @Volatile private var audioMuted = false
    @Volatile private var videoMuted = false
    private var useFrontCamera = true
    private var videoSequence = 0uL
    private var audioSequence = 0uL
    
    // Video encoding
    private var videoWidth = 640
    private var videoHeight = 480
    private var videoFrameCallback: ((VideoFrame) -> Unit)? = null
    
    // Audio encoding
    private var audioFrameCallback: ((AudioFrame) -> Unit)? = null
    private var decodedAudioCallback: ((kotlin.ByteArray) -> Unit)? = null
    
    // Coroutine scope for async operations
    private val scope = CoroutineScope(Dispatchers.IO)

    /**
     * Initialize the media pipeline for a call.
     */
    fun initialize(callConfig: CallConfig, previewView: PreviewView): Boolean {
        this.previewView = previewView
        
        return try {
            // Initialize Rust media manager (synchronous UniFFI
            // calls; failures throw MediaException)
            mediaManager.initAudio(callConfig.audioSampleRate, callConfig.audioChannels)
            Log.d(TAG, "Rust audio initialized")
            mediaManager.initVideoEncoder(
                callConfig.videoWidth,
                callConfig.videoHeight,
                callConfig.videoBitrateKbps
            )
            Log.d(TAG, "Rust video encoder initialized")
            
            // Start camera if video enabled
            if (callConfig.videoEnabled) {
                startCamera(callConfig.videoWidth.toInt(), callConfig.videoHeight.toInt())
            }
            
            // Start audio capture if audio enabled
            if (callConfig.audioEnabled) {
                startAudioCapture(
                    callConfig.audioSampleRate.toInt(),
                    callConfig.audioChannels.toShort()
                )
                startAudioPlayback(
                    callConfig.audioSampleRate.toInt(),
                    callConfig.audioChannels.toShort()
                )
            }
            
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to initialize media pipeline", e)
            false
        }
    }

    /**
     * Start camera capture using CameraX.
     */
    private fun startCamera(width: Int, height: Int) {
        videoWidth = width
        videoHeight = height
        
        val cameraProviderFuture: ListenableFuture<ProcessCameraProvider> = 
            ProcessCameraProvider.getInstance(context)
        
        cameraProviderFuture.addListener({
            try {
                cameraProvider = cameraProviderFuture.get()
                bindCameraUseCases()
            } catch (e: Exception) {
                Log.e(TAG, "Camera initialization failed", e)
            }
        }, ContextCompat.getMainExecutor(context))
    }

    /**
     * Bind camera use cases (preview + image analysis).
     */
    private fun bindCameraUseCases() {
        cameraProvider?.let { provider ->
            // Preview use case
            val preview = Preview.Builder()
                .setTargetResolution(android.util.Size(videoWidth, videoHeight))
                .build()
                .also { it.setSurfaceProvider(previewView?.surfaceProvider) }

            // Image analysis for video encoding
            imageAnalysis = ImageAnalysis.Builder()
                .setTargetResolution(android.util.Size(videoWidth, videoHeight))
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
                .also {
                    it.setAnalyzer(cameraExecutor) { imageProxy ->
                        processVideoFrame(imageProxy)
                    }
                }

            // Select front camera for video calls
            val cameraSelector = if (useFrontCamera) {
                CameraSelector.DEFAULT_FRONT_CAMERA
            } else {
                CameraSelector.DEFAULT_BACK_CAMERA
            }

            try {
                provider.unbindAll()
                provider.bindToLifecycle(
                    (context as? androidx.lifecycle.LifecycleOwner)!!, 
                    cameraSelector, 
                    preview, 
                    imageAnalysis
                )
                Log.d(TAG, "Camera bound successfully")
            } catch (e: Exception) {
                Log.e(TAG, "Camera bind failed", e)
            }
        }
    }

    /**
     * Process video frame from CameraX and encode via Rust.
     */
    private fun processVideoFrame(imageProxy: ImageProxy) {
        if (videoMuted) {
            imageProxy.close()
            return
        }
        try {
            // Convert YUV420 to byte arrays
            val yBuffer = imageProxy.planes[0].buffer
            val uBuffer = imageProxy.planes[1].buffer
            val vBuffer = imageProxy.planes[2].buffer
            
            val yStride = imageProxy.planes[0].rowStride
            val uvStride = imageProxy.planes[1].rowStride
            val uvPixelStride = imageProxy.planes[1].pixelStride
            
            // Extract Y plane
            val ySize = yStride * videoHeight
            val yData = ByteBuffer.allocate(ySize)
            yBuffer.rewind()
            yData.put(yBuffer)
            
            // Extract U plane (subsampled)
            val uvHeight = videoHeight / 2
            val uvWidth = videoWidth / 2
            val uSize = uvStride * uvHeight
            val uData = ByteBuffer.allocate(uSize)
            uBuffer.rewind()
            for (row in 0 until uvHeight) {
                val offset = row * uvStride
                uBuffer.position(offset)
                val rowData = ByteArray(uvWidth)
                uBuffer.get(rowData)
                uData.put(rowData)
            }
            
            // Extract V plane (subsampled)
            val vSize = uvStride * uvHeight
            val vData = ByteBuffer.allocate(vSize)
            vBuffer.rewind()
            for (row in 0 until uvHeight) {
                val offset = row * uvStride
                vBuffer.position(offset)
                val rowData = ByteArray(uvWidth)
                vBuffer.get(rowData)
                vData.put(rowData)
            }
            
            // Encode via Rust (synchronous; throws MediaException)
            val payload = mediaManager.encodeVideo(
                yData.array(),
                uData.array(),
                vData.array(),
                false // keyframe - would be true for first frame or on request
            )
            val videoFrame = VideoFrame(
                sequence = videoSequence++,
                timestamp = System.currentTimeMillis().toULong(),
                payload = payload,
                width = videoWidth.toUInt(),
                height = videoHeight.toUInt(),
                keyframe = false
            )
            videoFrameCallback?.invoke(videoFrame)
            
        } catch (e: Exception) {
            Log.e(TAG, "Video frame processing failed", e)
        } finally {
            imageProxy.close()
        }
    }

    /**
     * Start audio capture using AudioRecord.
     */
    private fun startAudioCapture(sampleRate: Int, channels: Short) {
        val channelConfig = if (channels == 1.toShort()) AudioFormat.CHANNEL_IN_MONO else AudioFormat.CHANNEL_IN_STEREO
        val bufferSize = AudioRecord.getMinBufferSize(sampleRate, channelConfig, AudioFormat.ENCODING_PCM_16BIT)
        
        audioRecord = AudioRecord.Builder()
            .setAudioSource(MediaRecorder.AudioSource.VOICE_COMMUNICATION)
            .setAudioFormat(AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(channelConfig)
                .build())
            .setBufferSizeInBytes(bufferSize * 4)
            .build()
        
        audioRecord?.startRecording()
        isCapturingAudio = true
        
        scope.launch(Dispatchers.IO) {
            val readBuffer = kotlin.ByteArray(bufferSize)
            while (isCapturingAudio) {
                val readResult = audioRecord?.read(readBuffer, 0, readBuffer.size)
                if (readResult != null && readResult > 0 && !audioMuted) {
                    // PCM16 little-endian bytes -> samples for Rust
                    val sampleCount = readResult / 2
                    val samples = List(sampleCount) { i ->
                        val lo = readBuffer[2 * i].toInt() and 0xFF
                        val hi = readBuffer[2 * i + 1].toInt()
                        ((hi shl 8) or lo).toShort()
                    }
                    try {
                        val payload = mediaManager.encodeAudio(samples)
                        val audioFrame = AudioFrame(
                            sequence = audioSequence++,
                            timestamp = System.currentTimeMillis().toULong(),
                            payload = payload,
                            sampleRate = sampleRate.toUInt(),
                            channels = channels.toUShort()
                        )
                        audioFrameCallback?.invoke(audioFrame)
                    } catch (e: Exception) {
                        Log.e(TAG, "Audio encoding failed", e)
                    }
                }
            }
        }
    }

    /**
     * Start audio playback using AudioTrack.
     */
    private fun startAudioPlayback(sampleRate: Int, channels: Short) {
        val channelConfig = if (channels == 1.toShort()) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val bufferSize = AudioTrack.getMinBufferSize(sampleRate, channelConfig, AudioFormat.ENCODING_PCM_16BIT)
        
        audioTrack = AudioTrack.Builder()
            .setAudioAttributes(AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build())
            .setAudioFormat(AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(channelConfig)
                .build())
            .setBufferSizeInBytes(bufferSize * 4)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
        
        audioTrack?.play()
        isPlayingAudio = true
        
        Log.d(TAG, "Audio playback started")
    }

    /**
     * Play decoded audio samples.
     */
    fun playAudio(samples: kotlin.ByteArray) {
        if (isPlayingAudio) {
            audioPlaybackExecutor.execute {
                audioTrack?.write(samples, 0, samples.size)
            }
        }
    }

    /**
     * Set video frame callback for sending encoded frames over network.
     */
    fun setVideoFrameCallback(callback: (VideoFrame) -> Unit) {
        videoFrameCallback = callback
    }

    /**
     * Set audio frame callback for sending encoded frames over network.
     */
    fun setAudioFrameCallback(callback: (AudioFrame) -> Unit) {
        audioFrameCallback = callback
    }

    /**
     * Set decoded audio callback for playback.
     */
    fun setDecodedAudioCallback(callback: (kotlin.ByteArray) -> Unit) {
        decodedAudioCallback = callback
    }

    /**
     * Mute/unmute audio capture.
     */
    fun setAudioMuted(muted: Boolean) {
        audioMuted = muted
        Log.d(TAG, "Audio muted: $muted")
    }

    /**
     * Mute/unmute video capture.
     */
    fun setVideoMuted(muted: Boolean) {
        videoMuted = muted
        Log.d(TAG, "Video muted: $muted")
    }

    /**
     * Switch camera (front/back).
     */
    fun switchCamera() {
        useFrontCamera = !useFrontCamera
        Log.d(TAG, "Switch camera: front=$useFrontCamera")
        if (cameraProvider != null) {
            bindCameraUseCases()
        }
    }

    /**
     * Clean up resources.
     */
    fun shutdown() {
        isCapturingAudio = false
        isPlayingAudio = false
        
        audioRecord?.stop()
        audioRecord?.release()
        audioRecord = null
        
        audioTrack?.stop()
        audioTrack?.release()
        audioTrack = null
        
        imageAnalysis?.clearAnalyzer()
        cameraProvider?.unbindAll()
        cameraProvider = null
        
        cameraExecutor.shutdown()
        audioCaptureExecutor.shutdown()
        audioPlaybackExecutor.shutdown()
        
        scope.cancel()
        
        Log.d(TAG, "Media pipeline shutdown complete")
    }
}
