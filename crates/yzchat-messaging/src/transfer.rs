//! File transfer: chunking and reassembly over P2P frames.
//!
//! Files are split into 64 KiB chunks, each sent as one P2P frame
//! (inside the 16 MiB frame limit). Chunks carry a transfer id, an
//! index and the total chunk count, so the receiver can reassemble
//! them out of order, detect what is missing, and resume after an
//! interruption by asking only for the missing indexes.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::media::{
    decrypt_media_frame, encrypt_media_frame, MediaFrame, MediaKind, MediaReceiver,
};
use crate::{MessagingError, Result};

/// Chunk size: 64 KiB.
pub const CHUNK_SIZE: usize = 64 * 1024;

/// One chunk of a file transfer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    /// Transfer this chunk belongs to.
    pub transfer_id: Uuid,
    /// Index of this chunk (0-based).
    pub index: u32,
    /// Total number of chunks in the transfer.
    pub total: u32,
    /// Chunk payload (at most `CHUNK_SIZE` bytes).
    pub data: Vec<u8>,
}

/// A file transfer: data split into chunks.
#[derive(Clone, Debug)]
pub struct FileTransfer {
    /// Transfer id (shared by all chunks).
    pub transfer_id: Uuid,
    /// Total number of chunks.
    pub total: u32,
    /// Total byte size of the original data.
    pub size_bytes: u64,
}

impl FileTransfer {
    /// Split `data` into 64 KiB chunks. Empty data yields a single
    /// empty chunk so the transfer still has a well-defined total.
    #[must_use]
    pub fn chunk(data: &[u8]) -> Vec<Chunk> {
        let transfer_id = Uuid::now_v7();
        if data.is_empty() {
            return vec![Chunk {
                transfer_id,
                index: 0,
                total: 1,
                data: Vec::new(),
            }];
        }
        let total = u32::try_from(data.len().div_ceil(CHUNK_SIZE)).unwrap_or(u32::MAX);
        data.chunks(CHUNK_SIZE)
            .enumerate()
            .map(|(index, piece)| Chunk {
                transfer_id,
                index: u32::try_from(index).unwrap_or(u32::MAX),
                total,
                data: piece.to_vec(),
            })
            .collect()
    }

    /// Describe a transfer from its chunks (all must share one id).
    ///
    /// # Errors
    ///
    /// Returns an error when the chunks disagree about the transfer.
    pub fn describe(chunks: &[Chunk]) -> Result<Self> {
        let Some(first) = chunks.first() else {
            return Err(MessagingError::Invalid(
                "cannot describe a transfer with no chunks".into(),
            ));
        };
        if chunks.iter().any(|c| c.transfer_id != first.transfer_id) {
            return Err(MessagingError::Invalid(
                "chunks belong to different transfers".into(),
            ));
        }
        if chunks.iter().any(|c| c.total != first.total) {
            return Err(MessagingError::Invalid(
                "chunks disagree about the total chunk count".into(),
            ));
        }
        Ok(Self {
            transfer_id: first.transfer_id,
            total: first.total,
            size_bytes: chunks.iter().map(|c| c.data.len() as u64).sum(),
        })
    }
}

/// Split media bytes into encrypted chunks.
///
/// Each 64 KiB piece of `data` becomes one [`MediaFrame`]
/// (sequence number = chunk index, timestamp =
/// `timestamp_millis`), AEAD-encrypted under `media_key` — the
/// media sub-key from `crate::media::derive_media_key` (1:1) or
/// `crate::media::derive_group_media_key` (group call) — and the
/// serialised frame becomes one chunk's payload. Media chunks are
/// therefore never sent in the clear: a chunk's bytes are
/// ciphertext plus the authenticated frame header, and only a
/// holder of the media key can recover the media.
///
/// Empty data yields a single chunk carrying one empty frame, so
/// the transfer still has a well-defined total.
///
/// # Errors
///
/// Returns an error if frame encryption fails.
pub fn chunk_media(
    media_key: &[u8; 32],
    conversation_id: Uuid,
    kind: MediaKind,
    data: &[u8],
    timestamp_millis: u64,
) -> Result<Vec<Chunk>> {
    let transfer_id = Uuid::now_v7();
    let pieces: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(CHUNK_SIZE).collect()
    };
    let total = u32::try_from(pieces.len())
        .map_err(|_| MessagingError::Invalid("media transfer too large".into()))?;
    let mut chunks = Vec::with_capacity(pieces.len());
    for (index, piece) in pieces.iter().enumerate() {
        let seq = u64::try_from(index)
            .map_err(|_| MessagingError::Invalid("media frame index too large".into()))?;
        let frame = encrypt_media_frame(
            media_key,
            conversation_id,
            kind,
            seq,
            timestamp_millis,
            piece,
        )?;
        chunks.push(Chunk {
            transfer_id,
            index: u32::try_from(index)
                .map_err(|_| MessagingError::Invalid("media chunk index too large".into()))?,
            total,
            data: frame.to_bytes()?,
        });
    }
    Ok(chunks)
}

/// Reassemble media chunks produced by [`chunk_media`].
///
/// Chunks may arrive out of order and duplicated; every chunk is
/// decrypted as a media frame (sequence number = chunk index) in
/// index order, through `receiver` for replay protection, and the
/// plaintext pieces are concatenated. Unlike
/// [`Reassembler::reassemble`], the chunk payloads cannot simply
/// be concatenated first: each payload is a separate serialised
/// frame, so each frame is parsed and decrypted individually.
///
/// # Errors
///
/// Returns an error when the chunks disagree about the transfer,
/// when any index is missing, when a chunk is not a valid frame,
/// when a frame's sequence number does not match its chunk index,
/// or when frame decryption (including replay detection) fails.
pub fn reassemble_media(
    media_key: &[u8; 32],
    chunks: &[Chunk],
    receiver: &mut MediaReceiver,
) -> Result<Vec<u8>> {
    let Some(first) = chunks.first() else {
        return Err(MessagingError::Invalid(
            "cannot reassemble media with no chunks".into(),
        ));
    };
    if chunks.iter().any(|c| c.transfer_id != first.transfer_id) {
        return Err(MessagingError::Invalid(
            "media chunks belong to different transfers".into(),
        ));
    }
    if chunks.iter().any(|c| c.total != first.total) {
        return Err(MessagingError::Invalid(
            "media chunks disagree about the total chunk count".into(),
        ));
    }
    let total = first.total;
    let mut by_index: HashMap<u32, &Chunk> = HashMap::new();
    for chunk in chunks {
        if chunk.index >= total {
            return Err(MessagingError::Invalid(format!(
                "media chunk index {} out of range for total {}",
                chunk.index, total
            )));
        }
        by_index.entry(chunk.index).or_insert(chunk);
    }
    let missing: Vec<u32> = (0..total).filter(|i| !by_index.contains_key(i)).collect();
    if !missing.is_empty() {
        return Err(MessagingError::Invalid(format!(
            "media transfer incomplete, missing chunks: {missing:?}"
        )));
    }
    let mut out = Vec::new();
    for index in 0..total {
        let chunk = by_index[&index];
        let frame = MediaFrame::from_bytes(&chunk.data)?;
        if frame.seq != u64::from(index) {
            return Err(MessagingError::Invalid(format!(
                "media frame seq {} does not match chunk index {index}",
                frame.seq
            )));
        }
        let piece = decrypt_media_frame(media_key, &frame, receiver)?;
        out.extend_from_slice(&piece);
    }
    Ok(out)
}

/// Reassembles chunks into the original bytes.
///
/// Chunks may arrive out of order and duplicated; `reassemble` only
/// succeeds once every index has arrived.
#[derive(Debug)]
pub struct Reassembler {
    transfer_id: Uuid,
    total: u32,
    chunks: HashMap<u32, Vec<u8>>,
}

impl Reassembler {
    /// Create a reassembler for a transfer of `total` chunks.
    #[must_use]
    pub fn new(transfer_id: Uuid, total: u32) -> Self {
        Self {
            transfer_id,
            total,
            chunks: HashMap::new(),
        }
    }

    /// Transfer id this reassembler is collecting.
    #[must_use]
    pub fn transfer_id(&self) -> Uuid {
        self.transfer_id
    }

    /// Total number of chunks expected.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.total
    }

    /// Accept one chunk. Duplicates are ignored; a chunk for another
    /// transfer or with an out-of-range index is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for a chunk that does not belong here.
    pub fn accept(&mut self, chunk: Chunk) -> Result<()> {
        if chunk.transfer_id != self.transfer_id {
            return Err(MessagingError::Invalid(format!(
                "chunk belongs to transfer {}, expected {}",
                chunk.transfer_id, self.transfer_id
            )));
        }
        if chunk.total != self.total {
            return Err(MessagingError::Invalid(format!(
                "chunk total {} does not match expected {}",
                chunk.total, self.total
            )));
        }
        if chunk.index >= self.total {
            return Err(MessagingError::Invalid(format!(
                "chunk index {} out of range for total {}",
                chunk.index, self.total
            )));
        }
        self.chunks.entry(chunk.index).or_insert(chunk.data);
        Ok(())
    }

    /// Indexes not yet received, in order.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.total)
            .filter(|i| !self.chunks.contains_key(i))
            .collect()
    }

    /// Whether every chunk has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.chunks.len() == usize::try_from(self.total).unwrap_or(usize::MAX)
    }

    /// Number of chunks received so far.
    #[must_use]
    pub fn received_count(&self) -> usize {
        self.chunks.len()
    }

    /// Reassemble the original bytes, in chunk order.
    ///
    /// # Errors
    ///
    /// Returns an error listing the missing indexes when incomplete.
    pub fn reassemble(&self) -> Result<Vec<u8>> {
        let missing = self.missing_chunks();
        if !missing.is_empty() {
            return Err(MessagingError::Invalid(format!(
                "transfer incomplete, missing chunks: {missing:?}"
            )));
        }
        let mut out = Vec::new();
        for index in 0..self.total {
            if let Some(data) = self.chunks.get(&index) {
                out.extend_from_slice(data);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(size: usize) -> Vec<u8> {
        (0..size)
            .map(|i| u8::try_from(i % 251).unwrap_or(u8::MAX))
            .collect()
    }

    #[test]
    fn chunk_sizes_are_64kib() {
        let chunks = FileTransfer::chunk(&data(CHUNK_SIZE * 2 + 10));
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].data.len(), CHUNK_SIZE);
        assert_eq!(chunks[1].data.len(), CHUNK_SIZE);
        assert_eq!(chunks[2].data.len(), 10);
        assert!(chunks.iter().all(|c| c.total == 3));
        assert!(chunks
            .iter()
            .all(|c| c.transfer_id == chunks[0].transfer_id));
        assert_eq!(FileTransfer::chunk(&[]).len(), 1);
        assert_eq!(FileTransfer::chunk(&[])[0].total, 1);
    }

    #[test]
    fn chunk_and_reassemble_out_of_order() {
        let original = data(CHUNK_SIZE * 3 + 123);
        let mut chunks = FileTransfer::chunk(&original);
        chunks.reverse();
        let mut reasm = Reassembler::new(chunks[0].transfer_id, chunks[0].total);
        for chunk in chunks {
            reasm.accept(chunk).unwrap();
        }
        assert!(reasm.is_complete());
        assert_eq!(reasm.missing_chunks().len(), 0);
        assert_eq!(reasm.reassemble().unwrap(), original);
    }

    #[test]
    fn missing_chunk_detection_and_resume() {
        let original = data(CHUNK_SIZE * 2 + 5);
        let chunks = FileTransfer::chunk(&original);
        let mut reasm = Reassembler::new(chunks[0].transfer_id, chunks[0].total);
        reasm.accept(chunks[0].clone()).unwrap();
        reasm.accept(chunks[2].clone()).unwrap();
        assert_eq!(reasm.missing_chunks(), vec![1]);
        assert!(!reasm.is_complete());
        let err = reasm.reassemble().unwrap_err();
        assert!(err.to_string().contains("missing chunks"));
        // Resume: the missing chunk arrives later and completes it.
        reasm.accept(chunks[1].clone()).unwrap();
        assert!(reasm.is_complete());
        assert_eq!(reasm.reassemble().unwrap(), original);
        // Duplicates are harmless.
        reasm.accept(chunks[1].clone()).unwrap();
        assert_eq!(reasm.reassemble().unwrap(), original);
    }

    #[test]
    fn wrong_transfer_chunk_is_rejected() {
        let chunks = FileTransfer::chunk(&data(10));
        let mut reasm = Reassembler::new(Uuid::now_v7(), 1);
        assert!(reasm.accept(chunks[0].clone()).is_err());
        let mut bad = chunks[0].clone();
        bad.index = 99;
        let mut reasm = Reassembler::new(bad.transfer_id, 1);
        assert!(reasm.accept(bad).is_err());
    }

    #[test]
    fn describe_validates_chunks() {
        let chunks = FileTransfer::chunk(&data(CHUNK_SIZE + 1));
        let desc = FileTransfer::describe(&chunks).unwrap();
        assert_eq!(desc.total, 2);
        assert_eq!(desc.size_bytes, (CHUNK_SIZE + 1) as u64);
        assert!(FileTransfer::describe(&[]).is_err());
        let mut mixed = chunks.clone();
        mixed[1].transfer_id = Uuid::now_v7();
        assert!(FileTransfer::describe(&mixed).is_err());
    }

    #[test]
    fn media_chunks_are_encrypted_not_clear() {
        use crate::media::derive_media_key;
        let conv = Uuid::now_v7();
        let key = derive_media_key(&[21u8; 32], conv);
        let original = data(CHUNK_SIZE * 2 + 123);
        let mut chunks =
            chunk_media(&key, conv, MediaKind::Video, &original, 1_700_000_000).unwrap();
        assert_eq!(chunks.len(), 3);
        // No chunk payload contains the plaintext: every chunk is
        // a serialised encrypted frame, not raw media.
        for chunk in &chunks {
            assert_ne!(chunk.data.len(), 0);
            let frame = MediaFrame::from_bytes(&chunk.data).unwrap();
            assert_eq!(frame.conversation_id, conv);
            assert_eq!(frame.kind, MediaKind::Video);
            assert_ne!(frame.payload, original);
        }
        // Out-of-order arrival still reassembles, decrypted.
        chunks.reverse();
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            reassemble_media(&key, &chunks, &mut receiver).unwrap(),
            original
        );
        // Empty media round-trips as one empty frame.
        let empty = chunk_media(&key, conv, MediaKind::Audio, &[], 100).unwrap();
        assert_eq!(empty.len(), 1);
        let mut receiver = MediaReceiver::new();
        assert_eq!(reassemble_media(&key, &empty, &mut receiver).unwrap(), b"");
    }

    #[test]
    fn media_chunk_tamper_and_replay_fail() {
        use crate::media::derive_media_key;
        let conv = Uuid::now_v7();
        let key = derive_media_key(&[22u8; 32], conv);
        let original = data(1000);
        let chunks = chunk_media(&key, conv, MediaKind::Audio, &original, 100).unwrap();
        // Tamper with the frame payload inside chunk 0.
        let mut tampered = chunks.clone();
        let mut frame = MediaFrame::from_bytes(&tampered[0].data).unwrap();
        let last = frame.payload.len() - 1;
        frame.payload[last] ^= 1;
        tampered[0].data = frame.to_bytes().unwrap();
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&key, &tampered, &mut receiver).is_err());
        // A wrong media key fails as well.
        let wrong_key = derive_media_key(&[23u8; 32], conv);
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&wrong_key, &chunks, &mut receiver).is_err());
        // Reassembling the same chunks twice through one receiver
        // is a replay: the sequence numbers were already seen.
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            reassemble_media(&key, &chunks, &mut receiver).unwrap(),
            original
        );
        assert!(reassemble_media(&key, &chunks, &mut receiver).is_err());
        // A missing chunk is reported instead of silently truncating.
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&key, &chunks[1..], &mut receiver).is_err());
        assert!(reassemble_media(&key, &[], &mut receiver).is_err());
    }

    #[test]
    // End-to-end test: long by nature (send → delivered → read →
    // search → pagination in one store).
    #[allow(clippy::too_many_lines)]
    fn receipts_search_and_pagination_end_to_end() {
        use crate::types::Message;
        use yzchat_store::{records::MessageRecord, Store};
        let mut path = std::env::temp_dir();
        path.push(format!(
            "yzchat-messaging-e2e-{}-{}.redb",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, [77u8; 32]).unwrap();
        let conv = Uuid::now_v7();
        // Send a message: it lands in the store as "sent".
        let message = Message::text(conv, "peer-a".into(), "hello receipt world".into());
        let record = MessageRecord {
            id: message.id.to_string(),
            conversation_id: conv.to_string(),
            sender_id: message.sender_id.clone(),
            kind: "text".into(),
            body: "hello receipt world".into(),
            reply_to: None,
            media_id: None,
            sent_millis: message.sent_millis,
            status: "sent".into(),
        };
        store.put_message(&record).unwrap();
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "sent"
        );
        // Delivery receipt, then read receipt: each transition is
        // persisted and visible on the next read.
        assert!(store
            .update_message_status(&message.id.to_string(), "delivered")
            .unwrap());
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "delivered"
        );
        assert!(store
            .update_message_status(&message.id.to_string(), "read")
            .unwrap());
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "read"
        );
        // Receipts for unknown messages report "not found" instead
        // of inventing a record, and bad statuses are refused.
        assert!(!store
            .update_message_status(&Uuid::now_v7().to_string(), "read")
            .unwrap());
        assert!(!store
            .update_message_status(&message.id.to_string(), "smoke-signal")
            .unwrap());
        // Search finds it by substring, case-insensitively, with
        // pagination; a page past the end is empty.
        let hits = store.search_messages_paged("RECEIPT", 0, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, message.id.to_string());
        assert_eq!(
            store
                .search_messages_paged("eceipt wor", 0, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.search_messages_paged("receipt", 1, 10).unwrap().len(),
            0
        );
        assert_eq!(
            store.search_messages_paged("missing", 0, 10).unwrap().len(),
            0
        );
        // Conversation pagination by send time: add two more
        // messages with earlier timestamps and page through them.
        for (id, body, sent) in [
            ("m-early", "early note", 10u64),
            ("m-mid", "middle note", 20u64),
        ] {
            store
                .put_message(&MessageRecord {
                    id: id.to_string(),
                    conversation_id: conv.to_string(),
                    sender_id: "peer-a".into(),
                    kind: "text".into(),
                    body: body.into(),
                    reply_to: None,
                    media_id: None,
                    sent_millis: sent,
                    status: "sent".into(),
                })
                .unwrap();
        }
        let page0 = store
            .list_messages_for_paged(&conv.to_string(), 0, 2)
            .unwrap();
        assert_eq!(page0.len(), 2);
        assert_eq!(page0[0].id, "m-early");
        assert_eq!(page0[1].id, "m-mid");
        let page1 = store
            .list_messages_for_paged(&conv.to_string(), 2, 2)
            .unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].id, message.id.to_string());
        assert_eq!(
            store
                .list_messages_for_paged(&conv.to_string(), 99, 10)
                .unwrap()
                .len(),
            0
        );
        let _ = std::fs::remove_file(&path);
    }
}
