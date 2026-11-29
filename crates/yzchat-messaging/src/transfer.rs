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
}
