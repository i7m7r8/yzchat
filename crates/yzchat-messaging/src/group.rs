//! Group sessions: one shared group key, fanned out per member.
//!
//! A group has a single symmetric group key shared by all members.
//! Messages are AEAD-encrypted under that key. Membership changes
//! rotate the key (forward secrecy for removed members: the old key
//! cannot decrypt messages sent after the rotation), and the new key
//! is distributed to each remaining member encrypted under that
//! member's 1:1 Double Ratchet.

use rand::{rngs::OsRng, RngCore};
use uuid::Uuid;
use yzchat_crypto::{
    aead::{decrypt, encrypt},
    ratchet::{Ratchet, RatchetMessage},
};

use crate::{now_millis, MessagingError, Result};

/// A group session: shared key + membership + epoch.
///
/// `epoch` increments on every key rotation, so receivers can tell
/// which key a message needs.
#[derive(Clone, Debug)]
pub struct GroupSession {
    /// Group id.
    pub group_id: Uuid,
    /// Key epoch; increments on every rotation.
    pub epoch: u32,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Current shared group key.
    pub group_key: [u8; 32],
}

impl GroupSession {
    /// Create a group session with a fresh random key, epoch 0.
    #[must_use]
    pub fn new(group_id: Uuid, members: Vec<String>) -> Self {
        let mut group_key = [0u8; 32];
        OsRng.fill_bytes(&mut group_key);
        Self {
            group_id,
            epoch: 0,
            members,
            group_key,
        }
    }

    /// Rotate to a fresh random group key and bump the epoch.
    pub fn rotate_key(&mut self) {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        self.group_key = key;
        self.epoch += 1;
    }

    /// Encrypt a group message under the current group key.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails.
    pub fn encrypt_message(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        encrypt(&self.group_key, plaintext, aad).map_err(MessagingError::Crypto)
    }

    /// Decrypt a group message under the current group key.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails (for example when the
    /// message was encrypted under a rotated-away key).
    pub fn decrypt_message(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        decrypt(&self.group_key, ciphertext, aad).map_err(MessagingError::Crypto)
    }

    /// Encrypt the current group key for one member under that
    /// member's 1:1 ratchet, so it can be sent to them over P2P.
    ///
    /// # Errors
    ///
    /// Returns an error if ratchet encryption fails.
    pub fn distribute_key_for(
        &self,
        member_ratchet: &mut Ratchet,
        aad: &[u8],
    ) -> Result<RatchetMessage> {
        member_ratchet
            .encrypt(&self.group_key, aad)
            .map_err(MessagingError::Crypto)
    }

    /// Distribute the current group key to every member at once.
    ///
    /// `member_ratchets` holds one 1:1 ratchet per remaining
    /// member, in the same order as the returned messages, so the
    /// caller can send message `i` to member `i`. The 32-byte key
    /// payload is built once and reused for every member; the work
    /// is one ratchet encryption per member (linear in the group
    /// size), with no per-member re-serialisation of the group
    /// state and no quadratic scan, so 50-member distribution
    /// stays fast.
    ///
    /// # Errors
    ///
    /// Returns an error if any member's ratchet encryption fails.
    pub fn distribute_key_to_all(
        &self,
        member_ratchets: &mut [Ratchet],
        aad: &[u8],
    ) -> Result<Vec<RatchetMessage>> {
        let mut out = Vec::with_capacity(member_ratchets.len());
        for ratchet in member_ratchets.iter_mut() {
            out.push(
                ratchet
                    .encrypt(&self.group_key, aad)
                    .map_err(MessagingError::Crypto)?,
            );
        }
        Ok(out)
    }

    /// Number of members in the group.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Decrypt a distributed group key with our 1:1 ratchet for the
    /// member who sent it.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails or the payload is not
    /// exactly 32 bytes.
    pub fn receive_distributed_key(
        msg: &RatchetMessage,
        ratchet: &mut Ratchet,
        aad: &[u8],
    ) -> Result<[u8; 32]> {
        let key_bytes = ratchet.decrypt(msg, aad).map_err(MessagingError::Crypto)?;
        let key: [u8; 32] = key_bytes.try_into().map_err(|_| {
            MessagingError::Invalid("distributed group key must be 32 bytes".into())
        })?;
        Ok(key)
    }

    /// Remove a member and rotate the key, so the removed member
    /// cannot read later messages.
    pub fn remove_member(&mut self, peer_id: &str) {
        self.members.retain(|m| m != peer_id);
        self.rotate_key();
    }

    /// Add a member and rotate the key, so the new member cannot
    /// read earlier messages.
    pub fn add_member(&mut self, peer_id: &str) {
        if !self.members.iter().any(|m| m == peer_id) {
            self.members.push(peer_id.to_string());
        }
        self.rotate_key();
    }
}

/// A stored group-key distribution record (for the app to persist).
#[derive(Clone, Debug)]
pub struct GroupKeyDistribution {
    /// Group the key belongs to.
    pub group_id: Uuid,
    /// Epoch the key belongs to.
    pub epoch: u32,
    /// Member the key was sent to.
    pub member_id: String,
    /// Unix millis of distribution.
    pub created_millis: u64,
}

impl GroupKeyDistribution {
    /// Record a distribution for `member_id` at the session's epoch.
    #[must_use]
    pub fn new(group_id: Uuid, epoch: u32, member_id: String) -> Self {
        Self {
            group_id,
            epoch,
            member_id,
            created_millis: now_millis(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn ratchet_pair() -> (Ratchet, Ratchet) {
        let a_secret = StaticSecret::random_from_rng(OsRng);
        let b_secret = StaticSecret::random_from_rng(OsRng);
        let a_pub = *PublicKey::from(&a_secret).as_bytes();
        let b_pub = *PublicKey::from(&b_secret).as_bytes();
        let shared = [7u8; 32];
        (
            Ratchet::new_initiator(&shared, a_secret, b_pub),
            Ratchet::new_responder(&shared, b_secret, a_pub),
        )
    }

    #[test]
    fn group_send_receive_round_trip() {
        let group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let ct = group.encrypt_message(b"hello group", b"group aad").unwrap();
        assert_eq!(
            group.decrypt_message(&ct, b"group aad").unwrap(),
            b"hello group"
        );
        assert!(group.decrypt_message(&ct, b"wrong aad").is_err());
    }

    #[test]
    fn rekey_on_removal_blocks_old_key() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let old_key = group.group_key;
        let old_epoch = group.epoch;
        let before = group.encrypt_message(b"before removal", b"aad").unwrap();
        group.remove_member("bob");
        assert_eq!(group.epoch, old_epoch + 1);
        assert_ne!(group.group_key, old_key);
        assert!(!group.members.contains(&"bob".to_string()));
        // The old key cannot decrypt messages sent after the rotation.
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&old_key, &after, b"aad").is_err());
        // And the new session still decrypts its own messages.
        assert_eq!(
            group.decrypt_message(&after, b"aad").unwrap(),
            b"after removal"
        );
        // The pre-removal message still decrypts under the old key.
        assert_eq!(
            decrypt(&old_key, &before, b"aad").unwrap(),
            b"before removal"
        );
    }

    #[test]
    fn add_member_rotates_key() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into()]);
        let old_key = group.group_key;
        group.add_member("carol");
        assert_ne!(group.group_key, old_key);
        assert!(group.members.contains(&"carol".to_string()));
        assert_eq!(group.epoch, 1);
    }

    #[test]
    fn key_distribution_via_ratchets() {
        let (mut alice_ratchet, mut bob_ratchet) = ratchet_pair();
        let group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let distributed = group
            .distribute_key_for(&mut alice_ratchet, b"group key")
            .unwrap();
        let received =
            GroupSession::receive_distributed_key(&distributed, &mut bob_ratchet, b"group key")
                .unwrap();
        assert_eq!(received, group.group_key);
        // Bob can now decrypt group messages with the received key.
        let ct = group.encrypt_message(b"welcome bob", b"aad").unwrap();
        assert_eq!(decrypt(&received, &ct, b"aad").unwrap(), b"welcome bob");
    }

    /// Build `n` member ratchet pairs: the sender holds the
    /// initiator half for each member, the member holds the
    /// responder half.
    fn ratchet_pairs(n: usize) -> (Vec<Ratchet>, Vec<Ratchet>) {
        let mut senders = Vec::with_capacity(n);
        let mut receivers = Vec::with_capacity(n);
        for _ in 0..n {
            let (sender, receiver) = ratchet_pair();
            senders.push(sender);
            receivers.push(receiver);
        }
        (senders, receivers)
    }

    fn member_names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("member-{i:02}")).collect()
    }

    /// Distribute the session key to all members and check every
    /// member receives the session key and can decrypt a group
    /// message with it. Returns the received keys, one per member.
    fn distribute_to_all_and_check(
        group: &GroupSession,
        senders: &mut [Ratchet],
        receivers: &mut [Ratchet],
    ) -> Vec<[u8; 32]> {
        let distributed = group.distribute_key_to_all(senders, b"group key").unwrap();
        assert_eq!(distributed.len(), receivers.len());
        let mut keys = Vec::with_capacity(receivers.len());
        for (msg, receiver) in distributed.iter().zip(receivers.iter_mut()) {
            let key = GroupSession::receive_distributed_key(msg, receiver, b"group key").unwrap();
            assert_eq!(key, group.group_key);
            keys.push(key);
        }
        let ct = group.encrypt_message(b"hello everyone", b"aad").unwrap();
        for key in &keys {
            assert_eq!(decrypt(key, &ct, b"aad").unwrap(), b"hello everyone");
        }
        keys
    }

    #[test]
    fn ten_member_group_distribute_send_receive_and_removal() {
        let members = member_names(10);
        let mut group = GroupSession::new(Uuid::now_v7(), members.clone());
        assert_eq!(group.member_count(), 10);
        let (mut senders, mut receivers) = ratchet_pairs(10);
        let keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(keys.len(), 10);
        // Remove one member: the key rotates, the remaining
        // members get the new key, and the removed member's old
        // key cannot decrypt messages sent after the rotation.
        let removed_key = keys[4];
        group.remove_member("member-04");
        assert_eq!(group.member_count(), 9);
        assert!(!group.members.contains(&"member-04".to_string()));
        senders.remove(4);
        receivers.remove(4);
        let new_keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(new_keys.len(), 9);
        assert!(new_keys.iter().all(|k| *k != removed_key));
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&removed_key, &after, b"aad").is_err());
        assert_eq!(
            group.decrypt_message(&after, b"aad").unwrap(),
            b"after removal"
        );
    }

    #[test]
    fn fifty_member_group_key_distribution_stress() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let members = member_names(50);
        let mut group = GroupSession::new(Uuid::now_v7(), members);
        assert_eq!(group.member_count(), 50);
        let (mut senders, mut receivers) = ratchet_pairs(50);
        let keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(keys.len(), 50);
        // Remove one member and rekey: the other 49 get the new
        // key and the removed member is locked out of new traffic.
        let removed_key = keys[25];
        group.remove_member("member-25");
        assert_eq!(group.member_count(), 49);
        senders.remove(25);
        receivers.remove(25);
        let new_keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(new_keys.len(), 49);
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&removed_key, &after, b"aad").is_err());
        let elapsed = started.elapsed();
        eprintln!(
            "50-member group: key distribution to 50 members, group message, \
             removal + rekey to 49 members took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "50-member group work took {elapsed:?}, over the 30s budget"
        );
    }
}
