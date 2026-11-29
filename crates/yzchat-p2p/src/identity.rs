//! Peer identity: the iroh endpoint id is a public key.
//!
//! A `PeerId` is the hex encoding of an iroh `EndpointId` (an Ed25519
//! public key). It is *not* a username or a phone number. Two peers
//! verify each other by comparing safety numbers out of band.

use iroh::EndpointId;
use yzchat_crypto::hash::safety_number;

/// A peer, identified by its endpoint id.
pub type PeerId = EndpointId;

/// Fingerprint of a peer id (BLAKE3 hex of the raw key bytes).
#[must_use]
pub fn fingerprint_of(peer: &PeerId) -> String {
    yzchat_crypto::hash::blake3_hex(peer.as_bytes())
}

/// Safety number for two peer ids, for out-of-band verification.
#[must_use]
pub fn safety_number_for(local: &PeerId, remote: &PeerId) -> String {
    safety_number(&fingerprint_of(local), &fingerprint_of(remote))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_round_trips_through_string() {
        // A fixed 32-byte key, parsed from hex.
        let hex = "00".repeat(32);
        let id: PeerId = hex.parse().unwrap();
        assert_eq!(id.to_string().len(), 64);
        assert_eq!(safety_number_for(&id, &id).len(), 60 + 4); // 60 digits + 4 spaces
    }
}
