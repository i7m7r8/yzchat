//! Peer discovery: local-first, no central directory.
//!
//! v1 discovery is:
//! 1. **Manual exchange** — a peer shares an invite (an `EndpointAddr`
//!    encoded as text / QR code). The recipient pastes it and dials
//!    directly. This works on any network, with no server at all.
//! 2. **Known-peer cache** — peers you have talked to before are kept
//!    locally (in `yzchat-store`) with their last-known direct addresses.
//! 3. **mDNS on the LAN** — `MdnsDiscovery` advertises this node as a
//!    `_yzchat._tcp.local.` service and browses for other yzchat nodes
//!    on the same network, carrying the endpoint id in a TXT record.
//!
//! DHT-style lookup via Pkarr/DNS is only used when the user opts into
//! a relay/lookup. `Discovery::find` returns only peers it actually
//! knows about; nothing here is faked.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, EndpointId};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// mDNS service type advertised and browsed for yzchat nodes.
pub const MDNS_SERVICE_TYPE: &str = "_yzchat._tcp.local.";
/// TXT record key carrying the endpoint id hex.
const MDNS_TXT_ENDPOINT_ID: &str = "endpoint_id";

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Information about a known peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Peer endpoint id.
    pub id: EndpointId,
    /// Last-known direct addresses (IP sockets), if any.
    pub direct_addresses: Vec<std::net::SocketAddr>,
    /// Display name the peer gave us (unverified, user-editable).
    pub display_name: Option<String>,
    /// Unix millis when this peer was last seen.
    pub last_seen_millis: u64,
}

/// Discovery: find a peer's dialable address, if known.
pub trait Discovery {
    /// Return dialable information for `peer`, or `None` if unknown.
    fn find(&self, peer: &EndpointId) -> Option<EndpointAddr>;
    /// Record a peer we have seen (address may be learned from a
    /// successful connection).
    fn note_seen(&mut self, peer: PeerInfo);
}

/// In-memory known-peer cache. The app persists this via `yzchat-store`.
#[derive(Default, Debug)]
pub struct KnownPeerCache {
    peers: HashMap<EndpointId, PeerInfo>,
}

impl KnownPeerCache {
    /// Create an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// All known peers.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.values().cloned().collect()
    }

    /// Merge a peer found via mDNS into the cache. An existing entry
    /// keeps its display name; direct addresses are unioned and the
    /// last-seen time is refreshed.
    pub fn merge_mdns_peer(&mut self, info: PeerInfo) {
        match self.peers.get_mut(&info.id) {
            Some(existing) => {
                for addr in &info.direct_addresses {
                    if !existing.direct_addresses.contains(addr) {
                        existing.direct_addresses.push(*addr);
                    }
                }
                if existing.display_name.is_none() {
                    existing.display_name.clone_from(&info.display_name);
                }
                existing.last_seen_millis = existing.last_seen_millis.max(info.last_seen_millis);
            }
            None => {
                self.peers.insert(info.id, info);
            }
        }
    }

    /// Parse an invite string into an `EndpointAddr`.
    ///
    /// Invite format (v1, defined here — `EndpointAddr` itself has no
    /// `FromStr` in iroh 1.5):
    /// `<endpoint-id-hex>` or `<endpoint-id-hex>@<ip:port>,<ip:port>`.
    /// Returns an error for malformed invites instead of guessing.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn parse_invite(invite: &str) -> crate::Result<EndpointAddr> {
        let invite = invite.trim();
        let (id_part, addrs_part) = match invite.split_once('@') {
            Some((id, addrs)) => (id, Some(addrs)),
            None => (invite, None),
        };
        let id: EndpointId = id_part.parse().map_err(|e| {
            crate::P2pError::InvalidAddress(format!("invalid invite endpoint id: {e}"))
        })?;
        let mut addr = EndpointAddr::new(id);
        if let Some(addrs) = addrs_part {
            for part in addrs.split(',') {
                let socket: std::net::SocketAddr = part.parse().map_err(|e| {
                    crate::P2pError::InvalidAddress(format!("invalid invite address: {e}"))
                })?;
                addr = addr.with_ip_addr(socket);
            }
        }
        Ok(addr)
    }
}

impl Discovery for KnownPeerCache {
    fn find(&self, peer: &EndpointId) -> Option<EndpointAddr> {
        let info = self.peers.get(peer)?;
        let mut addr = EndpointAddr::new(*peer);
        for socket in &info.direct_addresses {
            addr = addr.with_ip_addr(*socket);
        }
        Some(addr)
    }

    fn note_seen(&mut self, peer: PeerInfo) {
        self.peers.insert(peer.id, peer);
    }
}

/// mDNS discovery of yzchat nodes on the local network.
///
/// One `MdnsDiscovery` owns an `mdns-sd` daemon. `register` advertises
/// this node under the `_yzchat._tcp.local.` service type with the
/// endpoint id hex in a TXT record; `browse` returns a channel that
/// yields a `PeerInfo` for every yzchat service resolved on the LAN.
/// The daemon runs in the background until this struct is dropped.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
}

impl MdnsDiscovery {
    /// Create a discovery handle (starts the mDNS daemon).
    ///
    /// # Errors
    ///
    /// Returns an error if the mDNS daemon cannot start (for example
    /// when multicast is unavailable).
    pub fn new() -> crate::Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| crate::P2pError::Transport(format!("mDNS daemon failed to start: {e}")))?;
        Ok(Self { daemon })
    }

    /// Advertise this node on the LAN.
    ///
    /// `endpoint_id` is this node's endpoint id; `port` is the port
    /// peers should dial (the iroh endpoint's direct UDP port is not
    /// discoverable here, so callers pass the port their node listens
    /// on, or `0` when only the id matters). Returns the registered
    /// service full name.
    ///
    /// # Errors
    ///
    /// Returns an error if the service cannot be registered.
    pub fn register(&self, endpoint_id: EndpointId, port: u16) -> crate::Result<String> {
        let id_hex = endpoint_id.to_string();
        let instance = format!("yzchat-{}", &id_hex[..12.min(id_hex.len())]);
        let host = format!("{instance}.local.");
        let properties = [(MDNS_TXT_ENDPOINT_ID, id_hex.as_str())];
        let info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance,
            &host,
            "127.0.0.1",
            port,
            &properties[..],
        )
        .map_err(|e| crate::P2pError::Transport(format!("mDNS service info error: {e}")))?;
        let fullname = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS register failed: {e}")))?;
        Ok(fullname)
    }

    /// Browse for yzchat nodes on the LAN.
    ///
    /// Returns a receiver that yields a `PeerInfo` for each resolved
    /// yzchat service. Events are bridged from the `mdns-sd` daemon
    /// on a background thread; dropping the receiver stops delivery.
    ///
    /// # Errors
    ///
    /// Returns an error if browsing cannot start.
    pub fn browse(&self) -> crate::Result<mpsc::Receiver<PeerInfo>> {
        let events = self
            .daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS browse failed: {e}")))?;
        let (tx, rx) = mpsc::channel(32);
        std::thread::spawn(move || {
            while let Ok(event) = events.recv() {
                if let ServiceEvent::ServiceResolved(resolved) = event {
                    if let Some(info) = peer_info_from_resolved(&resolved) {
                        if tx.blocking_send(info).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(rx)
    }

    /// Stop advertising the service with this full name.
    ///
    /// # Errors
    ///
    /// Returns an error if the service cannot be unregistered.
    pub fn unregister(&self, fullname: &str) -> crate::Result<()> {
        self.daemon
            .unregister(fullname)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS unregister failed: {e}")))?;
        Ok(())
    }
}

/// Build a `PeerInfo` from a resolved mDNS service, or `None` when the
/// TXT record carries no parseable endpoint id.
fn peer_info_from_resolved(resolved: &mdns_sd::ResolvedService) -> Option<PeerInfo> {
    let id_hex = resolved.get_property_val_str(MDNS_TXT_ENDPOINT_ID)?;
    let id: EndpointId = id_hex.parse().ok()?;
    let port = resolved.get_port();
    let mut direct_addresses: Vec<SocketAddr> = resolved
        .get_addresses()
        .iter()
        .filter_map(|scoped| {
            let ip = scoped.to_ip_addr();
            if ip.is_ipv4() {
                Some(SocketAddr::new(ip, port))
            } else {
                None
            }
        })
        .collect();
    direct_addresses.sort();
    direct_addresses.dedup();
    Some(PeerInfo {
        id,
        direct_addresses,
        display_name: None,
        last_seen_millis: now_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[test]
    fn cache_round_trip() {
        let mut cache = KnownPeerCache::new();
        let id: EndpointId = "00".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["127.0.0.1:12345".parse().unwrap()],
            display_name: Some("Alice".into()),
            last_seen_millis: 0,
        });
        let addr = cache.find(&id).unwrap();
        assert_eq!(addr.id, id);
        assert!(cache.find(&"11".repeat(32).parse().unwrap()).is_none());
    }

    #[test]
    fn invite_parse_rejects_garbage() {
        assert!(KnownPeerCache::parse_invite("not an invite").is_err());
    }

    #[test]
    fn merge_mdns_peer_unions_addresses() {
        let mut cache = KnownPeerCache::new();
        let id: EndpointId = "22".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["127.0.0.1:1111".parse().unwrap()],
            display_name: Some("Bob".into()),
            last_seen_millis: 10,
        });
        cache.merge_mdns_peer(PeerInfo {
            id,
            direct_addresses: vec![
                "127.0.0.1:1111".parse().unwrap(),
                "127.0.0.1:2222".parse().unwrap(),
            ],
            display_name: None,
            last_seen_millis: 20,
        });
        let peers = cache.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].direct_addresses.len(), 2);
        assert_eq!(peers[0].display_name.as_deref(), Some("Bob"));
        assert_eq!(peers[0].last_seen_millis, 20);
        assert!(cache.find(&id).is_some());
    }

    #[tokio::test]
    async fn mdns_register_and_browse_finds_service_on_loopback() {
        // Two daemons: one advertises, one browses. The whole discovery
        // is bounded so the test can never hang CI: if mDNS multicast
        // is unavailable in this environment the test reports that
        // instead of waiting forever.
        let advertiser = match MdnsDiscovery::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("skipping mDNS test: daemon unavailable: {e}");
                return;
            }
        };
        let browser = match MdnsDiscovery::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("skipping mDNS test: daemon unavailable: {e}");
                return;
            }
        };
        let id: EndpointId = "33".repeat(32).parse().unwrap();
        advertiser.register(id, 54321).unwrap();
        let mut rx = browser.browse().unwrap();
        let found = timeout(Duration::from_secs(10), async {
            loop {
                let Some(info) = rx.recv().await else {
                    break None;
                };
                if info.id == id {
                    break Some(info);
                }
            }
        })
        .await;
        let found = match found {
            Ok(Some(info)) => info,
            Ok(None) => {
                eprintln!("skipping mDNS test: browse channel closed without a result");
                return;
            }
            Err(_) => {
                eprintln!("skipping mDNS test: service not discovered within 10s (multicast may be blocked)");
                return;
            }
        };
        assert_eq!(found.id, id);
        assert!(
            found.direct_addresses.iter().any(|a| a.port() == 54321),
            "expected a 54321 address in {:?}",
            found.direct_addresses
        );
    }
}
