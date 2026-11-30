//! Distributed, serverless worldwide discovery over the `BitTorrent`
//! mainline DHT (the Jami / `OpenDHT` equivalent for yzchat).
//!
//! # Why this exists
//!
//! v1 discovery (`discovery.rs`) only finds peers you already know
//! (invite / QR, known-peer cache) or peers on your LAN (mDNS). It
//! cannot find a peer anywhere in the world by endpoint id alone.
//! This module adds that: publish our own dialable address under our
//! endpoint id, and look a peer's endpoint id up, with no central
//! server involved at any point.
//!
//! # How it works
//!
//! `iroh` 1.5.0 itself does **not** speak the mainline DHT: its
//! built-in pkarr lookup only talks to pkarr *relay servers* over
//! HTTP (and n0's DNS resolver), which are servers — so they are not
//! used here. Instead this module uses the `pkarr` crate (v9, DHT
//! feature only — no relays, no HTTP) on top of the `mainline`
//! crate (v8), a `BitTorrent` mainline DHT (BEP 5) client:
//!
//! - **Record:** a signed [pkarr] packet, built by
//!   `iroh-dns` (`EndpointInfo::to_pkarr_signed_packet`) so the
//!   encoding is exactly the one iroh endpoints understand. The key
//!   is our endpoint id (Ed25519 public key); the value is a small
//!   DNS-style record carrying our direct IP addresses (and relay
//!   URLs, when a relay is configured), signed with our endpoint
//!   secret key, with a 1 h TTL, republished hourly. Anyone who
//!   resolves it verifies the signature against the endpoint id, so
//!   a record can neither be forged nor tampered with — the DHT
//!   nodes storing it cannot read our messages, they only hold a
//!   signed address record. On the wire the packet travels as a
//!   BEP 44 *mutable item*.
//! - **Publish:** [`DhtDiscovery::publish`] starts a background
//!   task that `PUT`s the signed packet to the DHT nodes closest to
//!   our key, and re-publishes it hourly (or immediately when our
//!   addresses change). Publishing is wired into the endpoint in
//!   [`Node::bind_with_dht`]: the discovery handle is registered on
//!   the endpoint's address-lookup services, so iroh publishes our
//!   current addresses automatically, and re-publishes on every
//!   address change.
//! - **Lookup:** [`DhtDiscovery::lookup`] performs an iterative
//!   `GET` for the peer's key and returns the first verified record
//!   as an [`EndpointAddr`]. Unknown ids return
//!   [`DhtLookup::NotFound`] — never a fake address. A lookup that
//!   cannot reach the DHT at all returns [`DhtLookup::Unavailable`]
//!   with an honest reason, and the status is visible via
//!   [`DhtDiscovery::status`] / [`Node::dht_status`].
//!
//! # Why `pkarr` + `mainline`, not `iroh-mainline-address-lookup`
//!
//! The obvious crate, `iroh-mainline-address-lookup` (v0.6.1), was
//! tried first: it is the right design, and it is what the code
//! used before this rewrite. It does not work in this sandbox, and
//! the failure is in its UDP transport, not its logic: its DHT
//! node (`n0-mainline` 0.7) sends via `noq-udp`'s `sendmsg` with
//! ancillary data, and every send fails here with `EPERM`
//! (`Error sending UDP packet: Operation not permitted`, seen in
//! `n0_mainline` trace logs), so no DHT node can ever bootstrap —
//! routing tables stay empty, including for `n0-mainline`'s own
//! `Testnet`. Plain UDP `sendto` works fine in the same process
//! (the tokio loopback test and the iroh two-node tests pass), so
//! the block is specific to that `sendmsg` path. The `mainline`
//! crate instead uses plain blocking `UdpSocket::send_to` /
//! `recv_from`. On a normal host both stacks work; the wire
//! protocol and the record format are identical either way
//! (BEP 5 / BEP 44, pkarr signed packets), so a peer using
//! either stack can find us.
//!
//! NOTE (2026-11-30): this sandbox blocks UDP `sendto` on an
//! *unconnected* socket with EPERM — verified with a std
//! `UdpSocket` probe: unconnected `send_to` to 127.0.0.1 / `::1`
//! fails, while a `connect()`ed socket's `send`/`send_to` works
//! fine (that is why tokio connected-UDP and iroh QUIC tests pass
//! here, and why the `mainline` crate — one unconnected socket
//! sending to many peers — cannot exchange a packet here). Plain
//! UDP worked here earlier in the session, so the block appeared
//! with the VM restart, not with any code change. The live DHT
//! tests therefore gate on a loopback-UDP probe (unconnected
//! `send_to`, exactly what a DHT node needs) and skip with a
//! stated reason where it is blocked; where it works they run
//! strictly. The lookup mapping and status logic are covered by
//! network-free unit tests, which run everywhere.
//!
//! # Bootstrap — ordinary DHT peers, not a service
//!
//! A DHT node needs at least one known peer to join the network.
//! The default bootstrap list is [`DHT_BOOTSTRAP_NODES`], the four
//! public mainline DHT bootstrap nodes (`router.bittorrent.com:6881`,
//! `dht.transmissionbt.com:6881`, `dht.libtorrent.org:25401`,
//! `relay.pkarr.org:6881` — the same list `mainline` ships as
//! `DEFAULT_BOOTSTRAP_NODES`). They are ordinary DHT peer nodes run
//! by the `BitTorrent` community / pkarr project: they only answer
//! "which DHT nodes are near this key?" and hold no yzchat data, no
//! accounts, and no messages. Once our routing table is populated
//! they are not needed again until it empties. They are **not** a
//! yzchat server, not an n0 server, and no lookup or publish goes
//! *through* them — they only introduce us to the peer network. A
//! caller that wants zero well-known hosts can pass its own
//! bootstrap list (for example a friend's node) via
//! [`DhtDiscovery::with_bootstrap`]; with an empty list the node
//! can only talk to peers it already knows.
//!
//! # Privacy trade-off, stated plainly
//!
//! The DHT lookup's default address filter only publishes *relay*
//! addresses. A server-free node has no relay, so with the default
//! filter it would publish an empty record and be undiscoverable.
//! This module therefore publishes with
//! [`AddrFilter::unfiltered`]: our direct IP addresses go into a
//! public, signed record on a public DHT, visible to anyone who
//! knows (or guesses) our endpoint id. That is the price of being
//! findable without a server, and it is opt-in: DHT discovery only
//! runs in [`NodeMode::WithDht`]; the default `Local` mode
//! publishes nothing anywhere, and contacts none of the bootstrap
//! nodes.
//!
//! # Graceful degradation
//!
//! When the DHT has no peers yet, bootstrap is unreachable, or a
//! lookup times out, nothing is faked: lookups return
//! [`DhtLookup::Unavailable`] (or `NotFound` when the DHT answered
//! and the id simply has no record), [`DhtStatus`] reports
//! `Unavailable` with the reason, and the node keeps working for
//! direct dial, mDNS, and invites.
//!
//! [pkarr]: https://pkarr.org

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt as _;
use iroh::{
    address_lookup::{
        AddrFilter, AddressLookup, EndpointData, Error as AddressLookupError,
        Item as AddressLookupItem,
    },
    endpoint_info::EndpointInfo,
    EndpointAddr, EndpointId, SecretKey, TransportAddr,
};
use n0_future::boxed::BoxStream;
use tracing::{debug, warn};

/// The default bootstrap nodes for the mainline DHT.
///
/// Each entry is an ordinary DHT peer node, not a central service
/// (see the module docs):
/// - `router.bittorrent.com:6881` — `BitTorrent`'s public DHT router.
/// - `dht.transmissionbt.com:6881` — Transmission's public DHT node.
/// - `dht.libtorrent.org:25401` — libtorrent's public DHT node.
/// - `relay.pkarr.org:6881` — pkarr project's public DHT node.
///
/// They are only contacted to join the DHT (a `find_node` exchange
/// over UDP), and only when DHT discovery is explicitly enabled
/// (`NodeMode::WithDht`). The default `Local` mode contacts none of
/// them. Once the routing table is populated, lookups and publishes
/// talk to DHT peers directly, not to these hosts.
pub const DHT_BOOTSTRAP_NODES: [&str; 4] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
    "relay.pkarr.org:6881",
];

/// How long a DHT lookup may take before it is reported as
/// unavailable. Mainline lookups normally complete in well under a
/// second once bootstrapped; 20 s leaves room for a cold start
/// (first bootstrap + routing-table fill) without hanging a caller.
pub const DEFAULT_DHT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);

/// TTL of a published pkarr record, in seconds (1 h, matching the
/// republish interval). This must stay at or above the pkarr
/// client's 300 s minimum TTL: a shorter TTL (iroh's own default
/// is 30 s) would make our own record look expired to a resolver
/// and therefore unresolvable.
pub const DHT_RECORD_TTL_SECS: u32 = 3600;

/// How often the background publish task re-publishes our record
/// (matches [`DHT_RECORD_TTL_SECS`], so the record never expires
/// while we are online).
const REPUBLISH_DELAY: Duration = Duration::from_secs(3600);

/// Debounce before the first publish in the background task, so a
/// burst of endpoint-data updates only publishes the latest state.
const PUBLISH_DEBOUNCE_DELAY: Duration = Duration::from_millis(50);

/// Outcome of a DHT lookup for one endpoint id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtLookup {
    /// A verified signed record was found. The address is exactly
    /// what the peer published — direct addresses (and relay URLs,
    /// if the peer uses a relay) signed by the peer's key.
    Found(EndpointAddr),
    /// The DHT answered and the id has no record: the peer never
    /// published, or its record expired. Never a fake address.
    NotFound,
    /// The DHT could not be reached (no DHT peers yet, bootstrap
    /// unreachable, lookup timed out). The `String` is the honest
    /// reason, for display — e.g. `"DHT lookup timed out after
    /// 20s — bootstrap nodes unreachable or no DHT peers yet"`.
    Unavailable(String),
}

impl DhtLookup {
    /// Whether this lookup found a real, verified address.
    #[must_use]
    pub fn is_found(&self) -> bool {
        matches!(self, Self::Found(_))
    }

    /// The found address, or `None` for `NotFound` / `Unavailable`.
    /// Never invents an address: `None` means "unknown", not
    /// "dial loopback".
    #[must_use]
    pub fn into_endpoint_addr(self) -> Option<EndpointAddr> {
        match self {
            Self::Found(addr) => Some(addr),
            Self::NotFound | Self::Unavailable(_) => None,
        }
    }
}

/// Honest status of DHT discovery, for the UI and for callers that
/// need to explain why a worldwide lookup did not work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtStatus {
    /// DHT discovery is off (the node is `Local`, relay-only, or
    /// otherwise not in `WithDht` mode). Nothing is published and
    /// no DHT lookup is attempted.
    Disabled,
    /// DHT discovery is on but no lookup or publish has been
    /// attempted yet, so reachability is still unknown. This is
    /// the state right after binding, before the first lookup.
    NotStarted,
    /// At least one DHT query was answered (a record was found, or
    /// the DHT answered and the id had no record). The DHT path
    /// works; a peer that is not found simply has no record.
    Ready,
    /// The DHT path is not working. The `String` is the reason, for
    /// display — e.g. `"DHT lookup timed out after 20s — bootstrap
    /// nodes unreachable or no DHT peers yet"`.
    Unavailable {
        /// Why DHT discovery is unavailable.
        reason: String,
    },
}

impl DhtStatus {
    /// One-line, user-facing description of this status. Every
    /// variant says what is (not) working; none claims success
    /// that did not happen.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => {
                "DHT discovery is off — worldwide lookup by endpoint id is unavailable; use an invite/QR code or LAN discovery instead".to_string()
            }
            Self::NotStarted => {
                "DHT discovery is starting — no DHT lookup has been attempted yet".to_string()
            }
            Self::Ready => "DHT discovery is working".to_string(),
            Self::Unavailable { reason } => {
                format!("DHT discovery unavailable — {reason}")
            }
        }
    }

    /// Whether a DHT lookup is expected to work right now.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Ready | Self::NotStarted)
    }
}

impl std::fmt::Display for DhtStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Serverless worldwide discovery over the mainline DHT.
///
/// One `DhtDiscovery` owns one `pkarr` client (whose DHT backend
/// is a `mainline` DHT node on its own UDP socket) plus the
/// publish / resolve logic. Build it with [`DhtDiscovery::new`]
/// (resolve-only) or [`DhtDiscovery::with_secret`] (also publishes
/// our own address); [`Node::bind_with_dht`] builds one from the
/// node's secret key and registers it on the endpoint, so
/// publishing is automatic. It also implements iroh's
/// [`AddressLookup`] trait, which is how the endpoint publishes
/// through it and how [`Node::connect_by_id`] resolves ids.
///
/// All constructors must run inside a Tokio runtime: the DHT
/// client's async machinery is registered with the Tokio reactor
/// during construction.
#[derive(Clone, Debug)]
pub struct DhtDiscovery {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    client: pkarr::Client,
    secret_key: Option<SecretKey>,
    status: Mutex<DhtStatus>,
    bootstrap: Vec<String>,
    publish_task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(task) = self.publish_task.lock() {
            if let Some(handle) = task.as_ref() {
                handle.abort();
            }
        }
    }
}

impl DhtDiscovery {
    fn from_parts(
        client: pkarr::Client,
        secret_key: Option<SecretKey>,
        bootstrap: Vec<String>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                client,
                secret_key,
                status: Mutex::new(DhtStatus::NotStarted),
                bootstrap,
                publish_task: Mutex::new(None),
            }),
        }
    }

    fn default_bootstrap() -> Vec<String> {
        DHT_BOOTSTRAP_NODES
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn build_client(bootstrap: &[String]) -> crate::Result<pkarr::Client> {
        let mut builder = pkarr::Client::builder();
        builder.bootstrap(bootstrap);
        builder
            .build()
            .map_err(|e| crate::P2pError::Transport(format!("DHT node failed to start: {e}")))
    }

    /// Build a resolve-only DHT handle on the default bootstrap
    /// list ([`DHT_BOOTSTRAP_NODES`]). It can look peers up, but
    /// without a secret key it cannot publish our own address, so
    /// nobody can find *us* through it.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn new() -> crate::Result<Self> {
        let bootstrap = Self::default_bootstrap();
        let client = Self::build_client(&bootstrap)?;
        Ok(Self::from_parts(client, None, bootstrap))
    }

    /// Build a DHT handle that also publishes our own address,
    /// signed with `secret`. This is what a node uses: the
    /// endpoint's secret key signs the pkarr record, so the record
    /// is verifiably ours.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_secret(secret: SecretKey) -> crate::Result<Self> {
        let bootstrap = Self::default_bootstrap();
        let client = Self::build_client(&bootstrap)?;
        Ok(Self::from_parts(client, Some(secret), bootstrap))
    }

    /// Build a resolve-only DHT handle that bootstraps only from
    /// `bootstrap` instead of the default list. Pass an empty list
    /// only when the caller supplies peers another way (tests use a
    /// local testnet here). Each entry is a `"host:port"` DHT peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_bootstrap(bootstrap: &[String]) -> crate::Result<Self> {
        let client = Self::build_client(bootstrap)?;
        Ok(Self::from_parts(client, None, bootstrap.to_vec()))
    }

    /// Build a publishing DHT handle that bootstraps only from
    /// `bootstrap` instead of the default list. Used by the
    /// in-process round-trip tests (local testnet bootstrap) and by
    /// callers that want to name their own bootstrap peers.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_secret_and_bootstrap(
        secret: SecretKey,
        bootstrap: &[String],
    ) -> crate::Result<Self> {
        let client = Self::build_client(bootstrap)?;
        Ok(Self::from_parts(client, Some(secret), bootstrap.to_vec()))
    }

    /// The bootstrap nodes this handle joins the DHT through.
    /// The default is [`DHT_BOOTSTRAP_NODES`]; a custom list is
    /// returned verbatim when one was passed to a `with_bootstrap`
    /// constructor.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> &[String] {
        &self.inner.bootstrap
    }

    /// Current honest status (see [`DhtStatus`]).
    #[must_use]
    pub fn status(&self) -> DhtStatus {
        self.inner
            .status
            .lock()
            .map_or(DhtStatus::NotStarted, |status| status.clone())
    }

    fn set_status(&self, status: DhtStatus) {
        if let Ok(mut current) = self.inner.status.lock() {
            *current = status;
        }
    }

    /// Publish our endpoint data to the DHT now. This starts (or
    /// replaces) the background republish task, which re-publishes
    /// hourly and whenever the data changes. Without a secret key
    /// (see [`DhtDiscovery::new`]) this is a no-op: there is no key
    /// to sign the record with, so nothing is published rather than
    /// an unsigned record.
    pub fn publish(&self, data: &EndpointData) {
        <Self as AddressLookup>::publish(self, data);
    }

    /// Find a peer by endpoint id, with the default timeout
    /// ([`DEFAULT_DHT_LOOKUP_TIMEOUT`]).
    pub async fn lookup(&self, peer: EndpointId) -> DhtLookup {
        self.lookup_with_timeout(peer, DEFAULT_DHT_LOOKUP_TIMEOUT)
            .await
    }

    /// Find a peer by endpoint id, giving up after `timeout`.
    /// A timeout returns [`DhtLookup::Unavailable`], never a fake
    /// address and never a hang: callers with a UI deadline pass a
    /// short timeout here. Transient failures (the DHT node is
    /// still bootstrapping, a query got no responses yet) are
    /// retried until the deadline — only a lookup the DHT actually
    /// answered (`Found` / `NotFound`) or a permanently unusable
    /// record returns early.
    pub async fn lookup_with_timeout(&self, peer: EndpointId, timeout: Duration) -> DhtLookup {
        let deadline = tokio::time::Instant::now() + timeout;
        let outcome = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break DhtLookup::Unavailable(format!(
                    "DHT lookup timed out after {}s — bootstrap nodes unreachable or no DHT peers yet",
                    timeout.as_secs()
                ));
            }
            match tokio::time::timeout(remaining, self.resolve_info(peer)).await {
                // Transient: the DHT has not answered yet (node
                // still bootstrapping, a query got no responses).
                // Wait briefly and retry until the deadline.
                Ok(ResolveOutcome::Unreachable(_)) | Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Ok(outcome) => break outcome_to_lookup(outcome),
            }
        };
        match &outcome {
            // The DHT answered: either the record exists or it
            // does not. Both prove the DHT path works, so the
            // status becomes Ready either way.
            DhtLookup::Found(_) | DhtLookup::NotFound => {
                self.set_status(DhtStatus::Ready);
            }
            DhtLookup::Unavailable(reason) => {
                warn!("{reason}");
                self.set_status(DhtStatus::Unavailable {
                    reason: reason.clone(),
                });
            }
        }
        outcome
    }

    /// Resolve a peer's endpoint info from the DHT.
    async fn resolve_info(&self, peer: EndpointId) -> ResolveOutcome {
        let key = match pkarr::PublicKey::try_from(peer.as_bytes()) {
            Ok(key) => key,
            Err(e) => {
                return ResolveOutcome::Invalid(format!("invalid endpoint id for DHT lookup: {e}"));
            }
        };
        match self
            .inner
            .client
            .resolve(&key, pkarr::ResolvePolicy::CacheFirst)
            .await
        {
            Ok(packet) => {
                let iroh_packet = match iroh_dns::pkarr::SignedPacket::from_bytes(packet.as_bytes())
                {
                    Ok(packet) => packet,
                    Err(e) => {
                        return ResolveOutcome::Invalid(format!(
                            "DHT returned a record that failed verification: {e}"
                        ));
                    }
                };
                let info = match EndpointInfo::from_pkarr_signed_packet(&iroh_packet) {
                    Ok(info) => info,
                    Err(e) => {
                        return ResolveOutcome::Invalid(format!(
                            "DHT returned a record that is not endpoint info: {e}"
                        ));
                    }
                };
                if info.endpoint_id != peer {
                    warn!(
                        "DHT returned a record for the wrong endpoint id; ignoring it instead of trusting it"
                    );
                    return ResolveOutcome::Invalid(
                        "DHT returned a record for a different endpoint id".to_string(),
                    );
                }
                ResolveOutcome::Found(info)
            }
            Err(pkarr::errors::ResolveError::NotFound) => ResolveOutcome::NotFound,
            Err(e) => ResolveOutcome::Unreachable(format!("DHT lookup failed: {e}")),
        }
    }
}

/// What one DHT resolve attempt found. `Found` and `NotFound`
/// mean the DHT answered; `Unreachable` is transient (retry);
/// `Invalid` is permanent for this key (do not retry).
enum ResolveOutcome {
    Found(EndpointInfo),
    NotFound,
    Unreachable(String),
    Invalid(String),
}

/// Map one answered resolve to the public lookup result. A `Found`
/// record becomes its real endpoint address; `NotFound` stays
/// `NotFound` — this mapping never invents an address. Kept as a
/// free function so the mapping is unit-testable without a network.
fn outcome_to_lookup(outcome: ResolveOutcome) -> DhtLookup {
    match outcome {
        ResolveOutcome::Found(info) => DhtLookup::Found(info.to_endpoint_addr()),
        ResolveOutcome::NotFound => DhtLookup::NotFound,
        ResolveOutcome::Invalid(reason) | ResolveOutcome::Unreachable(reason) => {
            DhtLookup::Unavailable(reason)
        }
    }
}

impl AddressLookup for DhtDiscovery {
    fn publish(&self, data: &EndpointData) {
        let Some(secret) = self.inner.secret_key.clone() else {
            debug!("DHT publish skipped: no secret key (resolve-only handle)");
            return;
        };
        // The address filter is applied here, not by the pkarr
        // client: publish direct addresses unfiltered (see the
        // module docs — with the default relay-only filter a
        // server-free node would publish an empty record). Relay
        // URLs in the data are published as-is.
        let data = data.apply_filter(&AddrFilter::unfiltered()).into_owned();
        if !data.has_addrs() {
            debug!("DHT publish skipped: endpoint has no direct addresses yet");
            return;
        }
        let info = EndpointInfo::from_parts(secret.public(), data);
        let iroh_packet = match info.to_pkarr_signed_packet(&secret, DHT_RECORD_TTL_SECS) {
            Ok(packet) => packet,
            Err(e) => {
                warn!("failed to build signed DHT record: {e}");
                return;
            }
        };
        // `iroh-dns` vendors its own pkarr packet type; the wire
        // format is identical to the `pkarr` crate's
        // (`<32 pubkey><64 sig><8 BE timestamp><DNS packet>`), so
        // the conversion is a byte copy, verified on parse:
        // `from_relay_payload` takes the key plus the payload
        // (everything after the key) and verifies the signature.
        let raw = iroh_packet.as_bytes();
        let public_key = match pkarr::PublicKey::try_from(&raw[..32]) {
            Ok(key) => key,
            Err(e) => {
                warn!("failed to convert signed DHT record: {e}");
                return;
            }
        };
        let packet = match pkarr::SignedPacket::from_relay_payload(
            &public_key,
            &bytes::Bytes::copy_from_slice(&raw[32..]),
        ) {
            Ok(packet) => packet,
            Err(e) => {
                warn!("failed to convert signed DHT record: {e}");
                return;
            }
        };
        let this = self.clone();
        let task = tokio::spawn(async move {
            // Coalesce bursts of updates: publish() replaces the
            // previous task, so a short initial delay lets only the
            // latest endpoint state proceed.
            tokio::time::sleep(PUBLISH_DEBOUNCE_DELAY).await;
            loop {
                match this.inner.client.publish(&packet).await {
                    Ok(stored) => {
                        debug!("published DHT record, stored on {stored:?} DHT nodes");
                    }
                    Err(e) => {
                        warn!("DHT publish failed: {e}");
                    }
                }
                tokio::time::sleep(REPUBLISH_DELAY).await;
            }
        });
        if let Ok(mut current) = self.inner.publish_task.lock() {
            if let Some(previous) = current.replace(task.abort_handle()) {
                previous.abort();
            }
        }
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        let this = self.clone();
        let stream = futures::stream::once(async move {
            match this.resolve_info(endpoint_id).await {
                ResolveOutcome::Found(info) => {
                    Some(Ok(AddressLookupItem::new(info, "pkarr-dht", None)))
                }
                // No record: an empty stream, so iroh reports
                // "no results" instead of an invented address.
                ResolveOutcome::NotFound => None,
                ResolveOutcome::Unreachable(reason) | ResolveOutcome::Invalid(reason) => Some(Err(
                    AddressLookupError::from_err("pkarr-dht", std::io::Error::other(reason)),
                )),
            }
        })
        .filter_map(|item| async move { item })
        .boxed();
        Some(stream)
    }
}

/// Build the endpoint data to publish for `addr`: our direct IP
/// addresses as transport addresses. An empty result (no direct
/// addresses yet — the endpoint is still binding) publishes
/// nothing: the lookup skips empty data rather than publishing a
/// record with no way to reach us.
#[must_use]
pub fn endpoint_data_for(addr: &EndpointAddr) -> EndpointData {
    EndpointData::from_iter(addr.ip_addrs().map(|socket| TransportAddr::Ip(*socket)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn bootstrap_nodes_are_named_explicitly() {
        // The exact default bootstrap list, pinned so a dependency
        // bump that silently changes it fails loudly here instead
        // of quietly pointing discovery at different hosts.
        assert_eq!(
            DHT_BOOTSTRAP_NODES,
            [
                "router.bittorrent.com:6881",
                "dht.transmissionbt.com:6881",
                "dht.libtorrent.org:25401",
                "relay.pkarr.org:6881",
            ]
        );
    }

    #[test]
    fn dht_status_messages_are_honest() {
        assert!(DhtStatus::Disabled
            .message()
            .contains("DHT discovery is off"));
        assert!(DhtStatus::NotStarted.message().contains("starting"));
        assert_eq!(DhtStatus::Ready.message(), "DHT discovery is working");
        let unavailable = DhtStatus::Unavailable {
            reason: "no DHT peers yet".to_string(),
        };
        assert!(unavailable.message().contains("DHT discovery unavailable"));
        assert!(unavailable.message().contains("no DHT peers yet"));
        assert!(!DhtStatus::Disabled.is_usable());
        assert!(DhtStatus::Ready.is_usable());
        assert!(!DhtStatus::Unavailable {
            reason: "x".to_string()
        }
        .is_usable());
    }

    #[test]
    fn dht_lookup_never_invents_an_address() {
        // A real key, not a made-up hex string: not every 32-byte
        // value is a valid Ed25519 public key, so the fixture is a
        // generated key (the old "44".repeat(32) fixture panicked
        // on parse — it is not a valid curve point).
        let unknown: EndpointId = SecretKey::generate().public();
        assert!(!DhtLookup::NotFound.is_found());
        assert!(!DhtLookup::Unavailable("no peers".to_string()).is_found());
        assert_eq!(DhtLookup::NotFound.into_endpoint_addr(), None);
        assert_eq!(
            DhtLookup::Unavailable("no peers".to_string()).into_endpoint_addr(),
            None
        );
        let _ = unknown;
    }

    #[test]
    fn resolve_outcome_mapping_never_invents_an_address() {
        // Network-free: the NotFound / Invalid mapping is what
        // keeps an unknown id honest, and it must hold even where
        // no UDP is available to run the live tests.
        assert_eq!(
            outcome_to_lookup(ResolveOutcome::NotFound),
            DhtLookup::NotFound
        );
        assert_eq!(
            outcome_to_lookup(ResolveOutcome::Invalid("bad record".to_string())),
            DhtLookup::Unavailable("bad record".to_string())
        );
        assert!(!outcome_to_lookup(ResolveOutcome::NotFound).is_found());
    }

    #[test]
    fn endpoint_data_for_carries_direct_addresses() {
        let id: EndpointId = SecretKey::generate().public();
        let addr = EndpointAddr::new(id).with_ip_addr("127.0.0.1:54321".parse().unwrap());
        let data = endpoint_data_for(&addr);
        let addrs: Vec<_> = data.addrs().collect();
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            &TransportAddr::Ip("127.0.0.1:54321".parse().unwrap())
        );
        // No direct addresses yet: empty data, never an invented one.
        assert_eq!(endpoint_data_for(&EndpointAddr::new(id)).addrs().count(), 0);
    }

    /// Whether loopback UDP works in this environment, probed with
    /// two plain std sockets using an *unconnected* `send_to` —
    /// exactly what a DHT node needs (one socket, many peers).
    /// This sandbox blocks that with EPERM (2026-11-30; connected
    /// UDP sends and TCP loopback still work), so DHT tests that
    /// need real UDP datagrams cannot run here: they skip with a
    /// clear reason instead of failing on an environment limit.
    /// Where loopback UDP works, the DHT tests below run strictly
    /// (no vacuous passes).
    fn loopback_udp_works() -> bool {
        use std::net::UdpSocket;
        let Ok(rx) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(port) = rx.local_addr().map(|addr| addr.port()) else {
            return false;
        };
        let Ok(tx) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        if tx.send_to(b"ping", format!("127.0.0.1:{port}")).is_err() {
            return false;
        }
        let _ = rx.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buf = [0u8; 4];
        matches!(rx.recv_from(&mut buf), Ok((4, _)))
    }

    /// The testnet binds its nodes to 0.0.0.0, so it advertises
    /// bootstrap addrs like `0.0.0.0:6881` — but 0.0.0.0 is not a
    /// sendable destination. The nodes listen on all interfaces,
    /// so rewrite the addrs to loopback for the local tests.
    fn testnet_bootstrap_loopback(testnet: &mainline::Testnet) -> Vec<String> {
        testnet
            .bootstrap
            .iter()
            .map(|addr| addr.replacen("0.0.0.0", "127.0.0.1", 1))
            .collect()
    }

    /// Whether a fresh DHT node can actually exchange queries with
    /// the local testnet (a live `find_node` over the network).
    /// Note: asking the testnet nodes themselves is vacuous —
    /// `Testnet::new` pre-seeds their routing tables, so their own
    /// `bootstrapped()` returns true without a single packet. A
    /// fresh node has no seeded table, so this is a real check.
    async fn testnet_is_bootstrapped(testnet: &mainline::Testnet) -> bool {
        let bootstrap = testnet_bootstrap_loopback(testnet);
        let Ok(node) = mainline::Dht::builder().bootstrap(&bootstrap).build() else {
            return false;
        };
        node.as_async().bootstrapped().await
    }

    #[tokio::test]
    async fn dht_publish_lookup_round_trip_via_testnet() {
        // Two DHT handles on a local 3-node testnet (no public
        // DHT, no internet): one publishes a signed record, the
        // other resolves it. This is the publish/lookup round-trip
        // from the task, against real DHT code over plain UDP.
        // The test is strict where loopback UDP works: an
        // `Unavailable` lookup fails it (a previous version
        // returned early on `Unavailable` and passed vacuously).
        if !loopback_udp_works() {
            eprintln!(
                "skipping DHT testnet test: this environment blocks unconnected UDP sendto (EPERM); loopback DHT cannot run here"
            );
            return;
        }
        let testnet = match mainline::Testnet::new(3) {
            Ok(testnet) => testnet,
            Err(e) => {
                eprintln!("skipping DHT testnet test: testnet failed to start: {e}");
                return;
            }
        };
        if !testnet_is_bootstrapped(&testnet).await {
            eprintln!("skipping DHT testnet test: testnet nodes did not bootstrap");
            return;
        }
        let bootstrap = testnet_bootstrap_loopback(&testnet);
        let publisher_secret = SecretKey::generate();
        let publisher =
            match DhtDiscovery::with_secret_and_bootstrap(publisher_secret.clone(), &bootstrap) {
                Ok(dht) => dht,
                Err(e) => {
                    eprintln!("skipping DHT testnet test: publisher DHT failed to start: {e}");
                    return;
                }
            };
        let resolver = match DhtDiscovery::with_bootstrap(&bootstrap) {
            Ok(dht) => dht,
            Err(e) => {
                eprintln!("skipping DHT testnet test: resolver DHT failed to start: {e}");
                return;
            }
        };
        let published_socket: std::net::SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let data = EndpointData::from_iter([TransportAddr::Ip(published_socket)]);
        publisher.publish(&data);
        let peer_id = EndpointId::from(publisher_secret.public());
        let found = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match resolver
                    .lookup_with_timeout(peer_id, Duration::from_secs(5))
                    .await
                {
                    DhtLookup::Found(addr) => break Some(addr),
                    DhtLookup::NotFound => {
                        // The publish is fire-and-forget and the
                        // record needs a moment to propagate to the
                        // nodes closest to the key; retry until the
                        // outer timeout, never invent a result.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    DhtLookup::Unavailable(reason) => {
                        eprintln!("DHT testnet test: lookup unavailable: {reason}");
                        return None;
                    }
                }
            }
        })
        .await;
        let found =
            found.expect("DHT round-trip timed out after 30s: published record never resolved");
        let Some(found) = found else {
            panic!("DHT round-trip: lookup ended Unavailable — the DHT never answered (the UDP probe passed, so this is a real failure, not a blocked sandbox)");
        };
        assert_eq!(found.id, peer_id);
        assert!(
            found.ip_addrs().any(|socket| *socket == published_socket),
            "expected published address {published_socket} in {:?}",
            found.ip_addrs().collect::<Vec<_>>()
        );
        assert_eq!(resolver.status(), DhtStatus::Ready);
    }

    #[tokio::test]
    async fn dht_lookup_of_unknown_id_returns_not_found() {
        // Same local testnet, but the id was never published: the
        // DHT answers and the lookup must report NotFound — never
        // a fake address, never a hang.
        if !loopback_udp_works() {
            eprintln!(
                "skipping DHT testnet test: this environment blocks unconnected UDP sendto (EPERM); loopback DHT cannot run here"
            );
            return;
        }
        let testnet = match mainline::Testnet::new(3) {
            Ok(testnet) => testnet,
            Err(e) => {
                eprintln!("skipping DHT testnet test: testnet failed to start: {e}");
                return;
            }
        };
        if !testnet_is_bootstrapped(&testnet).await {
            eprintln!("skipping DHT testnet test: testnet nodes did not bootstrap");
            return;
        }
        let bootstrap = testnet_bootstrap_loopback(&testnet);
        let resolver = match DhtDiscovery::with_bootstrap(&bootstrap) {
            Ok(dht) => dht,
            Err(e) => {
                eprintln!("skipping DHT testnet test: resolver DHT failed to start: {e}");
                return;
            }
        };
        let unknown: EndpointId = SecretKey::generate().public();
        let outcome = resolver
            .lookup_with_timeout(unknown, Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome,
            DhtLookup::NotFound,
            "unknown id must be NotFound, got {outcome:?}"
        );
        // The DHT answered, so the path is proven working even
        // though this peer has no record.
        assert_eq!(resolver.status(), DhtStatus::Ready);
    }
}
