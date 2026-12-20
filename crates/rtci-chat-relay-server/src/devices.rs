//! Per-device registration state (RCP-014 §8): which sockets are registered under each
//! PeerId, and which device ids of an account the relay refuses because they were revoked.
//!
//! The relay's unit of registration is the device: an account (PeerId) holds up to
//! [`MAX_DEVICES_PER_PEER`] registered `(peer_id, device_id)` pairs, one socket each, and a
//! client of an earlier revision registers as the single **unnamed** device of its PeerId
//! (RCP-014-MUST-056). Everything here is plain data with no I/O, so the WebSocket handler
//! and the tests share it.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Duration;

/// Registered `(peer_id, device_id)` pairs per PeerId at a time (RCP-014-MUST-055, §17).
pub const MAX_DEVICES_PER_PEER: usize = rtci_chat_protocol::device::MAX_DEVICES;
/// Revocations remembered per PeerId (RCP-014-MUST-063).
pub const MAX_REVOCATIONS_PER_PEER: usize = 64;
/// Revocations remembered in all by the reference relay (RCP-014-MUST-063); an operator
/// sets another with `RELAY_MAX_REVOCATIONS`.
pub const MAX_REVOCATIONS_TOTAL: usize = 65_536;
/// How long a revocation is remembered once no device of its PeerId is registered
/// (RCP-014-MUST-062: SHOULD 30 days).
pub const REVOCATION_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// Which device of an account a socket registered as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceSlot {
    /// A `register` without `device_id` (RCP-001 §10.7): the single, unnamed device of its
    /// PeerId (RCP-014-MUST-056).
    Unnamed,
    /// A per-device registration (RCP-014 §8.1).
    Named([u8; 32]),
}

impl DeviceSlot {
    /// The device id, when the device has one.
    pub fn id(&self) -> Option<&[u8; 32]> {
        match self {
            DeviceSlot::Unnamed => None,
            DeviceSlot::Named(id) => Some(id),
        }
    }
}

/// Why a registration is refused by [`Registry::register`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// The PeerId already holds [`MAX_DEVICES_PER_PEER`] other devices (RCP-014-MUST-055).
    TooManyDevices,
}

struct Entry<T> {
    slot: DeviceSlot,
    conn: u64,
    socket: T,
}

/// The registered sockets, per PeerId and device. `conn` is a number unique to one socket,
/// so that a socket that was replaced (or removed by a revocation) does not remove its
/// successor when it closes.
pub struct Registry<T> {
    accounts: HashMap<String, Vec<Entry<T>>>,
    /// Secondary O(1) index mapping socket connection ID -> owning PeerId.
    conn_index: HashMap<u64, String>,
    max_devices: usize,
}

impl<T> Default for Registry<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Registry<T> {
    /// An empty registry with the limit of RCP-014-MUST-055.
    pub fn new() -> Self {
        Self::with_max_devices(MAX_DEVICES_PER_PEER)
    }

    /// An empty registry holding at most `max_devices` devices per PeerId.
    pub fn with_max_devices(max_devices: usize) -> Self {
        Self {
            accounts: HashMap::new(),
            conn_index: HashMap::new(),
            max_devices,
        }
    }

    /// Register socket `conn` as `slot` of `peer`. A second registration of the same pair
    /// replaces the first and returns the socket it replaced (RCP-014-MUST-055); a new pair
    /// beyond the per-PeerId limit is refused.
    pub fn register(
        &mut self,
        peer: &str,
        slot: DeviceSlot,
        conn: u64,
        socket: T,
    ) -> Result<Option<(u64, T)>, RegistryError> {
        let max = self.max_devices;
        let entries = self.accounts.entry(peer.to_owned()).or_default();
        if let Some(e) = entries.iter_mut().find(|e| e.slot == slot) {
            let old_conn = std::mem::replace(&mut e.conn, conn);
            let old = std::mem::replace(&mut e.socket, socket);
            self.conn_index.remove(&old_conn);
            self.conn_index.insert(conn, peer.to_owned());
            return Ok(Some((old_conn, old)));
        }
        if entries.len() >= max {
            if entries.is_empty() {
                self.accounts.remove(peer);
            }
            return Err(RegistryError::TooManyDevices);
        }
        entries.push(Entry { slot, conn, socket });
        self.conn_index.insert(conn, peer.to_owned());
        Ok(None)
    }

    /// Remove socket `conn` from `peer` if it is still the one registered there. Returns
    /// whether it was.
    pub fn remove(&mut self, peer: &str, conn: u64) -> bool {
        let Some(entries) = self.accounts.get_mut(peer) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| e.conn != conn);
        let removed = entries.len() != before;
        if removed {
            self.conn_index.remove(&conn);
        }
        if entries.is_empty() {
            self.accounts.remove(peer);
        }
        removed
    }

    /// Remove the socket registered as `(peer, slot)`, returning its connection number and
    /// socket.
    pub fn remove_device(&mut self, peer: &str, slot: DeviceSlot) -> Option<(u64, T)> {
        let entries = self.accounts.get_mut(peer)?;
        let i = entries.iter().position(|e| e.slot == slot)?;
        let e = entries.remove(i);
        self.conn_index.remove(&e.conn);
        if entries.is_empty() {
            self.accounts.remove(peer);
        }
        Some((e.conn, e.socket))
    }

    /// Whether any device of `peer` is registered.
    pub fn is_online(&self, peer: &str) -> bool {
        self.accounts.contains_key(peer)
    }

    /// Every socket registered under `peer` (RCP-014-MUST-058).
    pub fn sockets(&self, peer: &str) -> impl Iterator<Item = &T> {
        self.accounts
            .get(peer)
            .into_iter()
            .flat_map(|v| v.iter().map(|e| &e.socket))
    }

    /// The socket registered as `(peer, slot)` (RCP-014-MUST-057).
    pub fn device(&self, peer: &str, slot: DeviceSlot) -> Option<&T> {
        self.accounts
            .get(peer)?
            .iter()
            .find(|e| e.slot == slot)
            .map(|e| &e.socket)
    }

    /// The device slot of the socket with connection number `conn` under `peer`.
    pub fn slot_of_conn(&self, peer: &str, conn: u64) -> Option<DeviceSlot> {
        self.accounts
            .get(peer)?
            .iter()
            .find(|e| e.conn == conn)
            .map(|e| e.slot)
    }

    /// The socket with connection number `conn` under `peer`.
    pub fn by_conn(&self, peer: &str, conn: u64) -> Option<&T> {
        self.accounts
            .get(peer)?
            .iter()
            .find(|e| e.conn == conn)
            .map(|e| &e.socket)
    }

    /// O(1) lookup of a socket by its unique connection ID across all accounts.
    pub fn socket_by_conn(&self, conn: u64) -> Option<&T> {
        let peer = self.conn_index.get(&conn)?;
        self.by_conn(peer, conn)
    }

    /// The ids of `peer`'s registered named devices, in registration order (RCP-014-MUST-061).
    /// The unnamed device of a client of an earlier revision has none.
    pub fn device_ids(&self, peer: &str) -> Vec<[u8; 32]> {
        self.accounts
            .get(peer)
            .map(|v| v.iter().filter_map(|e| e.slot.id().copied()).collect())
            .unwrap_or_default()
    }

    /// Number of devices (sockets) registered under `peer`.
    pub fn device_count(&self, peer: &str) -> usize {
        self.accounts.get(peer).map_or(0, Vec::len)
    }

    /// Number of PeerIds with at least one registered device.
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether nothing is registered.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// The PeerIds with at least one registered device.
    pub fn peer_ids(&self) -> impl Iterator<Item = &String> {
        self.accounts.keys()
    }

    /// Every PeerId with its sockets.
    pub fn accounts(&self) -> impl Iterator<Item = (&String, impl Iterator<Item = &T>)> {
        self.accounts
            .iter()
            .map(|(k, v)| (k, v.iter().map(|e| &e.socket)))
    }
}

/// Why [`RevocationStore::revoke`] refused a revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeError {
    /// The store is at its total cap and every revocation in it belongs to an account with
    /// a registered device, which must not be forgotten (RCP-014-MUST-062).
    Full,
}

/// The revoked devices a relay remembers (RCP-014 §8.4), bounded per PeerId and in all,
/// oldest dropped first (RCP-014-MUST-063).
///
/// Times are seconds on any monotonic-enough clock the caller chooses (the relay uses Unix
/// seconds); they are used only for [`RevocationStore::expire`].
pub struct RevocationStore {
    per_peer: HashMap<String, VecDeque<Revoked>>,
    /// Insertion order across all PeerIds, for the total cap: sequence → PeerId.
    order: BTreeMap<u64, String>,
    next_seq: u64,
    max_per_peer: usize,
    max_total: usize,
    ttl: Duration,
}

struct Revoked {
    seq: u64,
    device_id: [u8; 32],
    at: u64,
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationStore {
    /// A store with the reference limits of RCP-014 §17.
    pub fn new() -> Self {
        Self::with_limits(
            MAX_REVOCATIONS_PER_PEER,
            MAX_REVOCATIONS_TOTAL,
            REVOCATION_TTL,
        )
    }

    /// A store with explicit limits (a configured total; tests use small ones).
    pub fn with_limits(max_per_peer: usize, max_total: usize, ttl: Duration) -> Self {
        Self {
            per_peer: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            max_per_peer: max_per_peer.max(1),
            max_total: max_total.max(1),
            ttl,
        }
    }

    /// Remember that `device_id` of `peer` is revoked, at time `now`. A revocation already
    /// remembered is kept as it is (a replay says nothing new, RCP-014 §8.4).
    ///
    /// `registered` says whether a PeerId has a registered device. A revocation of such an
    /// account must be kept (RCP-014-MUST-062: a removed device must not register again), so
    /// at the total cap the oldest revocation of an account with **no** registered device is
    /// dropped, and when every stored revocation belongs to an account with one, the new
    /// revocation is refused ([`RevokeError::Full`]) and the revoker retries later. A
    /// security property beats a memory cap.
    ///
    /// Within one account the per-PeerId cap drops that account's oldest revocation
    /// whatever its state: all of an account's revocations matter equally to it, and the
    /// account's own device list still excludes the device, so a link-capable device can
    /// revoke it again should it come back.
    pub fn revoke(
        &mut self,
        peer: &str,
        device_id: &[u8; 32],
        now: u64,
        registered: impl Fn(&str) -> bool,
    ) -> Result<(), RevokeError> {
        if self.is_revoked(peer, device_id) {
            return Ok(());
        }
        let at_peer_cap = self.count_for(peer) >= self.max_per_peer;
        // A new entry that does not replace one of this account's own needs room in all.
        if !at_peer_cap && self.order.len() >= self.max_total {
            let victim = self
                .order
                .iter()
                .find(|(_, p)| p.as_str() != peer && !registered(p))
                .map(|(seq, p)| (*seq, p.clone()));
            let Some((seq, victim_peer)) = victim else {
                return Err(RevokeError::Full);
            };
            self.order.remove(&seq);
            self.drop_seq(&victim_peer, seq);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let list = self.per_peer.entry(peer.to_owned()).or_default();
        list.push_back(Revoked {
            seq,
            device_id: *device_id,
            at: now,
        });
        self.order.insert(seq, peer.to_owned());
        if list.len() > self.max_per_peer
            && let Some(old) = list.pop_front()
        {
            self.order.remove(&old.seq);
        }
        Ok(())
    }

    fn drop_seq(&mut self, peer: &str, seq: u64) {
        if let Some(list) = self.per_peer.get_mut(peer) {
            list.retain(|r| r.seq != seq);
            if list.is_empty() {
                self.per_peer.remove(peer);
            }
        }
    }

    /// Whether `device_id` of `peer` is remembered as revoked.
    pub fn is_revoked(&self, peer: &str, device_id: &[u8; 32]) -> bool {
        self.per_peer
            .get(peer)
            .is_some_and(|l| l.iter().any(|r| r.device_id == *device_id))
    }

    /// Revocations remembered for `peer`.
    pub fn count_for(&self, peer: &str) -> usize {
        self.per_peer.get(peer).map_or(0, VecDeque::len)
    }

    /// Revocations remembered in all.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether none is remembered.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Forget revocations older than the TTL, except those of a PeerId for which
    /// `registered` says a device is registered: those are kept for as long as one is
    /// (RCP-014-MUST-062). Returns how many were forgotten.
    pub fn expire(&mut self, now: u64, registered: impl Fn(&str) -> bool) -> usize {
        let ttl = self.ttl.as_secs();
        let mut gone = Vec::new();
        for (peer, list) in &self.per_peer {
            if registered(peer) {
                continue;
            }
            gone.extend(
                list.iter()
                    .filter(|r| now.saturating_sub(r.at) >= ttl)
                    .map(|r| (peer.clone(), r.seq)),
            );
        }
        for (peer, seq) in &gone {
            self.order.remove(seq);
            self.drop_seq(peer, *seq);
        }
        gone.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn registry_replaces_a_pair_and_caps_devices() {
        let mut r: Registry<u32> = Registry::new();
        for n in 0..8u8 {
            assert_eq!(
                r.register("p", DeviceSlot::Named(id(n)), n as u64, n as u32),
                Ok(None)
            );
        }
        assert_eq!(
            r.register("p", DeviceSlot::Named(id(9)), 9, 9),
            Err(RegistryError::TooManyDevices)
        );
        // The same pair again replaces, and is not counted twice.
        assert_eq!(
            r.register("p", DeviceSlot::Named(id(3)), 30, 30),
            Ok(Some((3, 3)))
        );
        assert_eq!(r.device_count("p"), 8);
        // The replaced socket's close does not remove its successor.
        assert!(!r.remove("p", 3));
        assert_eq!(r.device("p", DeviceSlot::Named(id(3))), Some(&30));
        assert!(r.remove("p", 30));
        assert_eq!(r.device_count("p"), 7);
        // Another PeerId is not affected by p's limit.
        assert_eq!(r.register("q", DeviceSlot::Unnamed, 99, 99), Ok(None));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn revocations_are_capped_per_peer_and_in_all() {
        let offline = |_: &str| false;
        let mut s = RevocationStore::with_limits(3, 5, Duration::from_secs(10));
        for n in 0..4u8 {
            s.revoke("p", &id(n), 0, offline).unwrap();
        }
        assert_eq!(s.count_for("p"), 3);
        assert!(!s.is_revoked("p", &id(0)), "the oldest of p is dropped");
        assert!(s.is_revoked("p", &id(3)));
        for n in 0..3u8 {
            s.revoke("q", &id(n), 1, offline).unwrap();
        }
        assert_eq!(s.len(), 5);
        assert!(!s.is_revoked("p", &id(1)), "the oldest in all is dropped");
        // Expiry keeps a PeerId with a registered device.
        assert_eq!(s.expire(100, |peer| peer == "q"), 2);
        assert_eq!(s.count_for("q"), 3);
        assert_eq!(s.count_for("p"), 0);
    }

    #[test]
    fn an_online_accounts_revocation_is_never_evicted_and_a_full_store_refuses() {
        let mut s = RevocationStore::with_limits(64, 3, Duration::from_secs(10));
        let online = |p: &str| p == "on";
        s.revoke("on", &id(1), 0, online).unwrap();
        s.revoke("off", &id(2), 1, online).unwrap();
        s.revoke("on", &id(3), 2, online).unwrap();
        // Full: the oldest is "on"'s, which stays; "off"'s goes.
        s.revoke("new", &id(4), 3, online).unwrap();
        assert!(s.is_revoked("on", &id(1)));
        assert!(!s.is_revoked("off", &id(2)));
        // Now full of "on" and "new"; with both online nothing can go.
        let all = |_: &str| true;
        assert_eq!(s.revoke("x", &id(5), 4, all), Err(RevokeError::Full));
        assert_eq!(s.len(), 3);
        // An account at its own cap still replaces its own oldest without needing room.
        let mut s = RevocationStore::with_limits(2, 2, Duration::from_secs(10));
        s.revoke("on", &id(1), 0, all).unwrap();
        s.revoke("on", &id(2), 0, all).unwrap();
        s.revoke("on", &id(3), 0, all).unwrap();
        assert!(!s.is_revoked("on", &id(1)));
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn socket_by_conn_is_o1_and_tracks_replacements_and_removals() {
        let mut r = Registry::new();
        assert_eq!(
            r.register("alice", DeviceSlot::Named(id(1)), 10, "a1"),
            Ok(None)
        );
        assert_eq!(
            r.register("bob", DeviceSlot::Named(id(2)), 20, "b1"),
            Ok(None)
        );
        assert_eq!(r.socket_by_conn(10), Some(&"a1"));
        assert_eq!(r.socket_by_conn(20), Some(&"b1"));
        assert_eq!(r.socket_by_conn(999), None);

        // Replacing the device updates the secondary index to the new conn_id.
        assert_eq!(
            r.register("alice", DeviceSlot::Named(id(1)), 11, "a2"),
            Ok(Some((10, "a1")))
        );
        assert_eq!(r.socket_by_conn(10), None);
        assert_eq!(r.socket_by_conn(11), Some(&"a2"));

        // Removing by conn or by device clears the secondary index.
        assert!(r.remove("alice", 11));
        assert_eq!(r.socket_by_conn(11), None);
        assert_eq!(
            r.remove_device("bob", DeviceSlot::Named(id(2))),
            Some((20, "b1"))
        );
        assert_eq!(r.socket_by_conn(20), None);
    }
}
