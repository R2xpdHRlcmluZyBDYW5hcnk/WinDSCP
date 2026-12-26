//! WinDivert SOCKET metadata for protocols without an IP Helper owner table.
use crate::{mark, packet::RawKey};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};

const LIMIT: usize = 4096;
const HISTORY: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
pub struct Event {
    key: RawKey,
    endpoint: u64,
    pub pid: u32,
    pub established: bool,
    tick: u64,
}

pub fn timestamp(addr: &[u8; 80]) -> u64 {
    u64::from_le_bytes(addr[..8].try_into().unwrap())
}

// WINDIVERT_ADDRESS 2.2. The address union begins at offset 16. IP words
// are in host order, including IPv4-mapped IPv6 addresses.
pub fn decode(addr: &[u8; 80]) -> Option<Event> {
    let ip = |offset| {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&addr[offset..offset + 16]);
        bytes.reverse();
        IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
    };
    let protocol = addr[72];
    // CONNECT and ACCEPT carry peer identity. CLOSE may only have an
    // endpoint, with no peer and with byte-swapped ICMP fields.
    if addr[8] != 3 || !matches!(addr[9], 4 | 6 | 7) || matches!(protocol, 6 | 17) {
        return None;
    }
    let (kind, code) = if addr[9] != 7 && matches!(protocol, 1 | 58) {
        // An inbound echo request must not authorize an outbound request.
        if addr[10] & 2 == 0 || addr[69] != 0 || addr[71] != 0 {
            return None;
        }
        (addr[68], addr[70])
    } else {
        (0, 0)
    };
    let key = RawKey {
        local: ip(36),
        remote: ip(52),
        protocol,
        kind,
        code,
    };
    if addr[9] != 7 && (key.local.is_unspecified() || key.remote.is_unspecified()) {
        return None;
    }
    Some(Event {
        key,
        endpoint: u64::from_le_bytes(addr[16..24].try_into().unwrap()),
        pid: u32::from_le_bytes(addr[32..36].try_into().unwrap()),
        established: addr[9] != 7,
        tick: timestamp(addr),
    })
}

struct Lease {
    event: Event,
    birth: Option<u64>,
    end: u64,
    updated: Instant,
}

#[derive(Default)]
pub struct Flows {
    table: HashMap<RawKey, Vec<Lease>>,
    sends: VecDeque<(u64, u64, Vec<RawKey>)>,
    count: usize,
    sweep: Option<Instant>,
    pub disabled: bool,
}

impl Flows {
    // The caller serializes this with CONNECT delivery. Keep only the last
    // few raw batches, so a late event can only cause a conservative skip.
    pub fn sent(&mut self, keys: &[RawKey], start: u64, end: u64) {
        if keys.is_empty() {
            return;
        }
        if self.sends.len() == 16 {
            self.sends.pop_front();
        }
        self.sends.push_back((start, end, keys.to_vec()));
    }

    fn feedback(&self, e: Event) -> bool {
        e.established
            && e.pid == 4
            && self.sends.iter().rev().any(|(start, end, keys)| {
                mark::feedback(e.pid, keys.contains(&e.key), e.tick, *start, *end)
            })
    }

    pub fn record(&mut self, e: Event, birth: Option<u64>) {
        if self.disabled || self.feedback(e) {
            return;
        }
        let now = Instant::now();
        if self
            .sweep
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1))
        {
            self.sweep = Some(now);
            self.table.retain(|_, rows| {
                rows.retain(|r| {
                    let keep = r.end == 0 || now.duration_since(r.updated) <= HISTORY;
                    if !keep {
                        self.count -= 1;
                    }
                    keep
                });
                !rows.is_empty()
            });
        }
        if e.established {
            if let Some(rows) = self.table.get(&e.key)
                && rows.iter().any(|r| {
                    r.end == 0
                        && r.event.endpoint == e.endpoint
                        && r.event.pid == e.pid
                        && r.birth == birth
                        && r.event.tick <= e.tick
                })
            {
                // Repeated sends may produce multiple CONNECT events for one socket.
                return;
            }
            // Never evict a live conflicting endpoint to make a match look unique.
            if self.count >= LIMIT {
                self.disabled = true;
                return;
            }
            self.table.entry(e.key).or_default().push(Lease {
                event: e,
                birth,
                end: 0,
                updated: now,
            });
            self.count += 1;
        } else {
            // One endpoint can have many peers. Windows can also report
            // multiple CLOSE events for the same raw socket.
            for r in self.table.values_mut().flatten() {
                if r.event.endpoint == e.endpoint
                    && r.event.pid == e.pid
                    && r.end == 0
                    && r.event.tick <= e.tick
                {
                    r.end = e.tick;
                    r.updated = now;
                }
            }
        }
    }

    // Return both PID and creation time. A reused PID is not the same owner.
    pub fn lookup(&self, key: RawKey, tick: u64) -> (u32, u64) {
        if self.disabled {
            return (u32::MAX, 0);
        }
        let mut pid = 0;
        let mut birth = 0;
        for r in self.table.get(&key).into_iter().flatten() {
            let candidate =
                mark::flow_owner(r.event.pid, r.birth.is_some(), r.event.tick, r.end, tick);
            if candidate == 0 {
                continue;
            }
            let born = r.birth.unwrap_or_default();
            if birth != 0 && birth != born {
                return (u32::MAX, 0);
            }
            pid = mark::merge(pid, candidate);
            birth = born;
        }
        (pid, birth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        let mut a = [0u8; 80];
        a[0] = 10;
        a[8] = 3;
        a[9] = 4;
        a[10] = 2;
        a[16] = 42;
        a[32] = 80;
        a[36..44].copy_from_slice(&[4, 2, 0, 192, 255, 255, 0, 0]);
        a[52..60].copy_from_slice(&[5, 2, 0, 192, 255, 255, 0, 0]);
        a[68] = 8;
        a[72] = 1;
        decode(&a).unwrap()
    }

    #[test]
    fn match_requires_exact_addresses_protocol_and_icmp_fields() {
        let e = event();
        let mut index = Flows::default();
        index.record(e, Some(123));
        assert_eq!(e.key.local, "192.0.2.4".parse::<IpAddr>().unwrap());
        assert_eq!(e.key.remote, "192.0.2.5".parse::<IpAddr>().unwrap());
        assert_eq!(index.lookup(e.key, 9), (0, 0));
        assert_eq!(index.lookup(e.key, 10), (80, 123));
        for k in [
            RawKey {
                remote: e.key.local,
                ..e.key
            },
            RawKey {
                local: e.key.remote,
                ..e.key
            },
            RawKey {
                protocol: 253,
                ..e.key
            },
            RawKey { kind: 0, ..e.key },
            RawKey { code: 1, ..e.key },
        ] {
            assert_eq!(index.lookup(k, 11), (0, 0));
        }
    }

    #[test]
    fn overlapping_lifetimes_veto_only_their_common_interval() {
        let e = event();
        for (pid, birth) in [
            (81, Some(200)),
            (80, Some(201)),
            (80, None),
            (4, None),
            (0, None),
        ] {
            let mut index = Flows::default();
            index.record(e, Some(123));
            let peer = Event {
                pid,
                tick: 20,
                endpoint: 88,
                ..e
            };
            index.record(peer, birth);
            index.record(
                Event {
                    established: false,
                    tick: 30,
                    ..peer
                },
                None,
            );
            assert_eq!(index.lookup(e.key, 19), (80, 123));
            for time in [20, 25, 30] {
                assert_eq!(index.lookup(e.key, time).0, u32::MAX);
            }
            assert_eq!(index.lookup(e.key, 31), (80, 123));
            index.record(
                Event {
                    established: false,
                    tick: 35,
                    ..e
                },
                None,
            );
            assert_eq!(index.lookup(e.key, 36), (0, 0));
        }
    }

    #[test]
    fn close_without_a_peer_only_retires_its_endpoint() {
        let mut index = Flows::default();
        let e = event();
        index.record(e, Some(123));
        index.record(Event { endpoint: 43, ..e }, Some(123));
        let mut close = [0u8; 80];
        close[0] = 20;
        close[8] = 3;
        close[9] = 7;
        close[16] = 42;
        close[32] = 80;
        close[69] = 8;
        close[72] = 1;
        index.record(decode(&close).unwrap(), None);
        assert_eq!(index.lookup(e.key, 21), (80, 123));
        close[16] = 43;
        index.record(decode(&close).unwrap(), None);
        assert_eq!(index.lookup(e.key, 21), (0, 0));
    }

    #[test]
    fn only_system_feedback_during_the_matching_send_is_ignored() {
        let mut index = Flows::default();
        let e = event();
        index.record(e, Some(123));
        let system = Event {
            pid: 4,
            endpoint: 4,
            tick: 50,
            ..e
        };
        index.sent(&[e.key], 45, 53);
        assert!(index.feedback(system));
        assert!(!index.feedback(Event { tick: 54, ..system }));
        assert!(!index.feedback(Event { tick: 44, ..system }));
        assert!(!index.feedback(Event { pid: 81, ..system }));
        assert!(!index.feedback(Event {
            key: RawKey { kind: 0, ..e.key },
            ..system
        }));
        index.record(system, None);
        assert_eq!(index.lookup(e.key, 51), (80, 123));
        index.record(Event { tick: 55, ..system }, None);
        assert_eq!(index.lookup(e.key, 56).0, u32::MAX);
    }
    #[test]
    fn duplicate_flows_and_capacity_pressure() {
        let mut index = Flows::default();
        let e = event();
        for _ in 0..LIMIT {
            index.record(e, Some(123));
        }
        assert_eq!(index.count, 1);
        assert_eq!(index.lookup(e.key, 21), (80, 123));
        for n in 0..LIMIT {
            index.record(
                Event {
                    endpoint: 100 + n as u64,
                    ..e
                },
                Some(123),
            );
        }
        assert!(index.disabled);
        assert_eq!(index.lookup(e.key, 21).0, u32::MAX);
    }
}
