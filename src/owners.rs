//! Windows IP Helper reports owning PIDs for existing connections and bound sockets.
use crate::{mark::merge, packet::Tuple};
use std::{
    collections::{HashMap, HashSet},
    io,
    mem::{align_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use windows_sys::Win32::{Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::*};

#[derive(Default)]
pub struct Owners {
    tcp: HashMap<Tuple, u32>,
    udp: HashMap<(IpAddr, u16), u32>,
    data: Vec<u32>,
    fetched: [Option<Instant>; 2],
    fresh: [bool; 2],
    peers: HashSet<Tuple>,
}
fn insert<K: std::hash::Hash + Eq>(map: &mut HashMap<K, u32>, key: K, pid: u32) {
    // Zero is reserved for missing entries. A kernel-owned row must veto matching.
    let next = if pid == 0 { u32::MAX } else { pid };
    let slot = map.entry(key).or_default();
    *slot = merge(*slot, next);
}

// Each of the four Windows tables consists of a DWORD count followed by a
// DWORD-aligned array. T is one of the four integer-only MIB rows below.
fn table<T>(data: &mut Vec<u32>, v6: bool, tcp: bool) -> io::Result<&[T]> {
    assert_eq!(align_of::<T>(), align_of::<u32>());
    let family = if v6 { 23 } else { 2 };
    if data.is_empty() {
        data.resize(8192, 0);
    }
    for _ in 0..4 {
        let buf = data.as_mut_ptr().cast();
        let mut bytes = (data.len() * 4) as u32;
        let rc = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    buf,
                    &mut bytes,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            } else {
                GetExtendedUdpTable(buf, &mut bytes, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && bytes <= 64 * 1024 * 1024 {
            data.resize(bytes as usize / 4 + 2048, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let n = data[0] as usize;
        if n > (data.len() - 1) * 4 / size_of::<T>() {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        return Ok(unsafe { std::slice::from_raw_parts(data[1..].as_ptr().cast(), n) });
    }
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}

fn v4(n: u32) -> IpAddr {
    Ipv4Addr::from(n.to_ne_bytes()).into()
}
fn v6(n: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(n)).to_canonical()
}
fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}
impl Owners {
    fn refresh_tcp(&mut self) -> io::Result<()> {
        self.tcp.clear();
        for r in table::<MIB_TCPROW_OWNER_PID>(&mut self.data, false, true)? {
            if r.dwRemotePort != 0 {
                insert(
                    &mut self.tcp,
                    Tuple {
                        local: v4(r.dwLocalAddr),
                        remote: v4(r.dwRemoteAddr),
                        source: port(r.dwLocalPort),
                        dest: port(r.dwRemotePort),
                        tcp: true,
                    },
                    r.dwOwningPid,
                );
            }
        }
        for r in table::<MIB_TCP6ROW_OWNER_PID>(&mut self.data, true, true)? {
            if r.dwRemotePort != 0 {
                insert(
                    &mut self.tcp,
                    Tuple {
                        local: v6(r.ucLocalAddr),
                        remote: v6(r.ucRemoteAddr),
                        source: port(r.dwLocalPort),
                        dest: port(r.dwRemotePort),
                        tcp: true,
                    },
                    r.dwOwningPid,
                );
            }
        }
        Ok(())
    }
    fn refresh_udp(&mut self) -> io::Result<()> {
        self.udp.clear();
        for r in table::<MIB_UDPROW_OWNER_PID>(&mut self.data, false, false)? {
            insert(
                &mut self.udp,
                (v4(r.dwLocalAddr), port(r.dwLocalPort)),
                r.dwOwningPid,
            );
        }
        for r in table::<MIB_UDP6ROW_OWNER_PID>(&mut self.data, true, false)? {
            insert(
                &mut self.udp,
                (v6(r.ucLocalAddr), port(r.dwLocalPort)),
                r.dwOwningPid,
            );
        }
        Ok(())
    }
    fn find(&self, t: Tuple) -> u32 {
        if t.tcp {
            return self.tcp.get(&t).copied().unwrap_or_default();
        }
        let any = match t.local {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let bound = |addr| self.udp.get(&(addr, t.source)).copied().unwrap_or_default();
        merge(bound(t.local), bound(any))
    }
    pub fn begin_batch(&mut self) {
        self.fresh = [false; 2];
    }
    pub fn lookup(&mut self, t: Tuple) -> io::Result<u32> {
        let index = t.tcp as usize;
        let age = self.fetched[index]
            .map(|at| at.elapsed())
            .unwrap_or(Duration::MAX);
        let cached = self.find(t);
        // One read per protocol suffices for the entire batch. On a new UDP
        // peer, recheck even a positive hit to guard against source port reuse.
        let limit = Duration::from_millis(if t.tcp { 75 } else { 15 });
        if !self.fresh[index]
            && (age >= limit || cached == 0 || (!t.tcp && !self.peers.contains(&t)))
        {
            self.fresh[index] = true;
            self.fetched[index] = Some(Instant::now());
            let result = if t.tcp {
                self.refresh_tcp()
            } else {
                if age >= limit || self.peers.len() > 4096 {
                    self.peers.clear();
                }
                self.refresh_udp()
            };
            if let Err(err) = result {
                if t.tcp {
                    self.tcp.clear();
                } else {
                    self.udp.clear();
                }
                return Err(err);
            }
        }
        if !t.tcp {
            self.peers.insert(t);
        }
        Ok(self.find(t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_ambiguity_is_sticky_and_tcp_requires_both_peers() {
        let mut o = Owners::default();
        let mut t = Tuple {
            local: "192.0.2.8".parse().unwrap(),
            remote: "192.0.2.15".parse().unwrap(),
            source: 8000,
            dest: 4112,
            tcp: false,
        };
        assert_eq!(o.find(t), 0);
        insert(&mut o.udp, (v4(0), 8000), 102);
        assert_eq!(o.find(t), 102);
        insert(&mut o.udp, (t.local, 8000), 103);
        assert_eq!(o.find(t), u32::MAX);
        insert(&mut o.udp, (t.local, 8000), 102);
        assert_eq!(o.find(t), u32::MAX);
        t.tcp = true;
        insert(&mut o.tcp, t, 88);
        assert_eq!(o.find(t), 88);
        t.dest += 1;
        assert_eq!(o.find(t), 0);
    }
    #[test]
    fn windows_reports_bound_udp_and_connected_tcp() -> io::Result<()> {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let mut o = Owners::default();
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let u = UdpSocket::bind(addr)?;
            let l = TcpListener::bind(addr)?;
            let c = TcpStream::connect(l.local_addr()?)?;
            let _peer = l.accept()?;
            o.refresh_tcp()?;
            o.refresh_udp()?;
            let local = c.local_addr()?;
            let remote = c.peer_addr()?;
            let mut t = Tuple {
                local: local.ip(),
                remote: remote.ip(),
                source: local.port(),
                dest: remote.port(),
                tcp: true,
            };
            assert_eq!(o.find(t), std::process::id());
            t.source = u.local_addr()?.port();
            t.tcp = false;
            assert_eq!(o.find(t), std::process::id());
        }
        Ok(())
    }
}
