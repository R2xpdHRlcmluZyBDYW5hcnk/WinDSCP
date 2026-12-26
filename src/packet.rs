use crate::mark;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tuple {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub source: u16,
    pub dest: u16,
    pub tcp: bool,
}

fn word(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

// WinDivert returns IP datagrams without Ethernet framing.
pub fn length(b: &[u8]) -> Option<usize> {
    let (n, min) = match b.first()? >> 4 {
        4 => (word(b, 2)? as usize, 20),
        6 => (word(b, 4)? as usize + 40, 40),
        _ => return None,
    };
    (n >= min && n <= b.len()).then_some(n)
}

fn header(b: &[u8]) -> Option<(IpAddr, IpAddr, u8, usize)> {
    if length(b)? != b.len() {
        return None;
    }
    let (local, remote, mut protocol, mut off) = if b[0] >> 4 == 4 {
        let ihl = ((b[0] & 15) as usize) * 4;
        if ihl < 20 || word(b, 6)? & 0x3fff != 0 {
            return None;
        }
        let addr = |i| IpAddr::V4(Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]));
        (addr(12), addr(16), b[9], ihl)
    } else {
        let addr =
            |i: usize| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16]).unwrap()));
        (addr(8), addr(24), b[6], 40)
    };
    // Do not treat fragments, authenticated headers or ESP as ports.
    for _ in 0..8 {
        if b[0] >> 4 != 6 {
            break;
        }
        if !matches!(protocol, 0 | 43 | 60) {
            break;
        }
        protocol = *b.get(off)?;
        off += (*b.get(off + 1)? as usize + 1) * 8;
    }
    if off > b.len() || local.is_unspecified() || local.is_loopback() || remote.is_loopback() {
        return None;
    }
    Some((local, remote, protocol, off))
}

pub fn parse(b: &[u8]) -> Option<Tuple> {
    let (local, remote, protocol, off) = header(b)?;
    match protocol {
        6 if b.len() >= off + 20
            && b[off + 12] >> 4 >= 5
            && off + usize::from(b[off + 12] >> 4) * 4 <= b.len() => {}
        17 if b.len() >= off + 8 && word(b, off + 4)? as usize == b.len() - off => (),
        _ => return None,
    }
    let source = word(b, off)?;
    if source == 0 {
        return None;
    }
    Some(Tuple {
        local,
        remote,
        source,
        dest: word(b, off + 2)?,
        tcp: protocol == 6,
    })
}

// WinDivert exposes ICMP type/code in the port fields of socket events.
// No port or Echo identifier is available for disambiguating raw sockets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RawKey {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub protocol: u8,
    pub kind: u8,
    pub code: u8,
}

pub fn raw(b: &[u8]) -> Option<RawKey> {
    let (local, remote, protocol, off) = header(b)?;
    let data = b.get(off..)?;
    if data.is_empty() || remote.is_unspecified() {
        return None;
    }
    let (kind, code) = match protocol {
        // These are transport, fragment or IPv6 extension headers, not raw payloads.
        0 | 6 | 17 | 43 | 44 | 59 | 60 => return None,
        1 | 58 => {
            if local.is_ipv6() != (protocol == 58) || data.len() < 8 {
                return None;
            }
            // Error messages and IPv6 neighbor discovery lack application ownership.
            if (protocol == 1 && matches!(data[0], 3 | 4 | 5 | 11 | 12))
                || (protocol == 58 && matches!(data[0], 0..=127 | 130..=137 | 143))
            {
                return None;
            }
            (data[0], data[1])
        }
        _ => (0, 0),
    };
    Some(RawKey {
        local,
        remote,
        protocol,
        kind,
        code,
    })
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum = header
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum::<u32>();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// Called only after parse() or raw(). Changing DSCP does not change transport checksums.
pub fn rewrite(packet: &mut [u8], dscp: u8) -> bool {
    let Some(original) = word(packet, 0) else {
        return false;
    };
    let six = packet[0] >> 4 == 6;
    let ihl = usize::from(packet[0] & 15) * 4;
    if !six && (packet[0] >> 4 != 4 || ihl < 20 || ihl > packet.len()) {
        return false;
    }
    let updated = mark::tag(original, dscp, six);
    if updated == original {
        return false;
    }
    packet[..2].copy_from_slice(&updated.to_be_bytes());
    if !six {
        packet[10..12].fill(0);
        let c = checksum(&packet[..ihl]);
        packet[10..12].copy_from_slice(&c.to_be_bytes());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_marks_preserve_ecn_flow_label_ports_and_data() {
        for six in [false, true] {
            for tcp in [false, true] {
                let mut b = [0x55; 96];
                let off = if six { 48 } else { 24 };
                let protocol = if tcp { 6 } else { 17 };
                if six {
                    b[0] = 0x6d;
                    b[4..6].copy_from_slice(&56u16.to_be_bytes());
                    b[6] = 60;
                    b[40] = protocol;
                    b[41] = 0;
                } else {
                    b[0] = 0x46;
                    b[2..4].copy_from_slice(&96u16.to_be_bytes());
                    b[6..8].fill(0);
                    b[9] = protocol;
                }
                if !tcp {
                    b[off + 4..off + 6].copy_from_slice(&((96 - off) as u16).to_be_bytes());
                }
                let flow = parse(&b).unwrap();
                for n in 0..96 {
                    assert!(parse(&b[..n]).is_none());
                }
                for d in 0..=255 {
                    let mut p = b;
                    rewrite(&mut p, d);
                    if d >= 64 {
                        assert_eq!(p, b);
                        continue;
                    }
                    assert_eq!(parse(&p), Some(flow));
                    if six {
                        assert_eq!(((p[0] & 15) << 2) | (p[1] >> 6), d);
                        assert_eq!(p[1] & 63, b[1] & 63);
                        assert_eq!(&p[2..], &b[2..]);
                    } else {
                        assert_eq!(p[1], d << 2 | (b[1] & 3));
                        if p[1] != b[1] {
                            assert_eq!(checksum(&p[..off]), 0);
                        }
                        assert_eq!(&p[2..10], &b[2..10]);
                        assert_eq!(&p[12..], &b[12..]);
                    }
                }
            }
        }
    }
    #[test]
    fn skip_opaque_and_fragmented_headers() {
        let mut b = [0; 64];
        b[0] = 0x60;
        b[5] = 24;
        b[8] = 0x20;
        for proto in [44, 50, 51, 58] {
            b[6] = proto;
            assert!(parse(&b).is_none());
        }
        b[0] = 0x45;
        b[3] = 64;
        b[6] = 32;
        b[9] = 6;
        b[12] = 1;
        b[20] = 1;
        b[32] = 0x50;
        assert!(parse(&b).is_none());
    }

    #[test]
    fn raw_protocols_only_change_the_ip_header() {
        for six in [false, true] {
            for proto in [if six { 58 } else { 1 }, 47, 50, 51, 253, 254] {
                let mut b = [0u8; 80];
                let off = if six {
                    b[0] = 0x60;
                    b[1] = 0xd7;
                    b[5] = 40;
                    b[6] = 60;
                    b[8] = 0x20;
                    b[24] = 0x20;
                    b[39] = 1;
                    b[40] = proto;
                    48
                } else {
                    b[0] = 0x46;
                    b[1] = 3;
                    b[3] = 80;
                    b[9] = proto;
                    b[12] = 192;
                    b[16] = 198;
                    let c = checksum(&b[..24]);
                    b[10..12].copy_from_slice(&c.to_be_bytes());
                    24
                };
                b[off] = if six { 128 } else { 8 };
                b[off + 4..].fill(0xa7);
                let key = raw(&b).unwrap();
                assert_eq!(key.protocol, proto);
                assert_eq!(key.kind, if matches!(proto, 1 | 58) { b[off] } else { 0 });
                assert!(parse(&b).is_none());
                for dscp in 0..64 {
                    let mut p = b;
                    rewrite(&mut p, dscp);
                    assert_eq!(raw(&p), Some(key));
                    if six {
                        assert_eq!((word(&p, 0).unwrap() >> 6) & 63, dscp as u16);
                        assert_eq!(p[1] & 63, b[1] & 63);
                        assert_eq!(&p[2..], &b[2..]);
                    } else {
                        assert_eq!(p[1], (dscp << 2) | 3);
                        assert_eq!(checksum(&p[..off]), 0);
                        assert_eq!(&p[2..10], &b[2..10]);
                        assert_eq!(&p[12..], &b[12..]);
                    }
                }
                for i in 0..b.len() {
                    assert!(raw(&b[..i]).is_none());
                }
            }
        }
    }

    #[test]
    fn never_use_raw_tracking_as_transport_fallback() {
        let mut b = [0u8; 64];
        b[0] = 0x60;
        b[5] = 24;
        b[8] = 0x20;
        b[24] = 0x20;
        b[39] = 1;
        for proto in [1, 6, 17, 44, 59] {
            b[6] = proto;
            assert!(raw(&b).is_none());
        }
        b[6] = 58;
        for kind in [1, 2, 3, 4, 135, 136] {
            b[40] = kind;
            assert!(raw(&b).is_none());
        }
        b[40] = 129;
        assert_eq!(raw(&b).unwrap().kind, 129);
        b[0] = 0x45;
        b[3] = 64;
        b[6] = 0x20;
        b[9] = 1;
        b[12] = 192;
        b[16] = 198;
        assert!(raw(&b).is_none());
        b[6] = 0;
        assert_eq!(raw(&b).unwrap().kind, 0);
    }
}
