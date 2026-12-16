//! Stateless prefix substitution at the TUN boundary. Both ends of a
//! packet use the same prefix. The stream always carries signed addresses.
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

pub(super) fn mapped(ip: Ipv4Addr, target: Ipv4Net) -> Ipv4Addr {
    target.network() | (ip & target.hostmask())
}

// Incremental one's-complement update. Preserve a bad checksum as bad,
// including when only a fragment of the original datagram is available.
fn adjust(field: &mut [u8], old: &[u8], new: &[u8]) {
    let mut sum = u32::from(!u16::from_be_bytes([field[0], field[1]]));
    for (a, b) in old.chunks_exact(2).zip(new.chunks_exact(2)) {
        sum += u32::from(!u16::from_be_bytes([a[0], a[1]]))
            + u32::from(u16::from_be_bytes([b[0], b[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    field.copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

pub(super) fn rewrite(packet: &mut [u8], from: Ipv4Net, to: Ipv4Net) -> Option<()> {
    if from.trunc() == to.trunc() {
        return Some(());
    }
    let (src, dst) = super::routes::endpoints(packet)?;
    if !from.contains(&src) || !from.contains(&dst) {
        return None;
    }
    let mut new = [0; 8];
    new[..4].copy_from_slice(&mapped(src, to).octets());
    new[4..].copy_from_slice(&mapped(dst, to).octets());
    rewrite_ip(packet, new, false)
}

fn rewrite_ip(packet: &mut [u8], new: [u8; 8], quoted: bool) -> Option<()> {
    let len = usize::from(packet[0] & 15) * 4;
    if packet[0] >> 4 != 4 || len < 20 || len > packet.len() {
        return None;
    }
    let (header, payload) = packet.split_at_mut(len);
    let old: [u8; 8] = header[12..20].try_into().ok()?;
    let fragments = u16::from_be_bytes([header[6], header[7]]);
    let offset = usize::from(fragments & 0x1fff) * 8;
    match header[9] {
        6 | 17 => {
            let udp = header[9] == 17;
            let checksum: usize = if udp { 6 } else { 16 };
            // The TCP checksum may be in a later fragment or beyond
            // the end of a short ICMP quotation.
            if let Some(i) = checksum.checked_sub(offset)
                && let Some(field) = payload.get_mut(i..i + 2)
                && !(udp && field == [0, 0])
            {
                adjust(field, &old, &new);
                if udp && field == [0, 0] {
                    field.fill(0xff);
                }
            }
        }
        1 if !quoted && offset == 0 => {
            if matches!(*payload.first()?, 3 | 4 | 5 | 11 | 12) {
                // Only accept errors quoting the reverse flow. The inner
                // address change cancels its IP checksum change. Account
                // for any changed transport checksum in the ICMP checksum.
                let (icmp, inner) = payload.split_at_mut_checked(8)?;
                if inner.get(12..16)? != &old[4..] || inner.get(16..20)? != &old[..4] {
                    return None;
                }
                let mut reversed = new;
                reversed.rotate_left(4);
                // Only the IP header and first 18 transport bytes can change.
                let n = inner.len().min(60 + 18);
                let mut before = [0; 78];
                before[..n].copy_from_slice(&inner[..n]);
                rewrite_ip(inner, reversed, true)?;
                adjust(&mut icmp[2..4], &before[..n], &inner[..n]);
            }
        }
        1 => {}
        _ => return None,
    }
    adjust(&mut header[10..12], &old, &new);
    header[12..20].copy_from_slice(&new);
    Some(())
}
