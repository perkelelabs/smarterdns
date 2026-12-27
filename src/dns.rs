//! Pure RFC 1035 / EDNS0 DNS wire-format parser, TTL rewriter, and synthetic response builder.

use std::net::Ipv4Addr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
#[cfg(test)]
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub txid: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

/// Decodes a DNS domain name starting at `offset`, guarding against compression pointer loops.
/// Returns `(normalized_lowercase_name_without_trailing_dot, next_offset_after_name_field)`.
pub fn decode_name(packet: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut out = String::with_capacity(64);
    let mut cur = offset;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if cur >= packet.len() {
            return None;
        }
        let len = packet[cur];
        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(cur + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 1 >= packet.len() {
                return None;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(packet[cur + 1]);
            if next_offset.is_none() {
                next_offset = Some(cur + 2);
            }
            if ptr >= packet.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            cur = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = usize::from(len);
        cur += 1;
        if cur + l > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[cur..cur + l]).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        for b in label.bytes() {
            out.push(b.to_ascii_lowercase() as char);
        }
        cur += l;
    }

    Some((out, next_offset?))
}

/// Parses the DNS header and first question from a query packet.
pub fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, after_name) = decode_name(packet, 12)?;
    if after_name + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Some(Question {
        txid,
        qname,
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

pub fn rewrite_txid(packet: &mut [u8], txid: u16) {
    if packet.len() >= 2 {
        let bytes = txid.to_be_bytes();
        packet[0] = bytes[0];
        packet[1] = bytes[1];
    }
}

pub fn extract_txid(packet: &[u8]) -> Option<u16> {
    if packet.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([packet[0], packet[1]]))
}

pub fn extract_rcode(packet: &[u8]) -> Option<u8> {
    if packet.len() < 4 {
        return None;
    }
    Some(packet[3] & 0x0F)
}

fn skip_name(packet: &[u8], mut cur: usize) -> Option<usize> {
    let mut visited = 0usize;
    loop {
        if cur >= packet.len() {
            return None;
        }
        let len = packet[cur];
        if len == 0 {
            return Some(cur + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 2 > packet.len() {
                return None;
            }
            return Some(cur + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        cur += 1 + usize::from(len);
        visited += 1;
        if visited > 128 {
            return None;
        }
    }
}

/// Returns the minimum TTL across answer and authority resource records (ignoring EDNS OPT).
pub fn extract_min_ttl(packet: &[u8]) -> Option<u32> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let nscount = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
    let mut cur = 12;
    for _ in 0..qdcount {
        cur = skip_name(packet, cur)?;
        cur += 4;
        if cur > packet.len() {
            return None;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..(ancount + nscount) {
        cur = skip_name(packet, cur)?;
        if cur + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[cur], packet[cur + 1]]);
        let ttl = u32::from_be_bytes([
            packet[cur + 4],
            packet[cur + 5],
            packet[cur + 6],
            packet[cur + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([packet[cur + 8], packet[cur + 9]]));
        cur += 10 + rdlength;
        if cur > packet.len() {
            return None;
        }
        if rtype != 41 {
            min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        }
    }
    min_ttl
}

/// Clamps TTLs on answer and authority resource records to at most `max_ttl` (ignoring EDNS OPT).
pub fn rewrite_ttls(packet: &mut [u8], new_ttl: u32) {
    if packet.len() < 12 {
        return;
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let nscount = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
    let mut cur = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_name(packet, cur) else {
            return;
        };
        cur = next + 4;
        if cur > packet.len() {
            return;
        }
    }
    let ttl_bytes = new_ttl.to_be_bytes();
    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_name(packet, cur) else {
            return;
        };
        cur = next;
        if cur + 10 > packet.len() {
            return;
        }
        let rtype = u16::from_be_bytes([packet[cur], packet[cur + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([packet[cur + 8], packet[cur + 9]]));
        if rtype != 41 {
            packet[cur + 4..cur + 8].copy_from_slice(&ttl_bytes);
        }
        cur += 10 + rdlength;
        if cur > packet.len() {
            return;
        }
    }
}

fn build_header(query: &[u8], rcode: u8, ancount: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let txid = &query[0..2];
    let rd = query[2] & 0x01;
    out.extend_from_slice(txid);
    // QR=1, Opcode=0, AA=0, TC=0, RD=copied
    out.push(0x80 | rd);
    // RA=1, Z=0, RCODE=rcode
    out.push(0x80 | (rcode & 0x0F));
    // QDCOUNT=1
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out
}

pub fn build_a_response(query: &[u8], q: &Question, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = build_header(query, RCODE_NOERROR, 1);
    out.extend_from_slice(&query[12..q.question_end]);
    // Pointer to question name at offset 12 (0xC00C)
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

pub fn build_aaaa_zero_response(query: &[u8], q: &Question, ttl: u32) -> Vec<u8> {
    let mut out = build_header(query, RCODE_NOERROR, 1);
    out.extend_from_slice(&query[12..q.question_end]);
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out
}

pub fn build_nodata_response(query: &[u8], q: &Question) -> Vec<u8> {
    let mut out = build_header(query, RCODE_NOERROR, 0);
    out.extend_from_slice(&query[12..q.question_end]);
    out
}

pub fn build_blocked_response(query: &[u8], q: &Question, ttl: u32) -> Vec<u8> {
    match q.qtype {
        QTYPE_A => build_a_response(query, q, Ipv4Addr::UNSPECIFIED, ttl),
        QTYPE_AAAA => build_aaaa_zero_response(query, q, ttl),
        _ => build_nodata_response(query, q),
    }
}

pub fn build_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    if let Some(q) = parse_question(query) {
        let mut out = build_header(query, rcode, 0);
        out.extend_from_slice(&query[12..q.question_end]);
        out
    } else {
        let mut out = vec![
            query[0],
            query[1],
            0x80 | (query[2] & 0x01),
            0x80 | (rcode & 0x0F),
        ];
        out.extend_from_slice(&[0u8; 8]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn parses_question_and_normalizes_case() {
        let raw = sample_query(0x1234, "X.WG", QTYPE_A);
        let q = parse_question(&raw).unwrap();
        assert_eq!(q.txid, 0x1234);
        assert_eq!(q.qname, "x.wg");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, 1);
    }

    #[test]
    fn builds_a_override_and_rewrites_ttl_and_txid() {
        let raw = sample_query(0xABCD, "x.wg", QTYPE_A);
        let q = parse_question(&raw).unwrap();
        let mut resp = build_a_response(&raw, &q, Ipv4Addr::new(10, 99, 0, 2), 300);
        assert_eq!(extract_txid(&resp), Some(0xABCD));
        assert_eq!(extract_rcode(&resp), Some(RCODE_NOERROR));
        assert_eq!(extract_min_ttl(&resp), Some(300));
        assert_eq!(&resp[resp.len() - 4..], &[10, 99, 0, 2]);

        rewrite_ttls(&mut resp, 10);
        assert_eq!(extract_min_ttl(&resp), Some(10));
        rewrite_txid(&mut resp, 0x4242);
        assert_eq!(extract_txid(&resp), Some(0x4242));
    }

    #[test]
    fn builds_blocked_responses() {
        let qa = sample_query(1, "doubleclick.net", QTYPE_A);
        let pa = parse_question(&qa).unwrap();
        let ra = build_blocked_response(&qa, &pa, 2);
        assert_eq!(&ra[ra.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(extract_min_ttl(&ra), Some(2));

        let qaaaa = sample_query(2, "doubleclick.net", QTYPE_AAAA);
        let paaaa = parse_question(&qaaaa).unwrap();
        let raaaa = build_blocked_response(&qaaaa, &paaaa, 2);
        assert_eq!(&raaaa[raaaa.len() - 16..], &[0u8; 16]);

        let qhttps = sample_query(3, "doubleclick.net", 65);
        let phttps = parse_question(&qhttps).unwrap();
        let rhttps = build_blocked_response(&qhttps, &phttps, 2);
        assert_eq!(extract_rcode(&rhttps), Some(RCODE_NOERROR));
        assert_eq!(u16::from_be_bytes([rhttps[6], rhttps[7]]), 0);
    }

    #[test]
    fn decode_name_guards_compression_loops() {
        let mut pkt = vec![0u8; 20];
        pkt[12] = 0xC0;
        pkt[13] = 12; // self-loop
        assert_eq!(decode_name(&pkt, 12), None);
    }
}
