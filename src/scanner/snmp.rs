//! Minimal SNMP v2c client: the MIB-II "system" group (sysDescr, sysObjectID, sysContact,
//! sysName, sysLocation), then the device serial number (Printer-MIB, a few vendor MIBs, or the
//! ENTITY-MIB chassis entry). Hand-rolled BER so there are no extra dependencies.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::inventory::real_serial;

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct SnmpInfo {
    pub descr: Option<String>,
    pub object_id: Option<String>,
    pub contact: Option<String>,
    pub name: Option<String>,
    pub location: Option<String>,
    pub serial: Option<String>,
}

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_OBJECT_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];
const SYS_CONTACT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 4, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const SYS_LOCATION: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 6, 0];

/// Serial number OIDs that can be fetched directly.
const SERIAL_SCALARS: [&[u32]; 4] = [
    &[1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1],       // Printer-MIB prtGeneralSerialNumber
    &[1, 3, 6, 1, 4, 1, 318, 1, 1, 1, 1, 2, 3, 0], // APC upsAdvIdentSerialNumber
    &[1, 3, 6, 1, 4, 1, 12356, 100, 1, 1, 1, 0],   // Fortinet fnSysSerial
    &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 3, 0],     // MikroTik mtxrSerialNumber
];
// ENTITY-MIB: entPhysicalTable columns, indexed by an arbitrary entPhysicalIndex.
const ENT_CLASS: &[u32] = &[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 5];
const ENT_SERIAL: &[u32] = &[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11];
const CLASS_CHASSIS: i64 = 3;
/// Upper bound on entities examined while looking for the chassis.
const MAX_WALK: usize = 128;

const GET: u8 = 0xA0;
const GET_NEXT: u8 = 0xA1;

// ------------------------------------------------------------------ BER encoding

fn enc_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|&b| b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    enc_len(content.len(), &mut v);
    v.extend_from_slice(content);
    v
}

fn enc_int(n: i64) -> Vec<u8> {
    let mut bytes = n.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0x00 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

fn enc_oid(oid: &[u32]) -> Vec<u8> {
    let mut c = vec![(oid[0] * 40 + oid[1]) as u8];
    for &arc in &oid[2..] {
        let mut stack = vec![(arc & 0x7F) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            stack.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        c.extend(stack.iter().rev());
    }
    tlv(0x06, &c)
}

fn build_request(pdu_type: u8, community: &str, request_id: i32, oids: &[&[u32]]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = enc_oid(oid);
        vb.extend_from_slice(&[0x05, 0x00]); // NULL
        varbinds.extend(tlv(0x30, &vb));
    }
    let mut pdu = enc_int(request_id as i64);
    pdu.extend(enc_int(0)); // error-status
    pdu.extend(enc_int(0)); // error-index
    pdu.extend(tlv(0x30, &varbinds));
    let mut msg = enc_int(1); // version: v2c
    msg.extend(tlv(0x04, community.as_bytes()));
    msg.extend(tlv(pdu_type, &pdu));
    tlv(0x30, &msg)
}

// ------------------------------------------------------------------ BER decoding

struct Tlv<'a> {
    tag: u8,
    val: &'a [u8],
}

/// Read one TLV from the front of `buf`; return it and the remainder.
fn read_tlv(buf: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)? as usize;
    let (len, hdr) = if first & 0x80 == 0 {
        (first, 2)
    } else {
        let n = first & 0x7F;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *buf.get(2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if buf.len() < end {
        return None;
    }
    Some((Tlv { tag, val: &buf[hdr..end] }, &buf[end..]))
}

fn dec_oid(b: &[u8]) -> Vec<u32> {
    if b.is_empty() {
        return vec![];
    }
    let mut out = vec![(b[0] / 40) as u32, (b[0] % 40) as u32];
    let mut v: u32 = 0;
    for &x in &b[1..] {
        v = (v << 7) | (x & 0x7F) as u32;
        if x & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
    }
    out
}

fn oid_str(o: &[u32]) -> String {
    o.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")
}

struct VarBind {
    oid: Vec<u32>,
    tag: u8,
    val: Vec<u8>,
}

impl VarBind {
    /// Printable value of an OCTET STRING or OID; None for empty values and v2c exceptions.
    fn text(&self) -> Option<String> {
        match self.tag {
            0x04 => {
                let s: String = String::from_utf8_lossy(&self.val)
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                let s = s.trim().to_string();
                (!s.is_empty()).then_some(s)
            }
            0x06 => Some(oid_str(&dec_oid(&self.val))),
            _ => None, // noSuchObject / noSuchInstance / endOfMibView
        }
    }

    fn int(&self) -> Option<i64> {
        (self.tag == 0x02).then(|| self.val.iter().fold(0i64, |a, &b| (a << 8) | b as i64))
    }
}

fn parse_varbinds(buf: &[u8], expect_id: i32) -> Option<Vec<VarBind>> {
    let (msg, _) = read_tlv(buf)?;
    if msg.tag != 0x30 {
        return None;
    }
    let (_version, rest) = read_tlv(msg.val)?;
    let (_community, rest) = read_tlv(rest)?;
    let (pdu, _) = read_tlv(rest)?;
    if pdu.tag != 0xA2 {
        return None; // not a GetResponse
    }
    let (reqid, rest) = read_tlv(pdu.val)?;
    let id = reqid.val.iter().fold(0i64, |a, &b| (a << 8) | b as i64);
    if id as i32 != expect_id {
        return None;
    }
    let (err, rest) = read_tlv(rest)?;
    if err.val.iter().any(|&b| b != 0) {
        return None;
    }
    let (_erridx, rest) = read_tlv(rest)?;
    let (vbl, _) = read_tlv(rest)?;
    let mut out = Vec::new();
    let mut cur = vbl.val;
    while let Some((vb, next)) = read_tlv(cur) {
        cur = next;
        let Some((oid, r)) = read_tlv(vb.val) else { continue };
        let Some((val, _)) = read_tlv(r) else { continue };
        out.push(VarBind { oid: dec_oid(oid.val), tag: val.tag, val: val.val.to_vec() });
    }
    Some(out)
}

pub fn parse_response(buf: &[u8], expect_id: i32) -> Option<SnmpInfo> {
    let mut info = SnmpInfo::default();
    for vb in parse_varbinds(buf, expect_id)? {
        let text = vb.text();
        match vb.oid.as_slice() {
            o if o == SYS_DESCR => info.descr = text,
            o if o == SYS_OBJECT_ID => info.object_id = text,
            o if o == SYS_CONTACT => info.contact = text,
            o if o == SYS_NAME => info.name = text,
            o if o == SYS_LOCATION => info.location = text,
            _ => {}
        }
    }
    (info != SnmpInfo::default()).then_some(info)
}

/// One connected request/response conversation with an agent.
struct Session<'a> {
    sock: UdpSocket,
    community: &'a str,
    next_id: i32,
    timeout: Duration,
}

impl Session<'_> {
    /// Send a request and return the raw reply with the request id it must answer.
    async fn exchange(&mut self, pdu_type: u8, oids: &[&[u32]]) -> Option<(Vec<u8>, i32)> {
        self.next_id += 1;
        let id = self.next_id;
        self.sock.send(&build_request(pdu_type, self.community, id, oids)).await.ok()?;
        let mut buf = vec![0u8; 4096];
        let n = timeout(self.timeout, self.sock.recv(&mut buf)).await.ok()?.ok()?;
        buf.truncate(n);
        Some((buf, id))
    }

    async fn request(&mut self, pdu_type: u8, oids: &[&[u32]]) -> Option<Vec<VarBind>> {
        let (buf, id) = self.exchange(pdu_type, oids).await?;
        parse_varbinds(&buf, id)
    }

    async fn serial(&mut self) -> Option<String> {
        if let Some(vbs) = self.request(GET, &SERIAL_SCALARS).await {
            if let Some(s) = vbs.iter().filter(|v| v.tag == 0x04).find_map(|v| real_serial(&v.text()?)) {
                return Some(s);
            }
        }
        self.chassis_serial().await
    }

    /// Walk entPhysicalClass to the first chassis that reports a serial. Other entities (power
    /// supplies, transceivers) have serials of their own that don't identify the device.
    async fn chassis_serial(&mut self) -> Option<String> {
        let mut cursor = ENT_CLASS.to_vec();
        for _ in 0..MAX_WALK {
            let vb = self.request(GET_NEXT, &[&cursor]).await?.into_iter().next()?;
            // Stop at the end of the column, and on agents that don't advance.
            if !vb.oid.starts_with(ENT_CLASS) || vb.oid <= cursor {
                return None;
            }
            if vb.int() == Some(CLASS_CHASSIS) {
                let mut oid = ENT_SERIAL.to_vec();
                oid.extend_from_slice(&vb.oid[ENT_CLASS.len()..]);
                let found = self.request(GET, &[&oid]).await?;
                if let Some(s) = found.iter().filter(|v| v.tag == 0x04).find_map(|v| real_serial(&v.text()?)) {
                    return Some(s);
                }
            }
            cursor = vb.oid;
        }
        None
    }
}

pub async fn query(ip: IpAddr, community: &str, to: Duration) -> Option<SnmpInfo> {
    query_at(SocketAddr::new(ip, 161), community, to).await
}

async fn query_at(addr: SocketAddr, community: &str, to: Duration) -> Option<SnmpInfo> {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let next_id = (super::netbios::rand_u16() as i32) | 0x0100_0000;
    let mut session = Session { sock, community, next_id, timeout: to };
    let oids = [SYS_DESCR, SYS_OBJECT_ID, SYS_CONTACT, SYS_NAME, SYS_LOCATION];
    let (buf, id) = session.exchange(GET, &oids).await?;
    let mut info = parse_response(&buf, id)?;
    info.serial = session.serial().await;
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip() {
        let o = [1, 3, 6, 1, 4, 1, 9, 1, 516];
        let e = enc_oid(&o);
        assert_eq!(dec_oid(&e[2..]), o.to_vec());
    }

    #[test]
    fn int_encoding() {
        assert_eq!(enc_int(0), vec![2, 1, 0]);
        assert_eq!(enc_int(128), vec![2, 2, 0, 128]);
        assert_eq!(enc_int(-1), vec![2, 1, 0xFF]);
    }

    /// Turn our own GetRequest into a GetResponse with values and make sure we parse it.
    #[test]
    fn parses_synthetic_response() {
        let mk_vb = |oid: &[u32], val: Vec<u8>| {
            let mut v = enc_oid(oid);
            v.extend(val);
            tlv(0x30, &v)
        };
        let mut vbs = Vec::new();
        vbs.extend(mk_vb(SYS_DESCR, tlv(0x04, b"HP ETHERNET MULTI-ENVIRONMENT,JETDIRECT")));
        vbs.extend(mk_vb(SYS_OBJECT_ID, enc_oid(&[1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 1])));
        vbs.extend(mk_vb(SYS_NAME, tlv(0x04, b"NPI4A1B2C")));
        vbs.extend(mk_vb(SYS_LOCATION, vec![0x81, 0x00])); // noSuchInstance-ish
        let mut pdu = enc_int(77);
        pdu.extend(enc_int(0));
        pdu.extend(enc_int(0));
        pdu.extend(tlv(0x30, &vbs));
        let mut msg = enc_int(1);
        msg.extend(tlv(0x04, b"public"));
        msg.extend(tlv(0xA2, &pdu));
        let pkt = tlv(0x30, &msg);
        let i = parse_response(&pkt, 77).unwrap();
        assert!(i.descr.unwrap().contains("JETDIRECT"));
        assert_eq!(i.name.as_deref(), Some("NPI4A1B2C"));
        assert_eq!(i.object_id.as_deref(), Some("1.3.6.1.4.1.11.2.3.9.1"));
        assert!(i.location.is_none());
        assert!(parse_response(&pkt, 78).is_none());
        // And the request we send is well-formed BER.
        assert!(read_tlv(&build_request(GET, "public", 5, &[SYS_DESCR])).is_some());
    }

    /// A tiny in-process agent answering GET and GETNEXT from a fixed table.
    async fn fake_agent(table: Vec<(Vec<u32>, Vec<u8>)>) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let table: std::collections::BTreeMap<_, _> = table.into_iter().collect();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let (msg, _) = read_tlv(&buf[..n]).unwrap();
                let (_, rest) = read_tlv(msg.val).unwrap();
                let (_, rest) = read_tlv(rest).unwrap();
                let (pdu, _) = read_tlv(rest).unwrap();
                let (reqid, rest) = read_tlv(pdu.val).unwrap();
                let (_, rest) = read_tlv(rest).unwrap();
                let (_, rest) = read_tlv(rest).unwrap();
                let (vbl, _) = read_tlv(rest).unwrap();
                let mut vbs = Vec::new();
                let mut cur = vbl.val;
                while let Some((vb, next)) = read_tlv(cur) {
                    cur = next;
                    let asked = dec_oid(read_tlv(vb.val).unwrap().0.val);
                    let hit = if pdu.tag == GET_NEXT {
                        table.range((std::ops::Bound::Excluded(asked.clone()), std::ops::Bound::Unbounded)).next()
                    } else {
                        table.get_key_value(&asked)
                    };
                    let (oid, val) = match hit {
                        Some((o, v)) => (o.clone(), v.clone()),
                        None => (asked, vec![0x80, 0x00]), // noSuchObject
                    };
                    let mut c = enc_oid(&oid);
                    c.extend(val);
                    vbs.extend(tlv(0x30, &c));
                }
                let mut out = tlv(0x02, reqid.val);
                out.extend(enc_int(0));
                out.extend(enc_int(0));
                out.extend(tlv(0x30, &vbs));
                let mut reply = enc_int(1);
                reply.extend(tlv(0x04, b"public"));
                reply.extend(tlv(0xA2, &out));
                sock.send_to(&tlv(0x30, &reply), from).await.unwrap();
            }
        });
        addr
    }

    fn ent(column: &[u32], index: u32) -> Vec<u32> {
        [column, &[index]].concat()
    }

    fn text(s: &str) -> Vec<u8> {
        tlv(0x04, s.as_bytes())
    }

    async fn serial_from(mut table: Vec<(Vec<u32>, Vec<u8>)>) -> Option<String> {
        table.push((SYS_DESCR.to_vec(), text("device")));
        let addr = fake_agent(table).await;
        query_at(addr, "public", Duration::from_secs(2)).await.unwrap().serial
    }

    #[tokio::test]
    async fn serial_from_printer_mib() {
        let table = vec![(SERIAL_SCALARS[0].to_vec(), text("VNB3K12345"))];
        assert_eq!(serial_from(table).await.as_deref(), Some("VNB3K12345"));
    }

    #[tokio::test]
    async fn serial_from_chassis_entry_not_other_parts() {
        let table = vec![
            (ent(ENT_CLASS, 1), enc_int(11)), // stack
            (ent(ENT_CLASS, 2), enc_int(6)),  // power supply
            (ent(ENT_CLASS, 1001), enc_int(CLASS_CHASSIS)),
            (ent(ENT_SERIAL, 2), text("PSU-999")),
            (ent(ENT_SERIAL, 1001), text("FOC1234ABCD")),
        ];
        assert_eq!(serial_from(table).await.as_deref(), Some("FOC1234ABCD"));
    }

    #[tokio::test]
    async fn no_serial_when_absent_or_placeholder() {
        assert!(serial_from(vec![]).await.is_none());
        let table = vec![
            (ent(ENT_CLASS, 1), enc_int(CLASS_CHASSIS)),
            (ent(ENT_SERIAL, 1), text("To be filled by O.E.M.")),
        ];
        assert!(serial_from(table).await.is_none());
    }
}
