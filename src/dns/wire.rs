use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    pub(crate) fn qtype(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Aaaa => 28,
        }
    }
}

pub(crate) fn encode_dns_query(id: u16, name: &str, record_type: RecordType) -> Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD=1
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&[0u8; 6]); // AN/NS/AR COUNT

    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        bail!("DNS 域名长度非法: {name:?}");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS 域名标签长度非法: {label:?}");
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0); // root

    msg.extend_from_slice(&record_type.qtype().to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(msg)
}

// 跳过一个 DNS name 字段（label 序列或压缩指针），返回紧随其后的位置。
// 压缩指针只占 2 字节且不需要跟随指向的位置——跳过时不关心具体域名内容。
fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        if pos >= buf.len() {
            bail!("DNS 报文越界: name 解析越界");
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        } else if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                bail!("DNS 报文越界: 压缩指针越界");
            }
            return Ok(pos + 2);
        } else {
            pos += 1 + len as usize;
        }
    }
}

// 返回解析出的地址，以及这些地址里最小的 TTL（秒，供 resolve() 决定缓存
// 多久；没有任何 A/AAAA 记录时无意义，调用方会先检查 addrs 是否为空）。
pub(crate) fn parse_dns_response(
    buf: &[u8],
    expected_id: u16,
    record_type: RecordType,
) -> Result<(Vec<IpAddr>, u32)> {
    if buf.len() < 12 {
        bail!("DNS 响应过短: {} 字节", buf.len());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_id {
        bail!("DNS 响应 ID 不匹配: 期望 {expected_id}, 实际 {id}");
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        bail!("DNS 报文不是响应");
    }
    if flags & 0x0200 != 0 {
        bail!("DNS UDP 响应被截断");
    }
    match flags & 0x000f {
        0 => {}
        3 => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "DNS 域名不存在（NXDOMAIN）",
            )
            .into())
        }
        rcode => bail!("DNS 服务返回错误 RCODE={rcode}"),
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        if pos + 4 > buf.len() {
            bail!("DNS 响应越界: question 不完整");
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut addrs = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            bail!("DNS 响应越界: answer 头部不完整");
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > buf.len() {
            bail!("DNS 响应越界: rdata 不完整");
        }
        match (record_type, rtype, rdlength) {
            (RecordType::A, 1, 4) => {
                addrs.push(IpAddr::V4(Ipv4Addr::new(
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                )));
                min_ttl = min_ttl.min(ttl);
            }
            (RecordType::Aaaa, 28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[pos..pos + 16]);
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = min_ttl.min(ttl);
            }
            _ => {}
        }
        pos += rdlength;
    }

    Ok((addrs, min_ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(id: u16, flags: u16, answers: &[u8], answer_count: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&flags.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
        packet.extend_from_slice(&answer_count.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        packet.extend_from_slice(answers);
        packet
    }

    #[test]
    fn nodata_is_a_successful_empty_answer() {
        let packet = response(0x1234, 0x8180, &[], 0);
        let (addrs, _) = parse_dns_response(&packet, 0x1234, RecordType::A).unwrap();
        assert!(addrs.is_empty());
    }

    #[test]
    fn nxdomain_is_reported_without_waiting_for_timeout() {
        let packet = response(0x1234, 0x8183, &[], 0);
        let error = parse_dns_response(&packet, 0x1234, RecordType::A).unwrap_err();
        assert!(error.to_string().contains("NXDOMAIN"));
    }

    #[test]
    fn parses_aaaa_answer() {
        let expected = Ipv6Addr::new(0x2607, 0xf2d8, 1, 0x3c, 0, 0, 0, 4);
        let mut answer = vec![0, 0, 28, 0, 1]; // root name, AAAA, IN
        answer.extend_from_slice(&300u32.to_be_bytes());
        answer.extend_from_slice(&16u16.to_be_bytes());
        answer.extend_from_slice(&expected.octets());
        let packet = response(0x1234, 0x8180, &answer, 1);

        let (addrs, ttl) = parse_dns_response(&packet, 0x1234, RecordType::Aaaa).unwrap();
        assert_eq!(addrs, vec![IpAddr::V6(expected)]);
        assert_eq!(ttl, 300);
    }

    #[test]
    fn query_rejects_invalid_labels() {
        assert!(encode_dns_query(0, "", RecordType::A).is_err());
        assert!(encode_dns_query(0, "bad..example", RecordType::A).is_err());
        assert!(
            encode_dns_query(0, &format!("{}.example", "a".repeat(64)), RecordType::A).is_err()
        );
    }
}
