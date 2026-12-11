#[cfg(test)]
mod spoof_tests {
    use crate::config::{Cidr, SelectStrategy, SourcePool};
    use crate::packet::{build_icmp, build_tcp, build_udp, ETH_HLEN};
    use std::sync::atomic::AtomicU32;

    fn ip_checksum_valid(hdr: &[u8]) -> bool {
        let mut sum: u32 = 0;
        for i in (0..20).step_by(2) {
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    fn ip_to_u32(a: u8, b: u8, c: u8, d: u8) -> u32 {
        ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32)
    }

    #[test]
    fn test_udp_spoof_source_ip() {
        let src_ip = ip_to_u32(1, 2, 3, 4);
        let dst_ip = ip_to_u32(5, 6, 7, 8);
        let dst_mac = [0xaau8, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let src_mac = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let payload = b"hello spoof";
        let mut buf = vec![0u8; 512];

        let n = build_udp(
            &mut buf, &src_mac, &dst_mac, src_ip, dst_ip, 1234, 9000, payload,
        );
        assert!(n > 0, "build_udp returned 0");

        let frame = &buf[..n];
        assert_eq!(&frame[0..6], &dst_mac, "eth dst mac wrong");
        assert_eq!(&frame[6..12], &src_mac, "eth src mac wrong");
        assert_eq!(&frame[12..14], &[0x08, 0x00], "ethertype wrong");

        let ip_src = u32::from_be_bytes(frame[ETH_HLEN + 12..ETH_HLEN + 16].try_into().unwrap());
        let ip_dst = u32::from_be_bytes(frame[ETH_HLEN + 16..ETH_HLEN + 20].try_into().unwrap());
        assert_eq!(ip_src, src_ip, "source IP not spoofed");
        assert_eq!(ip_dst, dst_ip, "destination IP wrong");
        assert!(
            ip_checksum_valid(&frame[ETH_HLEN..ETH_HLEN + 20]),
            "IP checksum invalid"
        );
        assert_eq!(frame[ETH_HLEN + 9], 17, "proto should be UDP=17");
        assert_eq!(
            &frame[ETH_HLEN + 20 + 8..n],
            payload.as_ref(),
            "payload mismatch"
        );
    }

    #[test]
    fn test_tcp_spoof_source_ip() {
        let src_ip = ip_to_u32(10, 20, 30, 40);
        let dst_ip = ip_to_u32(50, 60, 70, 80);
        let mut buf = vec![0u8; 512];

        let n = build_tcp(
            &mut buf,
            &[0x22u8; 6],
            &[0x11u8; 6],
            src_ip,
            dst_ip,
            54321,
            80,
            0x18,
            b"GET / HTTP/1.1\r\n",
        );
        assert!(n > 0);
        let frame = &buf[..n];
        let ip_src = u32::from_be_bytes(frame[ETH_HLEN + 12..ETH_HLEN + 16].try_into().unwrap());
        assert_eq!(ip_src, src_ip, "TCP: source IP not spoofed");
        assert!(
            ip_checksum_valid(&frame[ETH_HLEN..ETH_HLEN + 20]),
            "TCP: IP checksum invalid"
        );
        assert_eq!(frame[ETH_HLEN + 9], 6, "proto should be TCP=6");
        // PSH|ACK flags
        assert_eq!(
            frame[ETH_HLEN + 20 + 13] & 0x18,
            0x18,
            "PSH|ACK flags missing"
        );
    }

    #[test]
    fn test_icmp_spoof_source_ip() {
        let src_ip = ip_to_u32(172, 16, 0, 1);
        let dst_ip = ip_to_u32(8, 8, 8, 8);
        let mut buf = vec![0u8; 512];

        let n = build_icmp(
            &mut buf,
            &[0xBBu8; 6],
            &[0xAAu8; 6],
            src_ip,
            dst_ip,
            8,
            0,
            b"",
        );
        assert!(n >= ETH_HLEN + 20 + 8);
        let frame = &buf[..n];
        let ip_src = u32::from_be_bytes(frame[ETH_HLEN + 12..ETH_HLEN + 16].try_into().unwrap());
        assert_eq!(ip_src, src_ip, "ICMP: source IP not spoofed");
        assert!(
            ip_checksum_valid(&frame[ETH_HLEN..ETH_HLEN + 20]),
            "ICMP: IP checksum invalid"
        );
        assert_eq!(frame[ETH_HLEN + 9], 1, "proto should be ICMP=1");
        assert_eq!(frame[ETH_HLEN + 20], 8, "ICMP type=echo");
    }

    #[test]
    fn test_source_pool_round_robin() {
        // 10.1.0.0/30 → usable hosts: 10.1.0.1 and 10.1.0.2
        let cidr = Cidr {
            first_ip: ip_to_u32(10, 1, 0, 1),
            last_ip: ip_to_u32(10, 1, 0, 2),
            host_count: 2,
        };
        let pool = SourcePool {
            subnets: vec![cidr],
            prefix_sum: vec![2],
            total_hosts: 2,
            src_ports: vec![],
            dst_ports: vec![],
            ip_strategy: SelectStrategy::RoundRobin,
            port_strategy: SelectStrategy::RoundRobin,
            rr_ip_index: AtomicU32::new(0),
            rr_port_index: AtomicU32::new(0),
        };

        let ip1 = pool.next_src_ip();
        let ip2 = pool.next_src_ip();
        let ip3 = pool.next_src_ip();

        assert_ne!(ip1, ip2, "round_robin: consecutive IPs should differ");
        assert_eq!(ip1, ip3, "round_robin: should wrap back to first");

        // both IPs must be in 10.1.0.0/30
        for ip in [ip1, ip2] {
            let bytes = ip.to_be_bytes();
            assert_eq!(&bytes[..3], &[10, 1, 0], "IP not in 10.1.0.x");
            assert!(bytes[3] == 1 || bytes[3] == 2, "IP out of /30 range");
        }
    }

    #[test]
    fn test_ttl_is_64() {
        let mut buf = vec![0u8; 512];
        let n = build_udp(
            &mut buf, &[0u8; 6], &[0u8; 6], 0x01020304, 0x05060708, 1, 2, b"x",
        );
        assert!(n > 0);
        assert_eq!(buf[ETH_HLEN + 8], 64, "TTL should be 64");
    }

    #[test]
    fn test_dont_fragment_not_set() {
        let mut buf = vec![0u8; 512];
        let n = build_udp(
            &mut buf, &[0u8; 6], &[0u8; 6], 0x01020304, 0x05060708, 1, 2, b"x",
        );
        let flags_frag = u16::from_be_bytes([buf[ETH_HLEN + 6], buf[ETH_HLEN + 7]]);
        let df = (flags_frag >> 14) & 1;
        assert_eq!(df, 0, "DF bit should not be set on spoofed packets");
        let _ = n;
    }
}
