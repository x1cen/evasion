#[cfg(test)]
mod spoof_tests {
    use crate::config::{Cidr, SelectStrategy, SourcePool};
    use crate::packet::{
        build_icmp, build_tcp, build_tcp_fragments, build_udp, build_udp_fragments, checksum,
        parse_tcp_flags, set_tcp_policy, tcp_udp_checksum, TcpPolicy, ETH_HLEN, IPPROTO_TCP,
        IPPROTO_UDP, IP_HLEN, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
    };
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
        // Verify UDP transport checksum
        let mut verify_seg = frame[ETH_HLEN + IP_HLEN..n].to_vec();
        let stored_csum = u16::from_be_bytes([verify_seg[6], verify_seg[7]]);
        verify_seg[6] = 0;
        verify_seg[7] = 0;
        assert_eq!(
            stored_csum,
            tcp_udp_checksum(src_ip, dst_ip, IPPROTO_UDP, &verify_seg),
            "UDP transport checksum invalid"
        );
    }

    #[test]
    fn test_udp_zero_checksum_maps_to_ffff() {
        let src_ip = ip_to_u32(10, 0, 0, 1);
        let dst_ip = ip_to_u32(10, 0, 0, 2);
        let mut buf = vec![0u8; 256];
        // Build with 2-byte zero payload first to find the exact 16-bit complement that makes sum == 0xFFFF.
        let n0 = build_udp(
            &mut buf,
            &[0; 6],
            &[0; 6],
            src_ip,
            dst_ip,
            1234,
            5678,
            &[0, 0],
        );
        let csum0 = u16::from_be_bytes([buf[ETH_HLEN + IP_HLEN + 6], buf[ETH_HLEN + IP_HLEN + 7]]);
        let magic_payload = csum0.to_be_bytes();

        let n = build_udp(
            &mut buf,
            &[0; 6],
            &[0; 6],
            src_ip,
            dst_ip,
            1234,
            5678,
            &magic_payload,
        );
        assert_eq!(n, n0);
        assert_eq!(
            &buf[ETH_HLEN + IP_HLEN + 6..ETH_HLEN + IP_HLEN + 8],
            &[0xFF, 0xFF],
            "RFC 768 requires 0x0000 UDP checksum to be transmitted as 0xFFFF"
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
        assert_eq!(
            frame[ETH_HLEN + 20 + 13] & 0x18,
            0x18,
            "PSH|ACK flags missing"
        );
        // Verify TCP transport checksum folds to 0
        assert_eq!(
            tcp_udp_checksum(src_ip, dst_ip, IPPROTO_TCP, &frame[ETH_HLEN + IP_HLEN..n]),
            0,
            "TCP transport checksum invalid"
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
            b"ping",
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
        assert_eq!(
            checksum(&frame[ETH_HLEN + IP_HLEN..n]),
            0,
            "ICMP checksum invalid"
        );
    }

    #[test]
    fn test_fragmentation_reassembly_and_safety() {
        let src_ip = ip_to_u32(198, 51, 100, 10);
        let dst_ip = ip_to_u32(203, 0, 113, 20);
        let payload = vec![0x5Au8; 300];
        let mut buf = vec![0u8; 4096];

        let views = build_udp_fragments(
            &mut buf, &[1; 6], &[2; 6], src_ip, dst_ip, 4000, 5000, &payload, 100,
        );
        assert!(views.len() >= 4, "expected at least 4 fragments");

        let first_id = u16::from_be_bytes([
            buf[views[0].offset + ETH_HLEN + 4],
            buf[views[0].offset + ETH_HLEN + 5],
        ]);
        let mut reassembled = Vec::new();
        let mut expected_off_bytes = 0usize;

        for (idx, v) in views.iter().enumerate() {
            let f = &buf[v.offset..v.offset + v.len];
            assert!(ip_checksum_valid(&f[ETH_HLEN..ETH_HLEN + IP_HLEN]));
            let ip_id = u16::from_be_bytes([f[ETH_HLEN + 4], f[ETH_HLEN + 5]]);
            assert_eq!(ip_id, first_id, "fragment IP ID mismatch");

            let frag_field = u16::from_be_bytes([f[ETH_HLEN + 6], f[ETH_HLEN + 7]]);
            let mf = (frag_field & 0x2000) != 0;
            let off_bytes = ((frag_field & 0x1FFF) as usize) * 8;
            assert_eq!(off_bytes, expected_off_bytes);
            assert_eq!(mf, idx + 1 < views.len(), "MF bit wrong on frag {}", idx);

            let chunk = &f[ETH_HLEN + IP_HLEN..];
            reassembled.extend_from_slice(chunk);
            expected_off_bytes += chunk.len();
        }
        assert_eq!(&reassembled[8..], payload.as_slice());

        // TCP fragments also succeed
        let tcp_views = build_tcp_fragments(
            &mut buf,
            &[1; 6],
            &[2; 6],
            src_ip,
            dst_ip,
            4000,
            5000,
            TCP_PSH | TCP_ACK,
            &payload,
            100,
        );
        assert!(tcp_views.len() >= 4);

        // Small MTU (< 42) must not infinite-loop or panic
        for bad_mtu in [0u16, 14, 34, 41] {
            let empty = build_udp_fragments(
                &mut buf, &[0; 6], &[0; 6], src_ip, dst_ip, 1, 2, &payload, bad_mtu,
            );
            assert!(empty.is_empty(), "bad_mtu={} should return empty", bad_mtu);
        }

        // Undersized output buffer must not panic
        let mut tiny = vec![0u8; 64];
        assert!(build_udp_fragments(
            &mut tiny, &[0; 6], &[0; 6], src_ip, dst_ip, 1, 2, &payload, 100
        )
        .is_empty());

        // Oversized >64KiB payload must return 0 cleanly
        let huge = vec![0u8; 65_520];
        let mut huge_buf = vec![0u8; 70_000];
        assert_eq!(
            build_udp(&mut huge_buf, &[0; 6], &[0; 6], src_ip, dst_ip, 1, 2, &huge),
            0
        );
    }

    #[test]
    fn test_parse_tcp_flags_and_sequential_policy() {
        assert_eq!(parse_tcp_flags("psh+ack"), TCP_PSH | TCP_ACK);
        assert_eq!(parse_tcp_flags("SYN,FIN|RST"), TCP_SYN | TCP_FIN | TCP_RST);

        set_tcp_policy(TcpPolicy::Sequential, 1000, 2000);
        let mut b1 = vec![0u8; 256];
        let mut b2 = vec![0u8; 256];
        let n1 = build_tcp(&mut b1, &[0; 6], &[0; 6], 1, 2, 10, 20, TCP_ACK, b"12345");
        let n2 = build_tcp(&mut b2, &[0; 6], &[0; 6], 1, 2, 10, 20, TCP_ACK, b"67890");
        assert!(n1 > 0 && n2 > 0);
        let seq1 = u32::from_be_bytes(
            b1[ETH_HLEN + IP_HLEN + 4..ETH_HLEN + IP_HLEN + 8]
                .try_into()
                .unwrap(),
        );
        let seq2 = u32::from_be_bytes(
            b2[ETH_HLEN + IP_HLEN + 4..ETH_HLEN + IP_HLEN + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(seq2.wrapping_sub(seq1), 5);
        set_tcp_policy(TcpPolicy::Fixed, 0x1234_5678, 0x8765_4321);
    }

    #[test]
    fn test_source_pool_round_robin() {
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
