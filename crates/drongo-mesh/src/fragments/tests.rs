use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn v4_addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

#[test]
fn xqf2_and_xqf3_out_of_order_assembly_and_single_datagram_passthrough() -> TestResult {
    let t0 = Instant::now();
    let src = v4_addr(127, 0, 0, 1, 9400);
    let cookies = FragmentCookies {
        echo: [0x11; 8],
        ret: [0x22; 8],
    };

    // Fits in a single datagram -> returned unchanged.
    let small = vec![0x5au8; MAX_DATAGRAM_BYTES];
    let single = fragment_packet_xqf2(1, cookies, &small)?;
    assert_eq!(single.len(), 1);
    assert_eq!(single[0], small);

    // Multi-fragment XQF2 out-of-order reassembly.
    let payload: Vec<u8> = (0..5_000usize).map(|i| (i % 251) as u8).collect();
    let frags = fragment_packet_xqf2(42, cookies, &payload)?;
    assert_eq!(frags.len(), 5);

    let mut reassembler = Reassembler::new();
    for &idx in &[4usize, 1, 3, 0] {
        assert!(
            reassembler
                .absorb_tiered(src, ReassemblyTier::Unauthenticated, &frags[idx], t0)
                .is_none()
        );
    }
    let assembled = reassembler
        .absorb_tiered(src, ReassemblyTier::Unauthenticated, &frags[2], t0)
        .ok_or("expected completed XQF2 packet")?;
    assert_eq!(assembled, payload);
    assert_eq!(reassembler.pending_count(), 0);

    // Multi-fragment XQF3 out-of-order reassembly with directional keys.
    let (tx_key, rx_key) = derive_xqf3_directional_keys(&[0x77; 32], &[0x88; 32]);
    assert_ne!(tx_key, rx_key);
    let xqf3 = fragment_packet_xqf3(99, &tx_key, &payload)?;
    assert_eq!(xqf3.len(), 5);
    for d in &xqf3 {
        assert!(verify_authenticated_fragment(d, &tx_key));
        assert!(!verify_authenticated_fragment(d, &rx_key));
    }
    for &idx in &[2usize, 4, 0, 1] {
        assert!(
            reassembler
                .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &xqf3[idx], 1, t0)
                .is_none()
        );
    }
    let assembled_3 = reassembler
        .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &xqf3[3], 1, t0)
        .ok_or("expected completed XQF3 packet")?;
    assert_eq!(assembled_3, payload);
    Ok(())
}

#[test]
fn tampered_xqf3_mac_and_cross_tier_contamination_rejected() -> TestResult {
    let t0 = Instant::now();
    let src = v4_addr(203, 0, 113, 10, 9401);
    let (tx_key, _) = derive_xqf3_directional_keys(&[0x33; 32], &[0x44; 32]);
    let payload = vec![0xabu8; 3_000];
    let mut frags = fragment_packet_xqf3(7, &tx_key, &payload)?;

    // Flipping a payload byte invalidates the 16-byte MAC.
    let last_byte = frags[0].len() - 1;
    frags[0][last_byte] ^= 0x01;
    assert!(!verify_authenticated_fragment(&frags[0], &tx_key));

    // Flipping a MAC byte invalidates verification.
    let mut bad_mac = frags[1].clone();
    bad_mac[4] ^= 0x80;
    assert!(!verify_authenticated_fragment(&bad_mac, &tx_key));

    // XQF3 fragments are unconditionally refused in the Unauthenticated tier.
    let mut reassembler = Reassembler::new();
    assert!(
        reassembler
            .absorb_tiered(src, ReassemblyTier::Unauthenticated, &frags[1], t0)
            .is_none()
    );
    assert_eq!(reassembler.pending_count(), 0);

    // XQF2 fragments cannot contaminate an in-flight XQF3 assembly with the same message_id.
    let clean_xqf3 = fragment_packet_xqf3(7, &tx_key, &payload)?;
    let spoof_xqf2 = fragment_packet_xqf2(7, FragmentCookies::default(), &payload)?;
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &clean_xqf3[0], 0, t0)
            .is_none()
    );
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &spoof_xqf2[1], 0, t0)
            .is_none()
    );
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &spoof_xqf2[2], 0, t0)
            .is_none()
    );
    // Genuine remaining XQF3 fragments still complete the original assembly cleanly.
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &clean_xqf3[1], 0, t0)
            .is_none()
    );
    let done = reassembler
        .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &clean_xqf3[2], 0, t0)
        .ok_or("expected XQF3 reassembly to survive XQF2 spoof")?;
    assert_eq!(done, payload);
    Ok(())
}

#[test]
fn frag_replay_window_rejects_duplicates_and_out_of_window_ids() {
    let mut win = FragReplayWindow::new();
    assert!(!win.is_replayed(1));
    win.mark_completed(1);
    assert!(win.is_replayed(1));

    // Out-of-order completion within 4,096 IDs succeeds once then rejects duplicates.
    win.mark_completed(100);
    assert!(!win.is_replayed(50));
    win.mark_completed(50);
    assert!(win.is_replayed(50));

    // Advance by exactly FRAG_REPLAY_WINDOW_IDS from ID 1 -> ID 1 falls out of window.
    let edge = 1 + FRAG_REPLAY_WINDOW_IDS;
    assert!(!win.is_replayed(edge));
    win.mark_completed(edge);
    assert!(win.is_replayed(1));
    assert!(!win.is_replayed(2));
    win.mark_completed(2);
    assert!(win.is_replayed(2));
}

#[test]
fn per_peer_per_ip_and_per_subnet_quotas_enforced_with_priority_isolation() -> TestResult {
    let t0 = Instant::now();
    let mut reassembler = Reassembler::new();
    let payload = vec![0xcd; 2_500];
    let cookies = FragmentCookies::default();

    // 1. Per-IP quota (<= 2 across distinct source ports on same non-loopback IP).
    for port in 0..5u16 {
        let src = v4_addr(198, 51, 100, 7, 10_000 + port);
        let frags = fragment_packet_xqf2(u64::from(port) + 1, cookies, &payload)?;
        let _ = reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &frags[0], t0);
    }
    assert_eq!(
        reassembler.pending_unauthenticated_count(),
        MAX_UNAUTHENTICATED_REASSEMBLIES_PER_IP
    );

    // 2. Per-subnet quota (<= 4 across distinct IPs in same /24).
    for host in 10..20u8 {
        let src = v4_addr(198, 51, 100, host, 11_000);
        let frags = fragment_packet_xqf2(u64::from(host), cookies, &payload)?;
        let _ = reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &frags[0], t0);
    }
    assert_eq!(
        reassembler.pending_unauthenticated_count(),
        MAX_UNAUTHENTICATED_REASSEMBLIES_PER_SUBNET
    );

    // 3. Per-peer quota (<= 8 on Established tier).
    let peer = v4_addr(203, 0, 113, 55, 9400);
    let (tx_key, _) = derive_xqf3_directional_keys(&[0x55; 32], &[0x66; 32]);
    for msg_id in 1..=12u64 {
        let frags = fragment_packet_xqf3(msg_id, &tx_key, &payload)?;
        let _ = reassembler.absorb_tiered(peer, ReassemblyTier::Established, &frags[0], t0);
    }
    // Priority tier remains completely isolated from Established/Unauthenticated pools.
    let prio_frags = fragment_packet_xqf3(1, &tx_key, &payload)?;
    let _ = reassembler.absorb_tiered(peer, ReassemblyTier::Priority, &prio_frags[0], t0);
    assert_eq!(reassembler.pending_priority_count(), 1);
    assert_eq!(
        reassembler.pending_count(),
        1 + MAX_PENDING_PER_PEER + MAX_UNAUTHENTICATED_REASSEMBLIES_PER_SUBNET
    );
    Ok(())
}

#[test]
fn epoch_overlap_isolation_and_timeout_expiry_tracking() -> TestResult {
    let t0 = Instant::now();
    let src = v4_addr(127, 0, 0, 1, 9500);
    let (k0, _) = derive_xqf3_directional_keys(&[0x10; 32], &[0x01; 32]);
    let (k1, _) = derive_xqf3_directional_keys(&[0x20; 32], &[0x02; 32]);
    let payload_0 = vec![0x11; 2_500];
    let payload_1 = vec![0x22; 2_500];
    let f0 = fragment_packet_xqf3(55, &k0, &payload_0)?;
    let f1 = fragment_packet_xqf3(55, &k1, &payload_1)?;

    let mut reassembler = Reassembler::new();
    // Start epoch-0 reassembly for message_id = 55.
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &f0[0], 0, t0)
            .is_none()
    );
    assert!(reassembler.has_active_authenticated_for_epoch(
        src,
        ReassemblyTier::Established,
        55,
        0,
        t0,
    ));
    assert!(!reassembler.has_active_authenticated_for_epoch(
        src,
        ReassemblyTier::Established,
        55,
        1,
        t0,
    ));

    // Epoch-1 fragments with the same message_id MUST NOT contaminate epoch-0 entry.
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &f1[1], 1, t0)
            .is_none()
    );
    assert!(
        reassembler
            .absorb_tiered_with_epoch(src, ReassemblyTier::Established, &f1[2], 1, t0)
            .is_none()
    );

    // Advance past 5s timeout and trigger expiry via an unrelated XQF2 arrival; expired
    // authenticated entry MUST still be captured for FragReplayWindow recording!
    let t_expired = t0 + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
    let xqf2 = fragment_packet_xqf2(1, FragmentCookies::default(), &payload_0)?;
    let _ = reassembler.absorb_tiered(
        v4_addr(127, 0, 0, 1, 9501),
        ReassemblyTier::Unauthenticated,
        &xqf2[0],
        t_expired,
    );
    let expired = reassembler.expire_stale_authenticated(t_expired);
    assert_eq!(expired, vec![(src, 55, 0)]);
    Ok(())
}
