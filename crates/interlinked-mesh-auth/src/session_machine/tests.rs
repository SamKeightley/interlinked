use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use super::*;

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port))
}

fn v6(segments: [u16; 8], port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(
            segments[0],
            segments[1],
            segments[2],
            segments[3],
            segments[4],
            segments[5],
            segments[6],
            segments[7],
        ),
        port,
        0,
        0,
    ))
}

#[test]
fn peer_admission_enforces_ipv4_slash24_and_ipv6_slash48_caps_and_exempts_loopback_and_seeds() {
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 32,
        max_inbound_peers: 24,
        max_peers_per_ip: 2,
        max_peers_per_subnet: 3,
        max_inbound_peers_per_subnet: 3,
        ..PeerAdmissionConfig::default()
    });

    let seed = v4(203, 0, 113, 99, 9730);
    table.add_seed_peer(seed);

    let mapped = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::new(203, 0, 113, 3).to_ipv6_mapped(),
        9730,
        0,
        0,
    ));
    assert_eq!(
        table.try_admit(v4(203, 0, 113, 1, 9730), PeerDirection::Inbound, 100),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(v4(203, 0, 113, 2, 9730), PeerDirection::Inbound, 100),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(mapped, PeerDirection::Inbound, 100),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.subnet_count(IpSubnetBucket::V4Slash24([203, 0, 113])),
        3
    );

    assert_eq!(
        table.try_admit(v4(203, 0, 113, 4, 9730), PeerDirection::Inbound, 100),
        Err(PeerAdmitError::SubnetCapExceeded(
            IpSubnetBucket::V4Slash24([203, 0, 113])
        ))
    );
    assert_eq!(
        table.try_admit(v4(203, 0, 114, 1, 9730), PeerDirection::Inbound, 100),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(seed, PeerDirection::Outbound, 100),
        Ok(PeerAdmitOutcome::Admitted)
    );

    for host in 1..=3u16 {
        assert_eq!(
            table.try_admit(
                v6([0x2001, 0x0db8, 0xabcd, host, 0, 0, 0, 1], 9730),
                PeerDirection::Outbound,
                100
            ),
            Ok(PeerAdmitOutcome::Admitted)
        );
    }
    assert_eq!(
        table.try_admit(
            v6([0x2001, 0x0db8, 0xabcd, 4, 0, 0, 0, 1], 9730),
            PeerDirection::Outbound,
            100
        ),
        Err(PeerAdmitError::SubnetCapExceeded(
            IpSubnetBucket::V6Slash48([0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd])
        ))
    );
    assert_eq!(
        table.try_admit(
            v6([0x2001, 0x0db8, 0xabce, 1, 0, 0, 0, 1], 9730),
            PeerDirection::Outbound,
            100
        ),
        Ok(PeerAdmitOutcome::Admitted)
    );

    for port in 9800..9806u16 {
        assert_eq!(
            table.try_admit(v4(127, 0, 0, 1, port), PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
    }
}

#[test]
fn peer_admission_enforces_outbound_reserve_and_invalid_addresses() {
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 4,
        max_inbound_peers: 2,
        max_peers_per_ip: 4,
        max_peers_per_subnet: 4,
        max_inbound_peers_per_subnet: 4,
        ban_threshold: 50,
        ban_duration_ms: 10_000,
        max_penalty_entries: 16,
        max_preauth_entries: 4,
    });

    let p1 = v4(198, 51, 100, 1, 9730);
    let p2 = v4(198, 51, 101, 1, 9730);
    let p3 = v4(198, 51, 102, 1, 9730);
    let p4 = v4(198, 51, 103, 1, 9730);

    assert_eq!(
        table.try_admit(v4(198, 51, 100, 1, 0), PeerDirection::Inbound, 1_000),
        Err(PeerAdmitError::InvalidAddress)
    );
    assert_eq!(
        table.try_admit(v4(255, 255, 255, 255, 9730), PeerDirection::Inbound, 1_000),
        Err(PeerAdmitError::InvalidAddress)
    );

    assert_eq!(
        table.try_admit(p1, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(p2, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(p3, PeerDirection::Inbound, 1_000),
        Err(PeerAdmitError::InboundCapacityFull)
    );
    assert_eq!(
        table.try_admit(p3, PeerDirection::Outbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(p4, PeerDirection::Outbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(v4(198, 51, 104, 1, 9730), PeerDirection::Outbound, 1_000),
        Err(PeerAdmitError::TotalCapacityFull)
    );
}

#[test]
fn peer_admission_enforces_bans_expiry_and_preauth_amplification() {
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 8,
        max_inbound_peers: 6,
        max_peers_per_ip: 4,
        max_peers_per_subnet: 4,
        max_inbound_peers_per_subnet: 4,
        ban_threshold: 50,
        ban_duration_ms: 10_000,
        max_penalty_entries: 16,
        max_preauth_entries: 4,
    });

    let p1 = v4(198, 51, 100, 1, 9730);
    assert_eq!(
        table.try_admit(p1, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.record_misbehavior(p1, 20, 2_000),
        MisbehaviorVerdict::Warned {
            score: 20,
            remaining: 30
        }
    );
    assert!(table.contains(p1));
    assert_eq!(
        table.record_misbehavior(p1, 30, 2_500),
        MisbehaviorVerdict::Banned {
            score: 50,
            until_ms: 12_500
        }
    );
    assert!(!table.contains(p1));
    assert!(table.is_banned(p1, 12_499));
    assert_eq!(
        table.try_admit(p1, PeerDirection::Inbound, 12_499),
        Err(PeerAdmitError::Banned { until_ms: 12_500 })
    );
    assert!(!table.allow_preauth_send(p1, 20, PreauthSend::RetryCookie, 12_499));

    assert!(!table.is_banned(p1, 12_500));
    assert_eq!(table.misbehavior_score(p1, 12_500), 0);
    assert_eq!(
        table.try_admit(p1, PeerDirection::Inbound, 12_500),
        Ok(PeerAdmitOutcome::Admitted)
    );

    let unauth = v4(192, 0, 2, 10, 9730);
    assert!(table.allow_preauth_send(unauth, 20, PreauthSend::RetryCookie, 13_000));
    assert!(!table.allow_preauth_send(unauth, 20, PreauthSend::RetryCookie, 13_000));
    table.note_preauth_received(unauth, 100, 13_010);
    assert!(table.allow_preauth_send(unauth, 280, PreauthSend::Handshake, 13_020));
    assert!(!table.allow_preauth_send(unauth, 1, PreauthSend::Handshake, 13_030));
    assert!(table.clear_preauth(unauth));
}

#[test]
fn ip_ban_and_preauth_accounting_survive_port_rotation_and_v4_mapped_v6() {
    let attacker_a = v4(203, 0, 113, 5, 9730);
    let attacker_b = v4(203, 0, 113, 5, 9731);
    let attacker_v6_mapped = v6([0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7105], 9732);
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 8,
        max_inbound_peers: 8,
        max_peers_per_ip: 4,
        max_peers_per_subnet: 8,
        max_inbound_peers_per_subnet: 8,
        ban_threshold: 50,
        ban_duration_ms: 10_000,
        max_penalty_entries: 4,
        max_preauth_entries: 4,
    });
    assert_eq!(
        table.try_admit(attacker_a, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(attacker_b, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert!(matches!(
        table.record_misbehavior(attacker_a, 50, 2_000),
        MisbehaviorVerdict::Banned { .. }
    ));
    assert!(!table.contains(attacker_a));
    assert!(!table.contains(attacker_b));
    assert!(table.is_banned(attacker_b, 2_001));
    assert!(table.is_banned(attacker_v6_mapped, 2_001));
    assert_eq!(
        table.try_admit(attacker_v6_mapped, PeerDirection::Inbound, 2_001),
        Err(PeerAdmitError::Banned { until_ms: 12_000 })
    );

    let unauth_p1 = v4(192, 0, 2, 55, 40_001);
    let unauth_p2 = v4(192, 0, 2, 55, 40_002);
    let unauth_v6 = v6([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0237], 40_003);
    assert!(table.allow_preauth_send(unauth_p1, 20, PreauthSend::RetryCookie, 3_000));
    assert!(!table.allow_preauth_send(unauth_p2, 20, PreauthSend::RetryCookie, 3_000));
    assert!(!table.allow_preauth_send(unauth_v6, 20, PreauthSend::RetryCookie, 3_000));
}

#[test]
fn directional_subnet_caps_separate_inbound_and_outbound() {
    let mut table = PeerAdmissionTable::default();
    assert_eq!(OUTBOUND_SESSION_RESERVE, MAX_ESTABLISHED_SESSIONS / 4);

    for host in 1..=MAX_INBOUND_SESSIONS_PER_SUBNET as u8 {
        assert_eq!(
            table.try_admit(v4(203, 0, 113, host, 9730), PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
    }
    assert_eq!(
        table.try_admit(
            v4(
                203,
                0,
                113,
                (MAX_INBOUND_SESSIONS_PER_SUBNET + 1) as u8,
                9730
            ),
            PeerDirection::Inbound,
            100
        ),
        Err(PeerAdmitError::SubnetCapExceeded(
            IpSubnetBucket::V4Slash24([203, 0, 113])
        ))
    );

    for host in 1..=MAX_OUTBOUND_SESSIONS_PER_SUBNET as u8 {
        assert_eq!(
            table.try_admit(v4(198, 51, 100, host, 9730), PeerDirection::Outbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
    }
    assert_eq!(
        table.try_admit(
            v4(
                198,
                51,
                100,
                (MAX_OUTBOUND_SESSIONS_PER_SUBNET + 1) as u8,
                9730
            ),
            PeerDirection::Outbound,
            100
        ),
        Err(PeerAdmitError::SubnetCapExceeded(
            IpSubnetBucket::V4Slash24([198, 51, 100])
        ))
    );
}

#[test]
fn post_handshake_identity_ban_isolates_cgnat_neighbors() {
    let mut table = PeerAdmissionTable::default();
    let alice = v4(203, 0, 114, 50, 40_001);
    let bob = v4(203, 0, 114, 50, 40_002);
    let charlie = v4(203, 0, 114, 50, 40_003);
    let alice_id = [0xaa; 32];
    let bob_id = [0xbb; 32];
    assert_eq!(
        table.try_admit(alice, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(
        table.try_admit(bob, PeerDirection::Inbound, 1_000),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert_eq!(table.bind_peer_identity(alice, alice_id, 1_000), Ok(()));
    assert_eq!(table.bind_peer_identity(bob, bob_id, 1_000), Ok(()));

    assert!(matches!(
        table.record_identity_misbehavior(&alice_id, alice, 100, 2_000),
        MisbehaviorVerdict::Banned { .. }
    ));
    assert!(table.is_identity_banned(&alice_id, 2_001));
    assert!(!table.contains(alice));
    assert!(!table.is_banned(bob, 2_001));
    assert!(!table.is_identity_banned(&bob_id, 2_001));
    assert!(table.contains(bob));
    assert_eq!(
        table.try_admit(charlie, PeerDirection::Inbound, 2_001),
        Ok(PeerAdmitOutcome::Admitted)
    );

    let alice_new_port = v4(203, 0, 114, 50, 40_004);
    assert_eq!(
        table.try_admit(alice_new_port, PeerDirection::Inbound, 2_002),
        Ok(PeerAdmitOutcome::Admitted)
    );
    assert!(matches!(
        table.bind_peer_identity(alice_new_port, alice_id, 2_002),
        Err(PeerAdmitError::Banned { .. })
    ));
    assert!(!table.contains(alice_new_port));
}

#[test]
fn session_nonce_guard_enforces_monotonic_send_and_hard_rekey() {
    let policy = SessionRekeyPolicy {
        max_packets_per_key: 3,
        max_key_age_ms: 5_000,
        idle_timeout_ms: 2_000,
    };
    let mut guard = SessionNonceGuard::new(policy, 1_000);

    assert_eq!(guard.next_send_nonce(1_100), Ok(1));
    assert_eq!(guard.next_send_nonce(1_200), Ok(2));
    assert_eq!(guard.next_send_nonce(1_300), Ok(3));
    assert_eq!(
        guard.next_send_nonce(1_400),
        Err(SessionGuardError::RekeyRequired(
            RekeyReason::PacketLimitReached
        ))
    );

    guard.complete_rekey(1_400);
    assert_eq!(guard.rekey_epoch(), 1);
    assert_eq!(guard.next_send_nonce(1_500), Ok(4));

    assert_eq!(guard.accept_rx_nonce(10, 3_000), Ok(()));
    assert_eq!(guard.accept_rx_nonce(11, 4_500), Ok(()));
    assert_eq!(guard.accept_rx_nonce(12, 6_000), Ok(()));
    assert_eq!(
        guard.next_send_nonce(6_400),
        Err(SessionGuardError::RekeyRequired(RekeyReason::KeyAgeElapsed))
    );
    guard.complete_rekey(6_400);
    assert_eq!(guard.next_send_nonce(6_500), Ok(5));
}

#[test]
fn session_nonce_guard_enforces_replay_window_idle_timeout_and_exhaustion() {
    let policy = SessionRekeyPolicy {
        max_packets_per_key: 100,
        max_key_age_ms: 50_000,
        idle_timeout_ms: 2_000,
    };
    let mut guard = SessionNonceGuard::new(policy, 1_000);

    assert_eq!(
        guard.accept_rx_nonce(0, 1_100),
        Err(SessionGuardError::InvalidZeroNonce)
    );
    assert_eq!(guard.accept_rx_nonce(10, 1_100), Ok(()));
    assert_eq!(
        guard.accept_rx_nonce(10, 1_200),
        Err(SessionGuardError::ReplayDuplicate)
    );
    assert_eq!(guard.accept_rx_nonce(1, 1_200), Ok(()));
    assert_eq!(
        guard.accept_rx_nonce(1, 1_200),
        Err(SessionGuardError::ReplayDuplicate)
    );
    assert_eq!(guard.accept_rx_nonce(1_500, 1_300), Ok(()));
    assert_eq!(
        guard.accept_rx_nonce(1_500 - SESSION_REPLAY_WINDOW_PACKETS, 1_300),
        Err(SessionGuardError::ReplayOutOfWindow)
    );
    assert_eq!(
        guard.accept_rx_nonce(1_500 - SESSION_REPLAY_WINDOW_PACKETS + 1, 1_300),
        Ok(())
    );

    assert!(guard.is_idle(3_300));
    assert_eq!(
        guard.next_send_nonce(3_300),
        Err(SessionGuardError::IdleExpired)
    );
    assert_eq!(
        guard.accept_rx_nonce(1_501, 3_300),
        Err(SessionGuardError::IdleExpired)
    );

    let mut exhausted = SessionNonceGuard::new(
        SessionRekeyPolicy {
            max_packets_per_key: 0,
            max_key_age_ms: 0,
            idle_timeout_ms: 0,
        },
        0,
    );
    exhausted.next_tx_nonce = u64::MAX;
    assert_eq!(exhausted.next_send_nonce(1), Ok(u64::MAX));
    assert_eq!(exhausted.peek_next_tx_nonce(), None);
    assert_eq!(
        exhausted.next_send_nonce(2),
        Err(SessionGuardError::NonceExhausted)
    );
}

#[test]
fn session_nonce_guard_proactive_soft_rekey_triggers_before_hard_block_with_deterministic_jitter() {
    let policy = SessionRekeyPolicy {
        max_packets_per_key: 100,
        max_key_age_ms: 10_000,
        idle_timeout_ms: 60_000,
    };
    let mut distinct_soft_ages = BTreeSet::new();
    for seed_byte in 0u8..64 {
        let g1 = SessionNonceGuard::new_with_jitter(policy, 1_000, [seed_byte; 32]);
        let g2 = SessionNonceGuard::new_with_jitter(policy, 1_000, [seed_byte; 32]);
        assert_eq!(g1.soft_rekey_age_ms(), g2.soft_rekey_age_ms());
        assert!((7_500..=9_000).contains(&g1.soft_rekey_age_ms()));
        assert_eq!(g1.soft_rekey_packets(), 75);
        distinct_soft_ages.insert(g1.soft_rekey_age_ms());
    }
    assert!(
        distinct_soft_ages.len() >= 8,
        "expected spread across 75%..=90%, got {distinct_soft_ages:?}"
    );

    let mut guard = SessionNonceGuard::new_with_jitter(policy, 1_000, [0x42; 32]);
    let soft_age = guard.soft_rekey_age_ms();
    assert!(!guard.soft_rekey_due(1_000 + soft_age - 1));
    assert!(guard.soft_rekey_due(1_000 + soft_age));
    assert_eq!(guard.needs_rekey(1_000 + soft_age), None);
    assert_eq!(guard.next_send_nonce(1_000 + soft_age), Ok(1));

    let mut pkt_guard = SessionNonceGuard::new(policy, 0);
    for i in 1..=74u64 {
        assert_eq!(pkt_guard.next_send_nonce(i), Ok(i));
        assert!(!pkt_guard.soft_rekey_due(i));
    }
    assert_eq!(pkt_guard.next_send_nonce(75), Ok(75));
    assert!(pkt_guard.soft_rekey_due(75));
    assert_eq!(pkt_guard.needs_rekey(75), None);
    assert_eq!(pkt_guard.next_send_nonce(76), Ok(76));
}

#[test]
fn preauth_byte_count_enforces_zero_receive_cookie_and_3x_cap_without_overflow() {
    let mut count = PreauthByteCount::default();
    assert!(count.allow(20, PreauthSend::RetryCookie));
    assert!(!count.allow(20, PreauthSend::RetryCookie));
    assert!(!count.allow(20, PreauthSend::Handshake));

    let mut oversized = PreauthByteCount::default();
    assert!(!oversized.allow(
        PREAUTH_ZERO_RECEIVE_COOKIE_MAX as u64,
        PreauthSend::RetryCookie
    ));

    let mut triple = PreauthByteCount::default();
    triple.note_received(100);
    assert!(!triple.allow(301, PreauthSend::Handshake));
    assert!(triple.allow(300, PreauthSend::Handshake));
    assert!(!triple.allow(1, PreauthSend::RetryCookie));

    let mut overflow = PreauthByteCount::default();
    overflow.note_received(u64::MAX / PREAUTH_AMPLIFICATION + 1);
    assert!(!overflow.allow(1, PreauthSend::Handshake));
}
