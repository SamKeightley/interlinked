use super::*;

#[test]
fn parameter_sizes_match_fips205() {
    assert_eq!(SLH_DSA_PK_BYTES, 32);
    assert_eq!(SLH_DSA_SK_BYTES, 64);
    assert_eq!(SLH_DSA_256S_N, 32);
    assert_eq!(SLH_DSA_256S_PK_BYTES, 64);
    assert_eq!(SLH_DSA_256S_SK_BYTES, 128);
    assert_eq!(SLH_DSA_256S_SEED_BYTES, 96);
    assert_eq!(SLH_DSA_SHAKE_128S.sig_bytes(), 7_856);
    assert_eq!(SLH_DSA_SHAKE_128F.sig_bytes(), 17_088);
    assert_eq!(SLH_DSA_SHAKE_256S.sig_bytes(), 29_792);
    assert_eq!(SlhDsaParamSet::Shake128s.params(), SLH_DSA_SHAKE_128S);
    assert_eq!(SlhDsaParamSet::Shake128f.params(), SLH_DSA_SHAKE_128F);
    assert_eq!(SlhDsaParamSet::Shake256s.params(), SLH_DSA_SHAKE_256S);
    assert_eq!(SLH_DSA_SHAKE_256S.fors_msg_bytes(), 39);
    assert_eq!(SLH_DSA_SHAKE_256S.tree_index_bytes(), 7);
    assert_eq!(SLH_DSA_SHAKE_256S.leaf_index_bytes(), 1);
    assert_eq!(
        SLH_DSA_SHAKE_256S.n()
            + SLH_DSA_SHAKE_256S.fors_sig_bytes()
            + SLH_DSA_SHAKE_256S.d() * SLH_DSA_SHAKE_256S.xmss_sig_bytes(),
        SLH_DSA_SHAKE_256S_SIG_BYTES
    );
}

#[test]
fn shake_128f_roundtrip_and_tamper_rejection() {
    let mut seed = [0u8; 48];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    let sk = SlhDsa128SecretKey::try_keygen_from_seed(SlhDsaParams::SHAKE_128F, seed).unwrap();
    let pk = sk.public_key();
    let pk_bytes = pk.to_bytes();

    assert!(format!("{sk:?}").contains("[REDACTED]"));

    let msg = b"interlinked-slh-dsa-128f-v1";
    let ctx = b"INTERLINKED.ESCAPE.V1";
    let sig = sk.sign(msg, ctx, None).unwrap();
    assert_eq!(sig.len(), SLH_DSA_SHAKE_128F_SIG_BYTES);
    assert!(pk.verify(msg, ctx, &sig));
    assert!(verify_128(
        SlhDsaParams::SHAKE_128F,
        &pk_bytes,
        msg,
        ctx,
        &sig
    ));

    let mut pk_seed = [0u8; 16];
    pk_seed.copy_from_slice(&pk_bytes[..16]);
    assert_eq!(sig, sk.sign(msg, ctx, Some(pk_seed)).unwrap());

    let sig_hedged = sk.sign(msg, ctx, Some([0x5au8; 16])).unwrap();
    assert_ne!(sig, sig_hedged);
    assert!(pk.verify(msg, ctx, &sig_hedged));

    assert!(!pk.verify(b"tampered", ctx, &sig));
    assert!(!pk.verify(msg, b"INTERLINKED.ESCAPE.V2", &sig));
    assert!(!pk.verify(msg, b"", &sig));

    let mut bad_pk = pk_bytes;
    bad_pk[31] ^= 0x01;
    assert!(!verify_128(
        SlhDsaParams::SHAKE_128F,
        &bad_pk,
        msg,
        ctx,
        &sig
    ));

    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x80;
    assert!(!pk.verify(msg, ctx, &bad_sig));
    assert!(!pk.verify(msg, ctx, &sig[..sig.len() - 1]));

    let long_ctx = [0x11u8; 256];
    assert_eq!(
        sk.sign(msg, &long_ctx, None),
        Err(SlhDsaError::ContextTooLong)
    );
    assert!(!pk.verify(msg, &long_ctx, &sig));
}

#[test]
fn shake_256s_roundtrip_and_context_separation() {
    let mut seed = [0u8; SLH_DSA_256S_SEED_BYTES];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(11);
    }
    let sk = SlhDsa256sSecretKey::keygen_from_seed(seed);
    let pk = sk.public_key();
    let pk_bytes = pk.to_bytes();
    assert_eq!(pk_bytes.len(), SLH_DSA_256S_PK_BYTES);
    assert_eq!(sk.to_bytes().len(), SLH_DSA_256S_SK_BYTES);
    assert_eq!(SlhDsa256sPublicKey::from_slice(&pk_bytes), Some(pk));
    assert_eq!(SlhDsa256sPublicKey::from_slice(&pk_bytes[..63]), None);
    assert!(format!("{sk:?}").contains("[REDACTED]"));

    let msg = b"interlinked-slh-dsa-256s-cold-root-v1";
    let ctx = b"INTERLINKED.COLD_ROOT.V1";
    let sig = sk.sign(msg, ctx, None).unwrap();
    assert_eq!(sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
    assert!(pk.verify(msg, ctx, &sig));
    assert!(verify_256s(&pk_bytes, msg, ctx, &sig));
    assert!(verify_any(
        SlhDsaParams::SHAKE_256S,
        &pk_bytes,
        msg,
        ctx,
        &sig
    ));

    let sig_hedged = sk.sign(msg, ctx, Some([0xa5u8; 32])).unwrap();
    assert_ne!(sig, sig_hedged);
    assert!(pk.verify(msg, ctx, &sig_hedged));

    assert!(!pk.verify(b"tampered", ctx, &sig));
    assert!(!pk.verify(msg, b"INTERLINKED.COLD_ROOT.V2", &sig));
    assert!(!pk.verify(msg, b"", &sig));

    let long_ctx = [0x22u8; 256];
    assert_eq!(
        sk.sign(msg, &long_ctx, None),
        Err(SlhDsaError::ContextTooLong)
    );
    assert!(!pk.verify(msg, &long_ctx, &sig));
}

#[test]
fn shake_256s_tamper_and_internal_kat_rejection() {
    let seed = [0x42u8; SLH_DSA_256S_SEED_BYTES];
    let sk = SlhDsa256sSecretKey::keygen_from_seed(seed);
    let pk = sk.public_key();
    let pk_bytes = pk.to_bytes();
    let msg = b"interlinked-slh-dsa-256s-tamper-v1";
    let ctx = b"INTERLINKED.COLD_ROOT.V1";
    let sig = sk.sign(msg, ctx, None).unwrap();

    let mut bad_pk = pk_bytes;
    bad_pk[63] ^= 0x01;
    assert!(!verify_256s(&bad_pk, msg, ctx, &sig));

    let fors_start = SLH_DSA_256S_N;
    let ht_start = fors_start + SlhDsaParams::SHAKE_256S.fors_sig_bytes();
    for offset in [0, fors_start, fors_start + 64, ht_start, sig.len() - 1] {
        let mut bad = sig.clone();
        bad[offset] ^= 0x04;
        assert!(
            !pk.verify(msg, ctx, &bad),
            "SLH-DSA-256s tamper at offset {offset} must fail"
        );
    }
    assert!(!pk.verify(msg, ctx, &sig[..sig.len() - 1]));

    let raw_sk = sk.to_bytes();
    let int_det = slh_256s_sign_internal(msg, &raw_sk, None);
    assert!(slh_256s_verify_internal(msg, &int_det, &pk_bytes));
    assert!(!slh_256s_verify_internal(b"bad", &int_det, &pk_bytes));
}
