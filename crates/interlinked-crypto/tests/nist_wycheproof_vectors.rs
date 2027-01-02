//! Official NIST ACVP (FIPS 203 / 204 / 205) and Project Wycheproof
//! (ChaCha20-Poly1305 / X25519) known-answer test suite for `interlinked-crypto`.
//!
//! Uses only `interlinked_core::json::parse_json` (zero third-party dependencies).

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_crypto::pq_hybrid::ml_dsa65::{ml_dsa65_sign_internal, ml_dsa65_verify_internal};
use interlinked_crypto::pq_hybrid::slh_dsa::{
    SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa128SecretKey, SlhDsa256sPublicKey,
    SlhDsa256sSecretKey, slh_256s_keygen_internal, slh_256s_sign_internal,
    slh_256s_verify_internal, verify_128, verify_256s,
};
use interlinked_crypto::{
    ML_DSA65_PK_BYTES, ML_DSA65_SIG_BYTES, ML_DSA65_SK_BYTES, ML_KEM768_CT_BYTES,
    ML_KEM768_DK_BYTES, ML_KEM768_EK_BYTES, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
    MlKem768Ciphertext, MlKem768PublicKey, MlKem768SecretKey, chacha20_poly1305_open,
    chacha20_poly1305_seal, is_canonical_high_order_x25519_point, ml_dsa65_keygen,
    ml_dsa65_sign_ctx, ml_dsa65_verify_ctx, ml_kem768_check_decapsulation_key,
    ml_kem768_check_encapsulation_key, ml_kem768_decaps, ml_kem768_encaps, ml_kem768_keygen,
    x25519_checked,
};

// ----------------------------------------------------------------------------
// JSON + Hex Helpers (zero unwrap/expect/panic)
// ----------------------------------------------------------------------------

fn load_vector_json(rel_path: &str) -> Result<JsonValue, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(rel_path);
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    parse_json(&text).map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

fn field<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a JsonValue, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))
}

fn str_field<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    field(obj, key)?
        .as_str()
        .ok_or_else(|| format!("field `{key}` is not a string"))
}

fn bool_field(obj: &JsonValue, key: &str) -> Result<bool, String> {
    field(obj, key)?
        .as_bool()
        .ok_or_else(|| format!("field `{key}` is not a bool"))
}

fn i64_field(obj: &JsonValue, key: &str) -> Result<i64, String> {
    field(obj, key)?
        .as_i64()
        .ok_or_else(|| format!("field `{key}` is not an integer"))
}

fn arr_field<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a [JsonValue], String> {
    field(obj, key)?
        .as_array()
        .ok_or_else(|| format!("field `{key}` is not an array"))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string ({} chars)", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|e| format!("non-utf8 hex: {e}"))?;
        let byte =
            u8::from_str_radix(pair, 16).map_err(|e| format!("invalid hex `{pair}`: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_field(obj: &JsonValue, key: &str) -> Result<Vec<u8>, String> {
    decode_hex(str_field(obj, key)?)
}

fn to_fixed<const N: usize>(bytes: &[u8], label: &str) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{label}: expected {N} bytes, got {}", bytes.len()))
}

fn hex_fixed<const N: usize>(obj: &JsonValue, key: &str) -> Result<[u8; N], String> {
    let raw = hex_field(obj, key)?;
    to_fixed::<N>(&raw, key)
}

fn has_flag(case: &JsonValue, target: &str) -> bool {
    case.get("flags")
        .and_then(JsonValue::as_array)
        .is_some_and(|items| items.iter().any(|v| v.as_str() == Some(target)))
}

// ----------------------------------------------------------------------------
// 1. NIST FIPS 203 (ML-KEM-768)
// ----------------------------------------------------------------------------

#[test]
fn fips203_ml_kem768_keygen_vectors() -> Result<(), String> {
    let doc = load_vector_json("fips203/ML-KEM-keyGen-FIPS203-internalProjection.json")?;
    let mut checked = 0usize;
    for group in arr_field(&doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "ML-KEM-768");
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            let d = hex_fixed::<32>(case, "d")?;
            let z = hex_fixed::<32>(case, "z")?;
            let (ek, dk) = ml_kem768_keygen(&d, &z);
            assert_eq!(
                ek.as_bytes().as_slice(),
                hex_field(case, "ek")?.as_slice(),
                "ML-KEM-768 keyGen tcId={tc_id} ek mismatch"
            );
            assert_eq!(
                dk.as_bytes().as_slice(),
                hex_field(case, "dk")?.as_slice(),
                "ML-KEM-768 keyGen tcId={tc_id} dk mismatch"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 5);
    Ok(())
}

fn check_ml_kem_encap_case(case: &JsonValue) -> Result<(), String> {
    let tc_id = i64_field(case, "tcId")?;
    let ek_arr = hex_fixed::<ML_KEM768_EK_BYTES>(case, "ek")?;
    let dk_arr = hex_fixed::<ML_KEM768_DK_BYTES>(case, "dk")?;
    let m = hex_fixed::<32>(case, "m")?;
    let ek = MlKem768PublicKey::from_bytes(ek_arr);
    let dk = MlKem768SecretKey::from_bytes(dk_arr);
    let (ct, ss) = ml_kem768_encaps(&ek, &m);
    assert_eq!(
        ct.as_bytes().as_slice(),
        hex_field(case, "c")?.as_slice(),
        "ML-KEM-768 encaps tcId={tc_id} ciphertext mismatch"
    );
    assert_eq!(
        ss.as_slice(),
        hex_field(case, "k")?.as_slice(),
        "ML-KEM-768 encaps tcId={tc_id} shared secret mismatch"
    );
    assert_eq!(
        ml_kem768_decaps(&dk, &ct),
        ss,
        "ML-KEM-768 encaps tcId={tc_id} decaps round-trip mismatch"
    );
    Ok(())
}

fn check_ml_kem_decap_case(case: &JsonValue) -> Result<(), String> {
    let tc_id = i64_field(case, "tcId")?;
    let dk = MlKem768SecretKey::from_bytes(hex_fixed::<ML_KEM768_DK_BYTES>(case, "dk")?);
    let ct = MlKem768Ciphertext::from_bytes(hex_fixed::<ML_KEM768_CT_BYTES>(case, "c")?);
    let ss = ml_kem768_decaps(&dk, &ct);
    assert_eq!(
        ss.as_slice(),
        hex_field(case, "k")?.as_slice(),
        "ML-KEM-768 decaps tcId={tc_id} shared secret mismatch"
    );
    Ok(())
}

#[test]
fn fips203_ml_kem768_encap_decap_and_key_checks() -> Result<(), String> {
    let doc = load_vector_json("fips203/ML-KEM-encapDecap-FIPS203-internalProjection.json")?;
    let (mut enc, mut dec, mut ek_chk, mut dk_chk) = (0usize, 0usize, 0usize, 0usize);
    for group in arr_field(&doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "ML-KEM-768");
        let func = str_field(group, "function")?;
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            match func {
                "encapsulation" => {
                    check_ml_kem_encap_case(case)?;
                    enc += 1;
                }
                "decapsulation" => {
                    check_ml_kem_decap_case(case)?;
                    dec += 1;
                }
                "encapsulationKeyCheck" => {
                    let ok = ml_kem768_check_encapsulation_key(&hex_field(case, "ek")?);
                    assert_eq!(
                        ok,
                        bool_field(case, "testPassed")?,
                        "ML-KEM-768 §7.2 ekCheck tcId={tc_id}"
                    );
                    ek_chk += 1;
                }
                "decapsulationKeyCheck" => {
                    let ok = ml_kem768_check_decapsulation_key(&hex_field(case, "dk")?);
                    assert_eq!(
                        ok,
                        bool_field(case, "testPassed")?,
                        "ML-KEM-768 §7.3 dkCheck tcId={tc_id}"
                    );
                    dk_chk += 1;
                }
                other => return Err(format!("unexpected FIPS 203 function `{other}`")),
            }
        }
    }
    assert_eq!((enc, dec, ek_chk, dk_chk), (1, 2, 2, 2));
    Ok(())
}

// ----------------------------------------------------------------------------
// 2. NIST FIPS 204 (ML-DSA-65)
// ----------------------------------------------------------------------------

#[test]
fn fips204_ml_dsa65_keygen_vectors() -> Result<(), String> {
    let doc = load_vector_json("fips204/ML-DSA-keyGen-FIPS204-internalProjection.json")?;
    let mut checked = 0usize;
    for group in arr_field(&doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "ML-DSA-65");
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            let seed = hex_fixed::<32>(case, "seed")?;
            let (pk, sk) = ml_dsa65_keygen(&seed);
            assert_eq!(
                pk.as_bytes().as_slice(),
                hex_field(case, "pk")?.as_slice(),
                "ML-DSA-65 keyGen tcId={tc_id} pk mismatch"
            );
            assert_eq!(
                sk.as_bytes().as_slice(),
                hex_field(case, "sk")?.as_slice(),
                "ML-DSA-65 keyGen tcId={tc_id} sk mismatch"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 1);
    Ok(())
}

fn check_ml_dsa_siggen_case(
    iface: &str,
    deterministic: bool,
    case: &JsonValue,
) -> Result<(), String> {
    let tc_id = i64_field(case, "tcId")?;
    let pk = MlDsa65PublicKey::from_bytes(hex_fixed::<ML_DSA65_PK_BYTES>(case, "pk")?);
    let sk = MlDsa65SecretKey::from_bytes(hex_fixed::<ML_DSA65_SK_BYTES>(case, "sk")?);
    let msg = hex_field(case, "message")?;
    let rnd = if deterministic {
        [0u8; 32]
    } else {
        hex_fixed::<32>(case, "rnd")?
    };
    let want_sig = hex_field(case, "signature")?;
    let (sig, verifies) = match iface {
        "external" => {
            let ctx = hex_field(case, "context")?;
            let s = ml_dsa65_sign_ctx(&sk, &msg, &ctx, &rnd).map_err(|e| format!("{e}"))?;
            let ok = ml_dsa65_verify_ctx(&pk, &msg, &ctx, &s);
            (s, ok)
        }
        "internal" => {
            let s = ml_dsa65_sign_internal(&sk, &msg, &rnd);
            let ok = ml_dsa65_verify_internal(&pk, &msg, &s);
            (s, ok)
        }
        other => return Err(format!("unexpected ML-DSA interface `{other}`")),
    };
    assert_eq!(
        sig.as_bytes().as_slice(),
        want_sig.as_slice(),
        "ML-DSA-65 sigGen ({iface}) tcId={tc_id} signature mismatch"
    );
    assert!(
        verifies,
        "ML-DSA-65 sigGen ({iface}) tcId={tc_id} self-verify failed"
    );
    Ok(())
}

#[test]
fn fips204_ml_dsa65_siggen_and_sigver_vectors() -> Result<(), String> {
    let gen_doc = load_vector_json("fips204/ML-DSA-sigGen-FIPS204-internalProjection.json")?;
    let mut gen_count = 0usize;
    for group in arr_field(&gen_doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "ML-DSA-65");
        let iface = str_field(group, "signatureInterface")?;
        let det = bool_field(group, "deterministic")?;
        for case in arr_field(group, "tests")? {
            check_ml_dsa_siggen_case(iface, det, case)?;
            gen_count += 1;
        }
    }
    assert_eq!(gen_count, 2);

    let ver_doc = load_vector_json("fips204/ML-DSA-sigVer-FIPS204-internalProjection.json")?;
    let (mut ver_valid, mut ver_invalid) = (0usize, 0usize);
    for group in arr_field(&ver_doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "ML-DSA-65");
        let iface = str_field(group, "signatureInterface")?;
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            let pk = MlDsa65PublicKey::from_bytes(hex_fixed::<ML_DSA65_PK_BYTES>(case, "pk")?);
            let sig =
                MlDsa65Signature::from_bytes(hex_fixed::<ML_DSA65_SIG_BYTES>(case, "signature")?);
            let msg = hex_field(case, "message")?;
            let got = match iface {
                "external" => ml_dsa65_verify_ctx(&pk, &msg, &hex_field(case, "context")?, &sig),
                "internal" => ml_dsa65_verify_internal(&pk, &msg, &sig),
                other => return Err(format!("unexpected ML-DSA sigVer interface `{other}`")),
            };
            let want = bool_field(case, "testPassed")?;
            assert_eq!(got, want, "ML-DSA-65 sigVer ({iface}) tcId={tc_id}");
            if want {
                ver_valid += 1;
            } else {
                ver_invalid += 1;
            }
        }
    }
    assert_eq!((ver_valid, ver_invalid), (1, 1));
    Ok(())
}

// ----------------------------------------------------------------------------
// 3. NIST FIPS 205 (SLH-DSA-SHAKE-128f & SLH-DSA-SHAKE-256s)
// ----------------------------------------------------------------------------

fn check_slh_128f_keygen_case(case: &JsonValue) -> Result<(), String> {
    let tc_id = i64_field(case, "tcId")?;
    let mut seed = [0u8; 48];
    seed[0..16].copy_from_slice(&hex_fixed::<16>(case, "skSeed")?);
    seed[16..32].copy_from_slice(&hex_fixed::<16>(case, "skPrf")?);
    seed[32..48].copy_from_slice(&hex_fixed::<16>(case, "pkSeed")?);
    let sk = SlhDsa128SecretKey::try_keygen_from_seed(SLH_DSA_SHAKE_128F, seed)
        .map_err(|e| format!("{e}"))?;
    assert_eq!(
        sk.to_bytes().as_slice(),
        hex_field(case, "sk")?.as_slice(),
        "SLH-DSA-SHAKE-128f keyGen tcId={tc_id} sk mismatch"
    );
    assert_eq!(
        sk.public_key().to_bytes().as_slice(),
        hex_field(case, "pk")?.as_slice(),
        "SLH-DSA-SHAKE-128f keyGen tcId={tc_id} pk mismatch"
    );
    Ok(())
}

fn check_slh_256s_keygen_case(case: &JsonValue) -> Result<([u8; 128], [u8; 64]), String> {
    let tc_id = i64_field(case, "tcId")?;
    let sk_seed = hex_fixed::<32>(case, "skSeed")?;
    let sk_prf = hex_fixed::<32>(case, "skPrf")?;
    let pk_seed = hex_fixed::<32>(case, "pkSeed")?;
    let (sk, pk) = slh_256s_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(
        sk.as_slice(),
        hex_field(case, "sk")?.as_slice(),
        "SLH-DSA-SHAKE-256s keyGen tcId={tc_id} sk mismatch"
    );
    assert_eq!(
        pk.as_slice(),
        hex_field(case, "pk")?.as_slice(),
        "SLH-DSA-SHAKE-256s keyGen tcId={tc_id} pk mismatch"
    );
    Ok((sk, pk))
}

#[test]
fn fips205_slh_dsa_keygen_siggen_and_sigver_vectors() -> Result<(), String> {
    let kg_doc = load_vector_json("fips205/SLH-DSA-keyGen-FIPS205-internalProjection.json")?;
    let (mut n128, mut n256) = (0usize, 0usize);
    let mut keys_256s: Vec<([u8; 128], [u8; 64])> = Vec::new();
    for group in arr_field(&kg_doc, "testGroups")? {
        let pset = str_field(group, "parameterSet")?;
        for case in arr_field(group, "tests")? {
            match pset {
                "SLH-DSA-SHAKE-128f" => {
                    check_slh_128f_keygen_case(case)?;
                    n128 += 1;
                }
                "SLH-DSA-SHAKE-256s" => {
                    keys_256s.push(check_slh_256s_keygen_case(case)?);
                    n256 += 1;
                }
                other => return Err(format!("unexpected SLH-DSA param set `{other}`")),
            }
        }
    }
    assert_eq!((n128, n256), (3, 3));

    check_slh_128f_siggen_and_sigver()?;
    check_slh_256s_acvp_seeded_sign_verify(&keys_256s)?;
    Ok(())
}

fn check_slh_128f_siggen_and_sigver() -> Result<(), String> {
    let sg_doc = load_vector_json("fips205/SLH-DSA-sigGen-FIPS205-internalProjection.json")?;
    let mut sg_count = 0usize;
    for group in arr_field(&sg_doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "SLH-DSA-SHAKE-128f");
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            let sk = SlhDsa128SecretKey::try_from_bytes(
                SLH_DSA_SHAKE_128F,
                hex_fixed::<64>(case, "sk")?,
            )
            .map_err(|e| format!("{e}"))?;
            let pk = hex_fixed::<32>(case, "pk")?;
            let msg = hex_field(case, "message")?;
            let ctx = hex_field(case, "context")?;
            let sig = sk.sign(&msg, &ctx, None).map_err(|e| format!("{e}"))?;
            assert_eq!(
                sig,
                hex_field(case, "signature")?,
                "SLH-DSA-SHAKE-128f sigGen tcId={tc_id} mismatch"
            );
            assert!(verify_128(SLH_DSA_SHAKE_128F, &pk, &msg, &ctx, &sig));
            sg_count += 1;
        }
    }
    assert_eq!(sg_count, 1);

    let sv_doc = load_vector_json("fips205/SLH-DSA-sigVer-FIPS205-internalProjection.json")?;
    let mut sv_count = 0usize;
    for group in arr_field(&sv_doc, "testGroups")? {
        assert_eq!(str_field(group, "parameterSet")?, "SLH-DSA-SHAKE-128f");
        for case in arr_field(group, "tests")? {
            let tc_id = i64_field(case, "tcId")?;
            let pk = hex_fixed::<32>(case, "pk")?;
            let msg = hex_field(case, "message")?;
            let ctx = hex_field(case, "context")?;
            let sig = hex_field(case, "signature")?;
            let ok = verify_128(SLH_DSA_SHAKE_128F, &pk, &msg, &ctx, &sig);
            assert_eq!(
                ok,
                bool_field(case, "testPassed")?,
                "SLH-DSA-SHAKE-128f sigVer tcId={tc_id}"
            );
            sv_count += 1;
        }
    }
    assert_eq!(sv_count, 1);
    Ok(())
}

fn check_slh_256s_acvp_seeded_sign_verify(keys: &[([u8; 128], [u8; 64])]) -> Result<(), String> {
    let (sk0, pk0) = keys
        .first()
        .ok_or_else(|| String::from("missing SLH-DSA-SHAKE-256s ACVP key 0"))?;
    let (_sk1, pk1) = keys
        .get(1)
        .ok_or_else(|| String::from("missing SLH-DSA-SHAKE-256s ACVP key 1"))?;
    let msg = b"FIPS-205-SLH-DSA-SHAKE-256s-ACVP-KAT";

    let int_sig = slh_256s_sign_internal(msg, sk0, None);
    assert_eq!(int_sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
    assert!(slh_256s_verify_internal(msg, &int_sig, pk0));
    assert!(!verify_256s(pk0, msg, b"", &int_sig));

    let wrapped_sk = SlhDsa256sSecretKey::from_bytes(*sk0);
    let wrapped_pk = SlhDsa256sPublicKey::from_bytes(*pk0);
    let pure_sig = wrapped_sk
        .sign(msg, b"interlinked.cold_root", None)
        .map_err(|e| format!("{e}"))?;
    assert!(wrapped_pk.verify(msg, b"interlinked.cold_root", &pure_sig));
    assert!(!verify_256s(pk1, msg, b"interlinked.cold_root", &pure_sig));

    let mut tampered = pure_sig;
    tampered[0] ^= 0x01;
    assert!(!verify_256s(pk0, msg, b"interlinked.cold_root", &tampered));
    Ok(())
}

// ----------------------------------------------------------------------------
// 4. Project Wycheproof (ChaCha20-Poly1305 & X25519)
// ----------------------------------------------------------------------------

fn check_wycheproof_chacha_case(case: &JsonValue) -> Result<bool, String> {
    let tc_id = i64_field(case, "tcId")?;
    let key = hex_fixed::<32>(case, "key")?;
    let iv_raw = hex_field(case, "iv")?;
    let aad = hex_field(case, "aad")?;
    let msg = hex_field(case, "msg")?;
    let ct = hex_field(case, "ct")?;
    let tag = hex_field(case, "tag")?;
    let result = str_field(case, "result")?;

    let nonce_opt: Option<[u8; 12]> = iv_raw.as_slice().try_into().ok();
    let mut ct_and_tag = Vec::with_capacity(ct.len() + tag.len());
    ct_and_tag.extend_from_slice(&ct);
    ct_and_tag.extend_from_slice(&tag);

    match result {
        "valid" => {
            let nonce = nonce_opt
                .ok_or_else(|| format!("valid ChaCha20-Poly1305 tcId={tc_id} missing 12B nonce"))?;
            let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, &msg);
            assert_eq!(sealed, ct_and_tag, "ChaCha20-Poly1305 tcId={tc_id} seal");
            let opened = chacha20_poly1305_open(&key, &nonce, &aad, &ct_and_tag)
                .map_err(|e| format!("ChaCha20-Poly1305 tcId={tc_id} open failed: {e}"))?;
            assert_eq!(opened, msg, "ChaCha20-Poly1305 tcId={tc_id} plaintext");
            Ok(true)
        }
        "invalid" => {
            if let Some(nonce) = nonce_opt {
                assert!(
                    chacha20_poly1305_open(&key, &nonce, &aad, &ct_and_tag).is_err(),
                    "ChaCha20-Poly1305 tcId={tc_id} invalid vector accepted"
                );
            }
            Ok(false)
        }
        other => Err(format!(
            "unexpected Wycheproof ChaCha20-Poly1305 result `{other}`"
        )),
    }
}

#[test]
fn wycheproof_chacha20_poly1305_vectors() -> Result<(), String> {
    let doc = load_vector_json("wycheproof/chacha20_poly1305_test.json")?;
    let (mut valid, mut invalid) = (0usize, 0usize);
    for group in arr_field(&doc, "testGroups")? {
        assert_eq!(i64_field(group, "keySize")?, 256);
        assert_eq!(i64_field(group, "tagSize")?, 128);
        for case in arr_field(group, "tests")? {
            if check_wycheproof_chacha_case(case)? {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
    }
    assert_eq!(valid + invalid, i64_field(&doc, "numberOfTests")? as usize);
    assert!(valid >= 8 && invalid >= 6);
    Ok(())
}

fn check_wycheproof_x25519_case(case: &JsonValue) -> Result<bool, String> {
    let tc_id = i64_field(case, "tcId")?;
    let private = hex_fixed::<32>(case, "private")?;
    let public = hex_fixed::<32>(case, "public")?;
    let expected = hex_fixed::<32>(case, "shared")?;
    let result = str_field(case, "result")?;

    let is_low_or_non_canon =
        has_flag(case, "LowOrderPublic") || has_flag(case, "NonCanonicalPublic");

    match result {
        "valid" => {
            assert!(
                is_canonical_high_order_x25519_point(&public),
                "X25519 tcId={tc_id} valid point rejected"
            );
            assert_eq!(
                x25519_checked(&private, &public),
                Some(expected),
                "X25519 tcId={tc_id} shared secret mismatch"
            );
            Ok(true)
        }
        "acceptable" => {
            if is_low_or_non_canon {
                assert!(
                    !is_canonical_high_order_x25519_point(&public),
                    "X25519 tcId={tc_id} low-order/non-canonical point accepted"
                );
                assert_eq!(
                    x25519_checked(&private, &public),
                    None,
                    "X25519 tcId={tc_id} x25519_checked must reject low-order/non-canonical point"
                );
            } else {
                assert!(
                    is_canonical_high_order_x25519_point(&public),
                    "X25519 tcId={tc_id} canonical twist point rejected"
                );
                assert_eq!(
                    x25519_checked(&private, &public),
                    Some(expected),
                    "X25519 tcId={tc_id} twist point shared secret mismatch"
                );
            }
            Ok(false)
        }
        other => Err(format!("unexpected Wycheproof X25519 result `{other}`")),
    }
}

#[test]
fn wycheproof_x25519_vectors() -> Result<(), String> {
    let doc = load_vector_json("wycheproof/x25519_test.json")?;
    let (mut valid, mut acceptable) = (0usize, 0usize);
    for group in arr_field(&doc, "testGroups")? {
        assert_eq!(str_field(group, "curve")?, "curve25519");
        for case in arr_field(group, "tests")? {
            if check_wycheproof_x25519_case(case)? {
                valid += 1;
            } else {
                acceptable += 1;
            }
        }
    }
    assert_eq!(
        valid + acceptable,
        i64_field(&doc, "numberOfTests")? as usize
    );
    assert_eq!((valid, acceptable), (10, 8));
    Ok(())
}
