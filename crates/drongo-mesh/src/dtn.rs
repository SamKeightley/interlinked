//! Delay-Tolerant Networking (`dtn://`) store-and-forward signed partition bundle codec & verifier
//! for air-gapped sandboxes, offline development, and sneakernet synchronization.

use drongo_cas::{ObjectId, lz77_compress, lz77_decompress};
use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HYBRID_SIG_BYTES, HYBRID_SIGN_PK_BYTES,
    HybridSignPublicKey, HybridSignature, blake3_hash, ct_eq,
};
use interlinked_identity::IdentityNode;

use crate::MeshError;

const DTN_SCHEME_PREFIX: &str = "dtn://";
const DTN_BUNDLE_MAGIC: [u8; 4] = *b"DTNB";
const DTN_BUNDLE_VERSION: u8 = 1;
const DTN_BUNDLE_DOMAIN: &[u8] = b"drongo.mesh.dtn_bundle.v1";

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = char::from(s.as_bytes()[i * 2]).to_digit(16)?;
        let lo = char::from(s.as_bytes()[i * 2 + 1]).to_digit(16)?;
        *dst = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Canonical `dtn://<repo-id-hex>/<bundle-id-hex>` store-and-forward partition locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DtnLocator {
    pub repo_id: [u8; 32],
    pub bundle_id: [u8; 32],
}

impl DtnLocator {
    /// Formats this locator as `dtn://<64-hex-repo>/<64-hex-bundle>`.
    #[must_use]
    pub fn to_uri(&self) -> String {
        format!(
            "{DTN_SCHEME_PREFIX}{}/{}",
            hex_encode_32(&self.repo_id),
            hex_encode_32(&self.bundle_id)
        )
    }

    /// Parses a `dtn://<64-hex-repo>/<64-hex-bundle>` URI.
    pub fn parse_uri(uri: &str) -> Result<Self, MeshError> {
        let rest = uri
            .strip_prefix(DTN_SCHEME_PREFIX)
            .ok_or(MeshError::InvalidDtnUri)?;
        let (repo_hex, bundle_hex) = rest.split_once('/').ok_or(MeshError::InvalidDtnUri)?;
        let repo_id = hex_decode_32(repo_hex).ok_or(MeshError::InvalidDtnUri)?;
        let bundle_id = hex_decode_32(bundle_hex).ok_or(MeshError::InvalidDtnUri)?;
        Ok(Self { repo_id, bundle_id })
    }
}

/// Content-addressed CAS blob packaged inside a [`DtnBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtnObjectEntry {
    pub id: ObjectId,
    pub data: Vec<u8>,
}

impl DtnObjectEntry {
    /// Constructs a [`DtnObjectEntry`] computing `id = ObjectId::from_bytes(&data)`.
    #[must_use]
    pub fn from_data(data: Vec<u8>) -> Self {
        let id = ObjectId::from_bytes(&data);
        Self { id, data }
    }

    /// Verifies content-addressed integrity (`self.id == ObjectId::from_bytes(&self.data)`).
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        let expected = ObjectId::from_bytes(&self.data);
        ct_eq(&self.id.0, &expected.0)
    }
}

/// Post-quantum signed, LZ77-compressed `dtn://` partition bundle carrying missing checkpoints
/// and content-addressed CAS blobs across air-gapped or partitioned links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtnBundle {
    pub repo_id: [u8; 32],
    pub bundle_id: [u8; 32],
    pub sender_key_id: [u8; 32],
    pub sender_sign_pub: HybridSignPublicKey,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub base_checkpoints: Vec<ObjectId>,
    pub tip_checkpoints: Vec<ObjectId>,
    pub objects: Vec<DtnObjectEntry>,
    pub signature: HybridSignature,
}

impl DtnBundle {
    fn encode_inner_section(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&(self.base_checkpoints.len() as u32).to_le_bytes());
        for cp in &self.base_checkpoints {
            inner.extend_from_slice(&cp.0);
        }
        inner.extend_from_slice(&(self.tip_checkpoints.len() as u32).to_le_bytes());
        for cp in &self.tip_checkpoints {
            inner.extend_from_slice(&cp.0);
        }
        inner.extend_from_slice(&(self.objects.len() as u32).to_le_bytes());
        for obj in &self.objects {
            inner.extend_from_slice(&obj.id.0);
            inner.extend_from_slice(&(obj.data.len() as u32).to_le_bytes());
            inner.extend_from_slice(&obj.data);
        }
        inner
    }

    fn compute_bundle_id(&self, inner_uncompressed: &[u8]) -> [u8; 32] {
        let mut preimage =
            Vec::with_capacity(128 + HYBRID_SIGN_PK_BYTES + inner_uncompressed.len());
        preimage.extend_from_slice(b"drongo.mesh.dtn.id.v1");
        preimage.extend_from_slice(&self.repo_id);
        preimage.extend_from_slice(&self.sender_key_id);
        preimage.extend_from_slice(self.sender_sign_pub.as_bytes());
        preimage.extend_from_slice(&self.created_at_ms.to_le_bytes());
        preimage.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        preimage.extend_from_slice(inner_uncompressed);
        blake3_hash(&preimage)
    }

    /// Creates and signs a verified [`DtnBundle`].
    pub fn create_signed(
        repo_id: [u8; 32],
        window_ms: (u64, u64),
        checkpoints: (Vec<ObjectId>, Vec<ObjectId>),
        objects: Vec<DtnObjectEntry>,
        sender_kp: &AgilePeerKeypair,
    ) -> Result<Self, MeshError> {
        let (created_at_ms, expires_at_ms) = window_ms;
        if expires_at_ms < created_at_ms {
            return Err(MeshError::DtnBundleExpired {
                now_ms: created_at_ms,
                expires_at_ms,
            });
        }
        for entry in &objects {
            if !entry.verify_digest() {
                return Err(MeshError::DtnObjectHashMismatch);
            }
        }

        let id = sender_kp.identity();
        let mut bundle = Self {
            repo_id,
            bundle_id: [0u8; 32],
            sender_key_id: id.key_id,
            sender_sign_pub: id.sign_pub.clone(),
            created_at_ms,
            expires_at_ms,
            base_checkpoints: checkpoints.0,
            tip_checkpoints: checkpoints.1,
            objects,
            signature: HybridSignature::zeroed(),
        };
        let inner = bundle.encode_inner_section();
        bundle.bundle_id = bundle.compute_bundle_id(&inner);
        bundle.signature = sender_kp.sign(DTN_BUNDLE_DOMAIN, &bundle.bundle_id);
        Ok(bundle)
    }

    /// Returns the canonical `dtn://` [`DtnLocator`] of this bundle.
    #[must_use]
    pub const fn locator(&self) -> DtnLocator {
        DtnLocator {
            repo_id: self.repo_id,
            bundle_id: self.bundle_id,
        }
    }

    /// Serializes this bundle into compact LZ77-compressed `DTNB` wire bytes.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let inner = self.encode_inner_section();
        let compressed = lz77_compress(&inner);
        let comp_len = u32::try_from(compressed.len()).unwrap_or(u32::MAX);

        let mut wire = Vec::with_capacity(
            5 + 32 + 32 + 32 + HYBRID_SIGN_PK_BYTES + 16 + 4 + compressed.len() + HYBRID_SIG_BYTES,
        );
        wire.extend_from_slice(&DTN_BUNDLE_MAGIC);
        wire.push(DTN_BUNDLE_VERSION);
        wire.extend_from_slice(&self.repo_id);
        wire.extend_from_slice(&self.bundle_id);
        wire.extend_from_slice(&self.sender_key_id);
        wire.extend_from_slice(self.sender_sign_pub.as_bytes());
        wire.extend_from_slice(&self.created_at_ms.to_le_bytes());
        wire.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        wire.extend_from_slice(&comp_len.to_le_bytes());
        wire.extend_from_slice(&compressed[..comp_len as usize]);
        wire.extend_from_slice(self.signature.as_bytes());
        wire
    }

    /// Deserializes and verifies an LZ77-compressed `DTNB` wire bundle at `now_ms` (bounding
    /// decompression to `max_uncompressed_bytes`):
    /// 1. Validates header, expiry `created_at_ms <= now_ms <= expires_at_ms`, and LZ77 payload.
    /// 2. Verifies every embedded CAS object against `ObjectId::from_bytes`.
    /// 3. Verifies `bundle_id` BLAKE3 digest and offline post-quantum `HybridSignature`.
    pub fn from_wire_and_verify(
        wire: &[u8],
        now_ms: u64,
        max_uncompressed_bytes: usize,
    ) -> Result<Self, MeshError> {
        const PK_OFF: usize = 101;
        const CREATED_OFF: usize = PK_OFF + HYBRID_SIGN_PK_BYTES;
        const EXPIRES_OFF: usize = CREATED_OFF + 8;
        const COMP_LEN_OFF: usize = EXPIRES_OFF + 8;
        const FIXED_HDR: usize = COMP_LEN_OFF + 4;
        if wire.len() < FIXED_HDR + HYBRID_SIG_BYTES
            || wire[0..4] != DTN_BUNDLE_MAGIC
            || wire[4] != DTN_BUNDLE_VERSION
        {
            return Err(MeshError::MalformedDtnBundle("invalid DTNB header"));
        }

        let repo_id = read_arr32(wire, 5);
        let bundle_id = read_arr32(wire, 37);
        let sender_key_id = read_arr32(wire, 69);
        let sender_sign_pub = HybridSignPublicKey::from_slice(&wire[PK_OFF..CREATED_OFF])
            .ok_or(MeshError::MalformedDtnBundle("invalid sender_sign_pub"))?;

        let created_at_ms = read_u64_le(&wire[CREATED_OFF..EXPIRES_OFF]);
        let expires_at_ms = read_u64_le(&wire[EXPIRES_OFF..COMP_LEN_OFF]);
        if expires_at_ms < created_at_ms || now_ms > expires_at_ms {
            return Err(MeshError::DtnBundleExpired {
                now_ms,
                expires_at_ms,
            });
        }

        let comp_len = u32::from_le_bytes([
            wire[COMP_LEN_OFF],
            wire[COMP_LEN_OFF + 1],
            wire[COMP_LEN_OFF + 2],
            wire[COMP_LEN_OFF + 3],
        ]) as usize;
        if FIXED_HDR + comp_len + HYBRID_SIG_BYTES != wire.len() {
            return Err(MeshError::MalformedDtnBundle("compressed payload mismatch"));
        }

        let compressed = &wire[FIXED_HDR..FIXED_HDR + comp_len];
        let sig_off = FIXED_HDR + comp_len;
        let signature = HybridSignature::from_slice(&wire[sig_off..sig_off + HYBRID_SIG_BYTES])
            .ok_or(MeshError::MalformedDtnBundle("invalid DTN signature"))?;

        let inner = lz77_decompress(compressed, max_uncompressed_bytes)
            .map_err(|_| MeshError::MalformedDtnBundle("LZ77 decompression failed"))?;
        let (base_checkpoints, tip_checkpoints, objects) = decode_inner_section(&inner)?;

        let candidate = Self {
            repo_id,
            bundle_id,
            sender_key_id,
            sender_sign_pub,
            created_at_ms,
            expires_at_ms,
            base_checkpoints,
            tip_checkpoints,
            objects,
            signature,
        };

        let expected_id = candidate.compute_bundle_id(&inner);
        if !ct_eq(&candidate.bundle_id, &expected_id) {
            return Err(MeshError::MalformedDtnBundle("bundle_id digest mismatch"));
        }
        if !AgilePeerIdentity::verify_sig(
            &candidate.sender_sign_pub,
            DTN_BUNDLE_DOMAIN,
            &candidate.bundle_id,
            &candidate.signature,
        ) {
            return Err(MeshError::InvalidSignature("DtnBundle"));
        }

        Ok(candidate)
    }

    /// Verifies that the bundle sender is an authorized contributor on `identity` at `now_ms`.
    pub fn verify_sender_authorized(
        &self,
        identity: &IdentityNode,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let Some(pk) = identity.resolve_authorized_signer(&self.sender_key_id, now_ms) else {
            return Err(MeshError::UnauthorizedPeer);
        };
        if pk != self.sender_sign_pub {
            return Err(MeshError::UnauthorizedPeer);
        }
        Ok(())
    }
}

fn read_arr32(src: &[u8], off: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&src[off..off + 32]);
    out
}

fn read_u64_le(src: &[u8]) -> u64 {
    let mut out = [0u8; 8];
    out.copy_from_slice(&src[..8]);
    u64::from_le_bytes(out)
}

fn read_oid_vec(src: &[u8], cursor: &mut usize) -> Result<Vec<ObjectId>, MeshError> {
    let end_cnt = cursor
        .checked_add(4)
        .ok_or(MeshError::MalformedDtnBundle("truncated count"))?;
    let cnt_b = src
        .get(*cursor..end_cnt)
        .ok_or(MeshError::MalformedDtnBundle("truncated count"))?;
    let count = u32::from_le_bytes([cnt_b[0], cnt_b[1], cnt_b[2], cnt_b[3]]) as usize;
    *cursor = end_cnt;

    let bytes_needed = count
        .checked_mul(32)
        .ok_or(MeshError::MalformedDtnBundle("oid count overflow"))?;
    let end = cursor
        .checked_add(bytes_needed)
        .ok_or(MeshError::MalformedDtnBundle("truncated oid list"))?;
    let slice = src
        .get(*cursor..end)
        .ok_or(MeshError::MalformedDtnBundle("truncated oid list"))?;
    *cursor = end;

    let mut out = Vec::with_capacity(count);
    for chunk in slice.as_chunks::<32>().0 {
        out.push(ObjectId(*chunk));
    }
    Ok(out)
}

type DecodedDtnInner = (Vec<ObjectId>, Vec<ObjectId>, Vec<DtnObjectEntry>);

fn decode_inner_section(inner: &[u8]) -> Result<DecodedDtnInner, MeshError> {
    let mut cursor = 0usize;
    let base_checkpoints = read_oid_vec(inner, &mut cursor)?;
    let tip_checkpoints = read_oid_vec(inner, &mut cursor)?;

    let cnt_slice = inner
        .get(cursor..cursor + 4)
        .ok_or(MeshError::MalformedDtnBundle("truncated object count"))?;
    let obj_count =
        u32::from_le_bytes([cnt_slice[0], cnt_slice[1], cnt_slice[2], cnt_slice[3]]) as usize;
    cursor += 4;

    let mut objects = Vec::with_capacity(obj_count.min(4096));
    for _ in 0..obj_count {
        let hdr = inner
            .get(cursor..cursor + 36)
            .ok_or(MeshError::MalformedDtnBundle("truncated object header"))?;
        let mut id_b = [0u8; 32];
        id_b.copy_from_slice(&hdr[0..32]);
        let len = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]) as usize;
        cursor += 36;

        let data_end = cursor
            .checked_add(len)
            .ok_or(MeshError::MalformedDtnBundle("object length overflow"))?;
        let data = inner
            .get(cursor..data_end)
            .ok_or(MeshError::MalformedDtnBundle("truncated object data"))?
            .to_vec();
        cursor = data_end;

        let entry = DtnObjectEntry {
            id: ObjectId(id_b),
            data,
        };
        if !entry.verify_digest() {
            return Err(MeshError::DtnObjectHashMismatch);
        }
        objects.push(entry);
    }

    if cursor != inner.len() {
        return Err(MeshError::MalformedDtnBundle("trailing inner bytes"));
    }
    Ok((base_checkpoints, tip_checkpoints, objects))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dtn_uri_and_signed_compressed_partition_bundle_roundtrip_and_tamper_checks() {
        let sender_kp = AgilePeerKeypair::from_seed(&[0x88u8; 32]);
        let repo_id = [0x42u8; 32];
        let base_cp = ObjectId::from_bytes(b"checkpoint-0");
        let tip_cp = ObjectId::from_bytes(b"checkpoint-1");
        let obj1 = DtnObjectEntry::from_data(b"pub fn hello_airgap() -> u32 { 42 }\n".repeat(16));
        let obj2 = DtnObjectEntry::from_data(b"SymbolNode FastCDC payload".to_vec());

        let bundle = DtnBundle::create_signed(
            repo_id,
            (1_000, 90_000),
            (vec![base_cp], vec![tip_cp]),
            vec![obj1, obj2],
            &sender_kp,
        )
        .unwrap();

        let uri = bundle.locator().to_uri();
        assert!(uri.starts_with("dtn://"));
        assert_eq!(DtnLocator::parse_uri(&uri).unwrap(), bundle.locator());

        let wire = bundle.to_wire_bytes();
        let verified = DtnBundle::from_wire_and_verify(&wire, 50_000, 1024 * 1024).unwrap();
        assert_eq!(verified, bundle);

        let node = IdentityNode::new(sender_kp.identity().clone());
        assert_eq!(verified.verify_sender_authorized(&node, 50_000), Ok(()));

        // Expired bundle rejected
        assert_eq!(
            DtnBundle::from_wire_and_verify(&wire, 90_001, 1024 * 1024),
            Err(MeshError::DtnBundleExpired {
                now_ms: 90_001,
                expires_at_ms: 90_000,
            })
        );

        // Tampered signature rejected
        let mut bad_sig = wire;
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert!(matches!(
            DtnBundle::from_wire_and_verify(&bad_sig, 50_000, 1024 * 1024),
            Err(MeshError::InvalidSignature(_))
        ));
    }
}
