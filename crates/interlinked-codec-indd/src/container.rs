//! Bounded INDD container parser and synthetic test-fixture builder.

use crate::InddError;
use crate::header::{
    DUAL_MASTER_BYTES, INDD_DOCUMENT_MAGIC, InddEndian, InddMasterHeader, MASTER_PAGE_BYTES,
    encode_master_page, select_active_master_page,
};

/// 4-byte framing magic introducing each contiguous object record.
pub const OBJECT_RECORD_MAGIC: [u8; 4] = *b"IOBJ";

/// Fixed header length in bytes for a framed object record (`magic + object_id + class_id + len`).
pub const OBJECT_RECORD_HEADER_BYTES: usize = 16;

/// Resource limits enforced while parsing untrusted INDD byte streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InddLimits {
    /// Maximum accepted input buffer size in bytes (default 64 MiB).
    pub max_file_bytes: usize,
    /// Maximum declared page count in the active master page (default 16,384).
    pub max_pages: u32,
    /// Maximum number of framed object records decoded (default 65,536).
    pub max_objects: usize,
    /// Maximum payload size of a single framed object record in bytes (default 4 MiB).
    pub max_object_payload_bytes: usize,
}

impl Default for InddLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_pages: 16_384,
            max_objects: 65_536,
            max_object_payload_bytes: 4 * 1024 * 1024,
        }
    }
}

/// A single framed object record decoded from an INDD object stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InddObjectRecord {
    /// Unique object identifier within the container stream.
    pub object_id: u32,
    /// Class identifier describing the object schema.
    pub class_id: u32,
    /// Raw object payload bytes.
    pub payload: Vec<u8>,
}

/// Parsed INDD container snapshot containing the active master header and object records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InddDocument {
    /// Index of the selected active master page (`0` or `1`).
    pub active_master_index: usize,
    /// Decoded active master page header.
    pub master: InddMasterHeader,
    /// Contiguous framed object records decoded from the stream.
    pub objects: Vec<InddObjectRecord>,
}

fn read_u32_at(bytes: &[u8], offset: usize, endian: InddEndian) -> Result<u32, InddError> {
    let end = offset
        .checked_add(4)
        .ok_or(InddError::TruncatedObjectHeader { offset })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(InddError::TruncatedObjectHeader { offset })?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| InddError::TruncatedObjectHeader { offset })?;
    Ok(endian.decode_u32(arr))
}

fn parse_next_object(
    bytes: &[u8],
    offset: usize,
    endian: InddEndian,
    limits: &InddLimits,
) -> Result<(InddObjectRecord, usize), InddError> {
    let remaining = bytes
        .get(offset..)
        .ok_or(InddError::TruncatedObjectHeader { offset })?;

    if remaining.len() < OBJECT_RECORD_HEADER_BYTES {
        if OBJECT_RECORD_MAGIC.starts_with(remaining) || remaining.starts_with(&OBJECT_RECORD_MAGIC)
        {
            return Err(InddError::TruncatedObjectHeader { offset });
        }
        return Err(InddError::InvalidTrailingBytes { offset });
    }

    if !remaining.starts_with(&OBJECT_RECORD_MAGIC) {
        return Err(InddError::InvalidTrailingBytes { offset });
    }

    let object_id = read_u32_at(bytes, offset + 4, endian)?;
    let class_id = read_u32_at(bytes, offset + 8, endian)?;
    let payload_len_u32 = read_u32_at(bytes, offset + 12, endian)?;
    let payload_len =
        usize::try_from(payload_len_u32).map_err(|_| InddError::ObjectPayloadTooLarge {
            object_id,
            actual: usize::MAX,
            max: limits.max_object_payload_bytes,
        })?;

    if payload_len > limits.max_object_payload_bytes {
        return Err(InddError::ObjectPayloadTooLarge {
            object_id,
            actual: payload_len,
            max: limits.max_object_payload_bytes,
        });
    }

    let payload_start = offset
        .checked_add(OBJECT_RECORD_HEADER_BYTES)
        .ok_or(InddError::TruncatedObjectHeader { offset })?;
    let payload_end = payload_start
        .checked_add(payload_len)
        .filter(|&end| end <= bytes.len())
        .ok_or(InddError::TruncatedObjectPayload {
            object_id,
            expected: payload_len,
            available: bytes.len().saturating_sub(payload_start),
        })?;

    let payload_slice =
        bytes
            .get(payload_start..payload_end)
            .ok_or(InddError::TruncatedObjectPayload {
                object_id,
                expected: payload_len,
                available: bytes.len().saturating_sub(payload_start),
            })?;

    let record = InddObjectRecord {
        object_id,
        class_id,
        payload: payload_slice.to_vec(),
    };
    Ok((record, payload_end))
}

/// Parses an INDD container byte slice under strict [`InddLimits`].
pub fn parse_indd_bytes(bytes: &[u8], limits: &InddLimits) -> Result<InddDocument, InddError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(InddError::FileTooLarge {
            actual: bytes.len(),
            max: limits.max_file_bytes,
        });
    }
    if bytes.len() < DUAL_MASTER_BYTES {
        return Err(InddError::FileTooShort {
            actual: bytes.len(),
            min: DUAL_MASTER_BYTES,
        });
    }

    let page0 = bytes
        .get(..MASTER_PAGE_BYTES)
        .ok_or(InddError::FileTooShort {
            actual: bytes.len(),
            min: DUAL_MASTER_BYTES,
        })?;
    let page1 = bytes
        .get(MASTER_PAGE_BYTES..DUAL_MASTER_BYTES)
        .ok_or(InddError::FileTooShort {
            actual: bytes.len(),
            min: DUAL_MASTER_BYTES,
        })?;

    let (active_master_index, master) = select_active_master_page(page0, page1)?;

    if master.file_pages > limits.max_pages {
        return Err(InddError::TooManyPages {
            actual: master.file_pages,
            max: limits.max_pages,
        });
    }

    let mut objects = Vec::new();
    let mut offset = DUAL_MASTER_BYTES;

    while offset < bytes.len() {
        let remaining = bytes
            .get(offset..)
            .ok_or(InddError::InvalidTrailingBytes { offset })?;
        if remaining.first() == Some(&0) {
            if remaining.iter().all(|&b| b == 0) {
                break;
            }
            return Err(InddError::InvalidTrailingBytes { offset });
        }

        if objects.len() >= limits.max_objects {
            return Err(InddError::TooManyObjects {
                max: limits.max_objects,
            });
        }

        let (record, next_offset) =
            parse_next_object(bytes, offset, master.object_stream_endian, limits)?;
        objects.push(record);
        offset = next_offset;
    }

    Ok(InddDocument {
        active_master_index,
        master,
        objects,
    })
}

/// Builds a synthetic INDD container with two master pages and framed `IOBJ` records.
pub fn build_synthetic_indd(
    endian: InddEndian,
    seq0: u64,
    seq1: u64,
    objects: &[InddObjectRecord],
) -> Result<Vec<u8>, InddError> {
    let mut total_bytes: usize = DUAL_MASTER_BYTES;
    for obj in objects {
        let _ = u32::try_from(obj.payload.len()).map_err(|_| InddError::SyntheticSizeOverflow)?;
        let record_len = OBJECT_RECORD_HEADER_BYTES
            .checked_add(obj.payload.len())
            .ok_or(InddError::SyntheticSizeOverflow)?;
        total_bytes = total_bytes
            .checked_add(record_len)
            .ok_or(InddError::SyntheticSizeOverflow)?;
    }

    let file_pages_usize = total_bytes.div_ceil(MASTER_PAGE_BYTES);
    let file_pages =
        u32::try_from(file_pages_usize).map_err(|_| InddError::SyntheticSizeOverflow)?;

    let header0 = InddMasterHeader {
        document_type: INDD_DOCUMENT_MAGIC,
        endian,
        sequence_number: seq0,
        file_pages,
        object_stream_endian: endian,
    };
    let header1 = InddMasterHeader {
        document_type: INDD_DOCUMENT_MAGIC,
        endian,
        sequence_number: seq1,
        file_pages,
        object_stream_endian: endian,
    };

    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&encode_master_page(&header0));
    out.extend_from_slice(&encode_master_page(&header1));

    for obj in objects {
        let payload_len =
            u32::try_from(obj.payload.len()).map_err(|_| InddError::SyntheticSizeOverflow)?;
        out.extend_from_slice(&OBJECT_RECORD_MAGIC);
        out.extend_from_slice(&endian.encode_u32(obj.object_id));
        out.extend_from_slice(&endian.encode_u32(obj.class_id));
        out.extend_from_slice(&endian.encode_u32(payload_len));
        out.extend_from_slice(&obj.payload);
    }

    Ok(out)
}
