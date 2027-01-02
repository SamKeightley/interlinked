//! Dual master page header parser and encoder for INDD containers.

use crate::InddError;

/// Canonical 16-byte INDD container format GUID at byte offset 0.
pub const INDD_GUID: [u8; 16] = [
    0x06, 0x06, 0xED, 0xF5, 0xD8, 0x1D, 0x46, 0xE5, 0xBD, 0x31, 0xEF, 0xE7, 0xFE, 0x74, 0xB7, 0x1D,
];

/// Canonical 8-byte document type tag at byte offset 16.
pub const INDD_DOCUMENT_MAGIC: [u8; 8] = *b"DOCUMENT";

/// Fixed size of a single INDD master page in bytes.
pub const MASTER_PAGE_BYTES: usize = 4096;

/// Combined size of the two alternating master pages in bytes.
pub const DUAL_MASTER_BYTES: usize = MASTER_PAGE_BYTES * 2;

const OFFSET_GUID: usize = 0;
const OFFSET_DOCUMENT_MAGIC: usize = 16;
const OFFSET_ENDIAN: usize = 24;
const OFFSET_SEQUENCE_NUMBER: usize = 264;
const OFFSET_FILE_PAGES: usize = 280;
const OFFSET_OBJECT_STREAM_ENDIAN: usize = 284;

/// Byte order marker encoded in INDD master page headers and object streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InddEndian {
    /// Little-endian byte order (wire marker `1`).
    Little,
    /// Big-endian byte order (wire marker `2`).
    Big,
}

impl InddEndian {
    /// Decodes a wire byte order marker (`1` = little-endian, `2` = big-endian).
    pub const fn from_byte(byte: u8) -> Result<Self, InddError> {
        match byte {
            1 => Ok(Self::Little),
            2 => Ok(Self::Big),
            other => Err(InddError::InvalidEndianByte(other)),
        }
    }

    /// Encodes the byte order as its wire marker (`1` = little-endian, `2` = big-endian).
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Little => 1,
            Self::Big => 2,
        }
    }

    /// Returns a lowercase label suitable for XML serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }

    /// Decodes a 32-bit unsigned integer using this byte order.
    pub const fn decode_u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    /// Decodes a 64-bit unsigned integer using this byte order.
    pub const fn decode_u64(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }

    /// Encodes a 32-bit unsigned integer using this byte order.
    pub const fn encode_u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    /// Encodes a 64-bit unsigned integer using this byte order.
    pub const fn encode_u64(self, value: u64) -> [u8; 8] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

/// Parsed fields of a 4096-byte INDD master page header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InddMasterHeader {
    /// 8-byte document type identifier (must equal `b"DOCUMENT"`).
    pub document_type: [u8; 8],
    /// Byte order for header numeric fields.
    pub endian: InddEndian,
    /// Monotonic save sequence counter used for active master page selection.
    pub sequence_number: u64,
    /// Total number of 4096-byte pages declared by the container.
    pub file_pages: u32,
    /// Byte order used by the framed object stream following the dual master pages.
    pub object_stream_endian: InddEndian,
}

fn read_fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], InddError> {
    let end = offset
        .checked_add(N)
        .ok_or(InddError::InvalidMasterPageLength {
            actual: bytes.len(),
            expected: MASTER_PAGE_BYTES,
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(InddError::InvalidMasterPageLength {
            actual: bytes.len(),
            expected: MASTER_PAGE_BYTES,
        })?;
    slice
        .try_into()
        .map_err(|_| InddError::InvalidMasterPageLength {
            actual: bytes.len(),
            expected: MASTER_PAGE_BYTES,
        })
}

/// Parses and validates a single 4096-byte INDD master page.
pub fn parse_master_page(page: &[u8]) -> Result<InddMasterHeader, InddError> {
    if page.len() != MASTER_PAGE_BYTES {
        return Err(InddError::InvalidMasterPageLength {
            actual: page.len(),
            expected: MASTER_PAGE_BYTES,
        });
    }

    let guid = read_fixed::<16>(page, OFFSET_GUID)?;
    if guid != INDD_GUID {
        return Err(InddError::InvalidGuid);
    }

    let document_type = read_fixed::<8>(page, OFFSET_DOCUMENT_MAGIC)?;
    if document_type != INDD_DOCUMENT_MAGIC {
        return Err(InddError::InvalidDocumentMagic);
    }

    let endian_byte = read_fixed::<1>(page, OFFSET_ENDIAN)?[0];
    let endian = InddEndian::from_byte(endian_byte)?;

    let seq_bytes = read_fixed::<8>(page, OFFSET_SEQUENCE_NUMBER)?;
    let sequence_number = endian.decode_u64(seq_bytes);

    let pages_bytes = read_fixed::<4>(page, OFFSET_FILE_PAGES)?;
    let file_pages = endian.decode_u32(pages_bytes);

    let obj_endian_byte = read_fixed::<1>(page, OFFSET_OBJECT_STREAM_ENDIAN)?[0];
    let object_stream_endian = InddEndian::from_byte(obj_endian_byte)?;

    Ok(InddMasterHeader {
        document_type,
        endian,
        sequence_number,
        file_pages,
        object_stream_endian,
    })
}

/// Encodes an [`InddMasterHeader`] into a 4096-byte INDD master page.
pub fn encode_master_page(header: &InddMasterHeader) -> [u8; MASTER_PAGE_BYTES] {
    let mut page = [0u8; MASTER_PAGE_BYTES];
    page[OFFSET_GUID..OFFSET_GUID + 16].copy_from_slice(&INDD_GUID);
    page[OFFSET_DOCUMENT_MAGIC..OFFSET_DOCUMENT_MAGIC + 8].copy_from_slice(&header.document_type);
    page[OFFSET_ENDIAN] = header.endian.to_byte();
    page[OFFSET_SEQUENCE_NUMBER..OFFSET_SEQUENCE_NUMBER + 8]
        .copy_from_slice(&header.endian.encode_u64(header.sequence_number));
    page[OFFSET_FILE_PAGES..OFFSET_FILE_PAGES + 4]
        .copy_from_slice(&header.endian.encode_u32(header.file_pages));
    page[OFFSET_OBJECT_STREAM_ENDIAN] = header.object_stream_endian.to_byte();
    page
}

/// Selects the active master page between page 0 and page 1.
///
/// - When both master pages parse cleanly, selects the page with strictly higher
///   `sequence_number` (ties pick page `0`).
/// - When only one master page parses cleanly, fails over to the valid page.
/// - When both fail, returns [`InddError::BothMasterPagesInvalid`].
pub fn select_active_master_page(
    page0: &[u8],
    page1: &[u8],
) -> Result<(usize, InddMasterHeader), InddError> {
    match (parse_master_page(page0), parse_master_page(page1)) {
        (Ok(h0), Ok(h1)) => {
            if h1.sequence_number > h0.sequence_number {
                Ok((1, h1))
            } else {
                Ok((0, h0))
            }
        }
        (Ok(h0), Err(_)) => Ok((0, h0)),
        (Err(_), Ok(h1)) => Ok((1, h1)),
        (Err(_), Err(_)) => Err(InddError::BothMasterPagesInvalid),
    }
}
