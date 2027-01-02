//! Zero-dependency Sans-I/O INDD container parser and clean-room IDML XML emitter.

#![forbid(unsafe_code)]

use std::fmt;

pub mod container;
pub mod header;
pub mod idml_xml;

pub use container::{
    InddDocument, InddLimits, InddObjectRecord, OBJECT_RECORD_HEADER_BYTES, OBJECT_RECORD_MAGIC,
    build_synthetic_indd, parse_indd_bytes,
};
pub use header::{
    DUAL_MASTER_BYTES, INDD_DOCUMENT_MAGIC, INDD_GUID, InddEndian, InddMasterHeader,
    MASTER_PAGE_BYTES, encode_master_page, parse_master_page, select_active_master_page,
};
pub use idml_xml::{
    IDML_CLEAN_MIMETYPE, emit_idml_container_xml, emit_idml_designmap, emit_idml_package_manifest,
    emit_idml_story_xml, escape_xml, sanitize_story_filename_id,
};

/// Returns the canonical crate identifier.
pub const fn crate_id() -> &'static str {
    "interlinked-codec-indd"
}

/// Errors produced while parsing or encoding INDD containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InddError {
    /// A master page slice did not match the required 4096-byte length.
    InvalidMasterPageLength { actual: usize, expected: usize },
    /// Master page byte offset `0..16` did not match [`INDD_GUID`].
    InvalidGuid,
    /// Master page byte offset `16..24` did not match [`INDD_DOCUMENT_MAGIC`].
    InvalidDocumentMagic,
    /// Endian marker byte was neither `1` (little) nor `2` (big).
    InvalidEndianByte(u8),
    /// Neither master page 0 nor master page 1 passed validation.
    BothMasterPagesInvalid,
    /// Input buffer was shorter than the 8192-byte dual master header region.
    FileTooShort { actual: usize, min: usize },
    /// Input buffer exceeded [`InddLimits::max_file_bytes`].
    FileTooLarge { actual: usize, max: usize },
    /// Active master page declared more pages than [`InddLimits::max_pages`].
    TooManyPages { actual: u32, max: u32 },
    /// Stream contained more object records than [`InddLimits::max_objects`].
    TooManyObjects { max: usize },
    /// A framed object payload exceeded [`InddLimits::max_object_payload_bytes`].
    ObjectPayloadTooLarge {
        object_id: u32,
        actual: usize,
        max: usize,
    },
    /// A framed object record header was truncated before 16 bytes.
    TruncatedObjectHeader { offset: usize },
    /// A framed object record payload was truncated before its declared length.
    TruncatedObjectPayload {
        object_id: u32,
        expected: usize,
        available: usize,
    },
    /// Unexpected non-zero bytes were encountered in the object stream.
    InvalidTrailingBytes { offset: usize },
    /// Synthetic container construction overflowed integer or length bounds.
    SyntheticSizeOverflow,
}

impl fmt::Display for InddError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMasterPageLength { actual, expected } => {
                write!(
                    f,
                    "invalid master page length: got {actual} bytes, expected {expected}"
                )
            }
            Self::InvalidGuid => write!(f, "invalid INDD container GUID"),
            Self::InvalidDocumentMagic => write!(f, "invalid INDD DOCUMENT magic"),
            Self::InvalidEndianByte(byte) => write!(f, "invalid INDD endian marker byte: {byte}"),
            Self::BothMasterPagesInvalid => {
                write!(f, "both INDD master pages failed validation")
            }
            Self::FileTooShort { actual, min } => {
                write!(f, "INDD input too short: got {actual} bytes, minimum {min}")
            }
            Self::FileTooLarge { actual, max } => {
                write!(
                    f,
                    "INDD input exceeds limit: got {actual} bytes, maximum {max}"
                )
            }
            Self::TooManyPages { actual, max } => {
                write!(
                    f,
                    "INDD page count exceeds limit: got {actual} pages, maximum {max}"
                )
            }
            Self::TooManyObjects { max } => {
                write!(f, "INDD object count exceeds limit: maximum {max}")
            }
            Self::ObjectPayloadTooLarge {
                object_id,
                actual,
                max,
            } => write!(
                f,
                "INDD object {object_id} payload too large: got {actual} bytes, maximum {max}"
            ),
            Self::TruncatedObjectHeader { offset } => {
                write!(f, "truncated INDD object header at byte offset {offset}")
            }
            Self::TruncatedObjectPayload {
                object_id,
                expected,
                available,
            } => write!(
                f,
                "truncated INDD object {object_id} payload: expected {expected} bytes, got {available}"
            ),
            Self::InvalidTrailingBytes { offset } => {
                write!(
                    f,
                    "unexpected non-zero trailing bytes in INDD stream at offset {offset}"
                )
            }
            Self::SyntheticSizeOverflow => {
                write!(f, "synthetic INDD container size overflowed bounds")
            }
        }
    }
}

impl std::error::Error for InddError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_objects() -> Vec<InddObjectRecord> {
        vec![
            InddObjectRecord {
                object_id: 10,
                class_id: 0x0102,
                payload: b"alpha".to_vec(),
            },
            InddObjectRecord {
                object_id: 20,
                class_id: 0x0304,
                payload: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42],
            },
            InddObjectRecord {
                object_id: 30,
                class_id: 0x0506,
                payload: Vec::new(),
            },
        ]
    }

    #[test]
    fn crate_id_matches_package_name() {
        assert_eq!(crate_id(), "interlinked-codec-indd");
    }

    #[test]
    fn round_trip_little_endian_and_zero_padding() -> Result<(), InddError> {
        let objects = sample_objects();
        let mut bytes = build_synthetic_indd(InddEndian::Little, 7, 12, &objects)?;
        bytes.extend_from_slice(&[0u8; 64]);

        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;
        assert_eq!(doc.active_master_index, 1);
        assert_eq!(doc.master.document_type, INDD_DOCUMENT_MAGIC);
        assert_eq!(doc.master.endian, InddEndian::Little);
        assert_eq!(doc.master.object_stream_endian, InddEndian::Little);
        assert_eq!(doc.master.sequence_number, 12);
        assert_eq!(doc.master.file_pages, 3);
        assert_eq!(doc.objects, objects);
        Ok(())
    }

    #[test]
    fn round_trip_big_endian() -> Result<(), InddError> {
        let objects = sample_objects();
        let bytes = build_synthetic_indd(InddEndian::Big, 99, 42, &objects)?;

        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;
        assert_eq!(doc.active_master_index, 0);
        assert_eq!(doc.master.endian, InddEndian::Big);
        assert_eq!(doc.master.object_stream_endian, InddEndian::Big);
        assert_eq!(doc.master.sequence_number, 99);
        assert_eq!(doc.objects, objects);
        Ok(())
    }

    #[test]
    fn dual_master_selection_and_failover() -> Result<(), InddError> {
        // Higher sequence number wins.
        let bytes_p1 = build_synthetic_indd(InddEndian::Little, 5, 9, &[])?;
        let (idx, hdr) = select_active_master_page(
            &bytes_p1[..MASTER_PAGE_BYTES],
            &bytes_p1[MASTER_PAGE_BYTES..DUAL_MASTER_BYTES],
        )?;
        assert_eq!(idx, 1);
        assert_eq!(hdr.sequence_number, 9);

        // Tie picks page 0.
        let bytes_tie = build_synthetic_indd(InddEndian::Little, 42, 42, &[])?;
        let (idx, hdr) = select_active_master_page(
            &bytes_tie[..MASTER_PAGE_BYTES],
            &bytes_tie[MASTER_PAGE_BYTES..DUAL_MASTER_BYTES],
        )?;
        assert_eq!(idx, 0);
        assert_eq!(hdr.sequence_number, 42);

        // Corrupt page 0 fails over to page 1.
        let mut corrupt_p0 = build_synthetic_indd(InddEndian::Little, 100, 10, &[])?;
        corrupt_p0[0] ^= 0xFF;
        let doc = parse_indd_bytes(&corrupt_p0, &InddLimits::default())?;
        assert_eq!(doc.active_master_index, 1);
        assert_eq!(doc.master.sequence_number, 10);

        // Corrupt page 1 fails over to page 0.
        let mut corrupt_p1 = build_synthetic_indd(InddEndian::Big, 10, 100, &[])?;
        corrupt_p1[MASTER_PAGE_BYTES + 16] = b'X';
        let doc = parse_indd_bytes(&corrupt_p1, &InddLimits::default())?;
        assert_eq!(doc.active_master_index, 0);
        assert_eq!(doc.master.sequence_number, 10);

        Ok(())
    }

    #[test]
    fn mixed_header_and_object_stream_endianness() -> Result<(), InddError> {
        let header = InddMasterHeader {
            document_type: INDD_DOCUMENT_MAGIC,
            endian: InddEndian::Little,
            sequence_number: 5,
            file_pages: 3,
            object_stream_endian: InddEndian::Big,
        };
        let page = encode_master_page(&header);
        let mut bytes = Vec::with_capacity(DUAL_MASTER_BYTES + 20);
        bytes.extend_from_slice(&page);
        bytes.extend_from_slice(&page);
        bytes.extend_from_slice(&OBJECT_RECORD_MAGIC);
        bytes.extend_from_slice(&InddEndian::Big.encode_u32(77));
        bytes.extend_from_slice(&InddEndian::Big.encode_u32(88));
        bytes.extend_from_slice(&InddEndian::Big.encode_u32(4));
        bytes.extend_from_slice(b"test");

        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;
        assert_eq!(doc.master.endian, InddEndian::Little);
        assert_eq!(doc.master.object_stream_endian, InddEndian::Big);
        assert_eq!(doc.objects.len(), 1);
        assert_eq!(doc.objects[0].object_id, 77);
        assert_eq!(doc.objects[0].class_id, 88);
        assert_eq!(doc.objects[0].payload, b"test");
        Ok(())
    }

    #[test]
    fn master_page_validation_rejects_malformed_headers() -> Result<(), InddError> {
        let base = build_synthetic_indd(InddEndian::Little, 1, 2, &[])?;
        let valid_page = &base[..MASTER_PAGE_BYTES];

        // Wrong page length.
        assert_eq!(
            parse_master_page(&valid_page[..100]),
            Err(InddError::InvalidMasterPageLength {
                actual: 100,
                expected: MASTER_PAGE_BYTES,
            })
        );

        // Bad GUID.
        let mut bad_guid = valid_page.to_vec();
        bad_guid[15] ^= 0x01;
        assert_eq!(parse_master_page(&bad_guid), Err(InddError::InvalidGuid));

        // Bad DOCUMENT magic.
        let mut bad_magic = valid_page.to_vec();
        bad_magic[20] = b'Z';
        assert_eq!(
            parse_master_page(&bad_magic),
            Err(InddError::InvalidDocumentMagic)
        );

        // Bad header endian byte.
        let mut bad_endian = valid_page.to_vec();
        bad_endian[24] = 9;
        assert_eq!(
            parse_master_page(&bad_endian),
            Err(InddError::InvalidEndianByte(9))
        );

        // Bad object stream endian byte.
        let mut bad_obj_endian = valid_page.to_vec();
        bad_obj_endian[284] = 0;
        assert_eq!(
            parse_master_page(&bad_obj_endian),
            Err(InddError::InvalidEndianByte(0))
        );

        Ok(())
    }

    #[test]
    fn hostile_container_inputs_are_rejected() -> Result<(), InddError> {
        let default_limits = InddLimits::default();

        // Too short.
        let short = vec![0u8; DUAL_MASTER_BYTES - 1];
        assert_eq!(
            parse_indd_bytes(&short, &default_limits),
            Err(InddError::FileTooShort {
                actual: DUAL_MASTER_BYTES - 1,
                min: DUAL_MASTER_BYTES,
            })
        );

        // Exceeds max_file_bytes.
        let valid = build_synthetic_indd(InddEndian::Little, 1, 2, &sample_objects())?;
        let tight_file = InddLimits {
            max_file_bytes: valid.len() - 1,
            ..default_limits
        };
        assert_eq!(
            parse_indd_bytes(&valid, &tight_file),
            Err(InddError::FileTooLarge {
                actual: valid.len(),
                max: valid.len() - 1,
            })
        );

        // Both master pages corrupt.
        let mut both_corrupt = build_synthetic_indd(InddEndian::Little, 1, 2, &[])?;
        both_corrupt[0] ^= 0xFF;
        both_corrupt[MASTER_PAGE_BYTES] ^= 0xFF;
        assert_eq!(
            parse_indd_bytes(&both_corrupt, &default_limits),
            Err(InddError::BothMasterPagesInvalid)
        );

        // Exceeds max_pages.
        let tight_pages = InddLimits {
            max_pages: 1,
            ..default_limits
        };
        assert_eq!(
            parse_indd_bytes(&valid, &tight_pages),
            Err(InddError::TooManyPages { actual: 3, max: 1 })
        );

        // Exceeds max_objects.
        let tight_objects = InddLimits {
            max_objects: 2,
            ..default_limits
        };
        assert_eq!(
            parse_indd_bytes(&valid, &tight_objects),
            Err(InddError::TooManyObjects { max: 2 })
        );

        // Exceeds max_object_payload_bytes.
        let tight_payload = InddLimits {
            max_object_payload_bytes: 5,
            ..default_limits
        };
        assert_eq!(
            parse_indd_bytes(&valid, &tight_payload),
            Err(InddError::ObjectPayloadTooLarge {
                object_id: 20,
                actual: 6,
                max: 5,
            })
        );

        // Truncated object payload.
        let mut trunc_payload = build_synthetic_indd(
            InddEndian::Little,
            1,
            2,
            &[InddObjectRecord {
                object_id: 7,
                class_id: 1,
                payload: b"abcdef".to_vec(),
            }],
        )?;
        trunc_payload.truncate(trunc_payload.len() - 2);
        assert_eq!(
            parse_indd_bytes(&trunc_payload, &default_limits),
            Err(InddError::TruncatedObjectPayload {
                object_id: 7,
                expected: 6,
                available: 4,
            })
        );

        // Truncated object header.
        let mut trunc_header = build_synthetic_indd(InddEndian::Little, 1, 2, &[])?;
        trunc_header.extend_from_slice(b"IOBJ\x01\x00");
        assert_eq!(
            parse_indd_bytes(&trunc_header, &default_limits),
            Err(InddError::TruncatedObjectHeader {
                offset: DUAL_MASTER_BYTES,
            })
        );

        // Non-zero trailing garbage immediately after dual master.
        let mut garbage = build_synthetic_indd(InddEndian::Little, 1, 2, &[])?;
        garbage.extend_from_slice(b"NOPE_GARBAGE_BYTES!!");
        assert_eq!(
            parse_indd_bytes(&garbage, &default_limits),
            Err(InddError::InvalidTrailingBytes {
                offset: DUAL_MASTER_BYTES,
            })
        );

        // Zero padding followed by non-zero byte.
        let mut zero_then_garbage = build_synthetic_indd(InddEndian::Little, 1, 2, &[])?;
        zero_then_garbage.extend_from_slice(&[0, 0, 0, 0x01]);
        assert_eq!(
            parse_indd_bytes(&zero_then_garbage, &default_limits),
            Err(InddError::InvalidTrailingBytes {
                offset: DUAL_MASTER_BYTES,
            })
        );

        Ok(())
    }

    #[test]
    fn xml_escaping_and_idml_emission() -> Result<(), InddError> {
        let raw = r#"A & B <tag attr="val"> 'single'"#;
        let escaped = escape_xml(raw);
        assert_eq!(
            escaped,
            "A &amp; B &lt;tag attr=&quot;val&quot;&gt; &apos;single&apos;"
        );

        let bytes = build_synthetic_indd(InddEndian::Little, 3, 8, &sample_objects())?;
        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;

        let designmap = emit_idml_designmap(&doc, &["u1", "a&b<1>"]);
        assert!(
            designmap
                .starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n")
        );
        assert!(designmap.contains("ActiveMasterIndex=\"1\""));
        assert!(designmap.contains("SequenceNumber=\"8\""));
        assert!(designmap.contains("FilePages=\"3\""));
        assert!(designmap.contains("Endian=\"little\""));
        assert!(designmap.contains("ObjectStreamEndian=\"little\""));
        assert!(designmap.contains("ObjectCount=\"3\""));
        assert!(designmap.contains("<idPkg:Story src=\"Stories/Story_u1.xml\"/>"));
        assert!(designmap.contains("<idPkg:Story src=\"Stories/Story_a&amp;b&lt;1&gt;.xml\"/>"));
        assert!(designmap.ends_with("</Document>\n"));

        let story_xml = emit_idml_story_xml("s\"1'", &["Hello & <world>", "Line '2' \"ok\""]);
        assert!(
            story_xml
                .starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n")
        );
        assert!(story_xml.contains("<Story Self=\"s&quot;1&apos;\">"));
        assert!(story_xml.contains("<Content>Hello &amp; &lt;world&gt;</Content>"));
        assert!(story_xml.contains("<Content>Line &apos;2&apos; &quot;ok&quot;</Content>"));
        assert!(story_xml.contains("<ParagraphStyleRange>"));
        assert!(story_xml.contains("<CharacterStyleRange>"));
        assert!(story_xml.ends_with("</idPkg:Story>\n"));

        Ok(())
    }

    #[test]
    fn error_display_messages_are_non_empty() {
        let errors = [
            InddError::InvalidMasterPageLength {
                actual: 1,
                expected: 4096,
            },
            InddError::InvalidGuid,
            InddError::InvalidDocumentMagic,
            InddError::InvalidEndianByte(9),
            InddError::BothMasterPagesInvalid,
            InddError::FileTooShort {
                actual: 10,
                min: 8192,
            },
            InddError::FileTooLarge {
                actual: 100,
                max: 50,
            },
            InddError::TooManyPages { actual: 9, max: 4 },
            InddError::TooManyObjects { max: 2 },
            InddError::ObjectPayloadTooLarge {
                object_id: 1,
                actual: 99,
                max: 10,
            },
            InddError::TruncatedObjectHeader { offset: 8192 },
            InddError::TruncatedObjectPayload {
                object_id: 1,
                expected: 10,
                available: 3,
            },
            InddError::InvalidTrailingBytes { offset: 8192 },
            InddError::SyntheticSizeOverflow,
        ];
        for err in errors {
            assert!(!err.to_string().is_empty());
        }
    }
}
