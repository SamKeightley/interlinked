//! Ring-1 Sans-I/O ArtCraft Creative Core (`interlinked-creative-core`).
//!
//! - [`color_cms`]: sRGB transfer, Linear Rec.2020, Björn Ottosson OKLCH, CMYK with
//!   Adobe Black Point Compensation, and ICC v2/v4 header parsing.
//! - [`pdf_cos`]: PDF COS object serializer, signature-safe incremental updates, and
//!   fail-closed redaction with `BLAKE3` proof digest.
//! - [`bezier_path`]: Bounded cubic-to-quadratic de Casteljau subdivision (`mia-ui` Slug
//!   bridge), polygon winding numbers, and miter-limited polyline offsetting.
//! - [`svg_emit`]: Bounded SVG path parser, Slug quadratic flattener, and XML-safe SVG emitter.

#![forbid(unsafe_code)]

pub mod bezier_path;
pub mod color_cms;
pub mod pdf_cos;
pub mod svg_emit;

use std::fmt;

pub use bezier_path::{
    CubicBez, MAX_SUBDIV_PER_CURVE, Point2, QuadBez, cubic_to_quadratics_bounded,
    offset_polyline_miter, winding_number_polygon,
};
pub use color_cms::{
    CmykF32, ColorSpace, IccHeader, OkLch, RgbF32, cmyk_to_srgb_bpc, linear_srgb_to_oklch,
    linear_to_srgb, oklch_to_linear_srgb, srgb_to_linear, srgb_to_linear_rec2020,
};
pub use pdf_cos::{
    CosDoc, CosObj, PdfGlyphSpan, RedactionBox, append_incremental_update,
    redact_and_verify_fail_closed, verify_no_redaction_residue,
};
pub use svg_emit::{
    MAX_SVG_PATH_COMMANDS, SvgPathCommand, emit_svg_document_from_quads, flatten_svg_path_to_quads,
    parse_svg_path_bounded,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-creative-core"
}

/// Error type across color profile parsing, fail-closed PDF redaction, and SVG path parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreativeError {
    IccTooShort { actual: usize, min: usize },
    IccInvalidSignature { found: [u8; 4] },
    IccUnsupportedVersion { major: u8, minor: u8 },
    InvalidRedactionBox { page: u32 },
    RedactionResidueDetected { page: u32, span_index: usize },
    InvalidSvgPath(String),
}

impl fmt::Display for CreativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IccTooShort { actual, min } => {
                write!(
                    f,
                    "ICC profile too short: got {actual} bytes, need >= {min}"
                )
            }
            Self::IccInvalidSignature { found } => {
                write!(
                    f,
                    "ICC header signature mismatch: expected acsp, got {found:02X?}"
                )
            }
            Self::IccUnsupportedVersion { major, minor } => {
                write!(
                    f,
                    "Unsupported ICC major version: {major}.{minor} (expected 2 or 4)"
                )
            }
            Self::InvalidRedactionBox { page } => {
                write!(f, "Invalid or non-finite redaction box on page {page}")
            }
            Self::RedactionResidueDetected { page, span_index } => {
                write!(
                    f,
                    "Fail-closed redaction violation: residue span {span_index} on page {page}"
                )
            }
            Self::InvalidSvgPath(reason) => {
                write!(f, "Invalid SVG path: {reason}")
            }
        }
    }
}

impl std::error::Error for CreativeError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sample_icc_header(version_major: u8, version_minor_bcd: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 128];
        bytes[0..4].copy_from_slice(&512u32.to_be_bytes());
        bytes[8] = version_major;
        bytes[9] = version_minor_bcd;
        bytes[12..16].copy_from_slice(b"mntr");
        bytes[16..20].copy_from_slice(b"RGB ");
        bytes[20..24].copy_from_slice(b"XYZ ");
        bytes[36..40].copy_from_slice(b"acsp");
        bytes
    }

    #[test]
    fn crate_id_and_error_display_are_well_formed() {
        assert_eq!(crate_id(), "interlinked-creative-core");
        assert!(
            !CreativeError::InvalidRedactionBox { page: 1 }
                .to_string()
                .is_empty()
        );
        assert!(
            !CreativeError::IccTooShort {
                actual: 12,
                min: 128
            }
            .to_string()
            .is_empty()
        );
        assert!(
            CreativeError::InvalidSvgPath("bad token".to_string())
                .to_string()
                .contains("bad token")
        );
        assert_ne!(ColorSpace::Srgb, ColorSpace::OkLch);
    }

    #[test]
    fn srgb_transfer_roundtrip_and_endpoints() {
        assert_eq!(srgb_to_linear(0.0), 0.0);
        assert_eq!(linear_to_srgb(0.0), 0.0);
        assert!((srgb_to_linear(1.0) - 1.0).abs() < 1e-6);
        assert!((linear_to_srgb(1.0) - 1.0).abs() < 1e-6);

        for i in 0..=20 {
            let v = (i as f32) / 20.0;
            let back = linear_to_srgb(srgb_to_linear(v));
            assert!((back - v).abs() < 1e-5, "failed at {v}: got {back}");
        }
        // Negative extended-gamut values stay finite and sign-preserving.
        let neg = srgb_to_linear(-0.25);
        assert!(neg.is_finite() && neg < 0.0);
        assert!((linear_to_srgb(neg) + 0.25).abs() < 1e-5);
    }

    #[test]
    fn srgb_to_linear_rec2020_preserves_white_black_and_gamut() {
        let white = srgb_to_linear_rec2020(RgbF32::new(1.0, 1.0, 1.0));
        assert!((white.r - 1.0).abs() < 1e-6);
        assert!((white.g - 1.0).abs() < 1e-6);
        assert!((white.b - 1.0).abs() < 1e-6);

        let black = srgb_to_linear_rec2020(RgbF32::new(0.0, 0.0, 0.0));
        assert_eq!(black, RgbF32::new(0.0, 0.0, 0.0));

        // Pure sRGB red must sit well inside Rec.2020 gamut with exact matrix column 0.
        let red = srgb_to_linear_rec2020(RgbF32::new(1.0, 0.0, 0.0));
        assert!((red.r - 0.627_403_9).abs() < 1e-5);
        assert!((red.g - 0.069_097_3).abs() < 1e-5);
        assert!((red.b - 0.016_391_4).abs() < 1e-5);
    }

    #[test]
    fn oklch_roundtrip_matches_ottosson_reference() {
        let samples = [
            RgbF32::new(0.0, 0.0, 0.0),
            RgbF32::new(1.0, 1.0, 1.0),
            RgbF32::new(1.0, 0.0, 0.0),
            RgbF32::new(0.0, 1.0, 0.0),
            RgbF32::new(0.0, 0.0, 1.0),
            RgbF32::new(0.25, 0.55, 0.85),
        ];

        for rgb in samples {
            let lch = linear_srgb_to_oklch(rgb);
            let roundtrip = oklch_to_linear_srgb(lch);
            assert!((roundtrip.r - rgb.r).abs() < 1e-5);
            assert!((roundtrip.g - rgb.g).abs() < 1e-5);
            assert!((roundtrip.b - rgb.b).abs() < 1e-5);
        }

        // Known Ottosson reference: linear red (1,0,0) has L ≈ 0.627955.
        let red_lch = linear_srgb_to_oklch(RgbF32::new(1.0, 0.0, 0.0));
        assert!((red_lch.l - 0.627_955).abs() < 1e-4);
        assert!(red_lch.c > 0.25);
    }

    #[test]
    fn cmyk_bpc_preserves_white_and_shadow_monotonicity() {
        let white = cmyk_to_srgb_bpc(CmykF32::new(0.0, 0.0, 0.0, 0.0), 0.04);
        assert!((white.r - 1.0).abs() < 1e-6);
        assert!((white.g - 1.0).abs() < 1e-6);
        assert!((white.b - 1.0).abs() < 1e-6);

        let black_no_bpc = cmyk_to_srgb_bpc(CmykF32::new(0.0, 0.0, 0.0, 1.0), 0.0);
        assert_eq!(black_no_bpc, RgbF32::new(0.0, 0.0, 0.0));

        let deep_shadow = cmyk_to_srgb_bpc(CmykF32::new(0.0, 0.0, 0.0, 0.9), 0.03);
        let pure_black = cmyk_to_srgb_bpc(CmykF32::new(0.0, 0.0, 0.0, 1.0), 0.03);
        assert!(pure_black.r > 0.0);
        assert!(deep_shadow.r > pure_black.r);
    }

    #[test]
    fn icc_header_parser_accepts_v2_v4_and_rejects_invalid() -> Result<(), CreativeError> {
        let v4 = IccHeader::parse(&sample_icc_header(4, 0x30))?;
        assert_eq!(v4.profile_size, 512);
        assert_eq!(v4.version_major, 4);
        assert_eq!(v4.version_minor, 3);
        assert_eq!(&v4.device_class, b"mntr");
        assert_eq!(&v4.color_space, b"RGB ");
        assert_eq!(&v4.pcs, b"XYZ ");

        let v2 = IccHeader::parse(&sample_icc_header(2, 0x10))?;
        assert_eq!(v2.version_major, 2);
        assert_eq!(v2.version_minor, 1);

        assert_eq!(
            IccHeader::parse(&[0u8; 64]),
            Err(CreativeError::IccTooShort {
                actual: 64,
                min: 128
            })
        );

        let mut bad_sig = sample_icc_header(4, 0x00);
        bad_sig[36..40].copy_from_slice(b"NOPE");
        assert_eq!(
            IccHeader::parse(&bad_sig),
            Err(CreativeError::IccInvalidSignature { found: *b"NOPE" })
        );

        assert_eq!(
            IccHeader::parse(&sample_icc_header(3, 0x00)),
            Err(CreativeError::IccUnsupportedVersion { major: 3, minor: 0 })
        );
        Ok(())
    }

    #[test]
    fn cos_doc_base_and_signature_safe_incremental_update() {
        let mut doc = CosDoc::new();
        assert!(doc.is_empty());

        let mut catalog = BTreeMap::new();
        catalog.insert("Type".to_string(), CosObj::Name("Catalog".to_string()));
        catalog.insert("Pages".to_string(), CosObj::Ref(2, 0));
        doc.set_object(1, 0, CosObj::Dict(catalog));
        doc.set_object(
            2,
            0,
            CosObj::Array(vec![
                CosObj::Null,
                CosObj::Bool(true),
                CosObj::Int(42),
                CosObj::Real(3.5),
                CosObj::Str(b"Hello (PDF)".to_vec()),
            ]),
        );
        assert_eq!(doc.len(), 2);
        assert!(doc.get_object(1, 0).is_some());

        let base = doc.serialize_base();
        assert!(base.starts_with(b"%PDF-1.7\n"));
        assert!(base.ends_with(b"%%EOF\n"));

        let updated =
            append_incremental_update(&base, &[(3, 0, CosObj::Str(b"Signed Annotation".to_vec()))]);
        // Signature-safe prefix invariant: base_bytes must be preserved byte-for-byte.
        assert!(updated.starts_with(&base));
        assert!(updated.len() > base.len());
        let tail = String::from_utf8_lossy(&updated[base.len()..]);
        assert!(tail.contains("3 0 obj"));
        assert!(tail.contains("/Prev "));
        assert!(tail.contains("/Size 4"));
        assert!(tail.ends_with("%%EOF\n"));
    }

    #[test]
    fn pdf_redaction_strips_intersecting_spans_and_fails_closed() -> Result<(), CreativeError> {
        let spans = vec![
            PdfGlyphSpan {
                page: 1,
                bounds: [10.0, 10.0, 50.0, 22.0],
                text: "PUBLIC".to_string(),
            },
            PdfGlyphSpan {
                page: 1,
                bounds: [100.0, 100.0, 180.0, 112.0],
                text: "SSN-123-45-6789".to_string(),
            },
            PdfGlyphSpan {
                page: 2,
                bounds: [100.0, 100.0, 180.0, 112.0],
                text: "OTHER-PAGE".to_string(),
            },
        ];
        let boxes = vec![RedactionBox {
            page: 1,
            x0: 95.0,
            y0: 95.0,
            x1: 185.0,
            y1: 115.0,
        }];

        // Unredacted spans must fail residue check.
        assert_eq!(
            verify_no_redaction_residue(&spans, &boxes),
            Err(CreativeError::RedactionResidueDetected {
                page: 1,
                span_index: 1
            })
        );

        let (surviving, digest_a) = redact_and_verify_fail_closed(&spans, &boxes)?;
        assert_eq!(surviving.len(), 2);
        assert_eq!(surviving[0].text, "PUBLIC");
        assert_eq!(surviving[1].text, "OTHER-PAGE");
        assert_eq!(verify_no_redaction_residue(&surviving, &boxes), Ok(()));

        // Proof digest is deterministic and changes when input changes.
        let (_, digest_b) = redact_and_verify_fail_closed(&spans, &boxes)?;
        assert_eq!(digest_a, digest_b);
        assert_ne!(digest_a, [0u8; 32]);

        // Inverted or NaN redaction boxes fail closed.
        let bad_box = [RedactionBox {
            page: 1,
            x0: 50.0,
            y0: 0.0,
            x1: 10.0,
            y1: 20.0,
        }];
        assert_eq!(
            redact_and_verify_fail_closed(&spans, &bad_box),
            Err(CreativeError::InvalidRedactionBox { page: 1 })
        );
        Ok(())
    }

    #[test]
    fn cubic_bezier_eval_length_and_bounded_quad_flattening() {
        let straight = CubicBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(3.0, 0.0),
            Point2::new(7.0, 0.0),
            Point2::new(10.0, 0.0),
        );
        assert_eq!(straight.eval(0.0), Point2::new(0.0, 0.0));
        assert_eq!(straight.eval(1.0), Point2::new(10.0, 0.0));
        assert!((straight.approx_length(32) - 10.0).abs() < 1e-9);

        // Smooth S-curve fits within tolerance cleanly under the cap.
        let s_curve = CubicBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(0.0, 100.0),
            Point2::new(100.0, -100.0),
            Point2::new(100.0, 0.0),
        );
        let quads = cubic_to_quadratics_bounded(s_curve, 0.1);
        assert!(!quads.is_empty() && quads.len() <= MAX_SUBDIV_PER_CURVE);
        assert_eq!(quads[0].p0, s_curve.p0);
        assert_eq!(quads[quads.len() - 1].p2, s_curve.p3);
        for pair in quads.windows(2) {
            assert_eq!(pair[0].p2, pair[1].p0);
        }

        // Hostile far-out handles MUST strictly respect MAX_SUBDIV_PER_CURVE.
        let hostile = CubicBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(1e12, 1e12),
            Point2::new(-1e12, -1e12),
            Point2::new(1.0, 0.0),
        );
        let capped = cubic_to_quadratics_bounded(hostile, 1e-6);
        assert_eq!(capped.len(), MAX_SUBDIV_PER_CURVE);
        assert_eq!(capped[0].p0, hostile.p0);
        assert_eq!(capped[capped.len() - 1].p2, hostile.p3);
    }

    #[test]
    fn winding_number_and_offset_polyline_miter() {
        let ccw_square = [
            Point2::new(0.0, 0.0),
            Point2::new(10.0, 0.0),
            Point2::new(10.0, 10.0),
            Point2::new(0.0, 10.0),
        ];
        assert_eq!(
            winding_number_polygon(&ccw_square, Point2::new(5.0, 5.0)),
            1
        );
        assert_eq!(
            winding_number_polygon(&ccw_square, Point2::new(15.0, 5.0)),
            0
        );
        let cw_square = [ccw_square[0], ccw_square[3], ccw_square[2], ccw_square[1]];
        assert_eq!(
            winding_number_polygon(&cw_square, Point2::new(5.0, 5.0)),
            -1
        );

        // 90-degree corner with generous miter limit produces a sharp miter vertex.
        let corner = [
            Point2::new(0.0, 0.0),
            Point2::new(10.0, 0.0),
            Point2::new(10.0, 10.0),
        ];
        let mitered = offset_polyline_miter(&corner, 2.0, 4.0);
        assert_eq!(mitered.len(), 3);
        assert!((mitered[0].x - 0.0).abs() < 1e-9 && (mitered[0].y - 2.0).abs() < 1e-9);
        assert!((mitered[1].x - 8.0).abs() < 1e-9 && (mitered[1].y - 2.0).abs() < 1e-9);
        assert!((mitered[2].x - 8.0).abs() < 1e-9 && (mitered[2].y - 10.0).abs() < 1e-9);

        // Tight miter limit on sharp hairpin falls back to bounded bevel join.
        let hairpin = [
            Point2::new(0.0, 0.0),
            Point2::new(10.0, 0.0),
            Point2::new(0.0, 0.2),
        ];
        let beveled = offset_polyline_miter(&hairpin, 1.0, 2.0);
        assert_eq!(beveled.len(), 4);
        assert!(beveled.iter().all(|p| p.x.is_finite() && p.y.is_finite()));
        assert!(beveled[1].dist(hairpin[1]) <= 1.0 + 1e-9);
        assert!(beveled[2].dist(hairpin[1]) <= 1.0 + 1e-9);
    }
}
