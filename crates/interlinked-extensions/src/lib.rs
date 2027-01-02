//! Ring-1 Sans-I/O extension store verification primitives:
//! - Reverse-domain `io.github.<owner>.<name>` package IDs pinned to numeric `repo_id`
//! - Display-text hardening against BiDi controls, zero-width spoofing, and mixed-script homoglyphs
//! - Fail-closed project plugin pin verification for export
//! - WCAG 2.1 contrast enforcement for theme palettes
//! - Hardened archive unpack validation (zip-bomb, symlink, path traversal, Windows devices, ADS)
//! - TUF 2-of-3 Ed25519 root quorum verification, 48-hour hold window, and immediate revocation

#![forbid(unsafe_code)]

pub mod manifest;
pub mod store;
pub mod theme;

pub use manifest::{
    ExtensionError, ExtensionKind, ExtensionManifest, PackageId, ProjectPluginPin, TrustTier,
    validate_safe_display_text, verify_pins_for_export,
};
pub use store::{
    ArchiveEntryMeta, ArchiveLimits, DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_UNCOMPRESSED_BYTES, HOLD_WINDOW_SECS, RevocationList, TufCatalogEntry,
    TufQuorumCatalog, TufRootSignature, is_hold_elapsed, validate_archive_unpack,
};
pub use theme::{Rgb8, ThemePalette, contrast_ratio, relative_luminance, validate_theme_wcag};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-extensions"
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use interlinked_crypto::{ed25519_public_key, ed25519_sign, sha256_bytes};

    use super::*;

    fn sample_dark_palette() -> ThemePalette {
        ThemePalette {
            name: "Midnight Slate".to_owned(),
            bg: Rgb8(15, 23, 42),
            surface: Rgb8(30, 41, 59),
            text_primary: Rgb8(248, 250, 252),
            text_secondary: Rgb8(203, 213, 225),
            accent: Rgb8(56, 189, 248),
            border: Rgb8(148, 163, 184),
        }
    }

    fn sample_archive_entry(path: &str, data: &[u8], compressed: u64) -> ArchiveEntryMeta {
        ArchiveEntryMeta {
            path: path.to_owned(),
            compressed_bytes: compressed,
            uncompressed_bytes: data.len() as u64,
            is_symlink: false,
            sha256: sha256_bytes(data),
        }
    }

    fn sample_quorum() -> ([[u8; 32]; 3], TufQuorumCatalog) {
        let seeds = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let keys = [
            ed25519_public_key(&seeds[0]),
            ed25519_public_key(&seeds[1]),
            ed25519_public_key(&seeds[2]),
        ];
        let catalog = TufQuorumCatalog::new(keys).expect("valid 2-of-3 quorum");
        (seeds, catalog)
    }

    #[test]
    fn crate_id_and_error_display_are_non_empty() {
        assert_eq!(crate_id(), "interlinked-extensions");
        assert!(!ExtensionError::RevokedDigest.to_string().is_empty());
        assert!(
            ExtensionError::ContrastViolation {
                pair: "accent/bg",
                ratio_thousandths: 2500,
                minimum_thousandths: 3000,
            }
            .to_string()
            .contains("2.500:1 < 3.000:1")
        );
    }

    #[test]
    fn package_id_validates_reverse_domain_and_repo_id() {
        let pid = PackageId::parse("io.github.acme-corp.solar_theme", 42_001).expect("valid");
        assert_eq!(pid.as_str(), "io.github.acme-corp.solar_theme");
        assert_eq!(pid.owner(), "acme-corp");
        assert_eq!(pid.name(), "solar_theme");
        assert_eq!(pid.repo_id(), 42_001);
        assert_eq!(pid.to_string(), "io.github.acme-corp.solar_theme");

        assert!(PackageId::parse("io.github.acme.theme", 0).is_err());
        assert!(PackageId::parse("com.github.acme.theme", 7).is_err());
        assert!(PackageId::parse("io.github.acme", 7).is_err());
        assert!(PackageId::parse("io.github.acme.theme.extra", 7).is_err());
        assert!(PackageId::parse("io.github.Acme.theme", 7).is_err());
        assert!(PackageId::parse("io.github.a--b.theme", 7).is_err());
        assert!(PackageId::parse("io.github.-acme.theme", 7).is_err());
        assert!(PackageId::parse("io.github.acme.-theme", 7).is_err());
    }

    #[test]
    fn display_text_rejects_bidi_zero_width_controls_and_homoglyphs() {
        assert!(validate_safe_display_text("Solarized Dark 2.0").is_ok());
        assert!(validate_safe_display_text("Café Noir").is_ok());
        assert!(validate_safe_display_text("Тёмная тема").is_ok());
        assert!(validate_safe_display_text("Σκούρο θέμα").is_ok());

        assert!(validate_safe_display_text("   ").is_err());
        assert!(validate_safe_display_text("safe\u{202E}evil").is_err());
        assert!(validate_safe_display_text("safe\u{2066}iso\u{2069}").is_err());
        assert!(validate_safe_display_text("safe\u{061C}alm").is_err());
        assert!(validate_safe_display_text("zero\u{200B}width").is_err());
        assert!(validate_safe_display_text("\u{FEFF}bom").is_err());
        assert!(validate_safe_display_text("line\nbreak").is_err());
        assert!(validate_safe_display_text("ansi\x1b[31mred").is_err());
        // Cyrillic 'а' (U+0430) mixed with Latin:
        assert!(validate_safe_display_text("p\u{0430}ypal").is_err());
        // Greek 'Α' (U+0391) mixed with Latin:
        assert!(validate_safe_display_text("\u{0391}pple").is_err());
    }

    #[test]
    fn manifest_and_export_pins_fail_closed() {
        let pid = PackageId::parse("io.github.interlinked.fmt", 99).expect("valid");
        let digest = sha256_bytes(b"entry-bytes");
        let mut digests = BTreeMap::new();
        digests.insert("plugin.wasm".to_owned(), digest);

        let manifest = ExtensionManifest {
            package_id: pid,
            display_name: "Formatter".to_owned(),
            version: "1.2.3".to_owned(),
            kind: ExtensionKind::PluginTransform,
            trust_tier: TrustTier::ReviewedThirdParty,
            entry_point: "plugin.wasm".to_owned(),
            file_digests: digests,
        };
        assert!(manifest.validate().is_ok());

        let pin = ProjectPluginPin {
            package_id: manifest.package_id.as_str().to_owned(),
            version: "1.2.3".to_owned(),
            sha256: digest,
        };
        let mut installed = BTreeMap::new();
        installed.insert(pin.package_id.clone(), digest);
        let empty_revoked = BTreeSet::new();
        assert!(
            verify_pins_for_export(std::slice::from_ref(&pin), &installed, &empty_revoked).is_ok()
        );

        // Missing installed pin refuses export.
        let empty_installed = BTreeMap::new();
        assert!(matches!(
            verify_pins_for_export(std::slice::from_ref(&pin), &empty_installed, &empty_revoked),
            Err(ExtensionError::MissingPinnedExtension { .. })
        ));

        // Digest mismatch refuses export.
        let mut mismatched = BTreeMap::new();
        mismatched.insert(pin.package_id.clone(), sha256_bytes(b"tampered"));
        assert!(matches!(
            verify_pins_for_export(std::slice::from_ref(&pin), &mismatched, &empty_revoked),
            Err(ExtensionError::PinDigestMismatch { .. })
        ));

        // Revoked digest refuses export immediately.
        let mut revoked = BTreeSet::new();
        revoked.insert(digest);
        assert!(matches!(
            verify_pins_for_export(&[pin], &installed, &revoked),
            Err(ExtensionError::RevokedExtension { .. })
        ));
    }

    #[test]
    fn wcag_luminance_contrast_and_palette_validation() {
        assert!((relative_luminance(Rgb8(0, 0, 0)) - 0.0).abs() < 1e-12);
        assert!((relative_luminance(Rgb8(255, 255, 255)) - 1.0).abs() < 1e-12);
        assert!((contrast_ratio(Rgb8(0, 0, 0), Rgb8(255, 255, 255)) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(Rgb8(42, 42, 42), Rgb8(42, 42, 42)) - 1.0).abs() < 1e-9);

        let palette = sample_dark_palette();
        assert!(validate_theme_wcag(&palette).is_ok());

        let mut bad_text = sample_dark_palette();
        bad_text.text_primary = Rgb8(50, 60, 80);
        assert!(matches!(
            validate_theme_wcag(&bad_text),
            Err(ExtensionError::ContrastViolation {
                pair: "text_primary/bg",
                ..
            })
        ));

        let mut bad_surface = sample_dark_palette();
        bad_surface.surface = Rgb8(220, 220, 220);
        assert!(matches!(
            validate_theme_wcag(&bad_surface),
            Err(ExtensionError::ContrastViolation {
                pair: "text_primary/surface",
                ..
            })
        ));

        let mut bad_secondary = sample_dark_palette();
        bad_secondary.text_secondary = Rgb8(60, 70, 90);
        assert!(matches!(
            validate_theme_wcag(&bad_secondary),
            Err(ExtensionError::ContrastViolation {
                pair: "text_secondary/bg",
                ..
            })
        ));

        let mut bad_accent = sample_dark_palette();
        bad_accent.accent = Rgb8(30, 40, 60);
        assert!(matches!(
            validate_theme_wcag(&bad_accent),
            Err(ExtensionError::ContrastViolation {
                pair: "accent/bg",
                ..
            })
        ));

        let mut bad_border = sample_dark_palette();
        bad_border.border = Rgb8(25, 35, 55);
        assert!(matches!(
            validate_theme_wcag(&bad_border),
            Err(ExtensionError::ContrastViolation {
                pair: "border/bg",
                ..
            })
        ));

        let mut bad_name = sample_dark_palette();
        bad_name.name = "Dark\u{202E}Theme".to_owned();
        assert!(matches!(
            validate_theme_wcag(&bad_name),
            Err(ExtensionError::UnsafeDisplayText(_))
        ));
    }

    #[test]
    fn archive_unpack_accepts_valid_and_rejects_bombs_and_symlinks() {
        let entry = sample_archive_entry("themes/dark.json", b"{\"ok\":true}", 11);
        let mut expected = BTreeMap::new();
        expected.insert(entry.path.clone(), entry.sha256);
        let limits = ArchiveLimits::default();
        assert!(validate_archive_unpack(std::slice::from_ref(&entry), &limits, &expected).is_ok());

        // Entry count limit.
        let tiny_count = ArchiveLimits {
            max_entries: 0,
            ..limits
        };
        assert!(matches!(
            validate_archive_unpack(std::slice::from_ref(&entry), &tiny_count, &expected),
            Err(ExtensionError::ArchiveEntryLimitExceeded { .. })
        ));

        // Total uncompressed size limit.
        let tiny_size = ArchiveLimits {
            max_uncompressed_bytes: 5,
            ..limits
        };
        assert!(matches!(
            validate_archive_unpack(std::slice::from_ref(&entry), &tiny_size, &expected),
            Err(ExtensionError::ArchiveSizeLimitExceeded { .. })
        ));

        // Zip-bomb compression ratio (> 100x).
        let bomb = ArchiveEntryMeta {
            path: "themes/dark.json".to_owned(),
            compressed_bytes: 10,
            uncompressed_bytes: 1001,
            is_symlink: false,
            sha256: entry.sha256,
        };
        assert!(matches!(
            validate_archive_unpack(&[bomb], &limits, &expected),
            Err(ExtensionError::ArchiveCompressionRatioExceeded { .. })
        ));

        // Symlink rejected.
        let mut symlink = entry;
        symlink.is_symlink = true;
        assert!(matches!(
            validate_archive_unpack(&[symlink], &limits, &expected),
            Err(ExtensionError::ArchiveSymlinkRejected { .. })
        ));
    }

    #[test]
    fn archive_unpack_rejects_unsafe_paths_and_digest_mismatches() {
        let limits = ArchiveLimits::default();
        let bad_paths = [
            "../escape.txt",
            "a/../b.txt",
            "/etc/passwd",
            "\\windows\\system.ini",
            "C:/evil.txt",
            "theme.json:ads",
            "CON",
            "sub/prn.txt",
            "AUX.json",
            "nul",
            "COM1.bin",
            "lpt9.txt",
            "a\\b.txt",
        ];
        for bad in bad_paths {
            let entry = sample_archive_entry(bad, b"x", 1);
            let mut expected = BTreeMap::new();
            expected.insert(bad.to_owned(), entry.sha256);
            assert!(
                matches!(
                    validate_archive_unpack(&[entry], &limits, &expected),
                    Err(ExtensionError::ArchiveUnsafePath { .. })
                ),
                "expected unsafe path rejection for '{bad}'"
            );
        }

        let entry = sample_archive_entry("manifest.json", b"payload", 7);
        let mut wrong_digest = BTreeMap::new();
        wrong_digest.insert("manifest.json".to_owned(), sha256_bytes(b"other"));
        assert!(matches!(
            validate_archive_unpack(std::slice::from_ref(&entry), &limits, &wrong_digest),
            Err(ExtensionError::ArchiveDigestMismatch { .. })
        ));

        let mut missing_file = BTreeMap::new();
        missing_file.insert("manifest.json".to_owned(), entry.sha256);
        missing_file.insert("extra.json".to_owned(), sha256_bytes(b"extra"));
        assert!(matches!(
            validate_archive_unpack(&[entry], &limits, &missing_file),
            Err(ExtensionError::ArchiveManifestFileSetMismatch { .. })
        ));
    }

    #[test]
    fn tuf_quorum_hold_window_and_revocation_enforced() {
        let (seeds, catalog) = sample_quorum();
        let entry = TufCatalogEntry {
            package_id: "io.github.interlinked.neon".to_owned(),
            version: "1.0.0".to_owned(),
            sha256: sha256_bytes(b"archive-v1"),
            published_unix: 1_700_000_000,
        };
        let entries = [entry.clone()];
        let payload = TufQuorumCatalog::canonical_catalog_bytes(&entries);
        assert_eq!(
            TufQuorumCatalog::catalog_digest(&entries),
            sha256_bytes(&payload)
        );

        let sig0 = TufRootSignature {
            key_index: 0,
            signature: ed25519_sign(&seeds[0], &payload),
        };
        let sig2 = TufRootSignature {
            key_index: 2,
            signature: ed25519_sign(&seeds[2], &payload),
        };

        // 2-of-3 distinct valid signatures succeed.
        assert!(catalog.verify_tuf_quorum(&entries, &[sig0, sig2]).is_ok());
        // 1-of-3 fails.
        assert!(matches!(
            catalog.verify_tuf_quorum(&entries, &[sig0]),
            Err(ExtensionError::QuorumVerificationFailed {
                valid: 1,
                required: 2
            })
        ));
        // Duplicate key index does not satisfy 2-of-3 quorum.
        assert!(matches!(
            catalog.verify_tuf_quorum(&entries, &[sig0, sig0]),
            Err(ExtensionError::QuorumVerificationFailed {
                valid: 1,
                required: 2
            })
        ));
        // Tampered entry invalidates signatures.
        let mut tampered = entry.clone();
        tampered.version = "1.0.1".to_owned();
        assert!(
            catalog
                .verify_tuf_quorum(&[tampered], &[sig0, sig2])
                .is_err()
        );

        // 48-hour hold window enforcement.
        assert_eq!(HOLD_WINDOW_SECS, 172_800);
        assert!(!is_hold_elapsed(&entry, entry.published_unix - 1));
        assert!(!is_hold_elapsed(
            &entry,
            entry.published_unix + HOLD_WINDOW_SECS - 1
        ));
        assert!(is_hold_elapsed(
            &entry,
            entry.published_unix + HOLD_WINDOW_SECS
        ));

        // Revocation immediately blocks even after hold window elapses.
        let mut revocations = RevocationList::new();
        assert!(
            catalog
                .check_installable(
                    &entry,
                    entry.published_unix + HOLD_WINDOW_SECS - 10,
                    &revocations
                )
                .is_err()
        );
        assert!(
            catalog
                .check_installable(
                    &entry,
                    entry.published_unix + HOLD_WINDOW_SECS,
                    &revocations
                )
                .is_ok()
        );
        revocations.revoke(entry.sha256);
        assert!(revocations.is_revoked(&entry.sha256));
        assert_eq!(
            catalog.check_installable(
                &entry,
                entry.published_unix + HOLD_WINDOW_SECS + 999,
                &revocations
            ),
            Err(ExtensionError::RevokedDigest)
        );
    }
}
