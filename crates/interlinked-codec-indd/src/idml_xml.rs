//! Minimal clean-room IDML XML and package manifest emitter (`mimetype`,
//! `META-INF/container.xml`, `designmap.xml`, and `Stories/Story_*.xml`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::container::InddDocument;

/// Clean-room media type for Interlinked IDML packages.
pub const IDML_CLEAN_MIMETYPE: &str = "application/vnd.interlinked.idml-package";

const IDML_PACKAGING_NS: &str = "urn:interlinked:idml:packaging:1.0";

/// Escapes XML 1.0 text and attribute characters (`&`, `<`, `>`, `"`, `'`).
pub fn escape_xml(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Emits a well-formed IDML `designmap.xml` document referencing the supplied story IDs.
pub fn emit_idml_designmap(doc: &InddDocument, story_ids: &[&str]) -> String {
    let mut xml = String::with_capacity(256 + story_ids.len() * 64);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let _ = writeln!(
        xml,
        "<Document xmlns:idPkg=\"{ns}\" DOMVersion=\"1.0\" Self=\"d\" \
         ActiveMasterIndex=\"{active}\" SequenceNumber=\"{seq}\" FilePages=\"{pages}\" \
         Endian=\"{endian}\" ObjectStreamEndian=\"{obj_endian}\" ObjectCount=\"{objects}\">",
        ns = IDML_PACKAGING_NS,
        active = doc.active_master_index,
        seq = doc.master.sequence_number,
        pages = doc.master.file_pages,
        endian = doc.master.endian.as_str(),
        obj_endian = doc.master.object_stream_endian.as_str(),
        objects = doc.objects.len(),
    );

    for story_id in story_ids {
        let escaped_id = escape_xml(story_id);
        let _ = writeln!(
            xml,
            "  <idPkg:Story src=\"Stories/Story_{escaped_id}.xml\"/>"
        );
    }

    xml.push_str("</Document>\n");
    xml
}

/// Emits a well-formed IDML `Story` XML document containing the supplied paragraphs.
pub fn emit_idml_story_xml(story_id: &str, paragraphs: &[&str]) -> String {
    let escaped_id = escape_xml(story_id);
    let mut xml = String::with_capacity(256 + paragraphs.len() * 128);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let _ = writeln!(
        xml,
        "<idPkg:Story xmlns:idPkg=\"{IDML_PACKAGING_NS}\" DOMVersion=\"1.0\">"
    );
    let _ = writeln!(xml, "  <Story Self=\"{escaped_id}\">");

    for paragraph in paragraphs {
        let escaped_para = escape_xml(paragraph);
        xml.push_str("    <ParagraphStyleRange>\n");
        xml.push_str("      <CharacterStyleRange>\n");
        let _ = writeln!(xml, "        <Content>{escaped_para}</Content>");
        xml.push_str("      </CharacterStyleRange>\n");
        xml.push_str("    </ParagraphStyleRange>\n");
    }

    xml.push_str("  </Story>\n");
    xml.push_str("</idPkg:Story>\n");
    xml
}

/// Emits a well-formed `META-INF/container.xml` referencing `designmap.xml`.
#[must_use]
pub fn emit_idml_container_xml() -> String {
    let mut xml = String::with_capacity(256);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let _ = writeln!(
        xml,
        "<container xmlns=\"{IDML_PACKAGING_NS}\" version=\"1.0\">"
    );
    xml.push_str("  <rootfiles>\n");
    let _ = writeln!(
        xml,
        "    <rootfile full-path=\"designmap.xml\" media-type=\"{IDML_CLEAN_MIMETYPE}\"/>"
    );
    xml.push_str("  </rootfiles>\n");
    xml.push_str("</container>\n");
    xml
}

/// Sanitizes a story identifier to safe `[A-Za-z0-9_-]` filename characters, falling
/// back to `"story"` when no safe characters remain.
#[must_use]
pub fn sanitize_story_filename_id(story_id: &str) -> String {
    let mut out = String::with_capacity(story_id.len());
    for ch in story_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "story".to_string()
    } else {
        out
    }
}

/// Emits a complete, deterministic in-memory IDML package archive map containing
/// `mimetype`, `META-INF/container.xml`, `designmap.xml`, and sanitized `Stories/Story_*.xml`
/// entries. Colliding sanitized story IDs are deduplicated deterministically.
#[must_use]
pub fn emit_idml_package_manifest(
    doc: &InddDocument,
    stories: &[(&str, &[&str])],
) -> BTreeMap<String, String> {
    let mut manifest = BTreeMap::new();
    manifest.insert("mimetype".to_string(), IDML_CLEAN_MIMETYPE.to_string());
    manifest.insert(
        "META-INF/container.xml".to_string(),
        emit_idml_container_xml(),
    );

    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let mut sanitized_ids: Vec<String> = Vec::with_capacity(stories.len());

    for &(raw_id, paragraphs) in stories {
        let unique_id = allocate_unique_story_id(&mut used_ids, raw_id);
        let entry_key = format!("Stories/Story_{unique_id}.xml");
        manifest.insert(entry_key, emit_idml_story_xml(raw_id, paragraphs));
        sanitized_ids.push(unique_id);
    }

    let id_refs: Vec<&str> = sanitized_ids.iter().map(String::as_str).collect();
    manifest.insert(
        "designmap.xml".to_string(),
        emit_idml_designmap(doc, &id_refs),
    );
    manifest
}

fn allocate_unique_story_id(used_ids: &mut BTreeSet<String>, raw_id: &str) -> String {
    let base = sanitize_story_filename_id(raw_id);
    if used_ids.insert(base.clone()) {
        return base;
    }

    let mut suffix: usize = 2;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InddError;
    use crate::container::{InddLimits, build_synthetic_indd, parse_indd_bytes};
    use crate::header::InddEndian;

    fn sample_manifest() -> Result<BTreeMap<String, String>, InddError> {
        let bytes = build_synthetic_indd(InddEndian::Little, 2, 9, &[])?;
        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;
        let p1 = ["Intro & <overview>"];
        let p2 = ["Traversal \"test\" 'ok'"];
        let p3 = ["Collision story"];
        let stories: [(&str, &[&str]); 3] = [
            ("u1", &p1),
            ("../../etc/passwd", &p2),
            ("../etc/passwd", &p3),
        ];
        Ok(emit_idml_package_manifest(&doc, &stories))
    }

    #[test]
    fn sanitize_story_filename_id_neutralizes_traversal_and_empty() {
        assert_eq!(sanitize_story_filename_id("u1-main_01"), "u1-main_01");
        assert_eq!(sanitize_story_filename_id("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize_story_filename_id("..\\..\\win.ini"), "winini");
        assert_eq!(sanitize_story_filename_id("../../../"), "story");
        assert_eq!(sanitize_story_filename_id(""), "story");
        assert_eq!(sanitize_story_filename_id("///...///"), "story");
    }

    #[test]
    fn emit_idml_package_manifest_contains_expected_entries_and_xml_escaping()
    -> Result<(), InddError> {
        let manifest = sample_manifest()?;
        assert_eq!(manifest.len(), 6);
        assert_eq!(
            manifest.get("mimetype").map(String::as_str),
            Some(IDML_CLEAN_MIMETYPE)
        );

        let container = manifest
            .get("META-INF/container.xml")
            .map_or("", String::as_str);
        assert!(container.contains("full-path=\"designmap.xml\""));
        assert!(container.contains(IDML_CLEAN_MIMETYPE));
        assert!(container.contains(IDML_PACKAGING_NS));

        let designmap = manifest.get("designmap.xml").map_or("", String::as_str);
        assert!(designmap.contains("<idPkg:Story src=\"Stories/Story_u1.xml\"/>"));
        assert!(designmap.contains("<idPkg:Story src=\"Stories/Story_etcpasswd.xml\"/>"));
        assert!(designmap.contains("<idPkg:Story src=\"Stories/Story_etcpasswd_2.xml\"/>"));

        let u1_xml = manifest
            .get("Stories/Story_u1.xml")
            .map_or("", String::as_str);
        assert!(u1_xml.contains("<Content>Intro &amp; &lt;overview&gt;</Content>"));

        let traversal_xml = manifest
            .get("Stories/Story_etcpasswd.xml")
            .map_or("", String::as_str);
        assert!(traversal_xml.contains("<Story Self=\"../../etc/passwd\">"));
        assert!(
            traversal_xml.contains("<Content>Traversal &quot;test&quot; &apos;ok&apos;</Content>")
        );
        assert!(manifest.contains_key("Stories/Story_etcpasswd_2.xml"));
        Ok(())
    }

    #[test]
    fn emit_idml_package_manifest_is_traversal_safe_and_vendor_free() -> Result<(), InddError> {
        let manifest = sample_manifest()?;
        let banned_vendor_a = String::from_utf8_lossy(&[0x61, 0x64, 0x6f, 0x62, 0x65]).into_owned();
        let banned_vendor_b =
            String::from_utf8_lossy(&[0x69, 0x6e, 0x64, 0x65, 0x73, 0x69, 0x67, 0x6e]).into_owned();

        for (key, val) in &manifest {
            assert!(!key.contains(".."), "traversal in key: {key}");
            assert!(!key.starts_with('/'), "absolute key: {key}");
            assert!(!key.contains('\\'), "backslash in key: {key}");

            let lower = val.to_ascii_lowercase();
            assert!(
                !lower.contains(&banned_vendor_a) && !lower.contains(&banned_vendor_b),
                "unexpected vendor string in {key}"
            );
        }
        Ok(())
    }
}
