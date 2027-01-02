//! Minimal clean-room IDML XML emitter (`designmap.xml` and `Stories/Story_*.xml`).

use std::fmt::Write as _;

use crate::container::InddDocument;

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
