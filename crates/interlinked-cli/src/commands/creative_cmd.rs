#![forbid(unsafe_code)]
//! `interlinked creative` — Deterministic vector SVG flattening (`svg-demo`) and clean-room
//! IDML package manifest emission (`indd-demo`).

use std::collections::BTreeMap;

use interlinked_codec_indd::{
    IDML_CLEAN_MIMETYPE, InddEndian, InddLimits, InddObjectRecord, build_synthetic_indd,
    emit_idml_package_manifest, parse_indd_bytes,
};
use interlinked_core::json::JsonValue;
use interlinked_creative_core::{
    MAX_SVG_PATH_COMMANDS, emit_svg_document_from_quads, flatten_svg_path_to_quads,
    parse_svg_path_bounded,
};

use super::{fail_err, fail_usage};

const SAMPLE_SVG_PATH: &str = "M 10,10 L 90,10 Q 110,40 90,70 C 70,100 30,100 10,70 Z";
const SAMPLE_SVG_WIDTH: u32 = 120;
const SAMPLE_SVG_HEIGHT: u32 = 110;
const SAMPLE_SVG_STROKE: &str = "#58a6ff";
const SAMPLE_SVG_TOLERANCE: f32 = 0.25;

fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreativeSubcmd {
    SvgDemo,
    InddDemo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreativeCliArgs {
    subcmd: CreativeSubcmd,
    as_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvgDemoReport {
    input_path: String,
    command_count: usize,
    quad_count: usize,
    svg_bytes: usize,
    svg: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InddDemoReport {
    mimetype: String,
    has_container_xml: bool,
    entries: Vec<(String, usize)>,
    total_manifest_bytes: usize,
}

pub(crate) fn cmd_creative(args: &[String]) -> i32 {
    let parsed = match parse_creative_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    match parsed.subcmd {
        CreativeSubcmd::SvgDemo => execute_svg_demo(parsed.as_json),
        CreativeSubcmd::InddDemo => execute_indd_demo(parsed.as_json),
    }
}

fn parse_creative_args(args: &[String]) -> Result<CreativeCliArgs, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("creative requires subcommand: svg-demo | indd-demo".to_string());
    };
    let subcmd = match sub.as_str() {
        "svg-demo" => CreativeSubcmd::SvgDemo,
        "indd-demo" => CreativeSubcmd::InddDemo,
        other => {
            return Err(format!(
                "unknown creative subcommand '{other}' (expected svg-demo | indd-demo)"
            ));
        }
    };
    let mut as_json = false;
    for flag in rest {
        match flag.as_str() {
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for creative {sub}")),
        }
    }
    Ok(CreativeCliArgs { subcmd, as_json })
}

fn build_svg_demo_report() -> Result<SvgDemoReport, String> {
    let cmds = parse_svg_path_bounded(SAMPLE_SVG_PATH, MAX_SVG_PATH_COMMANDS)
        .map_err(|e| e.to_string())?;
    let quads = flatten_svg_path_to_quads(&cmds, SAMPLE_SVG_TOLERANCE);
    let svg = emit_svg_document_from_quads(
        SAMPLE_SVG_WIDTH,
        SAMPLE_SVG_HEIGHT,
        &quads,
        SAMPLE_SVG_STROKE,
    );
    Ok(SvgDemoReport {
        input_path: SAMPLE_SVG_PATH.to_string(),
        command_count: cmds.len(),
        quad_count: quads.len(),
        svg_bytes: svg.len(),
        svg,
    })
}

fn svg_demo_to_json(report: &SvgDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("svg-demo".to_string())),
        ("inputPath", JsonValue::Str(report.input_path.clone())),
        ("commandCount", j_usize(report.command_count)),
        ("quadCount", j_usize(report.quad_count)),
        ("svgBytes", j_usize(report.svg_bytes)),
        ("svg", JsonValue::Str(report.svg.clone())),
    ])
}

fn execute_svg_demo(as_json: bool) -> i32 {
    let report = match build_svg_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            svg_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        let preview: String = report.svg.chars().take(120).collect();
        println!(
            "creative svg-demo: commands={} | quads={} | bytes={}\n  svg: {preview}...",
            report.command_count, report.quad_count, report.svg_bytes
        );
    }
    0
}

fn build_indd_demo_report() -> Result<InddDemoReport, String> {
    let objects = vec![
        InddObjectRecord {
            object_id: 1,
            class_id: 0x0101,
            payload: b"spread-01".to_vec(),
        },
        InddObjectRecord {
            object_id: 2,
            class_id: 0x0202,
            payload: b"story-meta".to_vec(),
        },
    ];
    let bytes =
        build_synthetic_indd(InddEndian::Little, 1, 4, &objects).map_err(|e| e.to_string())?;
    let doc = parse_indd_bytes(&bytes, &InddLimits::default()).map_err(|e| e.to_string())?;

    let intro_paragraphs = [
        "Interlinked Studio clean-room IDML package demo",
        "Zero-dependency XML layout serialization with deterministic manifest ordering",
    ];
    let colophon_paragraphs = ["Prepared by interlinked creative indd-demo"];
    let stories: [(&str, &[&str]); 2] = [
        ("u1-intro", &intro_paragraphs),
        ("u2-colophon", &colophon_paragraphs),
    ];

    let manifest = emit_idml_package_manifest(&doc, &stories);
    let mimetype = manifest
        .get("mimetype")
        .cloned()
        .unwrap_or_else(|| IDML_CLEAN_MIMETYPE.to_string());
    let has_container_xml = manifest.contains_key("META-INF/container.xml");
    let entries: Vec<(String, usize)> = manifest
        .iter()
        .map(|(path, content)| (path.clone(), content.len()))
        .collect();
    let total_manifest_bytes = entries.iter().map(|(_, len)| *len).sum();

    Ok(InddDemoReport {
        mimetype,
        has_container_xml,
        entries,
        total_manifest_bytes,
    })
}

fn indd_demo_to_json(report: &InddDemoReport) -> JsonValue {
    let entries_json: Vec<JsonValue> = report
        .entries
        .iter()
        .map(|(path, len)| {
            j_obj([
                ("path", JsonValue::Str(path.clone())),
                ("bytes", j_usize(*len)),
            ])
        })
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("indd-demo".to_string())),
        ("mimetype", JsonValue::Str(report.mimetype.clone())),
        ("hasContainerXml", JsonValue::Bool(report.has_container_xml)),
        ("entryCount", j_usize(report.entries.len())),
        ("totalManifestBytes", j_usize(report.total_manifest_bytes)),
        ("entries", JsonValue::Array(entries_json)),
    ])
}

fn execute_indd_demo(as_json: bool) -> i32 {
    let report = match build_indd_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            indd_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        println!(
            "creative indd-demo: mimetype={} | container_xml={} | entries={} | total_bytes={}",
            report.mimetype,
            report.has_container_xml,
            report.entries.len(),
            report.total_manifest_bytes
        );
        for (path, len) in &report.entries {
            println!("  - {path} ({len} bytes)");
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn creative_svg_demo_emits_quads_and_svg_in_human_and_json_modes() -> Result<(), String> {
        let report = build_svg_demo_report()?;
        assert_eq!(report.command_count, 5);
        assert!(report.quad_count >= 4);
        assert!(report.svg_bytes > 0);
        assert!(
            report
                .svg
                .starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"")
        );
        assert!(report.svg.ends_with("</svg>"));

        let json = svg_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("svg-demo")
        );
        assert_eq!(
            json.get("commandCount").and_then(JsonValue::as_i64),
            Some(5)
        );

        assert_eq!(cmd_creative(&s(&["svg-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["svg-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_indd_demo_emits_clean_room_idml_manifest_in_human_and_json_modes()
    -> Result<(), String> {
        let report = build_indd_demo_report()?;
        assert_eq!(report.mimetype, IDML_CLEAN_MIMETYPE);
        assert!(report.has_container_xml);
        assert_eq!(report.entries.len(), 5);
        assert!(report.total_manifest_bytes > 200);
        assert!(report.entries.iter().any(|(p, _)| p == "designmap.xml"));
        assert!(
            report
                .entries
                .iter()
                .any(|(p, _)| p == "Stories/Story_u1-intro.xml")
        );

        let json = indd_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("indd-demo")
        );
        assert_eq!(
            json.get("mimetype").and_then(JsonValue::as_str),
            Some(IDML_CLEAN_MIMETYPE)
        );
        assert_eq!(
            json.get("hasContainerXml").and_then(JsonValue::as_bool),
            Some(true)
        );

        assert_eq!(cmd_creative(&s(&["indd-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["indd-demo", "--json"])), 0);
        assert_eq!(cmd_creative(&[]), 2);
        assert_eq!(cmd_creative(&s(&["unknown"])), 2);
        Ok(())
    }
}
