//! Bounded SVG path parser, Slug quadratic flattener, and XML-safe SVG document emitter.

use std::fmt::Write as _;

use crate::CreativeError;
use crate::bezier_path::{CubicBez, Point2, QuadBez, cubic_to_quadratics_bounded};

/// Hard ceiling on parsed SVG path commands per input string.
pub const MAX_SVG_PATH_COMMANDS: usize = 4_096;

/// Absolute SVG path drawing commands supported by the bounded parser.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SvgPathCommand {
    MoveTo(Point2),
    LineTo(Point2),
    QuadTo {
        ctrl: Point2,
        end: Point2,
    },
    CubicTo {
        ctrl1: Point2,
        ctrl2: Point2,
        end: Point2,
    },
    Close,
}

/// Parses an SVG path `d` attribute string into bounded [`SvgPathCommand`] values.
///
/// Supports absolute `M` (2 floats), `L` (2 floats), `Q` (4 floats), `C` (6 floats),
/// and `Z`/`z` (0 floats), handling whitespace and comma separators. Fails closed on
/// empty input, unsupported commands, truncated coordinates, non-finite values, or
/// exceeding `max_commands.min(MAX_SVG_PATH_COMMANDS)`.
pub fn parse_svg_path_bounded(
    d: &str,
    max_commands: usize,
) -> Result<Vec<SvgPathCommand>, CreativeError> {
    let limit = max_commands.min(MAX_SVG_PATH_COMMANDS);
    let mut parser = PathParser::new(d);
    let mut cmds = Vec::new();
    let mut active_implicit: Option<u8> = None;

    loop {
        parser.skip_ws();
        let Some(byte) = parser.peek() else {
            break;
        };

        let (cmd_byte, explicit) = if byte.is_ascii_alphabetic() {
            parser.pos += 1;
            (byte, true)
        } else if let Some(implicit) = active_implicit {
            (implicit, false)
        } else {
            return Err(CreativeError::InvalidSvgPath(format!(
                "unexpected token byte 0x{byte:02X} at offset {}",
                parser.pos
            )));
        };

        if cmds.len() >= limit {
            return Err(CreativeError::InvalidSvgPath(format!(
                "command count exceeds limit {limit}"
            )));
        }

        let (cmd, next_implicit) = parser.parse_command(cmd_byte, explicit)?;
        cmds.push(cmd);
        active_implicit = next_implicit;
    }

    if cmds.is_empty() {
        return Err(CreativeError::InvalidSvgPath(
            "SVG path data is empty".to_string(),
        ));
    }

    Ok(cmds)
}

/// Flattens [`SvgPathCommand`] entries into quadratic Bézier segments suitable for Slug
/// GPU evaluation, tracking subpath start and current pen position.
#[must_use]
pub fn flatten_svg_path_to_quads(cmds: &[SvgPathCommand], tolerance: f32) -> Vec<QuadBez> {
    let tol = f64::from(tolerance);
    let mut quads = Vec::with_capacity(cmds.len());
    let mut current = Point2::new(0.0, 0.0);
    let mut subpath_start = Point2::new(0.0, 0.0);
    let mut has_subpath = false;

    for &cmd in cmds {
        match cmd {
            SvgPathCommand::MoveTo(pt) => {
                current = pt;
                subpath_start = pt;
                has_subpath = true;
            }
            SvgPathCommand::LineTo(end) => {
                has_subpath = true;
                quads.push(line_to_midpoint_quad(current, end));
                current = end;
            }
            SvgPathCommand::QuadTo { ctrl, end } => {
                has_subpath = true;
                quads.push(QuadBez::new(current, ctrl, end));
                current = end;
            }
            SvgPathCommand::CubicTo { ctrl1, ctrl2, end } => {
                has_subpath = true;
                let cubic = CubicBez::new(current, ctrl1, ctrl2, end);
                quads.extend(cubic_to_quadratics_bounded(cubic, tol));
                current = end;
            }
            SvgPathCommand::Close => {
                if has_subpath && current.dist(subpath_start) > 1e-12 {
                    quads.push(line_to_midpoint_quad(current, subpath_start));
                }
                current = subpath_start;
            }
        }
    }

    quads
}

/// Emits a deterministic, XML-escaped SVG document rendering `quads` with `stroke_color`.
#[must_use]
pub fn emit_svg_document_from_quads(
    width: u32,
    height: u32,
    quads: &[QuadBez],
    stroke_color: &str,
) -> String {
    let d = format_quads_path_data(quads);
    let escaped_stroke = escape_xml_attr(stroke_color);
    let mut out = String::with_capacity(128 + d.len() + escaped_stroke.len());
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
         viewBox=\"0 0 {width} {height}\"><path d=\"{d}\" fill=\"none\" \
         stroke=\"{escaped_stroke}\"/></svg>"
    );
    out
}

fn line_to_midpoint_quad(p0: Point2, p2: Point2) -> QuadBez {
    QuadBez::new(p0, p0.lerp(p2, 0.5), p2)
}

fn format_quads_path_data(quads: &[QuadBez]) -> String {
    let mut d = String::with_capacity(quads.len() * 32);
    let mut prev_end: Option<Point2> = None;

    for quad in quads {
        let needs_move = prev_end.is_none_or(|prev| prev.dist(quad.p0) > 1e-9);
        if needs_move {
            if !d.is_empty() {
                d.push(' ');
            }
            let _ = write!(
                d,
                "M {} {}",
                sanitize_coord(quad.p0.x),
                sanitize_coord(quad.p0.y)
            );
        }
        let _ = write!(
            d,
            " Q {} {} {} {}",
            sanitize_coord(quad.p1.x),
            sanitize_coord(quad.p1.y),
            sanitize_coord(quad.p2.x),
            sanitize_coord(quad.p2.y),
        );
        prev_end = Some(quad.p2);
    }

    d
}

fn sanitize_coord(v: f64) -> f64 {
    if !v.is_finite() || v == 0.0 { 0.0 } else { v }
}

fn escape_xml_attr(input: &str) -> String {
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

struct PathParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PathParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_sep(&mut self, allow_comma: bool) {
        self.skip_ws();
        if allow_comma && self.peek() == Some(b',') {
            self.pos += 1;
            self.skip_ws();
        }
    }

    fn parse_command(
        &mut self,
        cmd_byte: u8,
        explicit: bool,
    ) -> Result<(SvgPathCommand, Option<u8>), CreativeError> {
        let first_comma = !explicit;
        match cmd_byte {
            b'M' => {
                let pt = self.next_point(first_comma)?;
                Ok((SvgPathCommand::MoveTo(pt), Some(b'L')))
            }
            b'L' => {
                let pt = self.next_point(first_comma)?;
                Ok((SvgPathCommand::LineTo(pt), Some(b'L')))
            }
            b'Q' => {
                let ctrl = self.next_point(first_comma)?;
                let end = self.next_point(true)?;
                Ok((SvgPathCommand::QuadTo { ctrl, end }, Some(b'Q')))
            }
            b'C' => {
                let ctrl1 = self.next_point(first_comma)?;
                let ctrl2 = self.next_point(true)?;
                let end = self.next_point(true)?;
                Ok((SvgPathCommand::CubicTo { ctrl1, ctrl2, end }, Some(b'C')))
            }
            b'Z' | b'z' => Ok((SvgPathCommand::Close, None)),
            other => Err(CreativeError::InvalidSvgPath(format!(
                "unsupported SVG path command '{}'",
                other as char
            ))),
        }
    }

    fn next_point(&mut self, allow_leading_comma: bool) -> Result<Point2, CreativeError> {
        let x = self.next_f64(allow_leading_comma)?;
        let y = self.next_f64(true)?;
        Ok(Point2::new(x, y))
    }

    fn next_f64(&mut self, allow_leading_comma: bool) -> Result<f64, CreativeError> {
        self.skip_sep(allow_leading_comma);
        if self.pos >= self.bytes.len() {
            return Err(CreativeError::InvalidSvgPath(format!(
                "truncated coordinate at offset {}",
                self.pos
            )));
        }
        if self.starts_with_non_finite_keyword() {
            return Err(CreativeError::InvalidSvgPath(format!(
                "non-finite coordinate at offset {}",
                self.pos
            )));
        }

        let start = self.pos;
        self.scan_number_literal()?;
        let token = &self.src[start..self.pos];
        let val = token.parse::<f64>().map_err(|_| {
            CreativeError::InvalidSvgPath(format!("invalid float '{token}' at offset {start}"))
        })?;
        if !val.is_finite() {
            return Err(CreativeError::InvalidSvgPath(format!(
                "non-finite coordinate '{token}' at offset {start}"
            )));
        }
        Ok(val)
    }

    fn starts_with_non_finite_keyword(&self) -> bool {
        let mut idx = self.pos;
        if matches!(self.bytes.get(idx), Some(b'+' | b'-')) {
            idx += 1;
        }
        let Some(slice) = self.bytes.get(idx..idx + 3) else {
            return false;
        };
        slice.eq_ignore_ascii_case(b"nan") || slice.eq_ignore_ascii_case(b"inf")
    }

    fn scan_number_literal(&mut self) -> Result<(), CreativeError> {
        if matches!(self.peek(), Some(b'+' | b'-')) {
            self.pos += 1;
        }

        let mut has_digits = self.consume_digits();
        if self.peek() == Some(b'.') {
            self.pos += 1;
            has_digits |= self.consume_digits();
        }
        if !has_digits {
            return Err(CreativeError::InvalidSvgPath(format!(
                "expected numeric coordinate at offset {}",
                self.pos
            )));
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.consume_digits() {
                return Err(CreativeError::InvalidSvgPath(format!(
                    "truncated exponent at offset {}",
                    self.pos
                )));
            }
        }
        Ok(())
    }

    fn consume_digits(&mut self) -> bool {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        self.pos > start
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_flatten_and_emit_mlqcz_pipeline() -> Result<(), CreativeError> {
        let d = "M 0,0 L 10,0 Q 20,10 30,0 C 35,20 45,-20 50,0 Z";
        let cmds = parse_svg_path_bounded(d, MAX_SVG_PATH_COMMANDS)?;
        assert_eq!(cmds.len(), 5);
        assert_eq!(cmds[0], SvgPathCommand::MoveTo(Point2::new(0.0, 0.0)));
        assert_eq!(cmds[1], SvgPathCommand::LineTo(Point2::new(10.0, 0.0)));
        assert_eq!(
            cmds[2],
            SvgPathCommand::QuadTo {
                ctrl: Point2::new(20.0, 10.0),
                end: Point2::new(30.0, 0.0),
            }
        );
        assert_eq!(
            cmds[3],
            SvgPathCommand::CubicTo {
                ctrl1: Point2::new(35.0, 20.0),
                ctrl2: Point2::new(45.0, -20.0),
                end: Point2::new(50.0, 0.0),
            }
        );
        assert_eq!(cmds[4], SvgPathCommand::Close);

        let quads = flatten_svg_path_to_quads(&cmds, 0.25);
        // LineTo(1) + QuadTo(1) + CubicTo(>=1) + Close(1)
        assert!(quads.len() >= 4);
        assert_eq!(
            quads[0],
            QuadBez::new(
                Point2::new(0.0, 0.0),
                Point2::new(5.0, 0.0),
                Point2::new(10.0, 0.0)
            )
        );
        assert_eq!(
            quads[1],
            QuadBez::new(
                Point2::new(10.0, 0.0),
                Point2::new(20.0, 10.0),
                Point2::new(30.0, 0.0)
            )
        );
        assert_eq!(
            quads.last().copied(),
            Some(QuadBez::new(
                Point2::new(50.0, 0.0),
                Point2::new(25.0, 0.0),
                Point2::new(0.0, 0.0),
            ))
        );

        let svg = emit_svg_document_from_quads(100, 60, &quads, "#112233");
        assert!(svg.starts_with(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"60\" viewBox=\"0 0 100 60\"><path d=\"M 0 0 Q 5 0 10 0 Q 20 10 30 0 "
        ));
        assert!(svg.ends_with("\" fill=\"none\" stroke=\"#112233\"/></svg>"));
        Ok(())
    }

    #[test]
    fn parse_handles_compact_separators_lowercase_z_and_repeated_coords()
    -> Result<(), CreativeError> {
        let cmds = parse_svg_path_bounded("M0-5,10,15.5L2e1,-3.25z", 16)?;
        assert_eq!(
            cmds,
            vec![
                SvgPathCommand::MoveTo(Point2::new(0.0, -5.0)),
                SvgPathCommand::LineTo(Point2::new(10.0, 15.5)),
                SvgPathCommand::LineTo(Point2::new(20.0, -3.25)),
                SvgPathCommand::Close,
            ]
        );
        Ok(())
    }

    #[test]
    fn close_on_already_closed_subpath_emits_no_degenerate_quad() {
        let cmds = [
            SvgPathCommand::MoveTo(Point2::new(4.0, 5.0)),
            SvgPathCommand::LineTo(Point2::new(4.0, 5.0)),
            SvgPathCommand::Close,
        ];
        let quads = flatten_svg_path_to_quads(&cmds, 0.1);
        assert_eq!(quads.len(), 1);
    }

    #[test]
    fn emit_svg_escapes_xss_in_stroke_color() {
        let quads = [QuadBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(5.0, 5.0),
            Point2::new(10.0, 0.0),
        )];
        let payload = "\"/><script>alert('xss' & \"1\")</script><path stroke=\"";
        let svg = emit_svg_document_from_quads(50, 50, &quads, payload);
        assert!(!svg.contains("<script>"));
        assert!(svg.contains(
            "stroke=\"&quot;/&gt;&lt;script&gt;alert(&apos;xss&apos; &amp; &quot;1&quot;)&lt;/script&gt;&lt;path stroke=&quot;\""
        ));
    }

    #[test]
    fn parser_rejects_empty_unknown_and_truncated_inputs() {
        for invalid in [
            "",
            "   \t\n  ",
            "M 0 0 H 10",
            "m 0 0 l 10 10",
            "M",
            "M 10",
            "Q 1 2 3",
            "C 1 2 3 4 5",
            "M 1 2 L 3e",
        ] {
            assert!(
                matches!(
                    parse_svg_path_bounded(invalid, 10),
                    Err(CreativeError::InvalidSvgPath(_))
                ),
                "expected InvalidSvgPath for {invalid:?}"
            );
        }
    }

    #[test]
    fn parser_rejects_non_finite_and_command_limit_overflow() {
        for non_finite in [
            "M NaN 0",
            "M 0 inf",
            "M -Infinity 0",
            "M 1e400 0",
            "M 0 -1e400",
        ] {
            assert!(
                matches!(
                    parse_svg_path_bounded(non_finite, 10),
                    Err(CreativeError::InvalidSvgPath(_))
                ),
                "expected non-finite error for {non_finite}"
            );
        }

        assert!(matches!(
            parse_svg_path_bounded("M 0 0 L 1 1 L 2 2", 2),
            Err(CreativeError::InvalidSvgPath(_))
        ));
        assert!(matches!(
            parse_svg_path_bounded("M 0 0", 0),
            Err(CreativeError::InvalidSvgPath(_))
        ));

        let mut huge = String::from("M 0 0");
        for i in 0..MAX_SVG_PATH_COMMANDS {
            let _ = write!(huge, " L {i} 1");
        }
        assert!(matches!(
            parse_svg_path_bounded(&huge, usize::MAX),
            Err(CreativeError::InvalidSvgPath(_))
        ));
    }
}
