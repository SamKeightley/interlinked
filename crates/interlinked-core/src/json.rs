//! Strict, depth-bounded RFC 8259 JSON parser and deterministic serializer.

use std::collections::BTreeMap;

use crate::CoreError;

const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Null
            | Self::Int(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Null
            | Self::Bool(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Object(_) => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_) => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_) => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object().and_then(|m| m.get(key))
    }

    /// Forward-compatible merge: recursively merges `patch` into `self` while
    /// preserving every unknown key in `self` not present in `patch`.
    ///
    /// When both `self` and `patch` are arrays of objects carrying an `"id"`,
    /// `"role"`, or `"name"` string key, matching elements are recursively
    /// merged (preserving unknown fields), unmatched sibling items from `self`
    /// are kept, and new items from `patch` are appended. For non-keyed arrays
    /// or mismatched types, `patch` replaces `self`.
    pub fn merge_preserving_unknown(&self, patch: &JsonValue) -> JsonValue {
        match (self, patch) {
            (Self::Object(base), Self::Object(overlay)) => {
                let mut merged = base.clone();
                for (key, patch_val) in overlay {
                    let next = match merged.get(key) {
                        Some(existing) => existing.merge_preserving_unknown(patch_val),
                        None => patch_val.clone(),
                    };
                    merged.insert(key.clone(), next);
                }
                Self::Object(merged)
            }
            (Self::Array(base_items), Self::Array(patch_items)) => {
                match merge_keyed_arrays(base_items, patch_items) {
                    Some(merged) => Self::Array(merged),
                    None => patch.clone(),
                }
            }
            _ => patch.clone(),
        }
    }

    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out, false, 0);
        out
    }

    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out, true, 0);
        out.push('\n');
        out
    }

    fn write_json(&self, out: &mut String, pretty: bool, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Float(n) => {
                if n.is_finite() {
                    let s = n.to_string();
                    out.push_str(&s);
                    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                        out.push_str(".0");
                    }
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_escaped_str(out, s),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 2);
                    }
                    item.write_json(out, pretty, indent + 2);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 2);
                    }
                    write_escaped_str(out, k);
                    out.push_str(if pretty { ": " } else { ":" });
                    v.write_json(out, pretty, indent + 2);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push('}');
            }
        }
    }
}

fn array_item_key(value: &JsonValue) -> Option<(&'static str, &str)> {
    let obj = value.as_object()?;
    for field in ["id", "role", "name"] {
        if let Some(val) = obj.get(field).and_then(JsonValue::as_str) {
            return Some((field, val));
        }
    }
    None
}

fn merge_keyed_arrays(
    base_items: &[JsonValue],
    patch_items: &[JsonValue],
) -> Option<Vec<JsonValue>> {
    if base_items.is_empty()
        || !base_items.iter().all(|item| array_item_key(item).is_some())
        || !patch_items
            .iter()
            .all(|item| array_item_key(item).is_some())
    {
        return None;
    }

    let mut merged = base_items.to_vec();
    for patch_item in patch_items {
        let patch_key = array_item_key(patch_item)?;
        if let Some(existing) = merged
            .iter_mut()
            .find(|item| array_item_key(item) == Some(patch_key))
        {
            *existing = existing.merge_preserving_unknown(patch_item);
        } else {
            merged.push(patch_item.clone());
        }
    }
    Some(merged)
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn parse_finite_f64(raw: &str) -> Result<JsonValue, CoreError> {
    let v: f64 = raw
        .parse()
        .map_err(|_| CoreError::InvalidJson(format!("invalid float '{raw}'")))?;
    if !v.is_finite() {
        return Err(CoreError::InvalidJson(format!("non-finite float '{raw}'")));
    }
    Ok(JsonValue::Float(v))
}

fn parse_integer_or_float(raw: &str) -> Result<JsonValue, CoreError> {
    if let Ok(v) = raw.parse::<i64>() {
        return Ok(JsonValue::Int(v));
    }
    if let Ok(u) = raw.parse::<u64>() {
        return Ok(JsonValue::Float(u as f64));
    }
    if let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
    {
        return Ok(JsonValue::Float(f));
    }
    Err(CoreError::InvalidJson(format!("invalid integer '{raw}'")))
}

pub fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn parse_json(input: &str) -> Result<JsonValue, CoreError> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = Parser {
        bytes: trimmed.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::InvalidJson(format!(
            "trailing bytes at offset {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        if depth > MAX_DEPTH {
            return Err(CoreError::InvalidJson(
                "nesting depth exceeded limit".to_string(),
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(CoreError::InvalidJson(
                "unexpected end of input".to_string(),
            ));
        };
        match b {
            b'n' => self.expect_lit(b"null").map(|()| JsonValue::Null),
            b't' => self.expect_lit(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(CoreError::InvalidJson(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), CoreError> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(CoreError::InvalidJson(format!(
                "expected literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        if self.next_byte() != Some(b'"') {
            return Err(CoreError::InvalidJson("expected '\"'".to_string()));
        }
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Ok(out),
                b'\\' => self.parse_escape(&mut out)?,
                c if c < 0x20 => {
                    return Err(CoreError::InvalidJson(format!(
                        "unescaped control character 0x{c:02x}"
                    )));
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    let start = self.pos - 1;
                    let remaining = self.bytes.get(start..).unwrap_or(&[]);
                    let text = std::str::from_utf8(remaining).map_err(|_| {
                        CoreError::InvalidJson("invalid UTF-8 in string".to_string())
                    })?;
                    let Some(ch) = text.chars().next() else {
                        return Err(CoreError::InvalidJson("unexpected EOF".to_string()));
                    };
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(CoreError::InvalidJson("unterminated string".to_string()))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), CoreError> {
        let Some(esc) = self.next_byte() else {
            return Err(CoreError::InvalidJson("unterminated escape".to_string()));
        };
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    self.expect_lit(b"\\u")?;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(CoreError::InvalidJson(
                            "invalid UTF-16 low surrogate".to_string(),
                        ));
                    }
                    let combined =
                        0x10000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                    let ch = char::from_u32(combined).ok_or_else(|| {
                        CoreError::InvalidJson("invalid surrogate scalar".to_string())
                    })?;
                    out.push(ch);
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(CoreError::InvalidJson(
                        "unpaired UTF-16 low surrogate".to_string(),
                    ));
                } else {
                    let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                        CoreError::InvalidJson("invalid unicode scalar".to_string())
                    })?;
                    out.push(ch);
                }
            }
            other => {
                return Err(CoreError::InvalidJson(format!(
                    "invalid escape '\\{}'",
                    other as char
                )));
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, CoreError> {
        let end = self.pos.saturating_add(4);
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| CoreError::InvalidJson("truncated \\u escape".to_string()))?;
        let text = std::str::from_utf8(slice)
            .map_err(|_| CoreError::InvalidJson("invalid hex bytes".to_string()))?;
        self.pos = end;
        u16::from_str_radix(text, 16)
            .map_err(|_| CoreError::InvalidJson(format!("invalid hex escape '{text}'")))
    }

    fn parse_number(&mut self) -> Result<JsonValue, CoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::InvalidJson(format!(
                    "invalid number at offset {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson(
                    "expected digit after '.'".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson(
                    "expected exponent digits".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or(&[]))
            .map_err(|_| CoreError::InvalidJson("invalid UTF-8 in number".to_string()))?;
        if is_float {
            parse_finite_f64(raw)
        } else {
            parse_integer_or_float(raw)
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(CoreError::InvalidJson("expected ',' or ']'".to_string())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::InvalidJson(
                    "expected string object key".to_string(),
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(CoreError::InvalidJson("expected ':' after key".to_string()));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err(CoreError::InvalidJson("expected ',' or '}'".to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_nested_json_with_surrogates_and_bom() {
        let raw =
            "\u{feff}{\"b\": [1, -2.5, true, null, \"hi \\uD83D\\uDE80\"], \"a\": {\"k\": \"v\"}}";
        let val = parse_json(raw).unwrap();
        let compact = val.to_compact_string();
        assert_eq!(parse_json(&compact).unwrap(), val);
        assert_eq!(
            val.get("b").unwrap().as_array().unwrap()[4]
                .as_str()
                .unwrap(),
            "hi 🚀"
        );
    }

    #[test]
    fn parses_u64_and_large_integers_without_failing_closed() {
        // Values in (i64::MAX + 1)..=u64::MAX convert to JsonValue::Float(u as f64)
        let over_i64 = (i64::MAX as u64) + 1;
        let parsed_over = parse_json(&over_i64.to_string()).unwrap();
        assert_eq!(parsed_over, JsonValue::Float(over_i64 as f64));

        let max_u64 = u64::MAX;
        let parsed_max = parse_json(&max_u64.to_string()).unwrap();
        assert_eq!(parsed_max, JsonValue::Float(max_u64 as f64));

        // Very large integer exceeding u64::MAX but finite in f64 falls back to f64
        let huge_int = "100000000000000000000";
        let parsed_huge = parse_json(huge_int).unwrap();
        assert_eq!(parsed_huge, JsonValue::Float(1e20_f64));

        // Overflowing IEEE-754 f64 fails closed
        let inf_num = "1".to_string() + &"0".repeat(400);
        assert!(parse_json(&inf_num).is_err());
        assert!(parse_json("1e500").is_err());
    }

    #[test]
    fn float_whole_numbers_preserve_float_variant_across_round_trip() {
        for sample in [0.0_f64, 1.0, -42.0, 2.5, 1e25] {
            let v = JsonValue::Float(sample);
            let compact = v.to_compact_string();
            let pretty = v.to_pretty_string();
            assert_eq!(parse_json(&compact).unwrap(), v, "compact={compact}");
            assert_eq!(parse_json(&pretty).unwrap(), v, "pretty={pretty}");
        }
        assert_eq!(JsonValue::Float(1.0).to_compact_string(), "1.0");
        assert_eq!(JsonValue::Float(0.0).to_compact_string(), "0.0");
        assert_eq!(JsonValue::Float(f64::NAN).to_compact_string(), "null");
        assert_eq!(JsonValue::Float(f64::INFINITY).to_compact_string(), "null");
    }

    #[test]
    fn rejects_excessive_nesting_and_trailing_garbage() {
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(parse_json(&deep).is_err());
        assert!(parse_json("{\"a\":1} trailing").is_err());
    }

    #[test]
    fn merge_preserving_unknown_keeps_nested_unknown_keys() -> Result<(), CoreError> {
        let base = parse_json(
            r#"{
                "schema_version": 2,
                "future_flag": true,
                "nested": {
                    "known": "old",
                    "unknown_nested": {"deep": [1, 2, 3]}
                }
            }"#,
        )?;
        let patch = parse_json(
            r#"{
                "schema_version": 3,
                "nested": {
                    "known": "new",
                    "added": 42
                }
            }"#,
        )?;

        let merged = base.merge_preserving_unknown(&patch);
        let expected = parse_json(
            r#"{
                "schema_version": 3,
                "future_flag": true,
                "nested": {
                    "known": "new",
                    "added": 42,
                    "unknown_nested": {"deep": [1, 2, 3]}
                }
            }"#,
        )?;
        assert_eq!(merged, expected);
        Ok(())
    }

    #[test]
    fn merge_preserving_unknown_merges_arrays_by_id_role_and_name() -> Result<(), CoreError> {
        let base = parse_json(
            r#"{
                "by_id": [
                    {"id": "a", "count": 1, "future_ext": "keep-a"},
                    {"id": "b", "count": 2, "future_ext": "keep-b"}
                ],
                "by_role": [
                    {"role": "reviewer", "strict": false, "custom_policy": {"tier": 3}},
                    {"role": "auditor", "strict": true}
                ],
                "by_name": [
                    {"name": "fmt", "enabled": true, "args": ["--check"]},
                    {"name": "future_gate", "enabled": true}
                ]
            }"#,
        )?;
        let patch = parse_json(
            r#"{
                "by_id": [
                    {"id": "a", "count": 10},
                    {"id": "c", "count": 3}
                ],
                "by_role": [
                    {"role": "reviewer", "strict": true}
                ],
                "by_name": [
                    {"name": "fmt", "enabled": false},
                    {"name": "clippy", "enabled": true}
                ]
            }"#,
        )?;

        let merged = base.merge_preserving_unknown(&patch);
        let expected = parse_json(
            r#"{
                "by_id": [
                    {"id": "a", "count": 10, "future_ext": "keep-a"},
                    {"id": "b", "count": 2, "future_ext": "keep-b"},
                    {"id": "c", "count": 3}
                ],
                "by_role": [
                    {"role": "reviewer", "strict": true, "custom_policy": {"tier": 3}},
                    {"role": "auditor", "strict": true}
                ],
                "by_name": [
                    {"name": "fmt", "enabled": false, "args": ["--check"]},
                    {"name": "future_gate", "enabled": true},
                    {"name": "clippy", "enabled": true}
                ]
            }"#,
        )?;
        assert_eq!(merged, expected);
        Ok(())
    }

    #[test]
    fn merge_preserving_unknown_replaces_scalars_non_keyed_arrays_and_mismatched_types()
    -> Result<(), CoreError> {
        let base = parse_json(
            r#"{
                "scalar_num": 1,
                "scalar_str": "old",
                "tags": ["alpha", "beta"],
                "mismatched": {"unknown": true},
                "cleared": "present"
            }"#,
        )?;
        let patch = parse_json(
            r#"{
                "scalar_num": 99,
                "scalar_str": "new",
                "tags": ["gamma"],
                "mismatched": [1, 2],
                "cleared": null
            }"#,
        )?;

        let merged = base.merge_preserving_unknown(&patch);
        assert_eq!(merged, patch);

        // Top-level scalar replacement
        assert_eq!(
            JsonValue::Int(1).merge_preserving_unknown(&JsonValue::Bool(true)),
            JsonValue::Bool(true)
        );
        Ok(())
    }
}
