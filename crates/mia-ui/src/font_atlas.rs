//! Pure-Rust TrueType (`.ttf`) big-endian table directory & outline contour parser
//! (`head`, `hhea`, `maxp`, `cmap` format 4, `hmtx`, `loca`, `glyf`), built-in `5x7` ASCII
//! fallback font, and Skyline `2048x2048` shelf-packed `FontAtlas`.

use mia_gpu::{PrimKind, UberPrimitiveInstance};

use crate::bounds_slug::{
    QuadCurve, eval_quadratic_winding, pack_kind_tex_flags, unpack_kind_tex_flags,
};
use crate::soa::premultiply_rgba8;

/// Canonical width and height of the Skyline glyph atlas (`2048 x 2048` texels).
pub const ATLAS_DIM: u32 = 2_048;

const fn pack_glyph_5x7(r0: u32, r1: u32, r2: u32, r3: u32, r4: u32, r5: u32, r6: u32) -> u64 {
    (((r0 & 0x1F) as u64) << 30)
        | (((r1 & 0x1F) as u64) << 25)
        | (((r2 & 0x1F) as u64) << 20)
        | (((r3 & 0x1F) as u64) << 15)
        | (((r4 & 0x1F) as u64) << 10)
        | (((r5 & 0x1F) as u64) << 5)
        | ((r6 & 0x1F) as u64)
}

/// Complete printable ASCII (`0x20..=0x7E`) 5x7 glyph bitmap table packed into 35 bits per entry.
const ASCII_5X7_TABLE: [u64; 95] = [
    pack_glyph_5x7(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), // ' '
    pack_glyph_5x7(0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04), // '!'
    pack_glyph_5x7(0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00), // '"'
    pack_glyph_5x7(0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A), // '#'
    pack_glyph_5x7(0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04), // '$'
    pack_glyph_5x7(0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03), // '%'
    pack_glyph_5x7(0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D), // '&'
    pack_glyph_5x7(0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00), // '\''
    pack_glyph_5x7(0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02), // '('
    pack_glyph_5x7(0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08), // ')'
    pack_glyph_5x7(0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00), // '*'
    pack_glyph_5x7(0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00), // '+'
    pack_glyph_5x7(0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08), // ','
    pack_glyph_5x7(0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00), // '-'
    pack_glyph_5x7(0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06), // '.'
    pack_glyph_5x7(0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10), // '/'
    pack_glyph_5x7(0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E), // '0'
    pack_glyph_5x7(0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E), // '1'
    pack_glyph_5x7(0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F), // '2'
    pack_glyph_5x7(0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E), // '3'
    pack_glyph_5x7(0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02), // '4'
    pack_glyph_5x7(0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E), // '5'
    pack_glyph_5x7(0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E), // '6'
    pack_glyph_5x7(0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08), // '7'
    pack_glyph_5x7(0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E), // '8'
    pack_glyph_5x7(0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C), // '9'
    pack_glyph_5x7(0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00), // ':'
    pack_glyph_5x7(0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x08), // ';'
    pack_glyph_5x7(0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02), // '<'
    pack_glyph_5x7(0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00), // '='
    pack_glyph_5x7(0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08), // '>'
    pack_glyph_5x7(0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04), // '?'
    pack_glyph_5x7(0x0E, 0x11, 0x01, 0x0D, 0x15, 0x15, 0x0E), // '@'
    pack_glyph_5x7(0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11), // 'A'
    pack_glyph_5x7(0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E), // 'B'
    pack_glyph_5x7(0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E), // 'C'
    pack_glyph_5x7(0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C), // 'D'
    pack_glyph_5x7(0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F), // 'E'
    pack_glyph_5x7(0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10), // 'F'
    pack_glyph_5x7(0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F), // 'G'
    pack_glyph_5x7(0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11), // 'H'
    pack_glyph_5x7(0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E), // 'I'
    pack_glyph_5x7(0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C), // 'J'
    pack_glyph_5x7(0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11), // 'K'
    pack_glyph_5x7(0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F), // 'L'
    pack_glyph_5x7(0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11), // 'M'
    pack_glyph_5x7(0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11), // 'N'
    pack_glyph_5x7(0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E), // 'O'
    pack_glyph_5x7(0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10), // 'P'
    pack_glyph_5x7(0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D), // 'Q'
    pack_glyph_5x7(0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11), // 'R'
    pack_glyph_5x7(0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E), // 'S'
    pack_glyph_5x7(0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04), // 'T'
    pack_glyph_5x7(0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E), // 'U'
    pack_glyph_5x7(0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04), // 'V'
    pack_glyph_5x7(0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0A), // 'W'
    pack_glyph_5x7(0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11), // 'X'
    pack_glyph_5x7(0x11, 0x11, 0x11, 0x0A, 0x04, 0x04, 0x04), // 'Y'
    pack_glyph_5x7(0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F), // 'Z'
    pack_glyph_5x7(0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E), // '['
    pack_glyph_5x7(0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01), // '\\'
    pack_glyph_5x7(0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E), // ']'
    pack_glyph_5x7(0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00), // '^'
    pack_glyph_5x7(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F), // '_'
    pack_glyph_5x7(0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00), // '`'
    pack_glyph_5x7(0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F), // 'a'
    pack_glyph_5x7(0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x1E), // 'b'
    pack_glyph_5x7(0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E), // 'c'
    pack_glyph_5x7(0x01, 0x01, 0x0D, 0x13, 0x11, 0x11, 0x0F), // 'd'
    pack_glyph_5x7(0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E), // 'e'
    pack_glyph_5x7(0x06, 0x09, 0x08, 0x1C, 0x08, 0x08, 0x08), // 'f'
    pack_glyph_5x7(0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E), // 'g'
    pack_glyph_5x7(0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11), // 'h'
    pack_glyph_5x7(0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E), // 'i'
    pack_glyph_5x7(0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C), // 'j'
    pack_glyph_5x7(0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12), // 'k'
    pack_glyph_5x7(0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E), // 'l'
    pack_glyph_5x7(0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11), // 'm'
    pack_glyph_5x7(0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11), // 'n'
    pack_glyph_5x7(0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E), // 'o'
    pack_glyph_5x7(0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10), // 'p'
    pack_glyph_5x7(0x00, 0x00, 0x0D, 0x13, 0x0F, 0x01, 0x01), // 'q'
    pack_glyph_5x7(0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10), // 'r'
    pack_glyph_5x7(0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E), // 's'
    pack_glyph_5x7(0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06), // 't'
    pack_glyph_5x7(0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D), // 'u'
    pack_glyph_5x7(0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04), // 'v'
    pack_glyph_5x7(0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A), // 'w'
    pack_glyph_5x7(0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11), // 'x'
    pack_glyph_5x7(0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E), // 'y'
    pack_glyph_5x7(0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F), // 'z'
    pack_glyph_5x7(0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02), // '{'
    pack_glyph_5x7(0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04), // '|'
    pack_glyph_5x7(0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08), // '}'
    pack_glyph_5x7(0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00), // '~'
];

const REPLACEMENT_5X7: u64 = pack_glyph_5x7(0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F);

/// Returns the 5-bit row mask (`bits 4..0`, bit 4 leftmost) for `ascii_byte` at `row` (`0..7`).
#[must_use]
pub fn bitmap_font_row_bits(ascii_byte: u8, row: u32) -> u8 {
    if row >= 7 {
        return 0;
    }
    let packed = if (32..=126).contains(&ascii_byte) {
        ASCII_5X7_TABLE[usize::from(ascii_byte - 32)]
    } else {
        REPLACEMENT_5X7
    };
    let shift = ((6 - row) * 5).min(30);
    ((packed >> shift) & 0x1F) as u8
}

/// Deterministic logical line height derived from `font_size_px`.
#[must_use]
pub fn line_height_5x7(font_size_px: f32) -> f32 {
    if font_size_px <= 0.0 {
        0.0
    } else {
        (font_size_px * 1.25).max(1.0)
    }
}

/// Deterministic logical horizontal advance for `utf8_byte` (UTF-8 continuations contribute `0`).
#[must_use]
pub fn glyph_advance_5x7(utf8_byte: u8, font_size_px: f32) -> f32 {
    if font_size_px <= 0.0 {
        return 0.0;
    }
    let scale = font_size_px / 7.0;
    if utf8_byte == b'\t' {
        return 24.0 * scale;
    }
    if utf8_byte < 32 || (utf8_byte & 0xC0) == 0x80 {
        return 0.0;
    }
    match utf8_byte {
        b'!' | b'\'' | b',' | b'.' | b':' | b';' | b'i' | b'l' | b'|' => 4.0 * scale,
        b' ' | b'(' | b')' | b'I' | b'[' | b']' | b'f' | b'j' | b'r' | b't' | b'{' | b'}' => {
            5.0 * scale
        }
        _ => 6.0 * scale,
    }
}

/// Measures single/multi-line unwrapped `[width, height]` of `text` using the `5x7` fallback metric.
#[must_use]
pub fn measure_text_5x7(text: &str, font_size_px: f32) -> [f32; 2] {
    let line_h = line_height_5x7(font_size_px);
    if text.is_empty() {
        return [0.0, line_h];
    }
    let mut cur_w = 0.0f32;
    let mut max_w = 0.0f32;
    let mut lines = 1u32;
    for b in text.bytes() {
        if b == b'\n' {
            max_w = max_w.max(cur_w);
            cur_w = 0.0;
            lines += 1;
        } else if b != b'\r' {
            cur_w += glyph_advance_5x7(b, font_size_px);
        }
    }
    max_w = max_w.max(cur_w);
    [max_w, (lines as f32) * line_h]
}

#[must_use]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

#[must_use]
fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(i16::from_be_bytes(bytes))
}

#[must_use]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

#[derive(Debug, Clone, Copy, Default)]
struct TableRange {
    offset: usize,
    length: usize,
}

impl TableRange {
    #[must_use]
    fn slice(self, data: &[u8]) -> Option<&[u8]> {
        data.get(self.offset..self.offset.checked_add(self.length)?)
    }
}

/// Pure-Rust zero-dependency TrueType (`.ttf`) font parser (`head`, `hhea`, `maxp`, `cmap` format 4,
/// `hmtx`, `loca`, `glyf` quadratic outline & compound component resolver).
#[derive(Debug, Clone)]
pub struct TtfFont {
    data: Vec<u8>,
    /// Design units per em (`>= 16`).
    pub units_per_em: u16,
    /// Typographic ascent in design units.
    pub ascent: i16,
    /// Typographic descent in design units.
    pub descent: i16,
    /// Line gap in design units.
    pub line_gap: i16,
    /// Total glyph count from `maxp`.
    pub num_glyphs: u16,
    index_to_loc_format: i16,
    num_h_metrics: u16,
    cmap_fmt4_offset: usize,
    hmtx: TableRange,
    loca: TableRange,
    glyf: TableRange,
}

impl TtfFont {
    /// Parses big-endian SFNT directory and core TrueType tables from `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let sfnt_ver = read_u32_be(bytes, 0)?;
        if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x7472_7565 {
            return None;
        }
        let num_tables = usize::from(read_u16_be(bytes, 4)?);
        let dir = parse_sfnt_directory(bytes, num_tables)?;

        let head = dir.head.slice(bytes)?;
        let units_per_em = read_u16_be(head, 18)?;
        if units_per_em < 16 {
            return None;
        }
        let index_to_loc_format = read_i16_be(head, 50)?;

        let maxp = dir.maxp.slice(bytes)?;
        let num_glyphs = read_u16_be(maxp, 4)?;
        if num_glyphs == 0 {
            return None;
        }

        let (ascent, descent, line_gap, num_h_metrics) = if let Some(hhea) = dir.hhea.slice(bytes)
            && hhea.len() >= 36
        {
            (
                read_i16_be(hhea, 4)?,
                read_i16_be(hhea, 6)?,
                read_i16_be(hhea, 8)?,
                read_u16_be(hhea, 34)?.max(1),
            )
        } else {
            (units_per_em as i16, -((units_per_em / 4) as i16), 0, 1)
        };

        let cmap_fmt4_offset = find_cmap_format4(bytes, dir.cmap)?;

        Some(Self {
            data: bytes.to_vec(),
            units_per_em,
            ascent,
            descent,
            line_gap,
            num_glyphs,
            index_to_loc_format,
            num_h_metrics,
            cmap_fmt4_offset,
            hmtx: dir.hmtx,
            loca: dir.loca,
            glyf: dir.glyf,
        })
    }

    /// Maps a Unicode BMP `char` to its TrueType glyph index via `cmap` format 4 (`0` on miss).
    #[must_use]
    pub fn glyph_index(&self, ch: char) -> u16 {
        let code = u32::from(ch);
        if code > 0xFFFF {
            return 0;
        }
        lookup_cmap_format4(&self.data, self.cmap_fmt4_offset, code as u16).unwrap_or(0)
    }

    /// Computes exact horizontal advance in physical pixels for `ch` (including `' '` and `'\t'`).
    #[must_use]
    pub fn char_advance_px(&self, ch: char, font_size_px: f32) -> f32 {
        if font_size_px <= 0.0 {
            return 0.0;
        }
        if ch == '\t' {
            return 4.0 * self.char_advance_px(' ', font_size_px);
        }
        if ch < ' ' {
            return 0.0;
        }
        let scale = font_size_px / f32::from(self.units_per_em.max(1));
        let (adv_fu, _) = self.horizontal_metrics(self.glyph_index(ch));
        f32::from(adv_fu) * scale
    }

    /// Loads and caches the host OS developer monospace TrueType font once per process
    /// (e.g. `consola.ttf` / `CascadiaMono.ttf` on Windows, `SFNSMono.ttf` / `Monaco.ttf` on macOS,
    /// `DejaVuSansMono.ttf` / `LiberationMono-Regular.ttf` on Linux), honoring `INTERLINKED_FONT_PATH`.
    #[must_use]
    pub fn system_monospace() -> Option<Self> {
        load_cached_system_monospace()
    }

    /// Returns `(advance_width, left_side_bearing)` in font design units from `hmtx`.
    #[must_use]
    pub fn horizontal_metrics(&self, glyph_id: u16) -> (u16, i16) {
        let Some(hmtx) = self.hmtx.slice(&self.data) else {
            return (self.units_per_em / 2, 0);
        };
        let long_count = usize::from(self.num_h_metrics.max(1));
        let gid = usize::from(glyph_id);
        if gid < long_count {
            let adv = read_u16_be(hmtx, gid * 4).unwrap_or(self.units_per_em / 2);
            let lsb = read_i16_be(hmtx, gid * 4 + 2).unwrap_or(0);
            (adv, lsb)
        } else {
            let adv = read_u16_be(hmtx, (long_count - 1) * 4).unwrap_or(self.units_per_em / 2);
            let lsb_off = long_count * 4 + (gid - long_count) * 2;
            let lsb = read_i16_be(hmtx, lsb_off).unwrap_or(0);
            (adv, lsb)
        }
    }

    /// Extracts scaled screen-space quadratic contours (`Y`-down, baseline at `baseline_px`) for `glyph_id`.
    pub fn extract_glyph_curves(
        &self,
        glyph_id: u16,
        baseline_px: [f32; 2],
        font_size_px: f32,
        out: &mut Vec<QuadCurve>,
    ) -> Option<[f32; 4]> {
        let scale = font_size_px / f32::from(self.units_per_em.max(1));
        let xform = [scale, 0.0, 0.0, scale, baseline_px[0], baseline_px[1]];
        self.decode_glyf_recursive(glyph_id, xform, 0, out)
    }

    fn glyph_byte_range(&self, glyph_id: u16) -> Option<(usize, usize)> {
        if glyph_id >= self.num_glyphs {
            return None;
        }
        let loca = self.loca.slice(&self.data)?;
        let idx = usize::from(glyph_id);
        let (start, end) = if self.index_to_loc_format == 0 {
            let a = usize::from(read_u16_be(loca, idx * 2)?) * 2;
            let b = usize::from(read_u16_be(loca, (idx + 1) * 2)?) * 2;
            (a, b)
        } else {
            let a = read_u32_be(loca, idx * 4)? as usize;
            let b = read_u32_be(loca, (idx + 1) * 4)? as usize;
            (a, b)
        };
        if end >= start && end <= self.glyf.length {
            Some((self.glyf.offset + start, self.glyf.offset + end))
        } else {
            None
        }
    }

    fn decode_glyf_recursive(
        &self,
        glyph_id: u16,
        xform: [f32; 6],
        depth: u8,
        out: &mut Vec<QuadCurve>,
    ) -> Option<[f32; 4]> {
        if depth > 6 {
            return None;
        }
        let (g0, g1) = self.glyph_byte_range(glyph_id)?;
        if g0 == g1 {
            return Some([0.0, 0.0, 0.0, 0.0]);
        }
        let gbytes = self.data.get(g0..g1)?;
        let num_contours = read_i16_be(gbytes, 0)?;
        let x_min = f32::from(read_i16_be(gbytes, 2)?);
        let y_min = f32::from(read_i16_be(gbytes, 4)?);
        let x_max = f32::from(read_i16_be(gbytes, 6)?);
        let y_max = f32::from(read_i16_be(gbytes, 8)?);

        if num_contours >= 0 {
            decode_simple_glyph(gbytes, num_contours as usize, xform, out)?;
        } else {
            self.decode_compound_glyph(gbytes, xform, depth, out)?;
        }
        Some([x_min, y_min, x_max, y_max])
    }

    fn decode_compound_glyph(
        &self,
        gbytes: &[u8],
        parent_xform: [f32; 6],
        depth: u8,
        out: &mut Vec<QuadCurve>,
    ) -> Option<()> {
        let mut cursor = 10usize;
        loop {
            let flags = read_u16_be(gbytes, cursor)?;
            let child_gid = read_u16_be(gbytes, cursor + 2)?;
            cursor += 4;

            let (dx, dy) = if (flags & 0x0001) != 0 {
                let a = read_i16_be(gbytes, cursor)?;
                let b = read_i16_be(gbytes, cursor + 2)?;
                cursor += 4;
                (f32::from(a), f32::from(b))
            } else {
                let a = *gbytes.get(cursor)? as i8;
                let b = *gbytes.get(cursor + 1)? as i8;
                cursor += 2;
                (f32::from(a), f32::from(b))
            };
            let (tx, ty) = if (flags & 0x0002) != 0 {
                (dx, dy)
            } else {
                (0.0, 0.0)
            };

            let (m00, m01, m10, m11) = if (flags & 0x0008) != 0 {
                let s = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                cursor += 2;
                (s, 0.0, 0.0, s)
            } else if (flags & 0x0040) != 0 {
                let sx = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                let sy = f32::from(read_i16_be(gbytes, cursor + 2)?) / 16_384.0;
                cursor += 4;
                (sx, 0.0, 0.0, sy)
            } else if (flags & 0x0080) != 0 {
                let a = f32::from(read_i16_be(gbytes, cursor)?) / 16_384.0;
                let b = f32::from(read_i16_be(gbytes, cursor + 2)?) / 16_384.0;
                let c = f32::from(read_i16_be(gbytes, cursor + 4)?) / 16_384.0;
                let d = f32::from(read_i16_be(gbytes, cursor + 6)?) / 16_384.0;
                cursor += 8;
                (a, b, c, d)
            } else {
                (1.0, 0.0, 0.0, 1.0)
            };

            let child_xform = [
                parent_xform[0] * m00 + parent_xform[2] * m01,
                parent_xform[1] * m00 + parent_xform[3] * m01,
                parent_xform[0] * m10 + parent_xform[2] * m11,
                parent_xform[1] * m10 + parent_xform[3] * m11,
                parent_xform[4] + parent_xform[0] * tx - parent_xform[2] * ty,
                parent_xform[5] + parent_xform[1] * tx - parent_xform[3] * ty,
            ];
            let _ = self.decode_glyf_recursive(child_gid, child_xform, depth + 1, out);
            if (flags & 0x0020) == 0 {
                break;
            }
        }
        Some(())
    }
}

#[derive(Default)]
struct SfntDir {
    head: TableRange,
    hhea: TableRange,
    maxp: TableRange,
    cmap: TableRange,
    hmtx: TableRange,
    loca: TableRange,
    glyf: TableRange,
}

fn parse_sfnt_directory(bytes: &[u8], num_tables: usize) -> Option<SfntDir> {
    let mut dir = SfntDir::default();
    for i in 0..num_tables {
        let rec = 12 + i * 16;
        let tag: [u8; 4] = bytes.get(rec..rec + 4)?.try_into().ok()?;
        let offset = read_u32_be(bytes, rec + 8)? as usize;
        let length = read_u32_be(bytes, rec + 12)? as usize;
        let range = TableRange { offset, length };
        match &tag {
            b"head" => dir.head = range,
            b"hhea" => dir.hhea = range,
            b"maxp" => dir.maxp = range,
            b"cmap" => dir.cmap = range,
            b"hmtx" => dir.hmtx = range,
            b"loca" => dir.loca = range,
            b"glyf" => dir.glyf = range,
            _ => {}
        }
    }
    if dir.head.length == 0 || dir.maxp.length == 0 || dir.cmap.length == 0 || dir.loca.length == 0
    {
        return None;
    }
    Some(dir)
}

fn find_cmap_format4(bytes: &[u8], cmap_range: TableRange) -> Option<usize> {
    let cmap = cmap_range.slice(bytes)?;
    let num_sub = usize::from(read_u16_be(cmap, 2)?);
    for i in 0..num_sub {
        let rec = 4 + i * 8;
        let platform = read_u16_be(cmap, rec)?;
        let encoding = read_u16_be(cmap, rec + 2)?;
        let sub_rel = read_u32_be(cmap, rec + 4)? as usize;
        let is_unicode = platform == 0 || (platform == 3 && (encoding == 1 || encoding == 10));
        if !is_unicode {
            continue;
        }
        let abs_off = cmap_range.offset.checked_add(sub_rel)?;
        if read_u16_be(bytes, abs_off) == Some(4) {
            return Some(abs_off);
        }
    }
    None
}

fn lookup_cmap_format4(bytes: &[u8], sub_off: usize, code: u16) -> Option<u16> {
    let seg_count_x2 = usize::from(read_u16_be(bytes, sub_off + 6)?);
    let seg_count = seg_count_x2 / 2;
    if seg_count == 0 {
        return None;
    }
    let end_base = sub_off + 14;
    let start_base = end_base + seg_count_x2 + 2;
    let delta_base = start_base + seg_count_x2;
    let range_base = delta_base + seg_count_x2;

    for seg in 0..seg_count {
        let end_code = read_u16_be(bytes, end_base + seg * 2)?;
        if code > end_code {
            continue;
        }
        let start_code = read_u16_be(bytes, start_base + seg * 2)?;
        if code < start_code {
            return Some(0);
        }
        let id_delta = read_i16_be(bytes, delta_base + seg * 2)?;
        let range_off_loc = range_base + seg * 2;
        let id_range_off = usize::from(read_u16_be(bytes, range_off_loc)?);
        if id_range_off == 0 {
            return Some(code.wrapping_add_signed(id_delta));
        }
        let glyph_off = range_off_loc + id_range_off + usize::from(code - start_code) * 2;
        let raw_gid = read_u16_be(bytes, glyph_off)?;
        if raw_gid == 0 {
            return Some(0);
        }
        return Some(raw_gid.wrapping_add_signed(id_delta));
    }
    Some(0)
}

fn decode_simple_glyph(
    gbytes: &[u8],
    num_contours: usize,
    xform: [f32; 6],
    out: &mut Vec<QuadCurve>,
) -> Option<()> {
    if num_contours == 0 {
        return Some(());
    }
    let mut end_pts = Vec::with_capacity(num_contours);
    for c in 0..num_contours {
        end_pts.push(usize::from(read_u16_be(gbytes, 10 + c * 2)?));
    }
    let total_pts = end_pts.last().copied()?.checked_add(1)?;
    let insn_off = 10 + num_contours * 2;
    let insn_len = usize::from(read_u16_be(gbytes, insn_off)?);
    let mut cursor = insn_off.checked_add(2)?.checked_add(insn_len)?;

    let flags = decode_glyf_flags(gbytes, &mut cursor, total_pts)?;
    let xs = decode_glyf_coords(gbytes, &mut cursor, &flags, 0x02, 0x10)?;
    let ys = decode_glyf_coords(gbytes, &mut cursor, &flags, 0x04, 0x20)?;

    let mut start_pt = 0usize;
    for end_pt in end_pts {
        if end_pt >= start_pt && end_pt < total_pts {
            emit_contour_quads(
                &flags[start_pt..=end_pt],
                &xs[start_pt..=end_pt],
                &ys[start_pt..=end_pt],
                xform,
                out,
            );
        }
        start_pt = end_pt + 1;
    }
    Some(())
}

fn decode_glyf_flags(gbytes: &[u8], cursor: &mut usize, total_pts: usize) -> Option<Vec<u8>> {
    let mut flags = Vec::with_capacity(total_pts);
    while flags.len() < total_pts {
        let f = *gbytes.get(*cursor)?;
        *cursor += 1;
        flags.push(f);
        if (f & 0x08) != 0 {
            let repeat = usize::from(*gbytes.get(*cursor)?);
            *cursor += 1;
            let count = repeat.min(total_pts - flags.len());
            flags.resize(flags.len() + count, f);
        }
    }
    Some(flags)
}

fn decode_glyf_coords(
    gbytes: &[u8],
    cursor: &mut usize,
    flags: &[u8],
    short_bit: u8,
    same_or_pos_bit: u8,
) -> Option<Vec<i32>> {
    let mut coords = Vec::with_capacity(flags.len());
    let mut acc = 0i32;
    for &f in flags {
        if (f & short_bit) != 0 {
            let mag = i32::from(*gbytes.get(*cursor)?);
            *cursor += 1;
            acc += if (f & same_or_pos_bit) != 0 {
                mag
            } else {
                -mag
            };
        } else if (f & same_or_pos_bit) == 0 {
            let delta = i32::from(read_i16_be(gbytes, *cursor)?);
            *cursor += 2;
            acc += delta;
        }
        coords.push(acc);
    }
    Some(coords)
}

#[must_use]
fn map_font_pt(x: f32, y: f32, xform: [f32; 6]) -> [f32; 2] {
    // Font design Y is upwards (+Y above baseline); screen Y is downwards (-Y above baseline).
    [
        xform[4] + xform[0] * x - xform[2] * y,
        xform[5] + xform[1] * x - xform[3] * y,
    ]
}

fn initial_contour_anchor(flags: &[u8], xs: &[i32], ys: &[i32], xform: [f32; 6]) -> [f32; 2] {
    let n = flags.len();
    if (flags[0] & 0x01) != 0 {
        map_font_pt(xs[0] as f32, ys[0] as f32, xform)
    } else if (flags[n - 1] & 0x01) != 0 {
        map_font_pt(xs[n - 1] as f32, ys[n - 1] as f32, xform)
    } else {
        let a = map_font_pt(xs[n - 1] as f32, ys[n - 1] as f32, xform);
        let b = map_font_pt(xs[0] as f32, ys[0] as f32, xform);
        [(a[0] + b[0]) * 0.5, (a[1] + b[1]) * 0.5]
    }
}

fn emit_contour_quads(
    flags: &[u8],
    xs: &[i32],
    ys: &[i32],
    xform: [f32; 6],
    out: &mut Vec<QuadCurve>,
) {
    let n = flags.len();
    if n < 2 {
        return;
    }
    let start_pos = initial_contour_anchor(flags, xs, ys, xform);
    let mut cur_on = start_pos;
    let mut pending_off: Option<[f32; 2]> = None;
    let start_idx = usize::from((flags[0] & 0x01) != 0);

    for idx in start_idx..n {
        let p = map_font_pt(xs[idx] as f32, ys[idx] as f32, xform);
        if (flags[idx] & 0x01) != 0 {
            flush_on_curve_step(&mut cur_on, &mut pending_off, p, out);
        } else if let Some(prev_off) = pending_off {
            let implied = [(prev_off[0] + p[0]) * 0.5, (prev_off[1] + p[1]) * 0.5];
            out.push(QuadCurve {
                p0: cur_on,
                p1: prev_off,
                p2: implied,
            });
            cur_on = implied;
            pending_off = Some(p);
        } else {
            pending_off = Some(p);
        }
    }
    flush_on_curve_step(&mut cur_on, &mut pending_off, start_pos, out);
}

fn flush_on_curve_step(
    cur_on: &mut [f32; 2],
    pending_off: &mut Option<[f32; 2]>,
    target: [f32; 2],
    out: &mut Vec<QuadCurve>,
) {
    if let Some(ctrl) = pending_off.take() {
        out.push(QuadCurve {
            p0: *cur_on,
            p1: ctrl,
            p2: target,
        });
    } else if (target[0] - cur_on[0]).abs() > 1e-5 || (target[1] - cur_on[1]).abs() > 1e-5 {
        out.push(QuadCurve::line(*cur_on, target));
    }
    *cur_on = target;
}

/// Cached glyph placement inside the `2048x2048` [`FontAtlas`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AtlasGlyph {
    /// Pixel placement `[x, y, w, h]` inside the `2048x2048` atlas.
    pub atlas_rect: [u32; 4],
    /// Normalized `[u0, v0, u1, v1]` coordinates in `[0.0, 1.0]`.
    pub uv_rect: [f32; 4],
    /// Bearing offset `[bearing_x, bearing_y_from_top]` in physical pixels.
    pub bearing_px: [f32; 2],
    /// Horizontal pen advance in physical pixels.
    pub advance_px: f32,
    /// `true` when packed as a 3-channel ClearType RGB mask (`PrimKind::GlyphSubpixel`).
    pub is_subpixel: bool,
}

#[derive(Debug, Clone, Copy)]
struct SkylineShelf {
    y: u32,
    height: u32,
    cursor_x: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GlyphCacheKey {
    font_id: u16,
    subpixel: bool,
    size_q4: u16,
    codepoint: u32,
}

/// Skyline `2048x2048` shelf-packed RGBA8 glyph atlas with row-lazy backing allocation.
#[derive(Debug, Clone)]
pub struct FontAtlas {
    shelves: Vec<SkylineShelf>,
    entries: Vec<(GlyphCacheKey, AtlasGlyph)>,
    pixels_rgba: Vec<u8>,
    allocated_rows: u32,
    curve_scratch: Vec<QuadCurve>,
}

impl Default for FontAtlas {
    fn default() -> Self {
        Self::new()
    }
}

impl FontAtlas {
    /// Creates an empty `2048x2048` Skyline glyph atlas.
    #[must_use]
    pub fn new() -> Self {
        Self {
            shelves: Vec::with_capacity(128),
            entries: Vec::with_capacity(512),
            pixels_rgba: Vec::new(),
            allocated_rows: 0,
            curve_scratch: Vec::with_capacity(128),
        }
    }

    /// Logical width (`2048`).
    #[must_use]
    pub const fn width(&self) -> u32 {
        ATLAS_DIM
    }

    /// Logical height (`2048`).
    #[must_use]
    pub const fn height(&self) -> u32 {
        ATLAS_DIM
    }

    /// Samples the RGBA8 texel at normalized `(u, v)` (`[0.0, 1.0]`).
    #[must_use]
    pub fn sample_uv(&self, u: f32, v: f32) -> [u8; 4] {
        let tx = ((u.clamp(0.0, 1.0) * (ATLAS_DIM as f32)).floor() as u32).min(ATLAS_DIM - 1);
        let ty = ((v.clamp(0.0, 1.0) * (ATLAS_DIM as f32)).floor() as u32).min(ATLAS_DIM - 1);
        self.sample_texel(tx, ty)
    }

    /// Samples the RGBA8 texel at integer coordinates `(tx, ty)`.
    #[must_use]
    pub fn sample_texel(&self, tx: u32, ty: u32) -> [u8; 4] {
        if tx >= ATLAS_DIM || ty >= self.allocated_rows {
            return [0, 0, 0, 0];
        }
        let off = ((ty as usize) * (ATLAS_DIM as usize) + (tx as usize)) * 4;
        let Some(px) = self.pixels_rgba.get(off..off + 4) else {
            return [0, 0, 0, 0];
        };
        [px[0], px[1], px[2], px[3]]
    }

    /// Packs or retrieves a `5x7` built-in ASCII fallback glyph at `font_size_px`.
    pub fn get_or_pack_5x7(
        &mut self,
        ch: char,
        font_size_px: f32,
        subpixel: bool,
    ) -> Option<AtlasGlyph> {
        let size_px = font_size_px.max(7.0);
        let key = GlyphCacheKey {
            font_id: 0,
            subpixel,
            size_q4: (size_px * 4.0).round() as u16,
            codepoint: u32::from(ch),
        };
        if let Some(found) = self.lookup_cached(key) {
            return Some(found);
        }

        let scale = (size_px / 7.0).round().max(1.0);
        let gw = ((5.0 * scale) as u32).max(1);
        let gh = ((7.0 * scale) as u32).max(1);
        let [ax, ay] = self.allocate_shelf_rect(gw, gh)?;

        let ascii = if ch.is_ascii() { ch as u8 } else { 0x7F };
        self.rasterize_5x7_into(ascii, [ax, ay, gw, gh], subpixel);

        let glyph = make_atlas_glyph(
            [ax, ay, gw, gh],
            [0.0, (line_height_5x7(size_px) - (gh as f32)) * 0.5],
            glyph_advance_5x7(ascii, size_px),
            subpixel,
        );
        self.entries.push((key, glyph));
        Some(glyph)
    }

    /// Packs or retrieves a vector outline glyph from `font` at `font_size_px` (`3x` FIR ClearType
    /// when `subpixel == true`, analytic `1x` winding when `subpixel == false`).
    pub fn get_or_pack_ttf(
        &mut self,
        font_id: u16,
        font: &TtfFont,
        ch: char,
        font_size_px: f32,
        subpixel: bool,
    ) -> Option<AtlasGlyph> {
        let size_px = font_size_px.max(6.0);
        let key = GlyphCacheKey {
            font_id: font_id.max(1),
            subpixel,
            size_q4: (size_px * 4.0).round() as u16,
            codepoint: u32::from(ch),
        };
        if let Some(found) = self.lookup_cached(key) {
            return Some(found);
        }

        let gid = font.glyph_index(ch);
        let scale = size_px / f32::from(font.units_per_em.max(1));
        let (adv_fu, _) = font.horizontal_metrics(gid);
        let advance_px = f32::from(adv_fu) * scale;

        self.curve_scratch.clear();
        let bbox = font.extract_glyph_curves(gid, [0.0, 0.0], size_px, &mut self.curve_scratch)?;
        if self.curve_scratch.is_empty() {
            let empty = make_atlas_glyph([0, 0, 0, 0], [0.0, 0.0], advance_px, subpixel);
            self.entries.push((key, empty));
            return Some(empty);
        }

        let min_x = (bbox[0] * scale).floor() - 1.0;
        let max_x = (bbox[2] * scale).ceil() + 1.0;
        let min_y = (-bbox[3] * scale).floor() - 1.0;
        let max_y = (-bbox[1] * scale).ceil() + 1.0;
        let gw = ((max_x - min_x).max(1.0) as u32).min(256);
        let gh = ((max_y - min_y).max(1.0) as u32).min(256);
        let [ax, ay] = self.allocate_shelf_rect(gw, gh)?;

        // Re-extract shifted so top-left of glyph bbox sits at local (0, 0).
        self.curve_scratch.clear();
        let _ = font.extract_glyph_curves(gid, [-min_x, -min_y], size_px, &mut self.curve_scratch);
        self.rasterize_curves_into([ax, ay, gw, gh], subpixel);

        let ascent_px = f32::from(font.ascent) * scale;
        let glyph = make_atlas_glyph(
            [ax, ay, gw, gh],
            [min_x, ascent_px + min_y],
            advance_px,
            subpixel,
        );
        self.entries.push((key, glyph));
        Some(glyph)
    }

    fn lookup_cached(&self, key: GlyphCacheKey) -> Option<AtlasGlyph> {
        self.entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, g)| *g)
    }

    fn find_shelf_candidates(&self, gw: u32, req_h: u32) -> (Option<usize>, Option<usize>, u32) {
        let mut best_tight: Option<(usize, u32)> = None;
        let mut best_any: Option<(usize, u32)> = None;
        let mut next_y = 0u32;

        for (idx, sh) in self.shelves.iter().enumerate() {
            next_y = next_y.max(sh.y + sh.height);
            if sh.height < req_h || sh.cursor_x + gw > ATLAS_DIM {
                continue;
            }
            if sh.height <= req_h * 2 && best_tight.is_none_or(|(_, h)| sh.height < h) {
                best_tight = Some((idx, sh.height));
            }
            if best_any.is_none_or(|(_, h)| sh.height < h) {
                best_any = Some((idx, sh.height));
            }
        }
        (best_tight.map(|(i, _)| i), best_any.map(|(i, _)| i), next_y)
    }

    fn allocate_shelf_rect(&mut self, gw: u32, gh: u32) -> Option<[u32; 2]> {
        let req_h = gh.max(1);
        if gw == 0 || gw > ATLAS_DIM || req_h > ATLAS_DIM {
            return None;
        }
        let (best_tight, best_any, next_y) = self.find_shelf_candidates(gw, req_h);

        let shelf_idx = if let Some(idx) = best_tight {
            idx
        } else {
            let cand_y = if self.shelves.is_empty() {
                0
            } else {
                next_y.saturating_add(1)
            };
            if cand_y + req_h <= ATLAS_DIM {
                let idx = self.shelves.len();
                self.shelves.push(SkylineShelf {
                    y: cand_y,
                    height: req_h,
                    cursor_x: 0,
                });
                idx
            } else {
                best_any?
            }
        };

        let sh = self.shelves.get_mut(shelf_idx)?;
        let ax = sh.cursor_x;
        let ay = sh.y;
        sh.cursor_x = (ax + gw + 1).min(ATLAS_DIM);
        self.ensure_rows_allocated(ay + req_h);
        Some([ax, ay])
    }

    fn ensure_rows_allocated(&mut self, required_rows: u32) {
        let clamped = required_rows.min(ATLAS_DIM);
        if clamped > self.allocated_rows {
            self.allocated_rows = clamped;
            let total_bytes = (clamped as usize) * (ATLAS_DIM as usize) * 4;
            self.pixels_rgba.resize(total_bytes, 0);
        }
    }

    fn write_texel(&mut self, tx: u32, ty: u32, rgba: [u8; 4]) {
        if tx >= ATLAS_DIM || ty >= self.allocated_rows {
            return;
        }
        let off = ((ty as usize) * (ATLAS_DIM as usize) + (tx as usize)) * 4;
        if let Some(dst) = self.pixels_rgba.get_mut(off..off + 4) {
            dst.copy_from_slice(&rgba);
        }
    }

    fn rasterize_5x7_into(&mut self, ascii: u8, rect: [u32; 4], subpixel: bool) {
        let [ax, ay, gw, gh] = rect;
        for py in 0..gh {
            let src_r = ((py * 7) / gh.max(1)).min(6);
            let bits = bitmap_font_row_bits(ascii, src_r);
            for px in 0..gw {
                let src_c = ((px * 5) / gw.max(1)).min(4);
                let on = ((bits >> (4 - src_c)) & 1) != 0;
                let cov = if on { 255u8 } else { 0u8 };
                let texel = if subpixel {
                    [cov, cov, cov, cov]
                } else {
                    [255, 255, 255, cov]
                };
                self.write_texel(ax + px, ay + py, texel);
            }
        }
    }

    fn rasterize_curves_into(&mut self, rect: [u32; 4], subpixel: bool) {
        let [ax, ay, gw, gh] = rect;
        if !subpixel {
            self.rasterize_curves_mono(ax, ay, gw, gh);
        } else {
            self.rasterize_curves_subpixel(ax, ay, gw, gh);
        }
    }

    fn rasterize_curves_mono(&mut self, ax: u32, ay: u32, gw: u32, gh: u32) {
        for py in 0..gh {
            for px in 0..gw {
                let mut acc = 0.0f32;
                for vy in 0..2 {
                    let sy = (py as f32) + ((vy as f32) + 0.5) * 0.5;
                    for vx in 0..2 {
                        let sx = (px as f32) + ((vx as f32) + 0.5) * 0.5;
                        acc += eval_quadratic_winding(sx, sy, &self.curve_scratch)
                            .abs()
                            .clamp(0.0, 1.0);
                    }
                }
                let a = ((acc * 0.25) * 255.0).round() as u8;
                self.write_texel(ax + px, ay + py, [255, 255, 255, a]);
            }
        }
    }

    fn rasterize_curves_subpixel(&mut self, ax: u32, ay: u32, gw: u32, gh: u32) {
        let sub_w = (gw as usize) * 3 + 5;
        let mut sub_row = vec![0.0f32; sub_w];
        for py in 0..gh {
            sub_row.fill(0.0);
            for vy in 0..4 {
                let sy = (py as f32) + ((vy as f32) + 0.5) * 0.25;
                for (si, slot) in sub_row.iter_mut().enumerate() {
                    let sx = ((si as f32) - 1.5) / 3.0;
                    *slot += eval_quadratic_winding(sx, sy, &self.curve_scratch)
                        .abs()
                        .clamp(0.0, 1.0)
                        * 0.25;
                }
            }
            for px in 0..gw {
                let base = (px as usize) * 3 + 3;
                let r = fir_5tap(&sub_row, base - 1);
                let g = fir_5tap(&sub_row, base);
                let b = fir_5tap(&sub_row, base + 1);
                self.write_texel(ax + px, ay + py, [r, g, b, r.max(g).max(b)]);
            }
        }
    }
}

fn fir_5tap(sub_row: &[f32], center: usize) -> u8 {
    let sum = sub_row[center - 2]
        + 2.0 * sub_row[center - 1]
        + 3.0 * sub_row[center]
        + 2.0 * sub_row[center + 1]
        + sub_row[center + 2];
    ((sum / 9.0).clamp(0.0, 1.0) * 255.0).round() as u8
}

fn make_atlas_glyph(
    rect: [u32; 4],
    bearing_px: [f32; 2],
    advance_px: f32,
    is_subpixel: bool,
) -> AtlasGlyph {
    let inv = 1.0 / (ATLAS_DIM as f32);
    AtlasGlyph {
        atlas_rect: rect,
        uv_rect: [
            (rect[0] as f32) * inv,
            (rect[1] as f32) * inv,
            ((rect[0] + rect[2]) as f32) * inv,
            ((rect[1] + rect[3]) as f32) * inv,
        ],
        bearing_px,
        advance_px,
        is_subpixel,
    }
}

/// Placement, scissor clipping, and color parameters for direct [`FontAtlas`] glyph shaping.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlyphRunSpec {
    /// Top-left pen origin `[x, y]` in physical device pixels.
    pub origin_px: [f32; 2],
    /// Physical font height in pixels (`>= 7.0`).
    pub font_size_px: f32,
    /// Straight or premultiplied `0xRRGGBBAA` foreground fill color.
    pub color_rgba: u32,
    /// Analytic physical scissor clip `[cx, cy, cw, ch]`.
    pub clip_px: [f32; 4],
    /// Monotonic depth order for PSO-2 alpha blending.
    pub z_order: u32,
    /// `true` for 3-channel ClearType [`PrimKind::GlyphSubpixel`], `false` for [`PrimKind::GlyphMono`].
    pub subpixel: bool,
}

/// Returns `true` when `inst` carries a glyph shader discriminant (`GlyphMono`, `GlyphSubpixel`,
/// or `GlyphEmoji`).
#[must_use]
pub fn is_glyph_primitive(inst: &UberPrimitiveInstance) -> bool {
    let (kind, _, _) = unpack_kind_tex_flags(inst.kind_tex_flags);
    kind == (PrimKind::GlyphMono as u8)
        || kind == (PrimKind::GlyphSubpixel as u8)
        || kind == (PrimKind::GlyphEmoji as u8)
}

impl FontAtlas {
    /// Packs `ch` (if needed) and emits a single positioned [`UberPrimitiveInstance`] glyph quad.
    pub fn shape_glyph_at(
        &mut self,
        ttf: Option<&TtfFont>,
        ch: char,
        spec: GlyphRunSpec,
    ) -> Option<UberPrimitiveInstance> {
        if spec.clip_px[2] <= 0.0 || spec.clip_px[3] <= 0.0 {
            return None;
        }
        let phys_font_px = spec.font_size_px.max(7.0);
        let glyph = if let Some(font) = ttf {
            self.get_or_pack_ttf(1, font, ch, phys_font_px, spec.subpixel)?
        } else {
            self.get_or_pack_5x7(ch, phys_font_px, spec.subpixel)?
        };
        glyph_to_instance(glyph, ch, spec)
    }

    /// Shapes a single-line UTF-8 text run into positioned [`PrimKind::GlyphSubpixel`] /
    /// [`PrimKind::GlyphMono`] instances and returns the total horizontal pen advance in pixels.
    pub fn shape_text_run(
        &mut self,
        ttf: Option<&TtfFont>,
        text: &str,
        spec: GlyphRunSpec,
        out: &mut Vec<UberPrimitiveInstance>,
    ) -> f32 {
        if text.is_empty() || spec.clip_px[2] <= 0.0 || spec.clip_px[3] <= 0.0 {
            return 0.0;
        }
        let phys_font_px = spec.font_size_px.max(7.0);
        let clip_right = spec.clip_px[0] + spec.clip_px[2];
        let clip_bottom = spec.clip_px[1] + spec.clip_px[3];
        if spec.origin_px[1] >= clip_bottom {
            return 0.0;
        }

        let mut pen_x = spec.origin_px[0];
        for ch in text.chars() {
            if pen_x >= clip_right || ch == '\n' {
                break;
            }
            if ch == '\r' {
                continue;
            }
            if ch == ' ' || ch == '\t' {
                pen_x += ttf.map_or_else(
                    || glyph_advance_5x7(ch as u8, phys_font_px),
                    |font| font.char_advance_px(ch, phys_font_px),
                );
                continue;
            }
            let packed = if let Some(font) = ttf {
                self.get_or_pack_ttf(1, font, ch, phys_font_px, spec.subpixel)
            } else {
                self.get_or_pack_5x7(ch, phys_font_px, spec.subpixel)
            };
            if let Some(g) = packed {
                let mut char_spec = spec;
                char_spec.origin_px = [pen_x, spec.origin_px[1]];
                char_spec.font_size_px = phys_font_px;
                if let Some(inst) = glyph_to_instance(g, ch, char_spec) {
                    out.push(inst);
                }
                pen_x += g.advance_px;
            }
        }
        (pen_x - spec.origin_px[0]).max(0.0)
    }
}

fn glyph_to_instance(g: AtlasGlyph, ch: char, spec: GlyphRunSpec) -> Option<UberPrimitiveInstance> {
    let gw = g.atlas_rect[2] as f32;
    let gh = g.atlas_rect[3] as f32;
    if gw <= 0.0 || gh <= 0.0 {
        return None;
    }
    let gx = (spec.origin_px[0] + g.bearing_px[0]).round();
    let gy = (spec.origin_px[1] + g.bearing_px[1]).round();
    let kind = if g.is_subpixel {
        PrimKind::GlyphSubpixel
    } else {
        PrimKind::GlyphMono
    };
    Some(UberPrimitiveInstance {
        bounds_px: [gx, gy, gw, gh],
        clip_px: spec.clip_px,
        param_a: g.uv_rect,
        param_b: [1.0, 1.0, u32::from(ch) as f32, 0.0],
        color_fill: premultiply_rgba8(spec.color_rgba),
        color_alt: 0,
        kind_tex_flags: pack_kind_tex_flags(kind, 0, 0.0),
        z_order: spec.z_order,
    })
}

#[cfg(target_arch = "wasm32")]
fn load_cached_system_monospace() -> Option<TtfFont> {
    None
}

#[cfg(not(target_arch = "wasm32"))]
fn load_cached_system_monospace() -> Option<TtfFont> {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    static CACHED: OnceLock<Option<TtfFont>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let mut candidates = Vec::with_capacity(12);
            if let Ok(custom) = std::env::var("INTERLINKED_FONT_PATH")
                && !custom.trim().is_empty()
            {
                candidates.push(PathBuf::from(custom));
            }
            if let Ok(windir) = std::env::var("WINDIR") {
                for name in [
                    "consola.ttf",
                    "CascadiaMono.ttf",
                    "CascadiaCode.ttf",
                    "cour.ttf",
                    "segoeui.ttf",
                ] {
                    candidates.push(PathBuf::from(&windir).join("Fonts").join(name));
                }
            }
            for path in [
                r"C:\Windows\Fonts\consola.ttf",
                r"C:\Windows\Fonts\CascadiaMono.ttf",
                r"C:\Windows\Fonts\CascadiaCode.ttf",
                r"C:\Windows\Fonts\cour.ttf",
                "/System/Library/Fonts/SFNSMono.ttf",
                "/System/Library/Fonts/Monaco.ttf",
                "/Library/Fonts/Courier New.ttf",
                "/System/Library/Fonts/Supplemental/Courier New.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
                "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
                "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
            ] {
                candidates.push(PathBuf::from(path));
            }

            for path in candidates {
                if let Ok(bytes) = std::fs::read(&path)
                    && let Some(parsed) = TtfFont::parse(&bytes)
                {
                    return Some(parsed);
                }
            }
            None
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16_be(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_i16_be(buf: &mut Vec<u8>, v: i16) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32_be(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Synthesizes a valid minimal big-endian `.ttf` binary containing 2 glyphs:
    /// glyph 0 (`.notdef` empty) and glyph 1 (`'A'`, U+0041) with a closed triangle contour.
    fn build_minimal_test_ttf() -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000
        head[50..52].copy_from_slice(&0i16.to_be_bytes()); // short loca

        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes()); // ascent
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes()); // descent
        hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numOfLongHorMetrics = 2

        let mut maxp = vec![0u8; 6];
        maxp[4..6].copy_from_slice(&2u16.to_be_bytes()); // numGlyphs = 2

        let mut hmtx = Vec::new();
        push_u16_be(&mut hmtx, 500);
        push_i16_be(&mut hmtx, 0);
        push_u16_be(&mut hmtx, 650);
        push_i16_be(&mut hmtx, 40);

        // cmap with 1 Unicode Format-4 subtable mapping 0x0041 -> glyph 1 (delta = -64).
        let mut fmt4 = Vec::new();
        push_u16_be(&mut fmt4, 4); // format 4
        push_u16_be(&mut fmt4, 32); // length
        push_u16_be(&mut fmt4, 0); // language
        push_u16_be(&mut fmt4, 4); // segCountX2 = 4 (2 segments: 'A' and 0xFFFF sentinel)
        push_u16_be(&mut fmt4, 4);
        push_u16_be(&mut fmt4, 1);
        push_u16_be(&mut fmt4, 0);
        // endCount: [0x0041, 0xFFFF]
        push_u16_be(&mut fmt4, 0x0041);
        push_u16_be(&mut fmt4, 0xFFFF);
        push_u16_be(&mut fmt4, 0); // reservedPad
        // startCount: [0x0041, 0xFFFF]
        push_u16_be(&mut fmt4, 0x0041);
        push_u16_be(&mut fmt4, 0xFFFF);
        // idDelta: [-64, 1] -> 0x0041 - 64 = 1
        push_i16_be(&mut fmt4, -64);
        push_i16_be(&mut fmt4, 1);
        // idRangeOffset: [0, 0]
        push_u16_be(&mut fmt4, 0);
        push_u16_be(&mut fmt4, 0);

        let mut cmap = Vec::new();
        push_u16_be(&mut cmap, 0);
        push_u16_be(&mut cmap, 1);
        push_u16_be(&mut cmap, 0); // platform 0 (Unicode)
        push_u16_be(&mut cmap, 3);
        push_u32_be(&mut cmap, 12);
        cmap.extend_from_slice(&fmt4);

        // glyf: glyph 0 empty, glyph 1 = 1 contour with 3 points (triangle (50,0) -> (325,700) -> (600,0)).
        let mut glyf = Vec::new();
        push_i16_be(&mut glyf, 1); // numberOfContours = 1
        push_i16_be(&mut glyf, 50); // xMin
        push_i16_be(&mut glyf, 0); // yMin
        push_i16_be(&mut glyf, 600); // xMax
        push_i16_be(&mut glyf, 700); // yMax
        push_u16_be(&mut glyf, 2); // endPtsOfContours[0] = 2
        push_u16_be(&mut glyf, 0); // instructionLength = 0
        // 3 on-curve points using 16-bit signed deltas (flag = 0x01)
        glyf.extend_from_slice(&[0x01, 0x01, 0x01]);
        // X deltas: +50, +275, +275
        push_i16_be(&mut glyf, 50);
        push_i16_be(&mut glyf, 275);
        push_i16_be(&mut glyf, 275);
        // Y deltas: 0, +700, -700
        push_i16_be(&mut glyf, 0);
        push_i16_be(&mut glyf, 700);
        push_i16_be(&mut glyf, -700);
        if glyf.len() % 2 != 0 {
            glyf.push(0);
        }

        let mut loca = Vec::new();
        push_u16_be(&mut loca, 0); // glyph 0 start / 2
        push_u16_be(&mut loca, 0); // glyph 1 start / 2 (glyph 0 is empty)
        push_u16_be(&mut loca, (glyf.len() / 2) as u16); // glyph 1 end / 2

        let tables: [(&[u8; 4], &[u8]); 7] = [
            (b"cmap", &cmap),
            (b"glyf", &glyf),
            (b"head", &head),
            (b"hhea", &hhea),
            (b"hmtx", &hmtx),
            (b"loca", &loca),
            (b"maxp", &maxp),
        ];

        let mut ttf = Vec::new();
        push_u32_be(&mut ttf, 0x0001_0000);
        push_u16_be(&mut ttf, tables.len() as u16);
        push_u16_be(&mut ttf, 64);
        push_u16_be(&mut ttf, 2);
        push_u16_be(&mut ttf, 48);

        let mut data_off = 12 + tables.len() * 16;
        let mut blobs = Vec::new();
        for (tag, body) in tables {
            ttf.extend_from_slice(tag);
            push_u32_be(&mut ttf, 0);
            push_u32_be(&mut ttf, data_off as u32);
            push_u32_be(&mut ttf, body.len() as u32);
            blobs.extend_from_slice(body);
            let pad = (4 - (body.len() % 4)) % 4;
            blobs.resize(blobs.len() + pad, 0);
            data_off += body.len() + pad;
        }
        ttf.extend_from_slice(&blobs);
        ttf
    }

    #[test]
    fn pure_rust_ttf_parses_sfnt_cmap4_hmtx_glyf_and_packs_into_skyline_atlas() {
        let raw = build_minimal_test_ttf();
        let font = TtfFont::parse(&raw).expect("valid minimal TTF");
        assert_eq!(font.units_per_em, 1000);
        assert_eq!(font.num_glyphs, 2);
        assert_eq!(font.glyph_index('A'), 1);
        assert_eq!(font.glyph_index('Z'), 0);
        assert_eq!(font.horizontal_metrics(1), (650, 40));

        let mut atlas = FontAtlas::new();
        assert_eq!(atlas.width(), 2048);
        assert_eq!(atlas.height(), 2048);

        let g_sub = atlas
            .get_or_pack_ttf(1, &font, 'A', 24.0, true)
            .expect("pack subpixel TTF glyph");
        assert!(g_sub.atlas_rect[2] > 5 && g_sub.atlas_rect[3] > 5);
        assert!(g_sub.is_subpixel);

        // Verify cached reuse returns identical atlas coordinates.
        let g_cached = atlas.get_or_pack_ttf(1, &font, 'A', 24.0, true).unwrap();
        assert_eq!(g_sub.atlas_rect, g_cached.atlas_rect);

        // Verify interior texel of rasterized 'A' triangle has non-zero ClearType coverage.
        let cx = g_sub.atlas_rect[0] + g_sub.atlas_rect[2] / 2;
        let cy = g_sub.atlas_rect[1] + g_sub.atlas_rect[3] / 2;
        assert!(atlas.sample_texel(cx, cy)[3] > 128);
    }

    #[test]
    fn builtin_5x7_ascii_fallback_packs_and_measures_deterministically() {
        let mut atlas = FontAtlas::new();
        let g1 = atlas.get_or_pack_5x7('M', 14.0, false).unwrap();
        let g2 = atlas.get_or_pack_5x7('i', 14.0, true).unwrap();
        assert_ne!(g1.atlas_rect, g2.atlas_rect);

        let [w, h] = measure_text_5x7("Forge\nUI", 14.0);
        assert!(w > 20.0);
        assert!((h - 35.0).abs() < 0.01);

        let mut shaped = Vec::new();
        let adv = atlas.shape_text_run(
            None,
            "1:CODE 60FPS",
            GlyphRunSpec {
                origin_px: [8.0, 4.0],
                font_size_px: 10.0,
                color_rgba: 0xECEF_F4FF,
                clip_px: [0.0, 0.0, 240.0, 28.0],
                z_order: 3,
                subpixel: true,
            },
            &mut shaped,
        );
        assert!(adv > 40.0);
        assert_eq!(shaped.len(), 11);
        assert!(shaped.iter().all(is_glyph_primitive));
    }
}
