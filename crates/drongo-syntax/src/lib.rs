//! Lossless Red/Green relative-width polyglot CST, `SymbolId(u128)`, `$SELF` `BodyHash`,
//! and 3-pass move/rename/Jaccard reconciler (`DRG-01`).

#![forbid(unsafe_code)]

pub mod analyze;
pub mod green;
pub mod lexer;
pub mod parser;
pub mod reconcile;

use std::fmt;

use interlinked_crypto::blake3_hash;

pub use green::{
    GreenElement, GreenKind, GreenNode, GreenToken, ResolvedToken, SyntaxCursor, TokenKind,
};
pub use lexer::{Language, LexSpan, lex_spans};
pub use parser::parse_source_with_green;
pub use reconcile::reconcile_symbol_ids;

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-syntax"
}

/// Persistent 128-bit concrete-syntax symbol lineage identifier surviving renames and file moves.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SymbolId(pub u128);

impl SymbolId {
    /// Derives a deterministic non-zero 128-bit `SymbolId` from `(path, kind, name)` via BLAKE3.
    #[must_use]
    pub fn from_seed(path: &str, kind: SymbolKind, name: &str) -> Self {
        let mut buf = Vec::with_capacity(28 + path.len() + name.len());
        buf.extend_from_slice(b"DRONGO.SYMBOL_ID.V1\0");
        buf.extend_from_slice(path.as_bytes());
        buf.push(0x00);
        buf.push(kind.tag_byte());
        buf.push(0x00);
        buf.extend_from_slice(name.as_bytes());

        let digest = blake3_hash(&buf);
        let mut hi16 = [0u8; 16];
        hi16.copy_from_slice(&digest[..16]);
        let raw = u128::from_be_bytes(hi16);
        Self(if raw == 0 { 1 } else { raw })
    }

    /// Formats this `SymbolId` as a 32-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        format!("{:032x}", self.0)
    }

    /// Parses a 32-character hexadecimal string into a `SymbolId`.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(s, 16).ok().map(Self)
    }
}

impl fmt::Display for SymbolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Polyglot concrete-syntax declaration kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    Fn,
    Struct,
    Enum,
    Trait,
    Impl,
    Interface,
    Class,
    TypeAlias,
    Const,
    Module,
    SqlDdl,
    Block,
}

impl SymbolKind {
    #[inline]
    const fn tag_byte(self) -> u8 {
        match self {
            Self::Fn => 1,
            Self::Struct => 2,
            Self::Enum => 3,
            Self::Trait => 4,
            Self::Impl => 5,
            Self::Interface => 6,
            Self::Class => 7,
            Self::TypeAlias => 8,
            Self::Const => 9,
            Self::Module => 10,
            Self::SqlDdl => 11,
            Self::Block => 12,
        }
    }
}

/// Protocol-enforced capability bitmask attached to a [`SymbolNode`] (`DRG-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SymbolCaps(pub u32);

impl SymbolCaps {
    /// Rejects `contract_hash` or wire-layout mutations lacking wire-migration authority.
    pub const FROZEN_WIRE: u32 = 1;
    /// Rejects `unsafe` tokens inside the symbol body.
    pub const FORBID_UNSAFE: u32 = 2;
    /// Marks public ABI symbols subject to cross-layer Contract-Cone drift traps.
    pub const PUBLIC_ABI: u32 = 4;
    /// Marks protected gate / doctrine definitions.
    pub const GATED_DOCTRINE: u32 = 8;

    /// Returns `true` when all flag bits in `bits` are set on `self`.
    #[inline]
    #[must_use]
    pub const fn contains(self, bits: u32) -> bool {
        (self.0 & bits) == bits
    }
}

/// Concrete-syntax symbol node with decoupled contract, `$SELF`-normalized body, and trivia digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolNode {
    pub id: SymbolId,
    pub kind: SymbolKind,
    pub name: String,
    pub parent_scope: Option<String>,
    pub contract_hash: [u8; 32],
    pub body_hash: [u8; 32],
    pub trivia_hash: [u8; 32],
    pub raw_source: String,
    pub trailing_trivia: String,
    pub byte_range: (usize, usize),
    pub caps: SymbolCaps,
    pub callees: Vec<String>,
}

/// Losslessly decomposed source buffer satisfying `reconstruct(&parse_source(path, src)) == src`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    pub leading_trivia: String,
    pub symbols: Vec<SymbolNode>,
    pub total_bytes: usize,
    pub total_utf16: usize,
    pub total_lines: usize,
}

/// Decomposes `src` into a lossless [`ParsedFile`] guided by `path_hint`.
#[must_use]
pub fn parse_source(path_hint: &str, src: &str) -> ParsedFile {
    let (_, parsed) = parse_source_with_green(path_hint, src);
    parsed
}

/// Reconstructs the exact byte-for-byte source document from `parsed` (`DRG-01`).
#[must_use]
pub fn reconstruct(parsed: &ParsedFile) -> String {
    let mut cap = parsed.leading_trivia.len();
    for sym in &parsed.symbols {
        cap = cap
            .saturating_add(sym.raw_source.len())
            .saturating_add(sym.trailing_trivia.len());
    }

    let mut out = String::with_capacity(cap);
    out.push_str(&parsed.leading_trivia);
    for sym in &parsed.symbols {
        out.push_str(&sym.raw_source);
        out.push_str(&sym.trailing_trivia);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_id_hex_and_caps_bitmask() {
        assert_eq!(crate_id(), "drongo-syntax");

        let id = SymbolId::from_seed(
            "crates/drongo-syntax/src/lib.rs",
            SymbolKind::Fn,
            "parse_source",
        );
        assert_ne!(id.0, 0);
        let hex = id.to_hex();
        assert_eq!(hex.len(), 32);
        assert_eq!(SymbolId::from_hex(&hex), Some(id));
        assert_eq!(SymbolId::from_hex(&hex.to_ascii_uppercase()), Some(id));
        assert_eq!(SymbolId::from_hex("short"), None);
        assert_eq!(SymbolId::from_hex(&"+".repeat(32)), None);

        let caps = SymbolCaps(SymbolCaps::FROZEN_WIRE | SymbolCaps::PUBLIC_ABI);
        assert!(caps.contains(SymbolCaps::FROZEN_WIRE));
        assert!(caps.contains(SymbolCaps::PUBLIC_ABI));
        assert!(!caps.contains(SymbolCaps::FORBID_UNSAFE));
        assert!(!caps.contains(SymbolCaps::GATED_DOCTRINE));
    }

    #[test]
    fn impl_block_populates_parent_scope_and_roundtrips_exactly() {
        let src = r#"//! module header

pub struct Engine {
    ticks: u64,
}

impl Engine {
    pub fn step(&mut self) -> u64 {
        self.advance(1)
    }

    fn advance(&mut self, delta: u64) -> u64 {
        self.ticks += delta;
        self.ticks
    }
}
"#;
        let parsed = parse_source("src/engine.rs", src);
        assert_eq!(reconstruct(&parsed), src);

        let step = parsed.symbols.iter().find(|s| s.name == "step").unwrap();
        assert_eq!(step.kind, SymbolKind::Fn);
        assert_eq!(step.parent_scope.as_deref(), Some("Engine"));
        assert!(step.caps.contains(SymbolCaps::PUBLIC_ABI));
        assert_eq!(step.callees, vec!["advance".to_owned()]);

        let advance = parsed.symbols.iter().find(|s| s.name == "advance").unwrap();
        assert_eq!(advance.parent_scope.as_deref(), Some("Engine"));
        assert!(!advance.caps.contains(SymbolCaps::PUBLIC_ABI));
    }
}
