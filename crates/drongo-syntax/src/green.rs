//! Option A pure-Rust lossless Red/Green relative-width Concrete Syntax Tree (`GreenToken`,
//! `GreenNode`, and ephemeral parent-spine Red `SyntaxCursor`).

/// Fine-grained lexical token classification stored in [`GreenToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenKind {
    Whitespace,
    Newline,
    LineComment,
    BlockComment,
    StringLit,
    Ident,
    Number,
    Punct,
    Unknown,
}

impl TokenKind {
    /// Returns `true` for whitespace, newlines, and comments.
    #[inline]
    #[must_use]
    pub const fn is_trivia(self) -> bool {
        matches!(
            self,
            Self::Whitespace | Self::Newline | Self::LineComment | Self::BlockComment
        )
    }
}

/// Structural CST interior node classification stored in [`GreenNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GreenKind {
    SourceFile,
    Trivia,
    SymbolItem,
    Signature,
    Body,
}

/// Immutable relative-width leaf token in the lossless Green CST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GreenToken {
    pub kind: TokenKind,
    pub text: String,
    pub text_len: u32,
    pub utf16_len: u32,
    pub line_delta: u32,
}

impl GreenToken {
    /// Constructs a `GreenToken` and computes its exact UTF-8 byte length, UTF-16 code-unit width,
    /// and `\n` line delta in a single pass.
    #[must_use]
    pub fn new(kind: TokenKind, text: &str) -> Self {
        let (utf16_len, line_delta) = measure_utf16_and_newlines(text);
        Self {
            kind,
            text: text.to_owned(),
            text_len: u32::try_from(text.len()).unwrap_or(u32::MAX),
            utf16_len,
            line_delta,
        }
    }
}

/// Child element of a [`GreenNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreenElement {
    Token(GreenToken),
    Node(GreenNode),
}

impl GreenElement {
    /// UTF-8 byte width of this element.
    #[inline]
    #[must_use]
    pub const fn text_len(&self) -> u32 {
        match self {
            Self::Token(tok) => tok.text_len,
            Self::Node(node) => node.text_len,
        }
    }

    /// UTF-16 code-unit width of this element.
    #[inline]
    #[must_use]
    pub const fn utf16_len(&self) -> u32 {
        match self {
            Self::Token(tok) => tok.utf16_len,
            Self::Node(node) => node.utf16_len,
        }
    }

    /// Additive newline count (`\n`) spanned by this element.
    #[inline]
    #[must_use]
    pub const fn line_delta(&self) -> u32 {
        match self {
            Self::Token(tok) => tok.line_delta,
            Self::Node(node) => node.line_delta,
        }
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Self::Token(tok) => out.push_str(&tok.text),
            Self::Node(node) => node.write_to(out),
        }
    }
}

/// Immutable position-independent interior CST node storing strictly relative widths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GreenNode {
    pub kind: GreenKind,
    pub text_len: u32,
    pub utf16_len: u32,
    pub line_delta: u32,
    pub children: Vec<GreenElement>,
}

impl GreenNode {
    /// Builds a `GreenNode` summing relative `text_len`, `utf16_len`, and `line_delta` across `children`.
    #[must_use]
    pub fn new(kind: GreenKind, children: Vec<GreenElement>) -> Self {
        let mut text_len = 0u32;
        let mut utf16_len = 0u32;
        let mut line_delta = 0u32;
        for child in &children {
            text_len = text_len.saturating_add(child.text_len());
            utf16_len = utf16_len.saturating_add(child.utf16_len());
            line_delta = line_delta.saturating_add(child.line_delta());
        }
        Self {
            kind,
            text_len,
            utf16_len,
            line_delta,
            children,
        }
    }

    /// Appends all descendant leaf token text into `out` in source order.
    pub fn write_to(&self, out: &mut String) {
        for child in &self.children {
            child.write_to(out);
        }
    }

    /// Reconstructs the exact UTF-8 source text covered by this subtree.
    #[must_use]
    pub fn reconstruct_text(&self) -> String {
        let mut out = String::with_capacity(self.text_len as usize);
        self.write_to(&mut out);
        out
    }
}

/// Measures `(utf16_code_units, newline_count)` over `text` in a single pass.
#[inline]
#[must_use]
pub fn measure_utf16_and_newlines(text: &str) -> (u32, u32) {
    let mut utf16 = 0u32;
    let mut newlines = 0u32;
    for ch in text.chars() {
        utf16 = utf16.saturating_add(ch.len_utf16() as u32);
        if ch == '\n' {
            newlines = newlines.saturating_add(1);
        }
    }
    (utf16, newlines)
}

#[derive(Debug, Clone, Copy)]
struct CursorFrame<'a> {
    node: &'a GreenNode,
    child_index: usize,
    byte_offset: u32,
    utf16_offset: u32,
    line_offset: u32,
}

/// Ephemeral Red CST zipper synthesizing absolute byte, UTF-16, and line coordinates on demand
/// without heap-allocated parent pointers or reference cycles.
#[derive(Debug, Clone)]
pub struct SyntaxCursor<'a> {
    root: &'a GreenNode,
    spine: Vec<CursorFrame<'a>>,
    byte_offset: u32,
    utf16_offset: u32,
    line_offset: u32,
}

/// Resolved leaf token coordinate returned by [`SyntaxCursor::token_at_byte`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedToken<'a> {
    pub token: &'a GreenToken,
    pub byte_offset: usize,
    pub utf16_offset: usize,
    pub line_offset: usize,
}

impl<'a> SyntaxCursor<'a> {
    /// Creates an ephemeral Red cursor positioned at `root` (`offset = 0`).
    #[must_use]
    pub fn new(root: &'a GreenNode) -> Self {
        Self {
            root,
            spine: Vec::new(),
            byte_offset: 0,
            utf16_offset: 0,
            line_offset: 0,
        }
    }

    /// Currently focused interior [`GreenNode`].
    #[inline]
    #[must_use]
    pub fn current_node(&self) -> &'a GreenNode {
        self.spine.last().map_or(self.root, |frame| frame.node)
    }

    /// Current nesting depth below root (`0` at root).
    #[inline]
    #[must_use]
    pub fn depth(&self) -> usize {
        self.spine.len()
    }

    /// Absolute UTF-8 byte start offset of the focused node.
    #[inline]
    #[must_use]
    pub const fn byte_offset(&self) -> usize {
        self.byte_offset as usize
    }

    /// Absolute UTF-16 code-unit start offset of the focused node.
    #[inline]
    #[must_use]
    pub const fn utf16_offset(&self) -> usize {
        self.utf16_offset as usize
    }

    /// 0-based line number at the start of the focused node.
    #[inline]
    #[must_use]
    pub const fn line_offset(&self) -> usize {
        self.line_offset as usize
    }

    /// Descends into the first child *interior node* of the current node, accumulating any
    /// preceding sibling token widths.
    pub fn descend_first_node(&mut self) -> bool {
        let parent = self.current_node();
        let mut b_off = self.byte_offset;
        let mut u_off = self.utf16_offset;
        let mut l_off = self.line_offset;

        for (idx, child) in parent.children.iter().enumerate() {
            if let GreenElement::Node(sub) = child {
                self.spine.push(CursorFrame {
                    node: sub,
                    child_index: idx,
                    byte_offset: b_off,
                    utf16_offset: u_off,
                    line_offset: l_off,
                });
                self.byte_offset = b_off;
                self.utf16_offset = u_off;
                self.line_offset = l_off;
                return true;
            }
            b_off = b_off.saturating_add(child.text_len());
            u_off = u_off.saturating_add(child.utf16_len());
            l_off = l_off.saturating_add(child.line_delta());
        }
        false
    }

    /// Moves horizontally to the next sibling *interior node* under the same parent.
    pub fn next_sibling_node(&mut self) -> bool {
        let Some(cur) = self.spine.pop() else {
            return false;
        };
        let parent = self.spine.last().map_or(self.root, |f| f.node);
        let mut b_off = cur.byte_offset.saturating_add(cur.node.text_len);
        let mut u_off = cur.utf16_offset.saturating_add(cur.node.utf16_len);
        let mut l_off = cur.line_offset.saturating_add(cur.node.line_delta);

        for (idx, child) in parent.children.iter().enumerate().skip(cur.child_index + 1) {
            if let GreenElement::Node(sub) = child {
                self.spine.push(CursorFrame {
                    node: sub,
                    child_index: idx,
                    byte_offset: b_off,
                    utf16_offset: u_off,
                    line_offset: l_off,
                });
                self.byte_offset = b_off;
                self.utf16_offset = u_off;
                self.line_offset = l_off;
                return true;
            }
            b_off = b_off.saturating_add(child.text_len());
            u_off = u_off.saturating_add(child.utf16_len());
            l_off = l_off.saturating_add(child.line_delta());
        }

        // Restore previous focus when no right sibling interior node exists.
        self.spine.push(cur);
        false
    }

    /// Ascends one level toward the root node.
    pub fn ascend(&mut self) -> bool {
        if self.spine.pop().is_none() {
            return false;
        }
        if let Some(parent_frame) = self.spine.last() {
            self.byte_offset = parent_frame.byte_offset;
            self.utf16_offset = parent_frame.utf16_offset;
            self.line_offset = parent_frame.line_offset;
        } else {
            self.byte_offset = 0;
            self.utf16_offset = 0;
            self.line_offset = 0;
        }
        true
    }

    /// Resolves the leaf [`GreenToken`] covering `target_byte` along with its exact synthesized
    /// UTF-8, UTF-16, and 0-based line start offsets.
    #[must_use]
    pub fn token_at_byte(&self, target_byte: usize) -> Option<ResolvedToken<'a>> {
        if target_byte >= self.root.text_len as usize {
            return None;
        }
        find_token_in_node(self.root, target_byte as u32, 0, 0, 0)
    }
}

fn find_token_in_node(
    node: &GreenNode,
    rel_target: u32,
    mut abs_byte: u32,
    mut abs_utf16: u32,
    mut abs_line: u32,
) -> Option<ResolvedToken<'_>> {
    let mut seen_bytes = 0u32;
    for child in &node.children {
        let len = child.text_len();
        if rel_target < seen_bytes.saturating_add(len) {
            let inner_target = rel_target - seen_bytes;
            return match child {
                GreenElement::Token(tok) => Some(ResolvedToken {
                    token: tok,
                    byte_offset: abs_byte as usize,
                    utf16_offset: abs_utf16 as usize,
                    line_offset: abs_line as usize,
                }),
                GreenElement::Node(sub) => {
                    find_token_in_node(sub, inner_target, abs_byte, abs_utf16, abs_line)
                }
            };
        }
        seen_bytes = seen_bytes.saturating_add(len);
        abs_byte = abs_byte.saturating_add(len);
        abs_utf16 = abs_utf16.saturating_add(child.utf16_len());
        abs_line = abs_line.saturating_add(child.line_delta());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn green_tree_relative_widths_and_red_cursor_navigation() {
        // 4-byte emoji '🦀' is 4 UTF-8 bytes and 2 UTF-16 surrogate code units.
        let t0 = GreenElement::Token(GreenToken::new(TokenKind::LineComment, "// 🦀\n"));
        let sym_a = GreenNode::new(
            GreenKind::SymbolItem,
            vec![
                GreenElement::Token(GreenToken::new(TokenKind::Ident, "fn")),
                GreenElement::Token(GreenToken::new(TokenKind::Whitespace, " ")),
                GreenElement::Token(GreenToken::new(TokenKind::Ident, "a")),
                GreenElement::Token(GreenToken::new(TokenKind::Punct, "()")),
            ],
        );
        let gap = GreenElement::Token(GreenToken::new(TokenKind::Newline, "\n"));
        let sym_b = GreenNode::new(
            GreenKind::SymbolItem,
            vec![
                GreenElement::Token(GreenToken::new(TokenKind::Ident, "fn")),
                GreenElement::Token(GreenToken::new(TokenKind::Whitespace, " ")),
                GreenElement::Token(GreenToken::new(TokenKind::Ident, "b")),
                GreenElement::Token(GreenToken::new(TokenKind::Punct, "()")),
            ],
        );
        let root = GreenNode::new(
            GreenKind::SourceFile,
            vec![
                t0,
                GreenElement::Node(sym_a),
                gap,
                GreenElement::Node(sym_b),
            ],
        );

        assert_eq!(root.reconstruct_text(), "// 🦀\nfn a()\nfn b()");
        assert_eq!(root.text_len, 21); // "// " (3) + "🦀" (4) + "\n" (1) + "fn a()" (6) + "\n" (1) + "fn b()" (6)
        assert_eq!(root.utf16_len, 19); // emoji is 2 UTF-16 units instead of 4 bytes
        assert_eq!(root.line_delta, 2);

        let mut cursor = SyntaxCursor::new(&root);
        assert!(cursor.descend_first_node());
        assert_eq!(cursor.depth(), 1);
        assert_eq!(cursor.byte_offset(), 8);
        assert_eq!(cursor.utf16_offset(), 6);
        assert_eq!(cursor.line_offset(), 1);

        assert!(cursor.next_sibling_node());
        assert_eq!(cursor.byte_offset(), 15);
        assert_eq!(cursor.line_offset(), 2);
        assert!(!cursor.next_sibling_node());
        assert!(cursor.ascend());
        assert_eq!(cursor.depth(), 0);

        let resolved = cursor.token_at_byte(18).unwrap();
        assert_eq!(resolved.token.text, "b");
        assert_eq!(resolved.byte_offset, 18);
        assert_eq!(resolved.line_offset, 2);
    }
}
