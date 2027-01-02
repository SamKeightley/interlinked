//! 4-tier scoped [`ShortcutResolver`] (with non-Latin layout fallback) and
//! privacy-hardened IME state primitives (`ImeResetBarrier`, `ImeQuerySnapshot`, `ImeEvent`).

use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

/// Four-tier shortcut precedence hierarchy (ordered highest -> lowest precedence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShortcutScope {
    Widget = 0,
    Subtree = 1,
    Window = 2,
    Global = 3,
}

impl ShortcutScope {
    /// Precedence order from highest (`Widget`) to lowest (`Global`).
    pub const PRECEDENCE: [Self; 4] = [Self::Widget, Self::Subtree, Self::Window, Self::Global];
}

/// Bitmask of keyboard modifiers for shortcut matching.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Modifiers(pub u8);

impl Modifiers {
    pub const NONE: Self = Self(0);
    pub const CTRL: Self = Self(1 << 0);
    pub const SHIFT: Self = Self(1 << 1);
    pub const ALT: Self = Self(1 << 2);
    pub const META: Self = Self(1 << 3);

    /// Returns `true` iff every bit in `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Bitwise union of two modifier masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two modifier masks.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for Modifiers {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl BitOrAssign for Modifiers {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Modifiers {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}

impl BitAndAssign for Modifiers {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Single keystroke chord with optional Latin layout fallback so non-Latin layouts
/// (e.g. Russian, Arabic, Hebrew) still match shortcuts like `Ctrl+C` / `Ctrl+V`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub modifiers: Modifiers,
    pub key: char,
    pub first_latin_fallback: Option<char>,
}

impl KeyChord {
    /// Creates a [`KeyChord`] without a Latin layout fallback.
    #[must_use]
    pub const fn new(modifiers: Modifiers, key: char) -> Self {
        Self {
            modifiers,
            key,
            first_latin_fallback: None,
        }
    }

    /// Creates a [`KeyChord`] carrying a `first_latin_fallback` character.
    #[must_use]
    pub const fn with_latin_fallback(modifiers: Modifiers, key: char, fallback: char) -> Self {
        Self {
            modifiers,
            key,
            first_latin_fallback: Some(fallback),
        }
    }

    /// Returns `true` iff `self` (an incoming key event) matches `binding`.
    #[must_use]
    pub fn matches_binding(&self, binding: &Self) -> bool {
        if self.modifiers != binding.modifiers {
            return false;
        }
        let target = binding.key.to_ascii_lowercase();
        if self.key.to_ascii_lowercase() == target {
            return true;
        }
        self.first_latin_fallback
            .is_some_and(|fb| fb.to_ascii_lowercase() == target)
    }
}

/// Registered shortcut binding associating a chord sequence with a command identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutBinding {
    pub scope: ShortcutScope,
    pub sequence: Vec<KeyChord>,
    pub command_id: String,
}

/// Resolution outcome produced by [`ShortcutResolver::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutMatch {
    Exact(String),
    Partial,
    Ambiguous(Vec<String>),
    None,
}

/// 4-tier scoped multi-key chord resolver.
#[derive(Debug, Clone, Default)]
pub struct ShortcutResolver {
    bindings: Vec<ShortcutBinding>,
}

impl ShortcutResolver {
    /// Creates an empty [`ShortcutResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a shortcut chord sequence at `scope`.
    pub fn register(
        &mut self,
        scope: ShortcutScope,
        sequence: Vec<KeyChord>,
        command_id: impl Into<String>,
    ) {
        if sequence.is_empty() {
            return;
        }
        self.bindings.push(ShortcutBinding {
            scope,
            sequence,
            command_id: command_id.into(),
        });
    }

    /// Resolves `input_sequence` across scopes from highest (`Widget`) to lowest (`Global`).
    #[must_use]
    pub fn resolve(&self, input_sequence: &[KeyChord]) -> ShortcutMatch {
        if input_sequence.is_empty() {
            return ShortcutMatch::None;
        }
        for scope in ShortcutScope::PRECEDENCE {
            let outcome = self.resolve_in_scope(scope, input_sequence);
            if outcome != ShortcutMatch::None {
                return outcome;
            }
        }
        ShortcutMatch::None
    }

    fn resolve_in_scope(&self, scope: ShortcutScope, input: &[KeyChord]) -> ShortcutMatch {
        let mut exact = Vec::new();
        let mut has_partial = false;

        for binding in self.bindings.iter().filter(|b| b.scope == scope) {
            if binding.sequence.len() < input.len() {
                continue;
            }
            let prefix_matches = input
                .iter()
                .zip(binding.sequence.iter())
                .all(|(ev, pat)| ev.matches_binding(pat));
            if !prefix_matches {
                continue;
            }
            if binding.sequence.len() == input.len() {
                exact.push(binding.command_id.clone());
            } else {
                has_partial = true;
            }
        }

        if exact.len() > 1 {
            exact.sort();
            return ShortcutMatch::Ambiguous(exact);
        }
        if has_partial {
            return ShortcutMatch::Partial;
        }
        match exact.into_iter().next() {
            Some(cmd) => ShortcutMatch::Exact(cmd),
            None => ShortcutMatch::None,
        }
    }
}

/// Ordered sequence fence preventing stale focus-change IME commit races.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ImeResetBarrier(pub u64);

impl ImeResetBarrier {
    pub const ZERO: Self = Self(0);

    /// Returns the current barrier sequence number.
    #[must_use]
    pub const fn seq(self) -> u64 {
        self.0
    }

    /// Advances the barrier sequence on focus change or reset and returns the new sequence.
    pub fn advance(&mut self) -> u64 {
        self.0 = self.0.saturating_add(1);
        self.0
    }

    /// Returns `true` iff an IME event tagged with `seq` matches the active barrier.
    #[must_use]
    pub const fn accepts(self, seq: u64) -> bool {
        seq == self.0
    }
}

/// Snapshot of text-input cursor geometry and surrounding context reported to the OS IME.
///
/// Enforces the Wayland `text-input-v3` W27 privacy guard: when
/// `password_suppress_surrounding` is `true`, [`Self::sanitized_surrounding_text`] always
/// returns `""`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImeQuerySnapshot {
    pub cursor_rect_px: [i32; 4],
    pub surrounding_text: String,
    pub cursor_byte: usize,
    pub anchor_byte: usize,
    pub hints: u32,
    pub locale: String,
    pub password_suppress_surrounding: bool,
}

impl ImeQuerySnapshot {
    /// Returns the surrounding text for IME queries, strictly redacted to `""` whenever
    /// `password_suppress_surrounding` is enabled.
    #[must_use]
    pub fn sanitized_surrounding_text(&self) -> &str {
        if self.password_suppress_surrounding {
            ""
        } else {
            &self.surrounding_text
        }
    }

    /// Returns `(cursor_byte, anchor_byte)`, clamped to `(0, 0)` when password
    /// suppression is active.
    #[must_use]
    pub const fn sanitized_cursor_and_anchor(&self) -> (usize, usize) {
        if self.password_suppress_surrounding {
            (0, 0)
        } else {
            (self.cursor_byte, self.anchor_byte)
        }
    }
}

/// Normalized IME input event delivered to the focused text buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImeEvent {
    Preedit {
        text: String,
        cursor: Option<(usize, usize)>,
    },
    Commit(String),
    DeleteSurroundingBytes {
        before: usize,
        after: usize,
    },
}
