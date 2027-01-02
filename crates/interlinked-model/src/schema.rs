//! Ring-1 Sans-I/O entity identity, `NotifierMask`, `FocusEpoch`, `RNA` introspection,
//! and Django-inspired `SchemaMigrationDag`.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use drongo_cas::ObjectId;

pub use crate::migration::{MigrationError, MigrationStep, SchemaMigrationDag};

/// Stable 64-bit untyped domain entity handle.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EntityUid(pub u64);

/// Phantom-typed domain entity identifier backed by a 64-bit handle.
#[repr(transparent)]
pub struct EntityId<T> {
    raw: u64,
    _marker: PhantomData<fn() -> T>,
}

impl<T> EntityId<T> {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self {
            raw,
            _marker: PhantomData,
        }
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    #[must_use]
    pub const fn to_uid(self) -> EntityUid {
        EntityUid(self.raw)
    }

    #[must_use]
    pub const fn from_uid(uid: EntityUid) -> Self {
        Self::new(uid.0)
    }
}

impl<T> fmt::Debug for EntityId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EntityId").field(&self.raw).finish()
    }
}
impl<T> Clone for EntityId<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for EntityId<T> {}
impl<T> PartialEq for EntityId<T> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}
impl<T> Eq for EntityId<T> {}
impl<T> PartialOrd for EntityId<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<T> Ord for EntityId<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}
impl<T> Hash for EntityId<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}
impl<T> Default for EntityId<T> {
    fn default() -> Self {
        Self::new(0)
    }
}

/// 64-bit scoped invalidation bitmask aligned with `mia-gui::rna_notifier::NotifierMask`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NotifierMask(pub u64);

impl NotifierMask {
    pub const EMPTY: Self = Self(0);
    pub const NONE: Self = Self(0);
    pub const ND_BUFFER: Self = Self(1 << 0);
    pub const ND_VCS: Self = Self(1 << 1);
    pub const ND_AGENT: Self = Self(1 << 2);
    pub const ND_CORTEX: Self = Self(1 << 3);
    pub const ND_TERMINAL: Self = Self(1 << 4);
    pub const ND_COMMAND_CENTRE: Self = Self(1 << 5);
    pub const ND_WORKSPACE: Self = Self(1 << 6);
    pub const ALL: Self = Self(0x7F);

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for NotifierMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}
impl BitOrAssign for NotifierMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}
impl BitAnd for NotifierMask {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}
impl BitAndAssign for NotifierMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// `BoxCraft`-inspired monotonic focus epoch preventing stale async focus/input commits.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FocusEpoch(pub u64);

impl FocusEpoch {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Monotonically advances the epoch and returns the new value.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Self {
        self.0 = self.0.saturating_add(1);
        *self
    }

    /// Returns `true` iff `expected` matches `current`.
    #[must_use]
    pub const fn matches(expected: Self, current: Self) -> bool {
        expected.0 == current.0
    }
}

/// Canonical `RNA` subsystem domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RnaDomain {
    Buffer,
    Vcs,
    Agent,
    Cortex,
    Terminal,
    CommandCentre,
    Workspace,
}

impl RnaDomain {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Buffer => "buffer",
            Self::Vcs => "vcs",
            Self::Agent => "agent",
            Self::Cortex => "cortex",
            Self::Terminal => "terminal",
            Self::CommandCentre => "command_centre",
            Self::Workspace => "workspace",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "buffer" => Some(Self::Buffer),
            "vcs" => Some(Self::Vcs),
            "agent" => Some(Self::Agent),
            "cortex" => Some(Self::Cortex),
            "terminal" => Some(Self::Terminal),
            "command_centre" => Some(Self::CommandCentre),
            "workspace" => Some(Self::Workspace),
            _ => None,
        }
    }

    #[must_use]
    pub const fn default_notifier_mask(self) -> NotifierMask {
        match self {
            Self::Buffer => NotifierMask::ND_BUFFER,
            Self::Vcs => NotifierMask::ND_VCS,
            Self::Agent => NotifierMask::ND_AGENT,
            Self::Cortex => NotifierMask::ND_CORTEX,
            Self::Terminal => NotifierMask::ND_TERMINAL,
            Self::CommandCentre => NotifierMask::ND_COMMAND_CENTRE,
            Self::Workspace => NotifierMask::ND_WORKSPACE,
        }
    }
}

/// Typed `RNA` property address (`rna://<domain>/<entity_uid>/<property>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RnaPointer {
    pub domain: RnaDomain,
    pub entity: EntityUid,
    pub property: String,
}

impl RnaPointer {
    #[must_use]
    pub fn new(domain: RnaDomain, entity: EntityUid, property: impl Into<String>) -> Self {
        Self {
            domain,
            entity,
            property: property.into(),
        }
    }

    #[must_use]
    pub fn to_uri(&self) -> String {
        format!(
            "rna://{}/{}/{}",
            self.domain.as_str(),
            self.entity.0,
            self.property
        )
    }

    #[must_use]
    pub fn parse_uri(uri: &str) -> Option<Self> {
        let rest = uri.strip_prefix("rna://")?;
        let mut parts = rest.splitn(3, '/');
        let domain = RnaDomain::parse(parts.next()?)?;
        let entity_id = parts.next()?.parse::<u64>().ok()?;
        let prop = parts.next()?;
        if prop.is_empty() {
            return None;
        }
        Some(Self {
            domain,
            entity: EntityUid(entity_id),
            property: prop.to_string(),
        })
    }
}

impl fmt::Display for RnaPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// Runtime value stored inside an [`RnaPropBag`].
#[derive(Debug, Clone, PartialEq)]
pub enum RnaValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Object(ObjectId),
}

impl RnaValue {
    #[must_use]
    pub const fn prop_type(&self) -> RnaPropType {
        match self {
            Self::Bool(_) => RnaPropType::Bool,
            Self::Int(_) => RnaPropType::Int,
            Self::Float(_) => RnaPropType::Float,
            Self::Str(_) => RnaPropType::Str,
            Self::Object(_) => RnaPropType::Object,
        }
    }

    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_float(&self) -> Option<f64> {
        match *self {
            Self::Float(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_object(&self) -> Option<ObjectId> {
        match *self {
            Self::Object(id) => Some(id),
            _ => None,
        }
    }
}

/// Compile-time default value attached to an [`RnaPropertyDesc`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RnaDefault {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'static str),
    Object(ObjectId),
}

impl RnaDefault {
    #[must_use]
    pub fn to_value(self) -> RnaValue {
        match self {
            Self::Bool(v) => RnaValue::Bool(v),
            Self::Int(v) => RnaValue::Int(v),
            Self::Float(v) => RnaValue::Float(v),
            Self::Str(s) => RnaValue::Str(s.to_string()),
            Self::Object(id) => RnaValue::Object(id),
        }
    }
}

/// Static type tag for an [`RnaPropertyDesc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RnaPropType {
    Bool,
    Int,
    Float,
    Str,
    Object,
}

/// Bitflags describing property capabilities and persistence semantics.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RnaPropFlags(pub u32);

impl RnaPropFlags {
    pub const NONE: Self = Self(0);
    pub const READ_ONLY: Self = Self(1 << 0);
    pub const ANIMATABLE: Self = Self(1 << 1);
    pub const UNDOABLE: Self = Self(1 << 2);
    pub const PERSISTENT: Self = Self(1 << 3);
    pub const SECRET: Self = Self(1 << 4);

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for RnaPropFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// Static descriptor for a single `RNA` property.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RnaPropertyDesc {
    pub id: &'static str,
    pub label: &'static str,
    pub prop_type: RnaPropType,
    pub default: RnaDefault,
    pub flags: RnaPropFlags,
    pub notifier: NotifierMask,
}

/// Static descriptor for an `RNA` struct schema.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RnaStructDesc {
    pub id: &'static str,
    pub domain: RnaDomain,
    pub properties: &'static [RnaPropertyDesc],
}

impl RnaStructDesc {
    #[must_use]
    pub fn find_property(&self, id: &str) -> Option<&'static RnaPropertyDesc> {
        self.properties.iter().find(|p| p.id == id)
    }
}

/// Dynamic property bag storing runtime `RNA` values keyed by property name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RnaPropBag {
    values: BTreeMap<String, RnaValue>,
}

impl RnaPropBag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&RnaValue> {
        self.values.get(key)
    }

    pub fn set(&mut self, key: impl Into<String>, value: RnaValue) -> Option<RnaValue> {
        self.values.insert(key.into(), value)
    }

    pub fn remove(&mut self, key: &str) -> Option<RnaValue> {
        self.values.remove(key)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &RnaValue)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }

    #[must_use]
    pub fn get_or_default(&self, desc: &RnaPropertyDesc) -> RnaValue {
        self.values
            .get(desc.id)
            .cloned()
            .unwrap_or_else(|| desc.default.to_value())
    }

    #[must_use]
    pub fn validate_against(&self, schema: &RnaStructDesc) -> bool {
        self.values.iter().all(|(k, v)| {
            schema
                .find_property(k)
                .is_some_and(|d| d.prop_type == v.prop_type())
        })
    }
}
