//! Sparse copy-on-write raster tile surface backed by `drongo_cas::ObjectId` (`BLAKE3`).
//!
//! Designed for `PhotoCraft` and `TextureCraft` workflows: Ring-1 Sans-I/O content-addressed
//! tile storage with native `F16` support, uniform solid-tile interning, and `O(1)` undo
//! snapshots that duplicate only 32-byte `ObjectId`s instead of pixel buffers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use drongo_cas::ObjectId;

/// Channel sample storage format for raster tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SampleType {
    /// 8-bit unsigned integer (`1` byte per sample).
    U8,
    /// 16-bit unsigned integer (`2` bytes per sample).
    U16,
    /// IEEE 754 binary16 half-precision floating point (`2` bytes per sample).
    F16,
    /// IEEE 754 binary32 single-precision floating point (`4` bytes per sample).
    F32,
}

impl SampleType {
    /// Returns the byte width of a single channel sample.
    #[must_use]
    pub const fn bytes_per_sample(&self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 | Self::F16 => 2,
            Self::F32 => 4,
        }
    }
}

/// Square tile edge length in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TileSize {
    /// `64 x 64` pixel tile.
    T64,
    /// `256 x 256` pixel tile.
    T256,
}

impl TileSize {
    /// Returns the edge dimension of a square tile in pixels.
    #[must_use]
    pub const fn side_px(&self) -> usize {
        match self {
            Self::T64 => 64,
            Self::T256 => 256,
        }
    }

    /// Returns the total pixel count (`side_px * side_px`) of a tile.
    #[must_use]
    pub const fn pixel_count(&self) -> usize {
        let side = self.side_px();
        side * side
    }
}

/// Signed 2D tile coordinate on an unbounded sparse canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TileCoord {
    pub x: i32,
    pub y: i32,
}

impl TileCoord {
    /// Creates a tile coordinate at `(x, y)`.
    #[must_use]
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

/// Error returned by tile surface creation or write validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TileError {
    /// Channel count must be at least 1.
    InvalidChannelCount(u8),
    /// Supplied raw tile slice did not match `side_px^2 * channels * bytes_per_sample`.
    TileByteLengthMismatch { expected: usize, actual: usize },
    /// Supplied uniform pixel sample did not match `channels * bytes_per_sample`.
    PixelByteLengthMismatch { expected: usize, actual: usize },
}

impl fmt::Display for TileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChannelCount(c) => {
                write!(f, "invalid tile channel count {c}: must be >= 1")
            }
            Self::TileByteLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "tile payload length mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::PixelByteLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "uniform pixel length mismatch: expected {expected} bytes, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for TileError {}

/// Interner cache mapping `(TileSize, uniform pixel bytes)` to its content-addressed `ObjectId`.
///
/// Repeated uniform solid fills avoid re-allocating and re-hashing full tile buffers while
/// producing the exact same `BLAKE3` `ObjectId` as an explicitly materialized tile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TileInterner {
    solid_oids: BTreeMap<(TileSize, Vec<u8>), ObjectId>,
}

impl TileInterner {
    /// Creates an empty uniform-tile interner.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            solid_oids: BTreeMap::new(),
        }
    }

    /// Looks up a previously interned uniform solid tile `ObjectId`.
    #[must_use]
    pub fn get(&self, tile_size: TileSize, pixel_bytes: &[u8]) -> Option<ObjectId> {
        let key = (tile_size, pixel_bytes.to_vec());
        self.solid_oids.get(&key).copied()
    }

    /// Records a uniform solid tile mapping `(tile_size, pixel_bytes) -> oid`.
    pub fn insert(&mut self, tile_size: TileSize, pixel_bytes: &[u8], oid: ObjectId) {
        self.solid_oids
            .insert((tile_size, pixel_bytes.to_vec()), oid);
    }

    /// Returns the number of distinct interned uniform tile patterns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.solid_oids.len()
    }

    /// Returns `true` if no uniform tile patterns are interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.solid_oids.is_empty()
    }
}

/// Pure Sans-I/O in-memory content-addressed blob store keyed by `drongo_cas::ObjectId` (`BLAKE3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TileBlobStore {
    blobs: BTreeMap<ObjectId, Vec<u8>>,
    interner: TileInterner,
}

impl TileBlobStore {
    /// Creates an empty content-addressed tile blob store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blobs: BTreeMap::new(),
            interner: TileInterner::new(),
        }
    }

    /// Stores `data` by its `BLAKE3` [`ObjectId`], deduplicating identical payloads.
    pub fn put(&mut self, data: &[u8]) -> ObjectId {
        let oid = ObjectId::from_bytes(data);
        self.blobs.entry(oid).or_insert_with(|| data.to_vec());
        oid
    }

    /// Stores an owned buffer by its `BLAKE3` [`ObjectId`], deduplicating identical payloads.
    pub fn put_owned(&mut self, data: Vec<u8>) -> ObjectId {
        let oid = ObjectId::from_bytes(&data);
        self.blobs.entry(oid).or_insert(data);
        oid
    }

    /// Interns and stores a uniform solid tile filled with repeated `pixel_bytes`.
    pub fn put_uniform(&mut self, tile_size: TileSize, pixel_bytes: &[u8]) -> ObjectId {
        if let Some(oid) = self.interner.get(tile_size, pixel_bytes)
            && self.blobs.contains_key(&oid)
        {
            return oid;
        }
        let pixels = tile_size.pixel_count();
        let mut buf = Vec::with_capacity(pixels * pixel_bytes.len());
        for _ in 0..pixels {
            buf.extend_from_slice(pixel_bytes);
        }
        let oid = self.put_owned(buf);
        self.interner.insert(tile_size, pixel_bytes, oid);
        oid
    }

    /// Retrieves the immutable byte payload for `oid`, if resident.
    #[must_use]
    pub fn get(&self, oid: &ObjectId) -> Option<&[u8]> {
        self.blobs.get(oid).map(Vec::as_slice)
    }

    /// Returns `true` if `oid` is present in the store.
    #[must_use]
    pub fn contains(&self, oid: &ObjectId) -> bool {
        self.blobs.contains_key(oid)
    }

    /// Returns the number of unique blobs currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Returns `true` if no blobs are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Returns the total resident byte size across all unique blobs.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.blobs.values().map(Vec::len).sum()
    }

    /// Borrows the internal uniform-tile interner.
    #[must_use]
    pub const fn interner(&self) -> &TileInterner {
        &self.interner
    }
}

/// Sparse copy-on-write raster tile surface referencing content-addressed `BLAKE3` tile blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasTileSurface {
    sample_type: SampleType,
    channels: u8,
    tile_size: TileSize,
    tiles: BTreeMap<TileCoord, ObjectId>,
}

impl CasTileSurface {
    /// Creates an empty sparse tile surface with the given pixel layout and tile size.
    pub fn new(
        sample_type: SampleType,
        channels: u8,
        tile_size: TileSize,
    ) -> Result<Self, TileError> {
        if channels == 0 {
            return Err(TileError::InvalidChannelCount(channels));
        }
        Ok(Self {
            sample_type,
            channels,
            tile_size,
            tiles: BTreeMap::new(),
        })
    }

    /// Returns the sample format of this surface.
    #[must_use]
    pub const fn sample_type(&self) -> SampleType {
        self.sample_type
    }

    /// Returns the channel count per pixel (e.g., `1` for mask, `4` for RGBA).
    #[must_use]
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    /// Returns the tile edge size configuration.
    #[must_use]
    pub const fn tile_size(&self) -> TileSize {
        self.tile_size
    }

    /// Returns the byte stride of a single pixel (`channels * bytes_per_sample`).
    #[must_use]
    pub const fn pixel_stride_bytes(&self) -> usize {
        self.sample_type.bytes_per_sample() * (self.channels as usize)
    }

    /// Returns the exact byte size of one uncompressed tile.
    #[must_use]
    pub const fn tile_byte_len(&self) -> usize {
        self.tile_size.pixel_count() * self.pixel_stride_bytes()
    }

    /// Writes a full tile payload at `coord`, content-addressing it inside `store`.
    pub fn write_tile(
        &mut self,
        store: &mut TileBlobStore,
        coord: TileCoord,
        data: &[u8],
    ) -> Result<ObjectId, TileError> {
        let expected = self.tile_byte_len();
        if data.len() != expected {
            return Err(TileError::TileByteLengthMismatch {
                expected,
                actual: data.len(),
            });
        }
        let oid = store.put(data);
        self.tiles.insert(coord, oid);
        Ok(oid)
    }

    /// Writes a uniform solid tile filled with `pixel_bytes` at `coord` using `store`'s interner.
    pub fn write_uniform_tile(
        &mut self,
        store: &mut TileBlobStore,
        coord: TileCoord,
        pixel_bytes: &[u8],
    ) -> Result<ObjectId, TileError> {
        let expected = self.pixel_stride_bytes();
        if pixel_bytes.len() != expected {
            return Err(TileError::PixelByteLengthMismatch {
                expected,
                actual: pixel_bytes.len(),
            });
        }
        let oid = store.put_uniform(self.tile_size, pixel_bytes);
        self.tiles.insert(coord, oid);
        Ok(oid)
    }

    /// Reads the content-addressed tile bytes at `coord` from `store`, if present.
    #[must_use]
    pub fn read_tile<'a>(&self, store: &'a TileBlobStore, coord: TileCoord) -> Option<&'a [u8]> {
        let oid = self.tiles.get(&coord)?;
        store.get(oid)
    }

    /// Returns the `ObjectId` mapped at `coord`, if populated.
    #[must_use]
    pub fn tile_oid(&self, coord: TileCoord) -> Option<ObjectId> {
        self.tiles.get(&coord).copied()
    }

    /// Removes the tile entry at `coord` without mutating historical snapshots.
    pub fn remove_tile(&mut self, coord: TileCoord) -> Option<ObjectId> {
        self.tiles.remove(&coord)
    }

    /// Takes a copy-on-write snapshot by cloning only the sparse `TileCoord -> ObjectId` map.
    ///
    /// Zero pixel buffers are copied; subsequent mutations on either surface diverge cleanly.
    #[must_use]
    pub fn snapshot(&self) -> Self {
        self.clone()
    }

    /// Returns the number of populated sparse tiles on this surface.
    #[must_use]
    pub fn tile_count(&self) -> usize {
        self.tiles.len()
    }

    /// Returns the number of unique resident blobs in `store` referenced by this surface.
    #[must_use]
    pub fn unique_blob_count(&self, store: &TileBlobStore) -> usize {
        let unique: BTreeSet<ObjectId> = self
            .tiles
            .values()
            .copied()
            .filter(|oid| store.contains(oid))
            .collect();
        unique.len()
    }

    /// Iterates over all populated tile coordinates in deterministic order.
    pub fn coords(&self) -> impl Iterator<Item = TileCoord> + '_ {
        self.tiles.keys().copied()
    }
}

/// Converts an `f32` value to IEEE 754 binary16 (`F16`) bit representation (round-to-nearest-even).
#[must_use]
pub fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let mant = bits & 0x007F_FFFF;

    if exp == 0xFF {
        return if mant == 0 {
            sign | 0x7C00
        } else {
            sign | 0x7E00 | ((mant >> 13) as u16)
        };
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7C00;
    }
    if unbiased < -24 {
        return sign;
    }
    if unbiased < -14 {
        let shift = (-14 - unbiased) as u32;
        let sub = (mant | 0x0080_0000) >> (shift + 13);
        return sign | (sub as u16);
    }

    let h_exp = ((unbiased + 15) as u16) << 10;
    let round_bit = (mant >> 12) & 1;
    let sticky = u32::from((mant & 0x0FFF) != 0);
    let mut h_mant = (mant >> 13) as u16;
    if round_bit != 0 && (sticky != 0 || (h_mant & 1) != 0) {
        h_mant = h_mant.wrapping_add(1);
        if h_mant == 0x0400 {
            return sign | (h_exp + 0x0400);
        }
    }
    sign | h_exp | h_mant
}

/// Converts IEEE 754 binary16 (`F16`) bit representation back to `f32`.
#[must_use]
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1F);
    let mant = u32::from(bits & 0x03FF);

    let out_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            let mut m = mant;
            let mut e: u32 = 127 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            sign | (e << 23) | (m << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (mant << 13)
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(out_bits)
}
