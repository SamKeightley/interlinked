//! ArtCraft `craft-time` universal rational timebase.
//!
//! `TICKS_PER_SECOND = 254_016_000_000` (`2^12 * 3^4 * 5^6 * 7^2`) is evenly divisible
//! by every standard broadcast frame rate (`23.976`..`120` fps) and every standard audio
//! sample rate (`8_000`..`192_000` Hz), eliminating drift in timeline math.

use std::ops::{Add, Neg, Sub};

/// Universal rational tick resolution: `254_016_000_000` ticks per second.
pub const TICKS_PER_SECOND: i64 = 254_016_000_000;

/// Rational frame rate expressed as `num / den` frames per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameRate {
    pub num: u32,
    pub den: u32,
}

impl FrameRate {
    /// NTSC film drop-frame rate (`24000 / 1001` ≈ `23.976` fps).
    pub const FPS_23_976: Self = Self {
        num: 24_000,
        den: 1_001,
    };
    /// Cinema 24 fps (`24 / 1`).
    pub const FPS_24: Self = Self { num: 24, den: 1 };
    /// PAL 25 fps (`25 / 1`).
    pub const FPS_25: Self = Self { num: 25, den: 1 };
    /// NTSC broadcast rate (`30000 / 1001` ≈ `29.97` fps).
    pub const FPS_29_97: Self = Self {
        num: 30_000,
        den: 1_001,
    };
    /// 30 fps (`30 / 1`).
    pub const FPS_30: Self = Self { num: 30, den: 1 };
    /// NTSC high frame rate (`60000 / 1001` ≈ `59.94` fps).
    pub const FPS_59_94: Self = Self {
        num: 60_000,
        den: 1_001,
    };
    /// 60 fps (`60 / 1`).
    pub const FPS_60: Self = Self { num: 60, den: 1 };
    /// 120 fps (`120 / 1`).
    pub const FPS_120: Self = Self { num: 120, den: 1 };

    /// Creates a frame rate if both `num` and `den` are non-zero.
    #[inline]
    #[must_use]
    pub const fn new(num: u32, den: u32) -> Option<Self> {
        if num == 0 || den == 0 {
            None
        } else {
            Some(Self { num, den })
        }
    }

    /// Returns the exact integer number of ticks per single frame if divisible without remainder.
    #[must_use]
    pub fn ticks_per_frame_exact(self) -> Option<i64> {
        if self.num == 0 || self.den == 0 {
            return None;
        }
        let numerator = i128::from(TICKS_PER_SECOND).checked_mul(i128::from(self.den))?;
        let denom = i128::from(self.num);
        if numerator % denom != 0 {
            return None;
        }
        i64::try_from(numerator / denom).ok()
    }
}

/// Signed universal timeline timestamp/duration in ticks (`1 / 254_016_000_000` s).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tick(pub i64);

impl Tick {
    /// Zero tick offset.
    pub const ZERO: Self = Self(0);

    /// Converts whole seconds into ticks with checked overflow.
    #[inline]
    #[must_use]
    pub fn from_seconds(seconds: i64) -> Option<Self> {
        seconds.checked_mul(TICKS_PER_SECOND).map(Self)
    }

    /// Checked tick addition.
    #[inline]
    #[must_use]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    /// Checked tick subtraction.
    #[inline]
    #[must_use]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    /// Converts a rational duration `num / den` seconds into ticks using checked `i128`
    /// Euclidean floor division.
    #[must_use]
    pub fn from_rational(num: i64, den: i64) -> Option<Self> {
        if den == 0 {
            return None;
        }
        let (n, d) = normalize_signed_ratio(i128::from(num), i128::from(den))?;
        let scaled = n.checked_mul(i128::from(TICKS_PER_SECOND))?;
        let ticks = scaled.div_euclid(d);
        i64::try_from(ticks).ok().map(Self)
    }

    /// Converts this tick timestamp into units of frequency `num / den` Hz using Euclidean floor.
    ///
    /// Computes `floor(self.0 * num / (TICKS_PER_SECOND * den))` in checked `i128`.
    #[must_use]
    pub fn to_rational_floor(self, num: i64, den: i64) -> Option<i64> {
        if den == 0 {
            return None;
        }
        let (n, d) = normalize_signed_ratio(i128::from(num), i128::from(den))?;
        let numerator = i128::from(self.0).checked_mul(n)?;
        let denominator = i128::from(TICKS_PER_SECOND).checked_mul(d)?;
        let q = numerator.div_euclid(denominator);
        i64::try_from(q).ok()
    }

    /// Converts this tick timestamp into units of frequency `num / den` Hz, rounding ties
    /// away from zero in checked `i128`.
    #[must_use]
    pub fn to_rational_round(self, num: i64, den: i64) -> Option<i64> {
        if den == 0 {
            return None;
        }
        let (n, d) = normalize_signed_ratio(i128::from(num), i128::from(den))?;
        let numerator = i128::from(self.0).checked_mul(n)?;
        let denominator = i128::from(TICKS_PER_SECOND).checked_mul(d)?;
        let half = denominator / 2;
        let adjusted = if numerator >= 0 {
            numerator.checked_add(half)?
        } else {
            numerator.checked_sub(half)?
        };
        let q = adjusted / denominator;
        i64::try_from(q).ok()
    }

    /// Converts a frame index at `fps` into ticks using checked `i128` arithmetic.
    #[must_use]
    pub fn from_frames(frame: i64, fps: FrameRate) -> Option<Self> {
        if fps.num == 0 || fps.den == 0 {
            return None;
        }
        let numerator = i128::from(frame)
            .checked_mul(i128::from(fps.den))?
            .checked_mul(i128::from(TICKS_PER_SECOND))?;
        let ticks = numerator.div_euclid(i128::from(fps.num));
        i64::try_from(ticks).ok().map(Self)
    }

    /// Converts this tick timestamp into a floored frame index at `fps`.
    #[must_use]
    pub fn to_frame_floor(self, fps: FrameRate) -> Option<i64> {
        if fps.num == 0 || fps.den == 0 {
            return None;
        }
        self.to_rational_floor(i64::from(fps.num), i64::from(fps.den))
    }

    /// Converts an audio sample count at `sample_rate_hz` into ticks using checked `i128`.
    #[must_use]
    pub fn from_audio_samples(samples: i64, sample_rate_hz: u32) -> Option<Self> {
        if sample_rate_hz == 0 {
            return None;
        }
        let numerator = i128::from(samples).checked_mul(i128::from(TICKS_PER_SECOND))?;
        let ticks = numerator.div_euclid(i128::from(sample_rate_hz));
        i64::try_from(ticks).ok().map(Self)
    }

    /// Converts this tick timestamp into a floored audio sample index at `sample_rate_hz`.
    #[must_use]
    pub fn to_audio_samples_floor(self, sample_rate_hz: u32) -> Option<i64> {
        if sample_rate_hz == 0 {
            return None;
        }
        self.to_rational_floor(i64::from(sample_rate_hz), 1)
    }
}

fn normalize_signed_ratio(num: i128, den: i128) -> Option<(i128, i128)> {
    if den == 0 {
        return None;
    }
    if den < 0 {
        Some((num.checked_neg()?, den.checked_neg()?))
    } else {
        Some((num, den))
    }
}

impl Add for Tick {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 + rhs.0)
    }
}

impl Sub for Tick {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 - rhs.0)
    }
}

impl Neg for Tick {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self::Output {
        Self(-self.0)
    }
}
