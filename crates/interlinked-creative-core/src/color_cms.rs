//! Ring-1 color management (`craft-cms`): IEC 61966-2-1 sRGB transfer functions,
//! Linear Rec.2020 conversion, Björn Ottosson OKLCH transforms, CMYK with Adobe Black
//! Point Compensation (ISO 18619), and a pure-Rust ICC v2/v4 header parser.

use crate::CreativeError;

const ICC_HEADER_MIN_BYTES: usize = 128;
const ICC_SIGNATURE: [u8; 4] = *b"acsp";

/// Supported color spaces across the creative pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorSpace {
    Srgb,
    LinearSrgb,
    LinearRec2020,
    Cmyk,
    OkLab,
    OkLch,
}

/// Three-channel floating-point RGB color.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RgbF32 {
    pub r: f32,
    pub g: f32,
    pub b: f32,
}

impl RgbF32 {
    /// Constructs an `RgbF32` value.
    #[must_use]
    pub const fn new(r: f32, g: f32, b: f32) -> Self {
        Self { r, g, b }
    }
}

/// Four-channel floating-point CMYK color (`0.0..=1.0` nominal ink coverage).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CmykF32 {
    pub c: f32,
    pub m: f32,
    pub y: f32,
    pub k: f32,
}

impl CmykF32 {
    /// Constructs a `CmykF32` value.
    #[must_use]
    pub const fn new(c: f32, m: f32, y: f32, k: f32) -> Self {
        Self { c, m, y, k }
    }
}

/// Perceptual OKLCH color with hue in radians (`0.0..TAU`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OkLch {
    pub l: f32,
    pub c: f32,
    pub h_rad: f32,
}

impl OkLch {
    /// Constructs an `OkLch` value.
    #[must_use]
    pub const fn new(l: f32, c: f32, h_rad: f32) -> Self {
        Self { l, c, h_rad }
    }
}

/// Parsed 128-byte ICC v2/v4 profile header (ICC.1 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IccHeader {
    pub profile_size: u32,
    pub version_major: u8,
    pub version_minor: u8,
    pub device_class: [u8; 4],
    pub color_space: [u8; 4],
    pub pcs: [u8; 4],
}

impl IccHeader {
    /// Parses and validates an ICC v2/v4 profile header.
    ///
    /// Enforces `bytes.len() >= 128`, the `"acsp"` signature at byte offsets `36..40`,
    /// and a major version in `{2, 4}`. `version_minor` is decoded from the upper BCD
    /// nibble of header byte `9` per ICC.1 §7.2.4.
    pub fn parse(bytes: &[u8]) -> Result<Self, CreativeError> {
        if bytes.len() < ICC_HEADER_MIN_BYTES {
            return Err(CreativeError::IccTooShort {
                actual: bytes.len(),
                min: ICC_HEADER_MIN_BYTES,
            });
        }

        let signature = [bytes[36], bytes[37], bytes[38], bytes[39]];
        if signature != ICC_SIGNATURE {
            return Err(CreativeError::IccInvalidSignature { found: signature });
        }

        let version_major = bytes[8];
        let version_minor = bytes[9] >> 4;
        if version_major != 2 && version_major != 4 {
            return Err(CreativeError::IccUnsupportedVersion {
                major: version_major,
                minor: version_minor,
            });
        }

        let profile_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let device_class = [bytes[12], bytes[13], bytes[14], bytes[15]];
        let color_space = [bytes[16], bytes[17], bytes[18], bytes[19]];
        let pcs = [bytes[20], bytes[21], bytes[22], bytes[23]];

        Ok(Self {
            profile_size,
            version_major,
            version_minor,
            device_class,
            color_space,
            pcs,
        })
    }
}

/// Exact IEC 61966-2-1 sRGB EOTF (companded sRGB to linear light), extended symmetrically
/// for negative values so out-of-gamut floats never produce `NaN`.
#[must_use]
pub fn srgb_to_linear(c: f32) -> f32 {
    let abs = c.abs();
    let linear = if abs <= 0.04045 {
        abs / 12.92
    } else {
        ((abs + 0.055) / 1.055).powf(2.4)
    };
    linear.copysign(c)
}

/// Exact IEC 61966-2-1 inverse sRGB EOTF (linear light to companded sRGB), extended
/// symmetrically for negative values.
#[must_use]
pub fn linear_to_srgb(c: f32) -> f32 {
    let abs = c.abs();
    let encoded = if abs <= 0.003_130_8 {
        12.92 * abs
    } else {
        1.055 * abs.powf(1.0 / 2.4) - 0.055
    };
    encoded.copysign(c)
}

/// Converts companded sRGB (D65) to Linear Rec.2020 (ITU-R BT.2020, D65) via the
/// ITU-R BT.2087 exact primary matrix.
#[must_use]
pub fn srgb_to_linear_rec2020(srgb: RgbF32) -> RgbF32 {
    let lr = f64::from(srgb_to_linear(srgb.r));
    let lg = f64::from(srgb_to_linear(srgb.g));
    let lb = f64::from(srgb_to_linear(srgb.b));

    let r = 0.627_403_9 * lr + 0.329_283_0 * lg + 0.043_313_1 * lb;
    let g = 0.069_097_3 * lr + 0.919_540_4 * lg + 0.011_362_3 * lb;
    let b = 0.016_391_4 * lr + 0.088_013_3 * lg + 0.895_595_3 * lb;

    RgbF32 {
        r: r as f32,
        g: g as f32,
        b: b as f32,
    }
}

/// Converts Linear sRGB to perceptual OKLCH using Björn Ottosson's exact Oklab matrices.
#[must_use]
pub fn linear_srgb_to_oklch(rgb: RgbF32) -> OkLch {
    let r = f64::from(rgb.r);
    let g = f64::from(rgb.g);
    let b = f64::from(rgb.b);

    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();

    let ok_l = 0.210_454_255_3 * l + 0.793_617_785_0 * m - 0.004_072_046_8 * s;
    let ok_a = 1.977_998_495_1 * l - 2.428_592_205_0 * m + 0.450_593_709_9 * s;
    let ok_b = 0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766_0 * s;

    let c = ok_a.hypot(ok_b);
    let h_rad = if c < 1e-7 {
        0.0
    } else {
        let raw = ok_b.atan2(ok_a);
        if raw < 0.0 {
            raw + std::f64::consts::TAU
        } else {
            raw
        }
    };

    OkLch {
        l: ok_l as f32,
        c: c as f32,
        h_rad: h_rad as f32,
    }
}

/// Converts perceptual OKLCH back to Linear sRGB using Björn Ottosson's exact inverse
/// Oklab matrices.
#[must_use]
pub fn oklch_to_linear_srgb(lch: OkLch) -> RgbF32 {
    let ok_l = f64::from(lch.l);
    let c = f64::from(lch.c);
    let h = f64::from(lch.h_rad);

    let ok_a = c * h.cos();
    let ok_b = c * h.sin();

    let l_ = ok_l + 0.396_337_777_4 * ok_a + 0.215_803_757_3 * ok_b;
    let m_ = ok_l - 0.105_561_345_8 * ok_a - 0.063_854_172_8 * ok_b;
    let s_ = ok_l - 0.089_484_177_5 * ok_a - 1.291_485_548_0 * ok_b;

    let l = l_ * l_ * l_;
    let m = m_ * m_ * m_;
    let s = s_ * s_ * s_;

    let r = 4.076_741_662_1 * l - 3.307_711_591_3 * m + 0.230_969_929_2 * s;
    let g = -1.268_438_004_6 * l + 2.609_757_401_1 * m - 0.341_319_396_5 * s;
    let b = -0.004_196_086_3 * l - 0.703_418_614_7 * m + 1.707_614_701_0 * s;

    RgbF32 {
        r: r as f32,
        g: g as f32,
        b: b as f32,
    }
}

/// Converts subtractive CMYK to companded sRGB with Adobe Black Point Compensation
/// (ISO 18619 linear-luminance black-point scaling).
///
/// `black_point` specifies the linear luminance floor in `[0.0, 0.99]`; white
/// `(0, 0, 0, 0)` always maps to `(1.0, 1.0, 1.0)` and deep shadows remain strictly
/// monotonic without clipping.
#[must_use]
pub fn cmyk_to_srgb_bpc(cmyk: CmykF32, black_point: f32) -> RgbF32 {
    let c = cmyk.c.clamp(0.0, 1.0);
    let m = cmyk.m.clamp(0.0, 1.0);
    let y = cmyk.y.clamp(0.0, 1.0);
    let k = cmyk.k.clamp(0.0, 1.0);
    let bp = if black_point.is_finite() {
        black_point.clamp(0.0, 0.99)
    } else {
        0.0
    };

    let inv_k = 1.0 - k;
    let bpc = |channel: f32| -> f32 {
        let lin = srgb_to_linear(channel * inv_k);
        let mapped = bp + (1.0 - bp) * lin;
        linear_to_srgb(mapped).clamp(0.0, 1.0)
    };

    RgbF32 {
        r: bpc(1.0 - c),
        g: bpc(1.0 - m),
        b: bpc(1.0 - y),
    }
}
