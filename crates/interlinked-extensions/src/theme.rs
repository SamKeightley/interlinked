//! WCAG 2.1 contrast math and accessible theme palette validation.

use crate::manifest::{ExtensionError, validate_safe_display_text};

const MIN_TEXT_CONTRAST: f64 = 4.5;
const MIN_UI_CONTRAST: f64 = 3.0;

/// 8-bit per channel sRGB color triple `(R, G, B)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgb8(pub u8, pub u8, pub u8);

/// Declarative color palette for an extension theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemePalette {
    pub name: String,
    pub bg: Rgb8,
    pub surface: Rgb8,
    pub text_primary: Rgb8,
    pub text_secondary: Rgb8,
    pub accent: Rgb8,
    pub border: Rgb8,
}

fn srgb_channel_to_linear(channel: u8) -> f64 {
    let s = f64::from(channel) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes the WCAG 2.1 relative luminance in `[0.0, 1.0]` for an sRGB `Rgb8` color.
#[must_use]
pub fn relative_luminance(color: Rgb8) -> f64 {
    let r = srgb_channel_to_linear(color.0);
    let g = srgb_channel_to_linear(color.1);
    let b = srgb_channel_to_linear(color.2);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Computes the WCAG 2.1 contrast ratio in `[1.0, 21.0]` between two sRGB colors.
#[must_use]
pub fn contrast_ratio(a: Rgb8, b: Rgb8) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

fn check_contrast(
    pair: &'static str,
    foreground: Rgb8,
    background: Rgb8,
    minimum: f64,
) -> Result<(), ExtensionError> {
    let ratio = contrast_ratio(foreground, background);
    if ratio < minimum {
        let ratio_thousandths = (ratio * 1000.0).floor().clamp(0.0, f64::from(u32::MAX)) as u32;
        let minimum_thousandths = (minimum * 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32;
        return Err(ExtensionError::ContrastViolation {
            pair,
            ratio_thousandths,
            minimum_thousandths,
        });
    }
    Ok(())
}

/// Validates a theme palette's display name and WCAG 2.1 AA contrast invariants:
/// - `name` passes [`validate_safe_display_text`]
/// - `text_primary` vs `bg` >= 4.5:1
/// - `text_primary` vs `surface` >= 4.5:1
/// - `text_secondary` vs `bg` >= 4.5:1
/// - `accent` vs `bg` >= 3.0:1
/// - `border` vs `bg` >= 3.0:1
pub fn validate_theme_wcag(palette: &ThemePalette) -> Result<(), ExtensionError> {
    validate_safe_display_text(&palette.name)?;
    check_contrast(
        "text_primary/bg",
        palette.text_primary,
        palette.bg,
        MIN_TEXT_CONTRAST,
    )?;
    check_contrast(
        "text_primary/surface",
        palette.text_primary,
        palette.surface,
        MIN_TEXT_CONTRAST,
    )?;
    check_contrast(
        "text_secondary/bg",
        palette.text_secondary,
        palette.bg,
        MIN_TEXT_CONTRAST,
    )?;
    check_contrast("accent/bg", palette.accent, palette.bg, MIN_UI_CONTRAST)?;
    check_contrast("border/bg", palette.border, palette.bg, MIN_UI_CONTRAST)?;
    Ok(())
}
