//! Bit-exact pure-Rust Tier-C software strip rasterizer & 64-bit FNV-1a golden-frame checksum.
//! Evaluates `UberPrimitiveInstance` equations analytically inside `DamageRect`s:
//! - 4-corner quadrant-selected rounded-rect SDF + concentric border + rounded Q8.4 `clip_px`
//! - Closed-form Abramowitz-Stegun `erf` $\times$ 6-tap midpoint Gaussian drop shadows
//! - `FontAtlas` mono, 3-channel Dual-Source ClearType subpixel, and RGBA emoji glyph blending
//! - Slug $xy$-monotone quadratic Bezier fractional horizontal-ray winding
//! - Solid interior horizontal span fast-paths skipping per-pixel `sqrt` across flat spans.

use mia_gpu::{DamageRect, PrimKind, UberPrimitiveInstance};

use crate::UiFrameOutput;
use crate::bounds_slug::{SlugScene, eval_quadratic_winding, unpack_kind_tex_flags};
use crate::font_atlas::{FontAtlas, bitmap_font_row_bits};
use crate::soa::{FNV1A_OFFSET_64, FNV1A_PRIME_64, unpack_rgba8};

/// Computes the canonical 64-bit FNV-1a deterministic golden-frame checksum over `rgba` bytes.
#[must_use]
pub fn golden_frame_fnv1a(rgba: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET_64;
    for &byte in rgba {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_PRIME_64);
    }
    hash
}

/// Closed-form Abramowitz & Stegun `erf(x)` rational polynomial approximation (max error `< 5e-4`).
#[must_use]
pub fn erf_f32(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0_f32 } else { 1.0_f32 };
    let a = x.abs();
    let t = 1.0 + (0.278_393 + (0.230_389 + (0.078_108 * a + 0.000_972) * a) * a) * a;
    let t2 = t * t;
    let t4 = t2 * t2;
    if t4 <= 0.0 { sign } else { sign - (sign / t4) }
}

#[must_use]
fn shadow_blur_along_x(x: f32, y: f32, sigma: f32, corner: f32, half_w: f32, half_h: f32) -> f32 {
    let delta = (half_h - corner - y.abs()).min(0.0);
    let curved_sq = (corner * corner - delta * delta).max(0.0);
    let curved = half_w - corner + curved_sq.sqrt();
    let denom = (sigma * std::f32::consts::SQRT_2).max(1e-4);
    let lo = erf_f32((x + curved) / denom);
    let hi = erf_f32((x - curved) / denom);
    (0.5 * (lo - hi)).clamp(0.0, 1.0)
}

/// Evan Wallace 2D Gaussian rounded-box drop shadow alpha via 1D `erf` $\times$ 6-tap Y midpoint rule.
#[must_use]
pub fn analytic_shadow_alpha(
    px: f32,
    py: f32,
    half_w: f32,
    half_h: f32,
    corner_r: f32,
    sigma_in: f32,
) -> f32 {
    let sigma = sigma_in.max(0.5);
    let r = corner_r.clamp(0.0, half_w.min(half_h).max(0.0));
    let low = py - half_h;
    let high = py + half_h;
    let start = (-3.0 * sigma).clamp(low, high);
    let end = (3.0 * sigma).clamp(low, high);
    let span = end - start;
    if span <= 1e-4 {
        return 0.0;
    }

    let step = span / 6.0;
    let mut y = start + step * 0.5;
    let mut acc = 0.0f32;
    let norm_scale = 1.0 / (sigma * 2.506_628_3);

    for _ in 0..6 {
        let exponent = -0.5 * (y / sigma) * (y / sigma);
        let base = (1.0 + exponent * 0.0625).max(0.0);
        let b2 = base * base;
        let b4 = b2 * b2;
        let b8 = b4 * b4;
        let weight = b8 * b8 * norm_scale;
        let horiz = shadow_blur_along_x(px, py - y, sigma, r, half_w, half_h);
        acc += horiz * weight * step;
        y += step;
    }
    acc.clamp(0.0, 1.0)
}

/// Quadrant-selected 4-corner rounded rectangle signed distance field (`radii = [tl, tr, br, bl]`).
/// Negative values lie inside the rounded box; `0.0` is the exact analytic boundary.
#[must_use]
pub fn sdf_rounded_box(px: f32, py: f32, half_w: f32, half_h: f32, radii: [f32; 4]) -> f32 {
    let picked = match (px < 0.0, py < 0.0) {
        (true, true) => radii[0],
        (false, true) => radii[1],
        (false, false) => radii[2],
        (true, false) => radii[3],
    };
    let r = picked.clamp(0.0, half_w.min(half_h).max(0.0));
    let qx = px.abs() - half_w + r;
    let qy = py.abs() - half_h + r;
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

#[derive(Clone, Copy)]
struct PremulColor([u8; 4]);

impl PremulColor {
    #[must_use]
    fn from_packed(rgba: u32) -> Self {
        let [r, g, b, a] = unpack_rgba8(rgba);
        if a == 0 {
            return Self([0, 0, 0, 0]);
        }
        if a == 255 || (r <= a && g <= a && b <= a) {
            return Self([r, g, b, a]);
        }
        let aa = u32::from(a);
        Self([
            ((u32::from(r) * aa + 127) / 255) as u8,
            ((u32::from(g) * aa + 127) / 255) as u8,
            ((u32::from(b) * aa + 127) / 255) as u8,
            a,
        ])
    }
}

fn blend_premul_pixel(dst: &mut [u8], src: PremulColor, cov: f32) {
    if cov <= 0.0 || src.0[3] == 0 {
        return;
    }
    let c = (cov.clamp(0.0, 1.0) * 255.0).round() as u32;
    if c == 0 {
        return;
    }
    let sr = (u32::from(src.0[0]) * c + 127) / 255;
    let sg = (u32::from(src.0[1]) * c + 127) / 255;
    let sb = (u32::from(src.0[2]) * c + 127) / 255;
    let sa = (u32::from(src.0[3]) * c + 127) / 255;

    if sa >= 255 {
        dst[0] = sr.min(255) as u8;
        dst[1] = sg.min(255) as u8;
        dst[2] = sb.min(255) as u8;
        dst[3] = 255;
        return;
    }
    let inv_a = 255 - sa;
    dst[0] = (sr + (u32::from(dst[0]) * inv_a + 127) / 255).min(255) as u8;
    dst[1] = (sg + (u32::from(dst[1]) * inv_a + 127) / 255).min(255) as u8;
    dst[2] = (sb + (u32::from(dst[2]) * inv_a + 127) / 255).min(255) as u8;
    dst[3] = (sa + (u32::from(dst[3]) * inv_a + 127) / 255).min(255) as u8;
}

/// Hardware-equivalent Dual-Source Subpixel ClearType blend (`ONE` / `ONE_MINUS_SRC1_COLOR`).
fn blend_subpixel_cleartype(dst: &mut [u8], src: PremulColor, mask_rgb: [u8; 3], clip_cov: f32) {
    let clip = (clip_cov.clamp(0.0, 1.0) * 255.0).round() as u32;
    if clip == 0 || src.0[3] == 0 {
        return;
    }
    let sa = u32::from(src.0[3]);
    let cr = (u32::from(mask_rgb[0]) * clip + 127) / 255;
    let cg = (u32::from(mask_rgb[1]) * clip + 127) / 255;
    let cb = (u32::from(mask_rgb[2]) * clip + 127) / 255;
    let cmax = cr.max(cg).max(cb);
    if cmax == 0 {
        return;
    }

    let ar = (sa * cr + 127) / 255;
    let ag = (sa * cg + 127) / 255;
    let ab = (sa * cb + 127) / 255;
    let aa = (sa * cmax + 127) / 255;

    let sr = (u32::from(src.0[0]) * cr + 127) / 255;
    let sg = (u32::from(src.0[1]) * cg + 127) / 255;
    let sb = (u32::from(src.0[2]) * cb + 127) / 255;

    dst[0] = (sr + (u32::from(dst[0]) * (255 - ar) + 127) / 255).min(255) as u8;
    dst[1] = (sg + (u32::from(dst[1]) * (255 - ag) + 127) / 255).min(255) as u8;
    dst[2] = (sb + (u32::from(dst[2]) * (255 - ab) + 127) / 255).min(255) as u8;
    dst[3] = (aa + (u32::from(dst[3]) * (255 - aa) + 127) / 255).min(255) as u8;
}

struct FrameTarget<'a> {
    width: i32,
    height: i32,
    rgba: &'a mut [u8],
    depth: &'a mut [u32],
    atlas: &'a FontAtlas,
    slug: &'a SlugScene,
}

/// Rasterizes `output` analytically into a premultiplied RGBA8 framebuffer (`width * height * 4` B).
#[must_use]
pub fn rasterize_frame_rgba8(
    width: u32,
    height: u32,
    output: &UiFrameOutput,
    atlas: &FontAtlas,
    slug: &SlugScene,
) -> Vec<u8> {
    let pixel_count = (width as usize).saturating_mul(height as usize);
    let mut rgba = vec![0u8; pixel_count.saturating_mul(4)];
    if pixel_count == 0 || output.skipped_idle {
        return rgba;
    }

    let fallback_full = [DamageRect {
        x: 0,
        y: 0,
        w: width as i32,
        h: height as i32,
    }];
    let damage_slice: &[DamageRect] = if !output.damage.is_empty() {
        &output.damage
    } else if !output.opaque_instances.is_empty() || !output.alpha_instances.is_empty() {
        &fallback_full
    } else {
        return rgba;
    };

    let mut depth = vec![0u32; pixel_count];
    let mut target = FrameTarget {
        width: width as i32,
        height: height as i32,
        rgba: &mut rgba,
        depth: &mut depth,
        atlas,
        slug,
    };

    for &dmg in damage_slice {
        let Some(strip) = clamp_damage_to_target(dmg, target.width, target.height) else {
            continue;
        };
        // PSO-1: Front-to-Back Opaque Early-Z pass.
        for inst in &output.opaque_instances {
            rasterize_opaque_inst(&mut target, inst, strip);
        }
        // PSO-2: Back-to-Front Premultiplied & Dual-Source Subpixel Uber-Pass.
        for inst in &output.alpha_instances {
            rasterize_alpha_inst(&mut target, inst, strip);
        }
    }
    rgba
}

/// Rasterizes PSO-1 opaque + PSO-2 alpha instances strictly within `strip = [x0, y0, x1, y1]`
/// into caller-owned persistent `(rgba, depth)` buffers.
pub(crate) fn rasterize_strip_rgba8(
    dims: [i32; 2],
    buffers: (&mut [u8], &mut [u32]),
    strip: [i32; 4],
    output: &UiFrameOutput,
    resources: (&FontAtlas, &SlugScene),
) {
    let mut target = FrameTarget {
        width: dims[0],
        height: dims[1],
        rgba: buffers.0,
        depth: buffers.1,
        atlas: resources.0,
        slug: resources.1,
    };
    for inst in &output.opaque_instances {
        rasterize_opaque_inst(&mut target, inst, strip);
    }
    for inst in &output.alpha_instances {
        rasterize_alpha_inst(&mut target, inst, strip);
    }
}

#[must_use]
fn clamp_damage_to_target(dmg: DamageRect, tw: i32, th: i32) -> Option<[i32; 4]> {
    if dmg.w <= 0 || dmg.h <= 0 {
        return None;
    }
    let x0 = dmg.x.max(0);
    let y0 = dmg.y.max(0);
    let x1 = dmg.x.saturating_add(dmg.w).min(tw);
    let y1 = dmg.y.saturating_add(dmg.h).min(th);
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

#[must_use]
fn intersect_instance_scissor(inst: &UberPrimitiveInstance, strip: [i32; 4]) -> Option<[i32; 4]> {
    let [bx, by, bw, bh] = inst.bounds_px;
    let [cx, cy, cw, ch] = inst.clip_px;
    if bw <= 0.0 || bh <= 0.0 || cw <= 0.0 || ch <= 0.0 {
        return None;
    }
    let x0 = ((bx.floor() as i32).max(cx.floor() as i32)).max(strip[0]);
    let y0 = ((by.floor() as i32).max(cy.floor() as i32)).max(strip[1]);
    let x1 = (((bx + bw).ceil() as i32).min((cx + cw).ceil() as i32)).min(strip[2]);
    let y1 = (((by + bh).ceil() as i32).min((cy + ch).ceil() as i32)).min(strip[3]);
    if x1 > x0 && y1 > y0 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

#[must_use]
fn eval_rounded_clip_cov(px: f32, py: f32, clip_px: [f32; 4], clip_r: f32) -> f32 {
    let half_w = clip_px[2] * 0.5;
    let half_h = clip_px[3] * 0.5;
    let cx = clip_px[0] + half_w;
    let cy = clip_px[1] + half_h;
    if clip_r <= 0.0 {
        let inside = px >= clip_px[0]
            && px <= clip_px[0] + clip_px[2]
            && py >= clip_px[1]
            && py <= clip_px[1] + clip_px[3];
        return if inside { 1.0 } else { 0.0 };
    }
    let d = sdf_rounded_box(px - cx, py - cy, half_w, half_h, [clip_r; 4]);
    (0.5 - d).clamp(0.0, 1.0)
}

/// PSO-1 Early-Z opaque rasterizer with solid interior horizontal span fast-path.
fn rasterize_opaque_inst(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    strip: [i32; 4],
) {
    let Some(sc) = intersect_instance_scissor(inst, strip) else {
        return;
    };
    let fill = PremulColor::from_packed(inst.color_fill);
    let has_border = inst.param_b.iter().any(|&b| b > 0.0);
    let (_, _, clip_r) = unpack_kind_tex_flags(inst.kind_tex_flags);
    let sharp_solid =
        !has_border && clip_r <= 0.0 && inst.param_a.iter().all(|&r| r <= 0.0) && fill.0[3] == 255;

    if sharp_solid {
        let ix0 = (inst.bounds_px[0].ceil() as i32).max(sc[0]);
        let iy0 = (inst.bounds_px[1].ceil() as i32).max(sc[1]);
        let ix1 = ((inst.bounds_px[0] + inst.bounds_px[2]).floor() as i32).min(sc[2]);
        let iy1 = ((inst.bounds_px[1] + inst.bounds_px[3]).floor() as i32).min(sc[3]);
        fill_solid_early_z_box(target, [ix0, iy0, ix1, iy1], fill.0, inst.z_order);
        return;
    }

    // General opaque quad (e.g. opaque quad with opaque border).
    rasterize_rounded_quad(target, inst, sc, clip_r, true);
}

fn fill_solid_early_z_box(
    target: &mut FrameTarget<'_>,
    box_px: [i32; 4],
    rgba_bytes: [u8; 4],
    z_order: u32,
) {
    let [x0, y0, x1, y1] = box_px;
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let stride = target.width as usize;
    for py in y0..y1 {
        let row_base = (py as usize) * stride;
        for px in x0..x1 {
            let pidx = row_base + (px as usize);
            if z_order > target.depth[pidx] {
                target.depth[pidx] = z_order;
                let off = pidx * 4;
                target.rgba[off..off + 4].copy_from_slice(&rgba_bytes);
            }
        }
    }
}

fn rasterize_alpha_inst(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    strip: [i32; 4],
) {
    let Some(sc) = intersect_instance_scissor(inst, strip) else {
        return;
    };
    let (kind, _, clip_r) = unpack_kind_tex_flags(inst.kind_tex_flags);
    match kind {
        k if k == (PrimKind::RoundedQuad as u8) => {
            rasterize_rounded_quad(target, inst, sc, clip_r, false);
        }
        k if k == (PrimKind::DropShadow as u8) => {
            rasterize_drop_shadow(target, inst, sc, clip_r);
        }
        k if k == (PrimKind::GlyphMono as u8) => {
            rasterize_glyph(target, inst, sc, clip_r, GlyphMode::Mono);
        }
        k if k == (PrimKind::GlyphSubpixel as u8) => {
            rasterize_glyph(target, inst, sc, clip_r, GlyphMode::Subpixel);
        }
        k if k == (PrimKind::GlyphEmoji as u8) => {
            rasterize_glyph(target, inst, sc, clip_r, GlyphMode::Emoji);
        }
        k if k == (PrimKind::SlugPathTile as u8) => {
            rasterize_slug_tile(target, inst, sc, clip_r);
        }
        k if k == (PrimKind::LinearGradient as u8) => {
            rasterize_linear_gradient(target, inst, sc, clip_r);
        }
        _ => {}
    }
}

fn compute_solid_interior_span(
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
) -> [i32; 4] {
    if clip_r > 0.0 {
        return [0, 0, 0, 0];
    }
    let max_r = inst.param_a.iter().copied().fold(0.0_f32, f32::max);
    let inset_l = (max_r.max(inst.param_b[0]) + 1.0).ceil() as i32;
    let inset_t = (max_r.max(inst.param_b[1]) + 1.0).ceil() as i32;
    let inset_r = (max_r.max(inst.param_b[2]) + 1.0).ceil() as i32;
    let inset_b = (max_r.max(inst.param_b[3]) + 1.0).ceil() as i32;

    let bx0 = (inst.bounds_px[0].ceil() as i32 + inset_l).max(sc[0]);
    let by0 = (inst.bounds_px[1].ceil() as i32 + inset_t).max(sc[1]);
    let bx1 = (((inst.bounds_px[0] + inst.bounds_px[2]).floor() as i32) - inset_r).min(sc[2]);
    let by1 = (((inst.bounds_px[1] + inst.bounds_px[3]).floor() as i32) - inset_b).min(sc[3]);
    [bx0, by0, bx1, by1]
}

fn rasterize_rounded_quad(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
    write_depth: bool,
) {
    let fill = PremulColor::from_packed(inst.color_fill);
    let border_col = PremulColor::from_packed(inst.color_alt);
    let has_border = inst.param_b.iter().any(|&b| b > 0.0) && border_col.0[3] > 0;
    let inner_span = compute_solid_interior_span(inst, sc, clip_r);
    let stride = target.width as usize;

    for py in sc[1]..sc[3] {
        let in_y_span = py >= inner_span[1] && py < inner_span[3] && inner_span[2] > inner_span[0];
        let row_base = (py as usize) * stride;
        let mut px = sc[0];
        while px < sc[2] {
            // Solid interior horizontal span fast-path: skip per-pixel SDF sqrt across interior!
            if in_y_span && px == inner_span[0] {
                blend_horizontal_solid_span(
                    target,
                    row_base,
                    inner_span[0]..inner_span[2],
                    fill,
                    inst.z_order,
                    write_depth,
                );
                px = inner_span[2];
                continue;
            }
            let pidx = row_base + (px as usize);
            if inst.z_order >= target.depth[pidx] {
                shade_quad_edge_pixel(
                    target,
                    pidx,
                    [(px as f32) + 0.5, (py as f32) + 0.5],
                    inst,
                    (fill, border_col, has_border, clip_r, write_depth),
                );
            }
            px += 1;
        }
    }
}

fn blend_horizontal_solid_span(
    target: &mut FrameTarget<'_>,
    row_base: usize,
    x_range: std::ops::Range<i32>,
    fill: PremulColor,
    z_order: u32,
    write_depth: bool,
) {
    for px in x_range {
        let pidx = row_base + (px as usize);
        if z_order >= target.depth[pidx] {
            let off = pidx * 4;
            if fill.0[3] == 255 {
                target.rgba[off..off + 4].copy_from_slice(&fill.0);
                if write_depth {
                    target.depth[pidx] = z_order;
                }
            } else {
                blend_premul_pixel(&mut target.rgba[off..off + 4], fill, 1.0);
            }
        }
    }
}

fn shade_quad_edge_pixel(
    target: &mut FrameTarget<'_>,
    pidx: usize,
    sample: [f32; 2],
    inst: &UberPrimitiveInstance,
    style: (PremulColor, PremulColor, bool, f32, bool),
) {
    let (fill, border_col, has_border, clip_r, write_depth) = style;
    let clip_cov = eval_rounded_clip_cov(sample[0], sample[1], inst.clip_px, clip_r);
    if clip_cov <= 0.0 {
        return;
    }

    let hw = inst.bounds_px[2] * 0.5;
    let hh = inst.bounds_px[3] * 0.5;
    let rel_x = sample[0] - (inst.bounds_px[0] + hw);
    let rel_y = sample[1] - (inst.bounds_px[1] + hh);
    let d_outer = sdf_rounded_box(rel_x, rel_y, hw, hh, inst.param_a);
    let outer_cov = (0.5 - d_outer).clamp(0.0, 1.0);
    if outer_cov <= 0.0 {
        return;
    }

    let off = pidx * 4;
    if !has_border {
        let cov = outer_cov * clip_cov;
        blend_premul_pixel(&mut target.rgba[off..off + 4], fill, cov);
        if write_depth && cov >= 0.999 && fill.0[3] == 255 {
            target.depth[pidx] = inst.z_order;
        }
        return;
    }

    let [bl, bt, br, bb] = inst.param_b;
    let ihw = (hw - (bl + br) * 0.5).max(0.0);
    let ihh = (hh - (bt + bb) * 0.5).max(0.0);
    let irel_x = sample[0] - (inst.bounds_px[0] + bl + ihw);
    let irel_y = sample[1] - (inst.bounds_px[1] + bt + ihh);
    let iradii = [
        (inst.param_a[0] - bl.max(bt)).max(0.0),
        (inst.param_a[1] - br.max(bt)).max(0.0),
        (inst.param_a[2] - br.max(bb)).max(0.0),
        (inst.param_a[3] - bl.max(bb)).max(0.0),
    ];
    let fill_cov = if ihw > 0.0 && ihh > 0.0 {
        (0.5 - sdf_rounded_box(irel_x, irel_y, ihw, ihh, iradii)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let border_cov = (outer_cov - fill_cov).max(0.0);
    blend_premul_pixel(&mut target.rgba[off..off + 4], fill, fill_cov * clip_cov);
    blend_premul_pixel(
        &mut target.rgba[off..off + 4],
        border_col,
        border_cov * clip_cov,
    );
}

fn rasterize_drop_shadow(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
) {
    let color = PremulColor::from_packed(inst.color_fill);
    if color.0[3] == 0 {
        return;
    }
    let corner_r = inst.param_a[0].max(0.0);
    let sigma = inst.param_a[1].max(0.5);
    let halo = 3.0 * sigma;
    let cx = inst.bounds_px[0] + inst.bounds_px[2] * 0.5;
    let cy = inst.bounds_px[1] + inst.bounds_px[3] * 0.5;
    let half_w = if inst.bounds_px[2] * 0.5 > halo {
        inst.bounds_px[2] * 0.5 - halo
    } else {
        (inst.bounds_px[2] * 0.5).max(0.5)
    };
    let half_h = if inst.bounds_px[3] * 0.5 > halo {
        inst.bounds_px[3] * 0.5 - halo
    } else {
        (inst.bounds_px[3] * 0.5).max(0.5)
    };

    let stride = target.width as usize;
    for py in sc[1]..sc[3] {
        let sy = (py as f32) + 0.5;
        let row_base = (py as usize) * stride;
        for px in sc[0]..sc[2] {
            let pidx = row_base + (px as usize);
            if inst.z_order < target.depth[pidx] {
                continue;
            }
            let sx = (px as f32) + 0.5;
            let clip_cov = eval_rounded_clip_cov(sx, sy, inst.clip_px, clip_r);
            if clip_cov > 0.0 {
                let alpha =
                    analytic_shadow_alpha(sx - cx, sy - cy, half_w, half_h, corner_r, sigma);
                let off = pidx * 4;
                blend_premul_pixel(&mut target.rgba[off..off + 4], color, alpha * clip_cov);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlyphMode {
    Mono,
    Subpixel,
    Emoji,
}

fn rasterize_glyph(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
    mode: GlyphMode,
) {
    let color = PremulColor::from_packed(inst.color_fill);
    let stride = target.width as usize;

    for py in sc[1]..sc[3] {
        let sy = (py as f32) + 0.5;
        let row_base = (py as usize) * stride;
        for px in sc[0]..sc[2] {
            let pidx = row_base + (px as usize);
            if inst.z_order >= target.depth[pidx] {
                shade_glyph_pixel(
                    target,
                    pidx,
                    [(px as f32) + 0.5, sy],
                    inst,
                    color,
                    clip_r,
                    mode,
                );
            }
        }
    }
}

fn shade_glyph_pixel(
    target: &mut FrameTarget<'_>,
    pidx: usize,
    sample: [f32; 2],
    inst: &UberPrimitiveInstance,
    color: PremulColor,
    clip_r: f32,
    mode: GlyphMode,
) {
    let clip_cov = eval_rounded_clip_cov(sample[0], sample[1], inst.clip_px, clip_r);
    if clip_cov <= 0.0 {
        return;
    }
    let [bx, by, bw, bh] = inst.bounds_px;
    let tx = ((sample[0] - bx) / bw.max(1.0)).clamp(0.0, 0.999_9);
    let ty = ((sample[1] - by) / bh.max(1.0)).clamp(0.0, 0.999_9);
    let [u0, v0, u1, v1] = inst.param_a;
    let texel = if u1 > u0 && v1 > v0 {
        target
            .atlas
            .sample_uv(u0 + (u1 - u0) * tx, v0 + (v1 - v0) * ty)
    } else {
        sample_fallback_5x7_texel(inst.param_b[2].round() as u8, tx, ty)
    };
    let off = pidx * 4;
    match mode {
        GlyphMode::Mono => {
            let cov = (f32::from(texel[3]) / 255.0) * clip_cov;
            blend_premul_pixel(&mut target.rgba[off..off + 4], color, cov);
        }
        GlyphMode::Subpixel => {
            blend_subpixel_cleartype(
                &mut target.rgba[off..off + 4],
                color,
                [texel[0], texel[1], texel[2]],
                clip_cov,
            );
        }
        GlyphMode::Emoji => {
            blend_premul_pixel(&mut target.rgba[off..off + 4], PremulColor(texel), clip_cov);
        }
    }
}

#[must_use]
fn sample_fallback_5x7_texel(ascii: u8, tx: f32, ty: f32) -> [u8; 4] {
    let col = ((tx * 5.0).floor() as u32).min(4);
    let row = ((ty * 7.0).floor() as u32).min(6);
    let bits = bitmap_font_row_bits(if ascii >= 32 { ascii } else { b'?' }, row);
    let on = ((bits >> (4 - col)) & 1) != 0;
    if on {
        [255, 255, 255, 255]
    } else {
        [0, 0, 0, 0]
    }
}

fn rasterize_slug_tile(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
) {
    let fill = PremulColor::from_packed(inst.color_fill);
    if fill.0[3] == 0 {
        return;
    }
    let ofs = inst.param_a[2].max(0.0) as usize;
    let cnt = inst.param_a[3].max(0.0) as usize;
    let backdrop = inst.param_b[0].round() as i32;
    let curves = target
        .slug
        .binned_curves
        .get(ofs..ofs.saturating_add(cnt))
        .unwrap_or(&[]);
    let stride = target.width as usize;

    // Merged solid interior Slug tile fast-path (`cnt == 0 && backdrop != 0`)!
    if cnt == 0 && backdrop != 0 && clip_r <= 0.0 {
        for py in sc[1]..sc[3] {
            let row_base = (py as usize) * stride;
            blend_horizontal_solid_span(target, row_base, sc[0]..sc[2], fill, inst.z_order, false);
        }
        return;
    }

    for py in sc[1]..sc[3] {
        let sy = (py as f32) + 0.5;
        let row_base = (py as usize) * stride;
        for px in sc[0]..sc[2] {
            let pidx = row_base + (px as usize);
            if inst.z_order < target.depth[pidx] {
                continue;
            }
            let sx = (px as f32) + 0.5;
            let clip_cov = eval_rounded_clip_cov(sx, sy, inst.clip_px, clip_r);
            if clip_cov > 0.0 {
                let w = ((backdrop as f32) + eval_quadratic_winding(sx, sy, curves))
                    .abs()
                    .clamp(0.0, 1.0);
                let off = pidx * 4;
                blend_premul_pixel(&mut target.rgba[off..off + 4], fill, w * clip_cov);
            }
        }
    }
}

fn rasterize_linear_gradient(
    target: &mut FrameTarget<'_>,
    inst: &UberPrimitiveInstance,
    sc: [i32; 4],
    clip_r: f32,
) {
    let c0 = PremulColor::from_packed(inst.color_fill);
    let c1 = PremulColor::from_packed(inst.color_alt);
    let [x0, y0, x1, y1] = inst.param_b;
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len_sq = (dx * dx + dy * dy).max(1e-5);
    let hw = inst.bounds_px[2] * 0.5;
    let hh = inst.bounds_px[3] * 0.5;
    let cx = inst.bounds_px[0] + hw;
    let cy = inst.bounds_px[1] + hh;
    let stride = target.width as usize;

    for py in sc[1]..sc[3] {
        let sy = (py as f32) + 0.5;
        let row_base = (py as usize) * stride;
        for px in sc[0]..sc[2] {
            let pidx = row_base + (px as usize);
            if inst.z_order < target.depth[pidx] {
                continue;
            }
            let sx = (px as f32) + 0.5;
            let clip_cov = eval_rounded_clip_cov(sx, sy, inst.clip_px, clip_r);
            if clip_cov <= 0.0 {
                continue;
            }
            let outer_cov =
                (0.5 - sdf_rounded_box(sx - cx, sy - cy, hw, hh, inst.param_a)).clamp(0.0, 1.0);
            if outer_cov <= 0.0 {
                continue;
            }
            let t = (((sx - x0) * dx + (sy - y0) * dy) / len_sq).clamp(0.0, 1.0);
            let grad_col = lerp_premul(c0, c1, t);
            let off = pidx * 4;
            blend_premul_pixel(
                &mut target.rgba[off..off + 4],
                grad_col,
                outer_cov * clip_cov,
            );
        }
    }
}

#[must_use]
fn lerp_premul(a: PremulColor, b: PremulColor, t: f32) -> PremulColor {
    let mix = |ca: u8, cb: u8| -> u8 {
        let va = f32::from(ca);
        let vb = f32::from(cb);
        (va + (vb - va) * t).round().clamp(0.0, 255.0) as u8
    };
    PremulColor([
        mix(a.0[0], b.0[0]),
        mix(a.0[1], b.0[1]),
        mix(a.0[2], b.0[2]),
        mix(a.0[3], b.0[3]),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounds_slug::{QuadCurve, pack_kind_tex_flags};

    #[test]
    fn golden_frame_fnv1a_is_bit_exact_and_sensitive_to_single_pixel_change() {
        let atlas = FontAtlas::new();
        let mut slug = SlugScene::new();

        // Bin a vector diamond path into Slug tiles.
        let diamond = [
            QuadCurve::line([40.0, 12.0], [60.0, 32.0]),
            QuadCurve::line([60.0, 32.0], [40.0, 52.0]),
            QuadCurve::line([40.0, 52.0], [20.0, 32.0]),
            QuadCurve::line([20.0, 32.0], [40.0, 12.0]),
        ];
        let tiles = slug.bin_path(&diamond, [0.0, 0.0], 1.0);

        let bg = UberPrimitiveInstance {
            bounds_px: [0.0, 0.0, 80.0, 64.0],
            clip_px: [0.0, 0.0, 80.0, 64.0],
            param_a: [0.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x1819_26FF,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: 1,
        };
        let shadow = UberPrimitiveInstance {
            bounds_px: [4.0, 4.0, 72.0, 56.0],
            clip_px: [0.0, 0.0, 80.0, 64.0],
            param_a: [8.0, 3.0, 0.0, 0.0],
            param_b: [0.0; 4],
            color_fill: 0x0000_0080,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::DropShadow, 0, 0.0),
            z_order: 2,
        };
        let card = UberPrimitiveInstance {
            bounds_px: [12.0, 10.0, 56.0, 44.0],
            clip_px: [0.0, 0.0, 80.0, 64.0],
            param_a: [6.0; 4],
            param_b: [1.0; 4],
            color_fill: 0x2427_3AFF,
            color_alt: 0x8AAD_F4FF,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 4.0),
            z_order: 3,
        };

        let mut alpha = vec![shadow, card];
        for t in tiles {
            alpha.push(UberPrimitiveInstance {
                bounds_px: [
                    t.bounds_px[0] as f32,
                    t.bounds_px[1] as f32,
                    t.bounds_px[2] as f32,
                    t.bounds_px[3] as f32,
                ],
                clip_px: [12.0, 10.0, 56.0, 44.0],
                param_a: [0.0, 0.0, t.curve_offset as f32, t.curve_count as f32],
                param_b: [t.backdrop as f32, 0.0, 0.0, 0.0],
                color_fill: 0xA6DA_95FF,
                color_alt: 0,
                kind_tex_flags: pack_kind_tex_flags(PrimKind::SlugPathTile, 0, 6.0),
                z_order: 4,
            });
        }

        let out = UiFrameOutput {
            opaque_instances: vec![bg],
            alpha_instances: alpha,
            damage: vec![DamageRect {
                x: 0,
                y: 0,
                w: 80,
                h: 64,
            }],
            frame_fingerprint: 1,
            skipped_idle: false,
        };

        let rgba_a = rasterize_frame_rgba8(80, 64, &out, &atlas, &slug);
        let rgba_b = rasterize_frame_rgba8(80, 64, &out, &atlas, &slug);
        let hash_a = golden_frame_fnv1a(&rgba_a);
        let hash_b = golden_frame_fnv1a(&rgba_b);
        assert_eq!(hash_a, hash_b);
        assert_ne!(hash_a, FNV1A_OFFSET_64);

        // Center of diamond (40, 32) must match green fill 0xA6DA95FF!
        let center_off = (32 * 80 + 40) * 4;
        assert_eq!(
            &rgba_a[center_off..center_off + 4],
            &[0xA6, 0xDA, 0x95, 0xFF]
        );

        // Mutating 1 byte changes golden FNV-1a digest.
        let mut mutated = rgba_a;
        mutated[0] ^= 1;
        assert_ne!(golden_frame_fnv1a(&mutated), hash_a);
    }

    #[test]
    fn early_z_occludes_alpha_primitives_behind_opaque_front_panel() {
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();

        // Opaque blue front panel at z = 5 covering full 16x16; red alpha quad behind it at z = 2.
        let front_opaque = UberPrimitiveInstance {
            bounds_px: [0.0, 0.0, 16.0, 16.0],
            clip_px: [0.0, 0.0, 16.0, 16.0],
            param_a: [0.0; 4],
            param_b: [0.0; 4],
            color_fill: 0x1122_CCFF,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: 5,
        };
        let behind_alpha = UberPrimitiveInstance {
            bounds_px: [0.0, 0.0, 16.0, 16.0],
            clip_px: [0.0, 0.0, 16.0, 16.0],
            param_a: [2.0; 4],
            param_b: [0.0; 4],
            color_fill: 0xFF00_0080,
            color_alt: 0,
            kind_tex_flags: pack_kind_tex_flags(PrimKind::RoundedQuad, 0, 0.0),
            z_order: 2,
        };

        let out = UiFrameOutput {
            opaque_instances: vec![front_opaque],
            alpha_instances: vec![behind_alpha],
            damage: vec![DamageRect {
                x: 0,
                y: 0,
                w: 16,
                h: 16,
            }],
            frame_fingerprint: 2,
            skipped_idle: false,
        };

        let rgba = rasterize_frame_rgba8(16, 16, &out, &atlas, &slug);
        let mid = (8 * 16 + 8) * 4;
        assert_eq!(&rgba[mid..mid + 4], &[0x11, 0x22, 0xCC, 0xFF]);
    }
}
