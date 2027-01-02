//! Ring-1 planar Bézier geometry (`craft-geom`) and `mia-ui` Slug quadratic bridge:
//! bounded cubic-to-quadratic de Casteljau subdivision, exact polygon winding numbers,
//! and miter-limited polyline offsetting.

/// Hard per-curve subdivision ceiling protecting Slug quadratic flattening against
/// hostile far-out control handles.
pub const MAX_SUBDIV_PER_CURVE: usize = 64;

/// `12 * sqrt(3)` exact denominator for midpoint quadratic approximation error of a
/// cubic Bézier segment.
const CUBIC_TO_QUAD_ERROR_DIVISOR: f64 = 20.784_609_690_826_528;

/// Planar 2D point in double precision.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point2 {
    pub x: f64,
    pub y: f64,
}

impl Point2 {
    /// Constructs a `Point2`.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }

    /// Linearly interpolates between `self` and `other`.
    #[must_use]
    pub fn lerp(self, other: Self, t: f64) -> Self {
        Self {
            x: self.x + (other.x - self.x) * t,
            y: self.y + (other.y - self.y) * t,
        }
    }

    /// Euclidean distance between two points.
    #[must_use]
    pub fn dist(self, other: Self) -> f64 {
        (other.x - self.x).hypot(other.y - self.y)
    }

    #[must_use]
    fn sub(self, other: Self) -> Self {
        Self {
            x: self.x - other.x,
            y: self.y - other.y,
        }
    }

    #[must_use]
    fn add(self, other: Self) -> Self {
        Self {
            x: self.x + other.x,
            y: self.y + other.y,
        }
    }

    #[must_use]
    fn scale(self, s: f64) -> Self {
        Self {
            x: self.x * s,
            y: self.y * s,
        }
    }

    #[must_use]
    fn dot(self, other: Self) -> f64 {
        self.x * other.x + self.y * other.y
    }

    #[must_use]
    fn norm(self) -> f64 {
        self.x.hypot(self.y)
    }
}

/// Planar quadratic Bézier curve `(p0, p1, p2)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuadBez {
    pub p0: Point2,
    pub p1: Point2,
    pub p2: Point2,
}

impl QuadBez {
    /// Constructs a `QuadBez`.
    #[must_use]
    pub const fn new(p0: Point2, p1: Point2, p2: Point2) -> Self {
        Self { p0, p1, p2 }
    }

    /// Evaluates the quadratic Bézier at parameter `t`.
    #[must_use]
    pub fn eval(&self, t: f64) -> Point2 {
        let u = 1.0 - t;
        let uu = u * u;
        let two_ut = 2.0 * u * t;
        let tt = t * t;
        Point2 {
            x: uu * self.p0.x + two_ut * self.p1.x + tt * self.p2.x,
            y: uu * self.p0.y + two_ut * self.p1.y + tt * self.p2.y,
        }
    }
}

/// Planar cubic Bézier curve `(p0, p1, p2, p3)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicBez {
    pub p0: Point2,
    pub p1: Point2,
    pub p2: Point2,
    pub p3: Point2,
}

impl CubicBez {
    /// Constructs a `CubicBez`.
    #[must_use]
    pub const fn new(p0: Point2, p1: Point2, p2: Point2, p3: Point2) -> Self {
        Self { p0, p1, p2, p3 }
    }

    /// Evaluates the cubic Bézier at parameter `t` using the Bernstein basis.
    #[must_use]
    pub fn eval(&self, t: f64) -> Point2 {
        let u = 1.0 - t;
        let u2 = u * u;
        let t2 = t * t;
        let b0 = u2 * u;
        let b1 = 3.0 * u2 * t;
        let b2 = 3.0 * u * t2;
        let b3 = t2 * t;
        Point2 {
            x: b0 * self.p0.x + b1 * self.p1.x + b2 * self.p2.x + b3 * self.p3.x,
            y: b0 * self.p0.y + b1 * self.p1.y + b2 * self.p2.y + b3 * self.p3.y,
        }
    }

    /// Approximates arc length by polyline sampling across `steps` uniform intervals.
    #[must_use]
    pub fn approx_length(&self, steps: usize) -> f64 {
        if steps == 0 {
            return 0.0;
        }
        let inv = 1.0 / (steps as f64);
        let mut prev = self.p0;
        let mut total = 0.0;
        for i in 1..=steps {
            let curr = if i == steps {
                self.p3
            } else {
                self.eval((i as f64) * inv)
            };
            total += prev.dist(curr);
            prev = curr;
        }
        total
    }

    /// Splits the cubic curve at `t = 0.5` via de Casteljau's algorithm.
    #[must_use]
    fn split_half(&self) -> (Self, Self) {
        let p01 = self.p0.lerp(self.p1, 0.5);
        let p12 = self.p1.lerp(self.p2, 0.5);
        let p23 = self.p2.lerp(self.p3, 0.5);
        let p012 = p01.lerp(p12, 0.5);
        let p123 = p12.lerp(p23, 0.5);
        let mid = p012.lerp(p123, 0.5);

        let left = Self::new(self.p0, p01, p012, mid);
        let right = Self::new(mid, p123, p23, self.p3);
        (left, right)
    }

    /// Converts this cubic segment into its optimal midpoint-matching quadratic Bézier.
    #[must_use]
    fn to_midpoint_quad(self) -> QuadBez {
        let q1 = Point2 {
            x: 0.25 * (3.0 * (self.p1.x + self.p2.x) - (self.p0.x + self.p3.x)),
            y: 0.25 * (3.0 * (self.p1.y + self.p2.y) - (self.p0.y + self.p3.y)),
        };
        QuadBez::new(self.p0, q1, self.p3)
    }

    /// Exact maximum Euclidean deviation between `self` and `self.to_midpoint_quad()`.
    #[must_use]
    fn quad_approx_error(&self) -> f64 {
        let dx = self.p3.x - 3.0 * self.p2.x + 3.0 * self.p1.x - self.p0.x;
        let dy = self.p3.y - 3.0 * self.p2.y + 3.0 * self.p1.y - self.p0.y;
        dx.hypot(dy) / CUBIC_TO_QUAD_ERROR_DIVISOR
    }
}

/// Adaptively approximates `cubic` by a contiguous chain of quadratic Bézier curves
/// using level-order de Casteljau subdivision, strictly capped at `MAX_SUBDIV_PER_CURVE`.
#[must_use]
pub fn cubic_to_quadratics_bounded(cubic: CubicBez, tol: f64) -> Vec<QuadBez> {
    let effective_tol = if tol.is_finite() && tol > 0.0 {
        tol
    } else {
        1e-4
    };

    let mut segments = vec![cubic];

    while segments.len() < MAX_SUBDIV_PER_CURVE {
        let mut next = Vec::with_capacity((segments.len() * 2).min(MAX_SUBDIV_PER_CURVE));
        let mut did_split = false;
        let mut total_planned = segments.len();

        for seg in segments {
            let err = seg.quad_approx_error();
            let needs_split = !err.is_finite() || err > effective_tol;
            if needs_split && total_planned < MAX_SUBDIV_PER_CURVE {
                let (left, right) = seg.split_half();
                next.push(left);
                next.push(right);
                total_planned += 1;
                did_split = true;
            } else {
                next.push(seg);
            }
        }

        segments = next;
        if !did_split {
            break;
        }
    }

    segments
        .into_iter()
        .map(|seg| seg.to_midpoint_quad())
        .collect()
}

/// Computes the exact signed winding number of a closed polygon `pts` around point `p`
/// using Dan Sunday's edge-crossing rule (`> 0` for counter-clockwise, `< 0` for
/// clockwise, `0` outside).
#[must_use]
pub fn winding_number_polygon(pts: &[Point2], p: Point2) -> i32 {
    if pts.len() < 3 {
        return 0;
    }

    let mut winding = 0i32;
    let count = pts.len();
    for i in 0..count {
        let a = pts[i];
        let b = pts[(i + 1) % count];
        let cross = (b.x - a.x) * (p.y - a.y) - (p.x - a.x) * (b.y - a.y);
        if a.y <= p.y {
            if b.y > p.y && cross > 0.0 {
                winding += 1;
            }
        } else if b.y <= p.y && cross < 0.0 {
            winding -= 1;
        }
    }
    winding
}

/// Offsets an open polyline `pts` by signed distance `delta` along the left-hand segment
/// normal `(-dy, dx) / len`, falling back to a bevel join whenever the miter ratio
/// exceeds `miter_limit`.
#[must_use]
pub fn offset_polyline_miter(pts: &[Point2], delta: f64, miter_limit: f64) -> Vec<Point2> {
    if pts.len() <= 1 || !delta.is_finite() || delta == 0.0 {
        return pts.to_vec();
    }

    let limit = if miter_limit.is_finite() && miter_limit >= 1.0 {
        miter_limit
    } else {
        1.0
    };

    let clean = dedup_consecutive_points(pts);
    if clean.len() < 2 {
        return clean;
    }

    let normals: Vec<Point2> = clean
        .windows(2)
        .map(|w| unit_left_normal(w[0], w[1]))
        .collect();

    let mut out = Vec::with_capacity(clean.len() * 2);
    out.push(clean[0].add(normals[0].scale(delta)));

    for i in 1..(clean.len() - 1) {
        append_join_vertex(&mut out, clean[i], normals[i - 1], normals[i], delta, limit);
    }

    let last_idx = clean.len() - 1;
    out.push(clean[last_idx].add(normals[last_idx - 1].scale(delta)));
    out
}

fn dedup_consecutive_points(pts: &[Point2]) -> Vec<Point2> {
    let mut clean = Vec::with_capacity(pts.len());
    for &pt in pts {
        let is_dup = clean
            .last()
            .is_some_and(|prev: &Point2| prev.dist(pt) <= 1e-12);
        if !is_dup {
            clean.push(pt);
        }
    }
    clean
}

fn unit_left_normal(a: Point2, b: Point2) -> Point2 {
    let d = b.sub(a);
    let len = d.norm();
    if len <= 1e-12 || !len.is_finite() {
        return Point2::new(0.0, 0.0);
    }
    Point2::new(-d.y / len, d.x / len)
}

fn append_join_vertex(
    out: &mut Vec<Point2>,
    vertex: Point2,
    n1: Point2,
    n2: Point2,
    delta: f64,
    miter_limit: f64,
) {
    let denom = 1.0 + n1.dot(n2);
    if denom <= 1e-12 {
        out.push(vertex.add(n1.scale(delta)));
        out.push(vertex.add(n2.scale(delta)));
        return;
    }

    let miter_ratio = (2.0 / denom).sqrt();
    if !miter_ratio.is_finite() || miter_ratio > miter_limit {
        out.push(vertex.add(n1.scale(delta)));
        out.push(vertex.add(n2.scale(delta)));
    } else {
        let bisector = n1.add(n2);
        out.push(vertex.add(bisector.scale(delta / denom)));
    }
}
