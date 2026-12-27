//! Peerlark's icon, drawn here: for the panel, the window and notifications.
//! The shapes are those of `docs/assets/peerlark-icon.svg`, and where it's
//! tiny, of `peerlark-favicon.svg`, whose eye and feathers are larger.

type Point = (f32, f32);

/// A line or cubic curve: its ends, and what bends it.
type Curve = [Point; 4];

const BEAK: [Point; 3] = [(46.0, 12.0), (63.0, 24.0), (46.0, 36.0)];
const EYE: Point = (34.0, 21.0);
/// From the lower end of the body to that of the head.
const NECK: Curve = [(12.0, 62.0), (20.0, 58.0), (25.0, 52.0), (26.0, 44.0)];
/// The right half of a circle.
const HEAD: (Point, f32) = ((32.0, 24.0), 20.0);

/// What differs with the size, in a square of 64: the feathers, from the
/// top of the head to the back, and the eye's radius.
struct Bird {
    feathers: [Curve; 4],
    eye: f32,
}

const LARGE: Bird = Bird {
    feathers: [
        [(32.0, 4.0), (23.0, 4.0), (15.0, 4.0), (7.0, 1.0)],
        [(7.0, 1.0), (9.0, 6.0), (12.0, 9.0), (16.0, 12.0)],
        [(16.0, 12.0), (11.0, 13.0), (6.0, 13.0), (1.0, 11.0)],
        [(1.0, 11.0), (8.0, 15.0), (12.0, 19.0), (12.0, 26.0)],
    ],
    eye: 5.0,
};

const SMALL: Bird = Bird {
    feathers: [
        [(32.0, 4.0), (22.0, 4.0), (13.0, 4.0), (4.0, 1.0)],
        [(4.0, 1.0), (7.0, 7.0), (11.0, 11.0), (17.0, 14.0)],
        [(17.0, 14.0), (11.0, 16.0), (6.0, 16.0), (1.0, 15.0)],
        [(1.0, 15.0), (8.0, 19.0), (12.0, 22.0), (12.0, 28.0)],
    ],
    eye: 6.5,
};

/// Points along a curve, from its start.
fn along(curve: Curve) -> impl Iterator<Item = Point> {
    (0..=12).map(move |i| {
        let t = i as f32 / 12.0;
        let u = 1.0 - t;
        let weights = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
        let sum = |of: fn(Point) -> f32| {
            let parts = curve.iter().zip(weights);
            parts.map(|(p, w)| of(*p) * w).sum()
        };
        (sum(|p| p.0), sum(|p| p.1))
    })
}

impl Bird {
    /// The outline, as a polygon.
    fn body(&self) -> Vec<Point> {
        let ((x, y), radius) = HEAD;
        // from below to the top
        let head = (0..=48).map(|i| {
            let (sin, cos) = (i as f32 / 48.0 * std::f32::consts::PI).sin_cos();
            (x + radius * sin, y + radius * cos)
        });
        let feathers = self.feathers.into_iter().flat_map(along);
        along(NECK).chain(head).chain(feathers).collect()
    }
}

/// `size` by `size` pixels of RGBA. Gray unless a network is connected.
pub fn draw(size: u32, connected: bool) -> Vec<u8> {
    /// Of each pixel, so many points across and down are looked at.
    const POINTS: u32 = 4;
    let (back, beak) = match connected {
        true => ([0x2a, 0x5d, 0xb0], [0xa9, 0xc5, 0xf5]),
        false => ([0x6b, 0x74, 0x80], [0xc9, 0xce, 0xd6]),
    };
    // it fills more of the square where it's tiny
    let (bird, (left, top), zoom) = match size <= 32 {
        true => (SMALL, (6.4, 7.2), 0.8),
        false => (LARGE, (10.2, 10.5), 0.69),
    };
    let body = bird.body();
    let scale = 64.0 / size as f32;
    let at = |pixel: u32, i: u32| (pixel as f32 + (i as f32 + 0.5) / POINTS as f32) * scale;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for (y, x) in (0..size).flat_map(|y| (0..size).map(move |x| (y, x))) {
        let mut sum = [0; 3];
        for i in 0..POINTS * POINTS {
            let p = (
                (at(x, i % POINTS) - left) / zoom,
                (at(y, i / POINTS) - top) / zoom,
            );
            let eye = (p.0 - EYE.0).hypot(p.1 - EYE.1) < bird.eye;
            let color = match () {
                _ if !eye && inside(p, &body) => [0xff; 3],
                _ if inside(p, &BEAK) => beak,
                _ => back,
            };
            for (sum, color) in sum.iter_mut().zip(color) {
                *sum += color;
            }
        }
        pixels.extend(sum.map(|sum| (sum / (POINTS * POINTS)) as u8));
        let p = ((x as f32 + 0.5) * scale, (y as f32 + 0.5) * scale);
        let square = (0.5 - rounded_square(p) / scale).clamp(0.0, 1.0);
        pixels.push((square * 255.0) as u8);
    }
    pixels
}

fn inside(p: Point, polygon: &[Point]) -> bool {
    let mut inside = false;
    let mut from = polygon[polygon.len() - 1];
    for &to in polygon {
        if (from.1 > p.1) != (to.1 > p.1) {
            let x = from.0 + (p.1 - from.1) / (to.1 - from.1) * (to.0 - from.0);
            inside ^= p.0 < x;
        }
        from = to;
    }
    inside
}

/// Distance to the edge of the background, negative inside.
fn rounded_square(p: Point) -> f32 {
    const RADIUS: f32 = 14.0;
    let x = ((p.0 - 32.0).abs() - (32.0 - RADIUS)).max(0.0);
    let y = ((p.1 - 32.0).abs() - (32.0 - RADIUS)).max(0.0);
    x.hypot(y) - RADIUS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bird_on_a_square() {
        for size in [16, 22, 64] {
            let icon = draw(size, true);
            assert_eq!(icon.len(), (size * size * 4) as usize);
            let pixel = |x: u32, y: u32| &icon[((y * size + x) * 4) as usize..][..4];
            assert_eq!(pixel(0, 0)[3], 0, "a round corner");
            assert_eq!(pixel(size / 2, size / 32), [0x2a, 0x5d, 0xb0, 255]);
            assert!(pixel(size * 22 / 64, size / 2)[0] > 0xf0, "the neck");
            assert!(pixel(size * 34 / 64, size * 25 / 64)[0] < 0x90, "the eye");
        }
        // to look at
        let Some(dir) = std::env::var_os("WEFT_SCREENSHOTS") else {
            return;
        };
        for (size, on) in [
            (16, true),
            (22, true),
            (22, false),
            (48, false),
            (128, true),
        ] {
            let path = std::path::Path::new(&dir).join(format!("icon-{size}-{on}.rgba"));
            std::fs::write(path, draw(size, on)).unwrap();
        }
    }
}
