//! The two static assets the server owns. Bytes copied from the oracle's `src/public/` unchanged;
//! the golden test asserts the served bytes equal what the oracle serves.

/// `public/style.css` — `text/css; charset=utf-8`.
pub const STYLE_CSS: &[u8] = include_bytes!("../assets/style.css");

/// `public/og.png` — the 1200×630 link-preview card, `image/png`.
pub const OG_PNG: &[u8] = include_bytes!("../assets/og.png");
