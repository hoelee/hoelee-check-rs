//! `check-server` — the axum port of the oracle's `server.mjs`.
//!
//! Route handling is a single fallback [`routes::router`] dispatcher that walks the same if/else
//! chain as `handle()`; the report pipeline, cache, rate limiter, clock and page templates live
//! beside it as separate modules.
#![forbid(unsafe_code)]

pub mod assets;
pub mod cache;
pub mod clock;
pub mod pages;
pub mod ratelimit;
pub mod report;
pub mod routes;

pub use report::{AppState, CheckRunner, Config, LiveRunner};
pub use routes::router;
