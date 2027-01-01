//! The axum server arrives in W5 (routes, security headers, cache, rate limit).
//! W1 only proves the crate is wired into the workspace.

fn main() {
    println!(
        "hoelee-check-server {} — the HTTP server lands in W5",
        env!("CARGO_PKG_VERSION")
    );
}
