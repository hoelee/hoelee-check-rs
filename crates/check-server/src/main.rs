//! `hoelee-check-server` — the binary.
//!
//! Reads `PORT`, `HOST`, `APP_VERSION`, `APP_COMMIT` (plus the two W5 budget variables), binds,
//! serves the way `server.mjs` does, and exits on SIGINT/SIGTERM with the five-second cap.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use check_core::CheckId;
use check_server::report::{AppState, Config, LiveRunner};
use check_server::{clock::SystemClock, router};

#[tokio::main]
async fn main() {
    let config = Config::from_env();
    let dns = match netguard::SystemResolver::new() {
        Ok(dns) => Arc::new(dns),
        Err(err) => {
            eprintln!("[startup] resolver unavailable: {err}");
            std::process::exit(1);
        }
    };
    let runner = Arc::new(LiveRunner::new(dns));
    let state = AppState::new(config.clone(), Arc::new(SystemClock), runner);
    let app = router(state);

    let addr = format!("{}:{}", config.host, config.port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("could not listen on {addr}: {err}");
            std::process::exit(1);
        }
    };
    let checks = CheckId::ALL
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "hoelee-check {} ({}) on http://{}:{}/check/ — checks loaded: {}",
        config.version, config.commit, config.host, config.port, checks
    );

    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal());
    if let Err(err) = serve.await {
        eprintln!("server error: {err}");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    // The oracle gives open connections five seconds, then exits.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        std::process::exit(0);
    });
}
