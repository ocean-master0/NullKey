use std::net::SocketAddr;
use std::time::Duration;

use apm_share_relay::{RelayConfig, RelayState, build_router};

#[tokio::main]
async fn main() {
    let bind_raw = std::env::var("RELAY_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8443".into());
    let addr: SocketAddr = bind_raw
        .parse()
        .expect("RELAY_BIND_ADDR must be a valid socket address");
    let state = RelayState::new(RelayConfig::from_env());

    let sweeper = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        loop {
            ticker.tick().await;
            let _ = sweeper.sweep_expired();
        }
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed binding relay listener");
    eprintln!("apm-share-relay listening on {addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("relay server exited with error");
}
