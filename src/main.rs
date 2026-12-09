use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use apresentforall::build_app;
use apresentforall::config::AppConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("apresentforall=info,tower_http=info")),
        )
        .init();

    let config = AppConfig::from_env();
    let bind_addr = config.bind_addr();

    let app = build_app(&config)?;
    let listener = TcpListener::bind(&bind_addr).await?;

    tracing::info!(
        address = %bind_addr,
        data_dir = %config.data_dir.display(),
        static_dir = %config.static_dir.display(),
        "A Present For All backend listening"
    );

    axum::serve(listener, app).await?;
    Ok(())
}
