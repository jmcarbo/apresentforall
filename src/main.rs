use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};
use tracing_subscriber::EnvFilter;

use apresentforall::config::AppConfig;
use apresentforall::{
    STORAGE_MAINTENANCE_INTERVAL, build_app_runtime, run_storage_maintenance,
};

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

    let runtime = build_app_runtime(&config)?;

    match run_storage_maintenance(
        &config.data_dir,
        &runtime.auth_service,
        &runtime.compliance_service,
        &runtime.avatar_service,
    )
    .await
    {
        Ok(report) => tracing::info!(
            stale_temp_files_removed = report.stale_temp_files_removed,
            expired_sessions_pruned = report.expired_sessions_pruned,
            expired_consents_pruned = report.expired_consents_pruned,
            orphaned_avatars_pruned = report.orphaned_avatars_pruned,
            "startup storage maintenance completed"
        ),
        Err(err) => tracing::warn!(
            error = %err,
            "startup storage maintenance failed; continuing server startup"
        ),
    }

    let listener = TcpListener::bind(&bind_addr).await?;

    tracing::info!(
        address = %bind_addr,
        data_dir = %config.data_dir.display(),
        static_dir = %config.static_dir.display(),
        fly_app_name = ?config.fly_app_name,
        fly_region = ?config.fly_region,
        cookie_secure = config.cookie_secure,
        "A Present For All backend listening"
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let maintenance_data_dir = config.data_dir.clone();
    let maintenance_auth = runtime.auth_service.clone();
    let maintenance_compliance = runtime.compliance_service.clone();
    let maintenance_avatars = runtime.avatar_service.clone();
    let mut maintenance_shutdown_rx = shutdown_rx.clone();
    let maintenance_task = tokio::spawn(async move {
        let mut ticker = interval(STORAGE_MAINTENANCE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume immediate initial tick; startup maintenance already ran above.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match run_storage_maintenance(
                        &maintenance_data_dir,
                        &maintenance_auth,
                        &maintenance_compliance,
                        &maintenance_avatars,
                    ).await {
                        Ok(report) => tracing::info!(
                            stale_temp_files_removed = report.stale_temp_files_removed,
                            expired_sessions_pruned = report.expired_sessions_pruned,
                            expired_consents_pruned = report.expired_consents_pruned,
                            orphaned_avatars_pruned = report.orphaned_avatars_pruned,
                            "periodic storage maintenance completed"
                        ),
                        Err(err) => tracing::warn!(
                            error = %err,
                            "periodic storage maintenance failed"
                        ),
                    }
                }
                _ = maintenance_shutdown_rx.changed() => {
                    tracing::info!("stopping periodic storage maintenance task");
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    axum::serve(listener, runtime.router)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await?;

    if let Err(err) = maintenance_task.await {
        tracing::warn!(error = %err, "storage maintenance task join failed during shutdown");
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("received SIGINT (Ctrl+C), starting graceful shutdown");
        }
        () = terminate => {
            tracing::info!("received SIGTERM, starting graceful shutdown");
        }
    }
}
