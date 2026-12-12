use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};
use tracing_subscriber::EnvFilter;

use apresentforall::config::AppConfig;
use apresentforall::{
    STORAGE_MAINTENANCE_INTERVAL, build_app_runtime, run_full_storage_maintenance,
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

    // A second server must not recover or rewrite the live server's batches.
    // Hold the advisory lock through the shutdown drain, even with mail disabled.
    #[cfg(unix)]
    let _outbox_lock = {
        let dir = config.data_dir.join("mail_outbox");
        apresentforall::adapters::outbound::fs::storage::ensure_dir(&dir)?;
        let handle = std::fs::File::open(dir)?;
        handle.try_lock().map_err(|err| format!("cannot acquire exclusive mail outbox lock: {err}"))?;
        handle
    };

    let runtime = build_app_runtime(&config)?;

    if let Some(ref mig) = runtime.pqc_migration_report {
        tracing::info!(
            pqc_mode = config.pqc.mode.as_str(),
            files_scanned = mig.files_scanned,
            files_migrated = mig.files_migrated,
            files_reencrypted = mig.files_reencrypted,
            group_keyrings_provisioned = mig.group_keyrings_provisioned,
            legacy_plaintext_remaining = mig.legacy_plaintext_remaining,
            orphaned_files_skipped = mig.orphaned_files_skipped,
            "startup post-quantum storage migration completed"
        );
    }

    match run_full_storage_maintenance(&config.data_dir, &runtime).await {
        Ok(report) => tracing::info!(
            stale_temp_files_removed = report.stale_temp_files_removed,
            expired_sessions_pruned = report.expired_sessions_pruned,
            expired_consents_pruned = report.expired_consents_pruned,
            orphaned_avatars_pruned = report.orphaned_avatars_pruned,
            orphaned_group_keys_shredded = report.orphaned_group_keys_shredded,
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
        pqc_mode = config.pqc.mode.as_str(),
        pqc_enabled = config.pqc.mode.is_enabled(),
        "A Present For All backend listening"
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let maintenance_data_dir = config.data_dir.clone();
    let maintenance_mail = runtime.mail_service.clone();
    let maintenance_auth = runtime.auth_service.clone();
    let maintenance_compliance = runtime.compliance_service.clone();
    let maintenance_avatars = runtime.avatar_service.clone();
    let maintenance_cipher = runtime.storage_cipher.clone();
    let maintenance_group_lock = runtime.group_lock.clone();
    let maintenance_group_repo = runtime.group_repo.clone();
    let maintenance_present_repo = runtime.present_repo.clone();
    let maintenance_budget_repo = runtime.budget_repo.clone();
    let mut maintenance_shutdown_rx = shutdown_rx.clone();
    let maintenance_task = tokio::spawn(async move {
        let mut ticker = interval(STORAGE_MAINTENANCE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume immediate initial tick; startup maintenance already ran above.
        ticker.tick().await;

        let maint_runtime = apresentforall::AppRuntime {
            router: axum::Router::new(),
            mail_service: maintenance_mail,
            auth_service: maintenance_auth,
            compliance_service: maintenance_compliance,
            avatar_service: maintenance_avatars,
            storage_cipher: maintenance_cipher,
            group_lock: maintenance_group_lock,
            group_repo: maintenance_group_repo,
            present_repo: maintenance_present_repo,
            budget_repo: maintenance_budget_repo,
            pqc_migration_report: None,
        };

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match run_full_storage_maintenance(&maintenance_data_dir, &maint_runtime).await {
                        Ok(report) => tracing::info!(
                            stale_temp_files_removed = report.stale_temp_files_removed,
                            expired_sessions_pruned = report.expired_sessions_pruned,
                            expired_consents_pruned = report.expired_consents_pruned,
                            orphaned_avatars_pruned = report.orphaned_avatars_pruned,
                            orphaned_group_keys_shredded = report.orphaned_group_keys_shredded,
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

    // Fly can stop an idle machine before a grouping window elapses.
    if tokio::time::timeout(
        std::time::Duration::from_secs(7),
        runtime.mail_service.flush_pending(),
    )
    .await
    .is_err()
    {
        tracing::warn!("timed out draining pending automatic email during shutdown");
    }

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
