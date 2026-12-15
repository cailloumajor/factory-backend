use std::net::SocketAddr;

use anyhow::Context;
use clap::Parser;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

use self::db::{Database, DatabaseConfig, DatabaseTlsConfig, check_migrations};
use self::signals::spawn_signals_handler;

mod auth;
mod db;
mod routes;
mod signals;

/// HTTP backend for factory needs.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Socket address to listen on.
    #[arg(long, env = "FACTORY_BACKEND_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    #[command(flatten)]
    db: DatabaseConfig,

    #[command(flatten)]
    db_tls: DatabaseTlsConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

    let db = Database::from_config(args.db, args.db_tls)
        .context("Failed to initialize database client")?;

    check_migrations(&db.client()).await?;

    let shutdown_token = CancellationToken::new();

    spawn_signals_handler(shutdown_token.clone())
        .context("Failed to start signals handling task")?;

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("failed to listen on {}", args.listen))?;
    info!(address = %args.listen, "listening");

    axum::serve(listener, routes::app())
        .with_graceful_shutdown(shutdown_token.cancelled_owned())
        .await
        .context("server error")?;

    info!(msg = "stopped");

    Ok(())
}
