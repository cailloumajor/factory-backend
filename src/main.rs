use std::net::SocketAddr;

use anyhow::Context;
use clap::Parser;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

use self::auth::AuthConfig;
use self::db::{Database, DatabaseConfig, DatabaseTlsConfig, check_migrations};
use self::signals::spawn_signals_handler;

mod admin;
mod auth;
mod db;
mod routes;
mod signals;
#[cfg(test)]
mod test_support;
mod users;

#[cfg(all(not(target_env = "msvc"), feature = "jemalloc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// HTTP backend for factory needs.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Socket address to listen on.
    #[arg(
        long,
        env = "FACTORY_BACKEND_LISTEN",
        hide_env_values = true,
        default_value = "127.0.0.1:8080"
    )]
    listen: SocketAddr,

    #[command(flatten)]
    db: DatabaseConfig,

    #[command(flatten)]
    db_tls: DatabaseTlsConfig,

    #[command(flatten)]
    auth: AuthConfig,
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

    let (auth_state, auth_tasks) = auth::init(db.clone(), args.auth, shutdown_token.clone());

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("failed to listen on {}", args.listen))?;
    info!(address = %args.listen, "listening");

    let router = routes::app(db, auth_state);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_token.cancelled_owned())
        .await
        .context("server error")?;
    info!(msg = "HTTP server stopped");

    auth_tasks.join().await?;

    Ok(())
}
