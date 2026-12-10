use std::net::SocketAddr;

use anyhow::Context;
use clap::Parser;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

use self::auth::{LdapConfig, spawn_ldap_task};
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
    ldap: LdapConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

    let shutdown_token = CancellationToken::new();

    spawn_signals_handler(shutdown_token.clone())
        .context("Failed to start signals handling task")?;

    let (ldap_task, ldap_users) = spawn_ldap_task(args.ldap, shutdown_token.clone())
        .await
        .context("Failed to start LDAP synchronization task")?;

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("failed to listen on {}", args.listen))?;
    info!(address = %args.listen, "listening");

    let router = routes::app(ldap_users);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_token.cancelled_owned())
        .await
        .context("server error")?;
    info!(msg = "HTTP server stopped");

    ldap_task
        .await
        .context("Failed to join LDAP synchronization task")?;

    Ok(())
}
