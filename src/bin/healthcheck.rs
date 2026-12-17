use std::env;
use std::net::SocketAddr;

use anyhow::{Context, anyhow};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let port = env::var("FACTORY_BACKEND_LISTEN")
        .context("Failed to get listen address environment variable")?
        .parse::<SocketAddr>()
        .context("Failed to parse listen address")?
        .port();
    let uri = format!("http://127.0.0.1:{port}/health")
        .parse()
        .context("Failed to parse URI")?;

    let resp = Client::builder(TokioExecutor::new())
        .build_http::<String>()
        .get(uri)
        .await
        .context("Failed to request health endpoint")?;
    let status = resp.status();
    if !status.is_success() {
        return Err(anyhow!("Bad response status: {status}"));
    }

    Ok(())
}
