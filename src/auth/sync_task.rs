//! Periodic synchronization of directory snapshots, shared by the LDAP and
//! badges background tasks.

use std::mem;
use std::pin::pin;
use std::time::Duration;

use anyhow::anyhow;
use futures_util::StreamExt;
use tokio::time::{MissedTickBehavior, interval};
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;
use tracing::info;

/// Run `synchronize` every `period` until shutdown, starting immediately.
///
/// `synchronize` returns whether the synchronization succeeded: it must log
/// its own errors. Later failures are only retried at the next period, but a
/// failed first run triggers shutdown, since the application can't work
/// without any snapshot. `source` names the synchronized source in that
/// error.
///
/// Meant to be spawned within a span naming the task, for its logs.
///
/// # Errors
///
/// Returns an error if the first run fails.
pub(super) async fn run(
    source: &str,
    period: Duration,
    shutdown: CancellationToken,
    mut synchronize: impl AsyncFnMut() -> bool,
) -> anyhow::Result<()> {
    info!(msg = "started");

    // Build a stream producing periodically until shutdown.
    let mut interval = interval(period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let stream = IntervalStream::new(interval).take_until(shutdown.cancelled());
    let mut pinned_stream = pin!(stream);

    let mut first_run = true;

    while pinned_stream.next().await.is_some() {
        let synchronized = synchronize().await;
        if mem::take(&mut first_run) && !synchronized {
            shutdown.cancel();
            return Err(anyhow!("Initial {source} synchronization failed"));
        }
    }

    info!(msg = "terminated");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Short period, so that tests run several synchronizations quickly.
    const PERIOD: Duration = Duration::from_millis(1);

    #[tokio::test]
    async fn first_run_failure_triggers_shutdown() {
        let shutdown = CancellationToken::new();

        let result = run("test", PERIOD, shutdown.clone(), async || false).await;

        assert_eq!(
            result.unwrap_err().to_string(),
            "Initial test synchronization failed"
        );
        assert!(shutdown.is_cancelled(), "shutdown should be triggered");
    }

    #[tokio::test]
    async fn later_failures_are_retried() {
        let shutdown = CancellationToken::new();
        let mut runs = 0;

        let result = run("test", PERIOD, shutdown.clone(), async || {
            runs += 1;
            if runs == 3 {
                shutdown.cancel();
            }
            runs == 1
        })
        .await;

        result.expect("later failures should not end the task");
        assert_eq!(runs, 3);
    }

    #[tokio::test]
    async fn no_run_after_shutdown() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let mut runs = 0;

        let result = run("test", PERIOD, shutdown.clone(), async || {
            runs += 1;
            true
        })
        .await;

        result.expect("shutdown should end the task");
        assert_eq!(runs, 0);
    }
}
