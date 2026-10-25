//! Journey #8 — `serve` SIGTERM graceful shutdown.
//!
//! Cross-crate wiring: the `serve` command's tokio signal handler reacts
//! to `SIGTERM`, axum drains in-flight requests, the `DatabaseManager`
//! drops, and the advisory lock is released.
//!
//! Scope guard: this test asserts on exit timing, the graceful-shutdown
//! log line, and the post-exit ability to re-acquire the advisory lock.
//! It does NOT assert on admin-plane behavior during the drain window.

use std::time::{Duration, Instant};

use elastane_e2e::{Project, ServeChild, tempdir};
use elastane_engine::DatabaseManager;

#[test]
fn sigterm_completes_within_five_seconds_and_releases_lock() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let mut serve = ServeChild::spawn(&project);
    serve.wait_until_ready().expect("serve becomes ready");

    // No pause here on purpose. A bound socket must already mean the
    // SIGTERM handler is installed, so the signal can land at once.
    let t0 = Instant::now();
    serve.send_sigterm().expect("send SIGTERM");

    let status = serve
        .wait_with_timeout(Duration::from_secs(5))
        .expect("serve exits within 5s of SIGTERM");
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "graceful shutdown took {:?}, expected < 5s",
        elapsed,
    );
    let stderr_bytes = serve.stderr_buffer();
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    assert!(
        stderr.contains("received SIGTERM; shutting down gracefully"),
        "expected graceful-shutdown log line in stderr; got: {stderr}",
    );
    // Death by signal means the default SIGTERM action ran, not the handler.
    assert!(status.success(), "expected a normal exit after SIGTERM; got {status:?}");

    // Lock must be released — re-opening the DatabaseManager succeeds
    // without contending the advisory lock.
    let _reopened = DatabaseManager::open_existing(project.db_dir()).expect("re-acquire advisory lock after shutdown");
}
