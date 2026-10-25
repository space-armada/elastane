//! Integration tests for the Prometheus `/metrics` exporter listener.
//!
//! Each test spawns the real `elastane` binary as a subprocess so the
//! `metrics::set_global_recorder` global-install path is exercised exactly
//! the way operators run it. Subprocess isolation also avoids the recorder
//! panicking on a second install across tests in the same process.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use elastane_core::StarterTemplate;
use elastane_engine::DatabaseManager;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_elastane");
const SLUG: &str = "metricstest";

/// Owns a spawned `elastane serve` child and kills it on drop so a failed
/// test cannot leak a server bound to a real port.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn bootstrap_project(tmp: &Path) -> (PathBuf, PathBuf) {
    let home = tmp.join("home");
    let db_dir = home.join(".local/share/elastane/dbs").join(SLUG);
    std::fs::create_dir_all(&db_dir).expect("create db_dir");

    let template = StarterTemplate::from_name("personal").expect("personal template exists");
    let hierarchy = template.tier_hierarchy();
    let tier_configs = template.tier_config_map();

    let manager = DatabaseManager::open_with_registry(&db_dir, hierarchy.clone()).expect("bootstrap project database");
    if let Some(registry) = manager.registry() {
        registry
            .store_hierarchy(&hierarchy, &tier_configs)
            .expect("store hierarchy");
    }
    drop(manager);

    (home, db_dir)
}

/// Grab an ephemeral loopback port. Standard bind-then-drop pattern: there is
/// a brief TOCTOU window before the child re-binds, but in practice nothing
/// else on the test host is racing for 127.0.0.1 ephemeral ports.
fn ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

fn spawn_serve(home: &Path, db_dir: &Path, bind: &str, metrics_bind: Option<&str>) -> ChildGuard {
    let mut cmd = Command::new(CLI_BIN);
    cmd.env("HOME", home);
    cmd.env_remove("ELASTANE_INSTANCE");
    cmd.env_remove("ELASTANE_API_KEY");
    cmd.arg("serve")
        .arg("--db-dir")
        .arg(db_dir)
        .arg("--bind")
        .arg(bind)
        .arg("--insecure");
    if let Some(m) = metrics_bind {
        cmd.arg("--metrics-bind").arg(m);
    }
    let child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn elastane serve");
    ChildGuard::new(child)
}

/// Block until a `GET /` or any TCP connection on `addr` succeeds, or fail
/// after `timeout`. Used to know the server is past `tokio::net::TcpListener::bind`.
fn wait_until_listening(addr: &str, timeout: Duration) {
    let start = Instant::now();
    loop {
        if std::net::TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(100)).is_ok() {
            return;
        }
        if start.elapsed() >= timeout {
            panic!("timed out waiting for `{addr}` to accept connections");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn http_get(url: &str) -> (u16, String) {
    let resp = reqwest::blocking::Client::new()
        .get(url)
        .timeout(Duration::from_secs(5))
        .send()
        .unwrap_or_else(|e| panic!("GET {url} failed: {e}"));
    let status = resp.status().as_u16();
    let body = resp.text().unwrap_or_default();
    (status, body)
}

/// Issue a data-plane request that flows through the `axum-prometheus` layer
/// so at least one HTTP metric is registered with the global recorder before
/// the test scrapes `/metrics`. Any request shape is fine — auth might 401,
/// the route might 404 — what matters is the layer sees it.
fn warm_recorder(dp_addr: &str) {
    warm_recorder_path(dp_addr, "/session/create");
}

/// Variant of [`warm_recorder`] that targets a caller-specified path. Used by
/// tests that need to observe a specific `endpoint` label (a real route, or
/// an unmatched URI that should collapse to the sentinel).
fn warm_recorder_path(dp_addr: &str, path: &str) {
    let _ = reqwest::blocking::Client::new()
        .post(format!("http://{dp_addr}{path}"))
        .timeout(Duration::from_secs(5))
        .body("{}")
        .send();
}

#[test]
fn metrics_endpoint_reachable_on_metrics_bind() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let m_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");
    let m_addr = format!("127.0.0.1:{m_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, Some(&m_addr));
    wait_until_listening(&dp_addr, Duration::from_secs(10));
    wait_until_listening(&m_addr, Duration::from_secs(10));

    warm_recorder(&dp_addr);

    let (status, body) = http_get(&format!("http://{m_addr}/metrics"));
    assert_eq!(status, 200, "expected 200 from /metrics; got {status} body={body:?}");
    assert!(
        body.contains("# HELP") || body.contains("# TYPE"),
        "expected Prometheus exposition body after a warmed request; got first 400 chars: {:?}",
        body.chars().take(400).collect::<String>()
    );
}

#[test]
fn metrics_path_not_on_data_plane() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let m_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");
    let m_addr = format!("127.0.0.1:{m_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, Some(&m_addr));
    wait_until_listening(&dp_addr, Duration::from_secs(10));
    wait_until_listening(&m_addr, Duration::from_secs(10));

    // Hitting /metrics on the data-plane port must not produce a Prometheus
    // body. The auth/route stack may return 401 or 404 — either is fine; the
    // regression guard is that it's not the exposition format.
    let (status, body) = http_get(&format!("http://{dp_addr}/metrics"));
    assert!(
        status != 200,
        "/metrics responded 200 on data plane; must live on a separate listener. body={body:?}"
    );
    assert!(
        !body.contains("# HELP") && !body.contains("# TYPE"),
        "data plane returned Prometheus exposition body — /metrics leaked into merged router"
    );
}

#[test]
fn http_red_metrics_recorded_under_elastane_namespace() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let m_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");
    let m_addr = format!("127.0.0.1:{m_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, Some(&m_addr));
    wait_until_listening(&dp_addr, Duration::from_secs(10));
    wait_until_listening(&m_addr, Duration::from_secs(10));

    warm_recorder_path(&dp_addr, "/session/create");

    let (status, body) = http_get(&format!("http://{m_addr}/metrics"));
    assert_eq!(status, 200, "expected 200 from /metrics; got {status}");

    for needle in [
        "elastane_http_requests_total",
        "elastane_http_request_duration_seconds_bucket",
        "elastane_http_requests_in_flight",
        "endpoint=\"/session/create\"",
    ] {
        assert!(
            body.contains(needle),
            "expected `{needle}` in /metrics body; first 600 chars: {:?}",
            body.chars().take(600).collect::<String>()
        );
    }
}

#[test]
fn unmatched_path_collapses_to_sentinel_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let m_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");
    let m_addr = format!("127.0.0.1:{m_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, Some(&m_addr));
    wait_until_listening(&dp_addr, Duration::from_secs(10));
    wait_until_listening(&m_addr, Duration::from_secs(10));

    // A distinctive raw path that, if leaked verbatim into the `endpoint`
    // label, would be easy to grep for in the scrape body.
    let raw = "/not-a-real-endpoint-xyz";
    warm_recorder_path(&dp_addr, raw);

    let (status, body) = http_get(&format!("http://{m_addr}/metrics"));
    assert_eq!(status, 200, "expected 200 from /metrics; got {status}");
    assert!(
        body.contains("endpoint=\"<unmatched>\""),
        "expected unmatched-path sentinel `endpoint=\"<unmatched>\"` in /metrics body; \
         first 600 chars: {:?}",
        body.chars().take(600).collect::<String>()
    );
    assert!(
        !body.contains("not-a-real-endpoint-xyz"),
        "raw unmatched URI leaked into a metric label — cardinality guard failed"
    );
}

#[test]
fn duration_histogram_uses_library_default_buckets() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let m_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");
    let m_addr = format!("127.0.0.1:{m_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, Some(&m_addr));
    wait_until_listening(&dp_addr, Duration::from_secs(10));
    wait_until_listening(&m_addr, Duration::from_secs(10));

    warm_recorder(&dp_addr);

    let (status, body) = http_get(&format!("http://{m_addr}/metrics"));
    assert_eq!(status, 200, "expected 200 from /metrics; got {status}");

    // Library-default bucket set from axum_prometheus::utils::SECONDS_DURATION_BUCKETS,
    // rendered the way the Prometheus exposition format strips trailing `.0`.
    for boundary in [
        "le=\"0.005\"",
        "le=\"0.01\"",
        "le=\"0.025\"",
        "le=\"0.05\"",
        "le=\"0.1\"",
        "le=\"0.25\"",
        "le=\"0.5\"",
        "le=\"1\"",
        "le=\"2.5\"",
        "le=\"5\"",
        "le=\"10\"",
    ] {
        assert!(
            body.contains(boundary),
            "expected duration-histogram bucket `{boundary}` in /metrics body; \
             first 800 chars: {:?}",
            body.chars().take(800).collect::<String>()
        );
    }
}

#[test]
fn no_metrics_flag_means_no_metrics_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, db_dir) = bootstrap_project(tmp.path());

    let dp_port = ephemeral_port();
    let probe_port = ephemeral_port();
    let dp_addr = format!("127.0.0.1:{dp_port}");

    let _guard = spawn_serve(&home, &db_dir, &dp_addr, None);
    wait_until_listening(&dp_addr, Duration::from_secs(10));

    // Server is up — confirmed by wait_until_listening. The probe port we
    // grabbed is not configured as a metrics bind; the server must not be
    // listening on any second port.
    let probe_addr = format!("127.0.0.1:{probe_port}");
    let connect = std::net::TcpStream::connect_timeout(&probe_addr.parse().unwrap(), Duration::from_millis(200));
    assert!(
        connect.is_err(),
        "unexpected listener on probe port `{probe_addr}` when --metrics-bind was omitted"
    );
}
