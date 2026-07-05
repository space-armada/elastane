//! Journey #9 — `credential` CLI surface (mock-keyring lookup path).
//!
//! Cross-crate wiring: `credential show` routes through the `keyring`
//! crate, whose `mock` backend is activated at startup when the binary
//! is compiled with `test-fakes`. This proves the CLI → keyring →
//! credential resolver path is wired and that compile-time gating
//! prevents the real OS-keychain backend from running under `test-fakes`.
//!
//! Two limitations narrow the assertion surface for this journey:
//!
//!   - `credential store` reads tokens via
//!     `rpassword::prompt_password`, which opens `/dev/tty`
//!     directly. There is no controlling TTY under `cargo test`, so
//!     the subcommand cannot be exercised without a production-side
//!     change (out of scope here).
//!   - `keyring::mock` is in-process; each `assert_cmd` invocation
//!     spawns a fresh process with an empty mock backend, so even if
//!     `store` worked, a subsequent `show` could not see the stored
//!     credential.
//!
//! `credential show` against an empty backend is the testable path and
//! is what this journey exercises.
//!
//! Scope guard: this test asserts on JSON shape and exit code only.

use elastane_e2e::{Project, tempdir};

#[test]
fn credential_show_against_empty_mock_backend_returns_not_found() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    let assert = project
        .cmd()
        .args(["credential", "show", "--server", "https://e2e.example.com", "--json"])
        .assert()
        .success();

    let parsed: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("credential show --json output is valid JSON");
    assert_eq!(parsed["server"], "https://e2e.example.com", "got {parsed}");
    assert_eq!(parsed["found"], false, "got {parsed}");
}

#[test]
fn credential_show_env_var_against_empty_mock_backend_returns_not_found() {
    let tmp = tempdir();
    let project = Project::bootstrap(tmp.path());

    // Clear the env var so a developer's real key can't make this non-deterministic;
    // with an empty mock keychain the lookup must report not-found.
    let assert = project
        .cmd()
        .env_remove("OPENAI_API_KEY")
        .args(["credential", "show", "--env-var", "OPENAI_API_KEY", "--json"])
        .assert()
        .success();

    let parsed: serde_json::Value =
        serde_json::from_slice(&assert.get_output().stdout).expect("credential show --json output is valid JSON");
    assert_eq!(parsed["env_var"], "OPENAI_API_KEY", "got {parsed}");
    assert_eq!(parsed["found"], false, "got {parsed}");
}
