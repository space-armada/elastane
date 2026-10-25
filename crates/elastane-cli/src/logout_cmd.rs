//! `elastane logout` — end a cached OAuth login session.
//!
//! Clears the session `elastane login` cached in the OS keychain and, when the
//! IdP advertises an RFC 7009 revocation endpoint, revokes the session's refresh
//! token so a leaked cache cannot be replayed for new access tokens.
//!
//! The revocation endpoint is resolved by re-running OIDC discovery from the
//! session's issuer, so nothing extra has to be persisted at login time and a
//! session cached before this command existed is handled the same way. Revocation
//! is best-effort: clearing the local session is the primary act and always
//! happens, even when discovery or the revocation POST fails.
//!
//! The keychain and network are behind seams (the `load`/`delete` closures and the
//! [`LogoutTransport`] trait) so the flow is testable against a fake IdP and a fake
//! keychain without a live network.

use crate::credential::{LoginSession, delete_login_session, get_login_session};
use crate::oidc::{DiscoveryProvider, HttpOidcClient, RevocationParams, TokenRevoker};
use crate::{CliError, CliResult};

/// Arguments for `elastane logout`.
#[derive(Debug, clap::Args)]
pub(crate) struct LogoutArgs {
    /// The elastane instance to sign out of (e.g. https://elastane.corp).
    #[arg(long)]
    pub instance: String,
}

/// A transport that can both discover an issuer's endpoints and revoke a token —
/// the two network steps logout needs. Blanket-implemented like the authcode
/// convenience bounds so [`HttpOidcClient`] satisfies it for free.
trait LogoutTransport: DiscoveryProvider + TokenRevoker {}
impl<T: DiscoveryProvider + TokenRevoker> LogoutTransport for T {}

/// What logout did with the cached session, for the caller to report.
#[derive(Debug, PartialEq, Eq)]
enum LogoutOutcome {
    /// No cached session existed for the instance; nothing to clear.
    NoSession,
    /// The session was cleared and its refresh token revoked at the IdP.
    Revoked,
    /// The session was cleared, but nothing was revoked — the session carried no
    /// refresh token, or the IdP advertises no revocation endpoint.
    ClearedWithoutRevocation,
    /// The session was cleared, but the attempted revocation failed.
    RevokeFailed(String),
}

/// A failure that stops logout. Only the keychain clear is fatal; revocation
/// problems degrade to a warning and still clear the session.
#[derive(Debug, thiserror::Error)]
enum LogoutError {
    #[error("could not clear the cached login session: {0}")]
    Clear(String),
}

/// The result of the best-effort revocation step.
enum RevokeResult {
    /// The refresh token was revoked at the IdP.
    Revoked,
    /// The IdP advertises no revocation endpoint, so there was nothing to call.
    NoEndpoint,
    /// Discovery or the revocation POST failed.
    Failed(String),
}

/// Entry point for `elastane logout`. Bridges the sync CLI to the async flow.
pub(crate) fn run_logout(args: LogoutArgs) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Logout {
        reason: format!("could not start the async runtime: {e}"),
    })?;
    runtime.block_on(run_logout_async(args))
}

async fn run_logout_async(args: LogoutArgs) -> CliResult<()> {
    let instance = args.instance.trim_end_matches('/').to_string();
    let transport = HttpOidcClient::new().map_err(|e| CliError::Logout {
        reason: format!("could not build the OAuth client: {e}"),
    })?;
    let outcome = run_logout_flow(&instance, &get_login_session, &delete_login_session, &transport)
        .await
        .map_err(|e| CliError::Logout { reason: e.to_string() })?;
    report_outcome(&instance, &outcome);
    Ok(())
}

/// The provider-agnostic core, with the keychain (load/delete) and network
/// (transport) injected so it runs end to end in tests.
///
/// Revocation runs before the local clear, while the refresh token is still in
/// hand, and any revocation failure is folded into the returned outcome rather
/// than aborting — the local session is always cleared once reached.
async fn run_logout_flow(
    instance: &str,
    load: &dyn Fn(&str) -> Option<LoginSession>,
    delete: &dyn Fn(&str) -> Result<(), String>,
    transport: &dyn LogoutTransport,
) -> Result<LogoutOutcome, LogoutError> {
    let session = match load(instance) {
        Some(session) => session,
        None => return Ok(LogoutOutcome::NoSession),
    };

    let revocation = match session.refresh_token.as_deref() {
        Some(refresh_token) => revoke_refresh_token(transport, &session, refresh_token).await,
        // With no refresh token there is nothing to revoke.
        None => RevokeResult::NoEndpoint,
    };

    delete(instance).map_err(LogoutError::Clear)?;

    Ok(match revocation {
        RevokeResult::Revoked => LogoutOutcome::Revoked,
        RevokeResult::NoEndpoint => LogoutOutcome::ClearedWithoutRevocation,
        RevokeResult::Failed(reason) => LogoutOutcome::RevokeFailed(reason),
    })
}

/// Discover the issuer's revocation endpoint and revoke the refresh token there.
/// Every failure is returned as [`RevokeResult::Failed`] so the caller keeps
/// clearing the local session.
async fn revoke_refresh_token(
    transport: &dyn LogoutTransport,
    session: &LoginSession,
    refresh_token: &str,
) -> RevokeResult {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        session.issuer.trim_end_matches('/')
    );
    let endpoints = match transport.fetch_endpoints(&discovery_url).await {
        Ok(endpoints) => endpoints,
        Err(e) => return RevokeResult::Failed(format!("could not resolve the issuer's endpoints: {e}")),
    };
    let revocation_endpoint = match endpoints.revocation_endpoint {
        Some(endpoint) => endpoint,
        None => return RevokeResult::NoEndpoint,
    };
    match transport
        .revoke_token(RevocationParams {
            revocation_endpoint: &revocation_endpoint,
            token: refresh_token,
            token_type_hint: "refresh_token",
            client_id: &session.client_id,
        })
        .await
    {
        Ok(()) => RevokeResult::Revoked,
        Err(e) => RevokeResult::Failed(e.to_string()),
    }
}

/// Print the logout result to stderr, mirroring `login`'s stderr reporting.
fn report_outcome(instance: &str, outcome: &LogoutOutcome) {
    match outcome {
        LogoutOutcome::NoSession => eprintln!("No login session cached for {instance}."),
        LogoutOutcome::Revoked => eprintln!("Logged out of {instance}. The refresh token was revoked."),
        LogoutOutcome::ClearedWithoutRevocation => eprintln!("Logged out of {instance}."),
        LogoutOutcome::RevokeFailed(reason) => {
            eprintln!("warning: could not revoke the refresh token: {reason}");
            eprintln!("Logged out of {instance}. The cached session was cleared locally.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::BearerType;
    use crate::oidc::{OidcEndpoints, OidcError};
    use std::sync::{Arc, Mutex};

    /// A captured revocation call, so tests can assert what the IdP was sent.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SeenRevoke {
        endpoint: String,
        token: String,
        token_type_hint: String,
        client_id: String,
    }

    /// A fake IdP: canned discovery endpoints and revocation outcome, recording
    /// the revocation call it saw.
    struct FakeTransport {
        endpoints: OidcEndpoints,
        discovery_error: bool,
        revoke_error: bool,
        seen: Mutex<Option<SeenRevoke>>,
    }

    #[async_trait::async_trait]
    impl DiscoveryProvider for FakeTransport {
        async fn fetch_endpoints(&self, _discovery_url: &str) -> Result<OidcEndpoints, OidcError> {
            if self.discovery_error {
                return Err(OidcError::KeyResolution("discovery unreachable".to_string()));
            }
            Ok(self.endpoints.clone())
        }
    }

    #[async_trait::async_trait]
    impl TokenRevoker for FakeTransport {
        async fn revoke_token(&self, params: RevocationParams<'_>) -> Result<(), OidcError> {
            *self.seen.lock().unwrap() = Some(SeenRevoke {
                endpoint: params.revocation_endpoint.to_string(),
                token: params.token.to_string(),
                token_type_hint: params.token_type_hint.to_string(),
                client_id: params.client_id.to_string(),
            });
            if self.revoke_error {
                Err(OidcError::IntrospectionFailed("revocation rejected".to_string()))
            } else {
                Ok(())
            }
        }
    }

    fn endpoints(revocation: Option<&str>) -> OidcEndpoints {
        OidcEndpoints {
            authorization_endpoint: "https://idp.example.com/authorize".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            device_authorization_endpoint: None,
            revocation_endpoint: revocation.map(str::to_string),
        }
    }

    fn transport(revocation: Option<&str>, discovery_error: bool, revoke_error: bool) -> FakeTransport {
        FakeTransport {
            endpoints: endpoints(revocation),
            discovery_error,
            revoke_error,
            seen: Mutex::new(None),
        }
    }

    fn session(refresh_token: Option<&str>) -> LoginSession {
        LoginSession {
            issuer: "https://idp.example.com".to_string(),
            client_id: "cli-client".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            scopes: vec!["openid".to_string()],
            bearer_type: BearerType::Access,
            access_token: "acc".to_string(),
            id_token: None,
            refresh_token: refresh_token.map(str::to_string),
            token_type: Some("Bearer".to_string()),
            expires_at: Some(1_700_003_600),
            identity: Some("user@example.com".to_string()),
            obtained_at: 1_700_000_000,
        }
    }

    /// The instances a delete sink was asked to clear, in call order.
    type DeleteCalls = Arc<Mutex<Vec<String>>>;

    /// A delete sink that records every instance it was asked to clear.
    fn delete_sink() -> (DeleteCalls, impl Fn(&str) -> Result<(), String>) {
        let calls: DeleteCalls = Arc::new(Mutex::new(Vec::new()));
        let sink = calls.clone();
        let delete = move |instance: &str| -> Result<(), String> {
            sink.lock().unwrap().push(instance.to_string());
            Ok(())
        };
        (calls, delete)
    }

    #[tokio::test]
    async fn no_cached_session_reports_nothing_to_clear() {
        let (deleted, delete) = delete_sink();
        let transport = transport(Some("https://idp.example.com/revoke"), false, false);
        let load = |_: &str| None;

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert_eq!(outcome, LogoutOutcome::NoSession);
        // Nothing existed, so the keychain was not touched.
        assert!(deleted.lock().unwrap().is_empty());
        assert!(transport.seen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn revokes_the_refresh_token_and_clears_the_session() {
        let (deleted, delete) = delete_sink();
        let transport = transport(Some("https://idp.example.com/revoke"), false, false);
        let load = |_: &str| Some(session(Some("refresh-abc")));

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert_eq!(outcome, LogoutOutcome::Revoked);
        // The refresh token was revoked with the right hint and client id.
        let seen = transport.seen.lock().unwrap().clone().unwrap();
        assert_eq!(
            seen,
            SeenRevoke {
                endpoint: "https://idp.example.com/revoke".to_string(),
                token: "refresh-abc".to_string(),
                token_type_hint: "refresh_token".to_string(),
                client_id: "cli-client".to_string(),
            }
        );
        // And the local session was cleared.
        assert_eq!(deleted.lock().unwrap().as_slice(), ["https://mem.example.com"]);
    }

    #[tokio::test]
    async fn clears_without_revocation_when_no_endpoint_is_advertised() {
        let (deleted, delete) = delete_sink();
        let transport = transport(None, false, false);
        let load = |_: &str| Some(session(Some("refresh-abc")));

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert_eq!(outcome, LogoutOutcome::ClearedWithoutRevocation);
        // No revocation endpoint means the revoke call was never made.
        assert!(transport.seen.lock().unwrap().is_none());
        assert_eq!(deleted.lock().unwrap().as_slice(), ["https://mem.example.com"]);
    }

    #[tokio::test]
    async fn clears_without_revocation_when_the_session_has_no_refresh_token() {
        let (deleted, delete) = delete_sink();
        let transport = transport(Some("https://idp.example.com/revoke"), false, false);
        let load = |_: &str| Some(session(None));

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert_eq!(outcome, LogoutOutcome::ClearedWithoutRevocation);
        // With no refresh token there is nothing to revoke; discovery is skipped.
        assert!(transport.seen.lock().unwrap().is_none());
        assert_eq!(deleted.lock().unwrap().as_slice(), ["https://mem.example.com"]);
    }

    #[tokio::test]
    async fn a_failed_revocation_still_clears_the_session() {
        let (deleted, delete) = delete_sink();
        let transport = transport(Some("https://idp.example.com/revoke"), false, true);
        let load = |_: &str| Some(session(Some("refresh-abc")));

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert!(matches!(outcome, LogoutOutcome::RevokeFailed(_)), "got {outcome:?}");
        // The revocation was attempted, and the session was cleared regardless.
        assert!(transport.seen.lock().unwrap().is_some());
        assert_eq!(deleted.lock().unwrap().as_slice(), ["https://mem.example.com"]);
    }

    #[tokio::test]
    async fn a_discovery_failure_still_clears_the_session() {
        let (deleted, delete) = delete_sink();
        let transport = transport(Some("https://idp.example.com/revoke"), true, false);
        let load = |_: &str| Some(session(Some("refresh-abc")));

        let outcome = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap();

        assert!(matches!(outcome, LogoutOutcome::RevokeFailed(_)), "got {outcome:?}");
        // Discovery failed before any revoke call, but the session is still cleared.
        assert!(transport.seen.lock().unwrap().is_none());
        assert_eq!(deleted.lock().unwrap().as_slice(), ["https://mem.example.com"]);
    }

    #[tokio::test]
    async fn a_keychain_clear_failure_is_fatal() {
        let transport = transport(None, false, false);
        let load = |_: &str| Some(session(None));
        let delete = |_: &str| Err("keychain unavailable".to_string());

        let err = run_logout_flow("https://mem.example.com", &load, &delete, &transport)
            .await
            .unwrap_err();

        assert!(matches!(err, LogoutError::Clear(_)), "got {err:?}");
    }
}
