//! `elastane login` — client-driven OAuth login.
//!
//! Runs the standard OAuth 2.0 Authorization Code + PKCE flow over a loopback
//! redirect (RFC 8252) against whatever OIDC issuer the server trusts, then
//! caches the resulting session in the OS keychain. It reuses the shared client
//! mechanics in [`crate::oidc`] (PKCE, state/nonce, discovery, token exchange);
//! the parts unique to a CLI are the loopback listener that catches the redirect
//! and writing the session to the keychain rather than a browser cookie.
//!
//! The network and code-acquisition steps are behind seams (the
//! [`AuthCodeTransport`] trait and the [`CodeReceiver`] trait) so the flow is
//! testable against a fake IdP and a fake redirect without a live network.

use base64::Engine;
use elastane_protocol::{LoginHintDto, LoginHintsResponse};

use crate::credential::{BearerType, LoginSession, bearer_expiry, store_login_session};
use crate::oidc::{
    AuthCodeTransport, DeviceAuthorization, DeviceAuthorizationParams, DeviceFlowTransport, DeviceTokenParams,
    DeviceTokenStatus, HttpOidcClient, TokenExchangeParams, TokenResponse, build_authorize_url, generate_pkce,
    random_token,
};
use crate::{CliError, CliResult};

/// Scopes requested when the caller passes none. `offline_access` asks the IdP
/// for a refresh token so the session can be renewed without another browser
/// round trip; `openid` yields the ID token used for the identity label.
const DEFAULT_LOGIN_SCOPES: [&str; 4] = ["openid", "email", "profile", "offline_access"];

/// Arguments for `elastane login`.
///
/// Client config (issuer, client id, scopes, bearer type, audience) defaults from
/// the server's login-hints endpoint, so a current instance needs only
/// `--instance`. The flags below override the advertised values and are the
/// fallback for an older server that lacks the endpoint.
#[derive(Debug, clap::Args)]
pub(crate) struct LoginArgs {
    /// The elastane instance to authenticate against (e.g. https://elastane.corp).
    #[arg(long)]
    pub instance: String,

    /// The OIDC issuer URL. Its `.well-known/openid-configuration` is fetched to
    /// discover the authorize and token endpoints. Defaults from the server's
    /// advertised login hints; required only against a server that lacks them.
    #[arg(long)]
    pub issuer: Option<String>,

    /// The OAuth client id registered at the issuer for this CLI (a public,
    /// PKCE-only native-app client). Defaults from the server's advertised login
    /// hints; required only against a server that lacks them.
    #[arg(long)]
    pub client_id: Option<String>,

    /// A scope to request; repeat for several. Defaults to the server-advertised
    /// scopes, then to `openid email profile offline_access`.
    #[arg(long = "scope")]
    pub scope: Vec<String>,

    /// Which token to present to the server as the bearer: `access` or `id`. Use
    /// `id` for IdPs whose access tokens are opaque (e.g. Google). Defaults from
    /// the advertised hints, then to `access`.
    #[arg(long, value_enum)]
    pub bearer: Option<BearerType>,

    /// A provider-specific parameter to append to the authorize request, as
    /// `key=value`; repeat for several. Carries extras such as `hd`, `prompt`, or
    /// an explicit `resource`/`audience` without a provider branch in the flow.
    #[arg(long = "auth-param", value_parser = parse_auth_param)]
    pub auth_param: Vec<(String, String)>,

    /// Use the Device Authorization Grant instead of the loopback browser flow.
    /// Prints a verification URL and user code, then polls until you approve —
    /// the path for SSH sessions, containers, and headless hosts.
    #[arg(long)]
    pub device: bool,

    /// Bind the loopback redirect listener to this fixed port instead of an
    /// ephemeral one. Use it when the issuer requires an exact registered
    /// redirect URI. Ignored with `--device`.
    #[arg(long)]
    pub redirect_port: Option<u16>,
}

/// Parse an `--auth-param key=value` entry into its pair. Splits on the first
/// `=`, so a value may itself contain `=`. Rejects a missing `=` or an empty key.
fn parse_auth_param(raw: &str) -> Result<(String, String), String> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected key=value, got `{raw}`"))?;
    if key.is_empty() {
        return Err(format!("the parameter name is empty in `{raw}`"));
    }
    Ok((key.to_string(), value.to_string()))
}

/// The resolved, non-secret inputs a single login flow needs.
#[derive(Debug)]
struct FlowParams {
    issuer: String,
    client_id: String,
    discovery_url: String,
    scopes: Vec<String>,
    /// Which token to present as the bearer.
    bearer_type: BearerType,
    /// Provider-specific pairs appended to the authorize request.
    auth_params: Vec<(String, String)>,
}

/// The query parameters an OAuth redirect carries back to the loopback listener.
#[derive(Debug, Default, Clone)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// A source of the authorization-code redirect. In production this is the
/// loopback HTTP listener; tests supply a fake that yields a fixed callback.
#[async_trait::async_trait]
trait CodeReceiver: Send {
    /// The redirect URI the IdP must call back — encoded in the authorize URL.
    fn redirect_uri(&self) -> &str;
    /// Await the single redirect and return its parameters.
    async fn recv(self: Box<Self>) -> Result<CallbackParams, String>;
}

/// A failure encountered while running the login flow.
#[derive(Debug, thiserror::Error)]
enum LoginError {
    #[error(
        "{0} is required: the server advertised no login hints for it. Pass --issuer and \
         --client-id, or configure browser login on the server with `elastane idp set`."
    )]
    MissingConfig(&'static str),
    #[error("the server advertises multiple login issuers ({0}); pass --issuer to choose one")]
    AmbiguousIssuer(String),
    #[error("could not resolve issuer endpoints: {0}")]
    Discovery(String),
    #[error("could not build the authorization URL: {0}")]
    Authorize(String),
    #[error("the identity provider returned an error: {0}")]
    Idp(String),
    #[error("the issuer does not advertise a device authorization endpoint; use the browser flow (omit --device)")]
    DeviceUnsupported,
    #[error("could not start the device login: {0}")]
    DeviceAuthorize(String),
    #[error("device login timed out before it was approved; run `elastane login` again")]
    DeviceExpired,
    #[error("login callback did not complete: {0}")]
    Callback(String),
    #[error("callback state did not match; a login response was replayed or forged")]
    StateMismatch,
    #[error("token exchange failed: {0}")]
    Exchange(String),
    #[error("the token response carried no access token")]
    NoAccessToken,
    #[error("the token response carried no ID token; the issuer must return one for `--bearer id`")]
    NoIdToken,
    #[error("could not cache the login session: {0}")]
    Persist(String),
}

/// Entry point for `elastane login`. Bridges the sync CLI to the async flow.
pub(crate) fn run_login(args: LoginArgs) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Login {
        reason: format!("could not start the async runtime: {e}"),
    })?;
    runtime.block_on(run_login_async(args))
}

async fn run_login_async(args: LoginArgs) -> CliResult<()> {
    let instance = args.instance.trim_end_matches('/').to_string();

    // Best-effort: fetch the server-advertised login hints so a current instance
    // is zero-config. A missing endpoint or unreachable server yields `None`, and
    // resolution falls back to the local flags.
    let hints_fetcher = HttpHintsFetcher::new().map_err(|e| CliError::Login {
        reason: format!("could not build the hints client: {e}"),
    })?;
    let hints = hints_fetcher
        .fetch_hints(&instance)
        .await
        .map_err(|reason| CliError::Login { reason })?;

    let params = resolve_flow_params(&args, hints).map_err(|e| CliError::Login { reason: e.to_string() })?;

    let transport = HttpOidcClient::new().map_err(|e| CliError::Login {
        reason: format!("could not build the OAuth client: {e}"),
    })?;
    let persist = |session: &LoginSession| store_login_session(&instance, session);

    let outcome = if args.device {
        let clock = SystemDeviceClock;
        run_device_flow(&params, &transport, &clock, &print_device_prompt, &persist).await
    } else {
        let receiver = LoopbackReceiver::bind(args.redirect_port)
            .await
            .map_err(|reason| CliError::Login { reason })?;
        let receiver: Box<dyn CodeReceiver> = Box::new(receiver);
        let open_browser = |url: &str| {
            eprintln!("Opening your browser to finish signing in. If it does not open, visit:\n\n    {url}\n");
            spawn_browser(url);
        };
        let now = elastane_core::now_epoch_secs();
        run_login_flow(&params, &transport, receiver, &open_browser, now, &persist).await
    };

    match outcome {
        Ok(session) => {
            print_login_success(&instance, &session);
            Ok(())
        }
        Err(LoginError::Persist(reason)) => Err(CliError::Login {
            reason: format!(
                "{reason}. No keychain is available to cache the login session. Set \
                 ELASTANE_API_KEY or configure a credential command for this instance \
                 instead; there is no plaintext fallback."
            ),
        }),
        Err(other) => Err(CliError::Login {
            reason: other.to_string(),
        }),
    }
}

/// Merge the local flags with the server-advertised hints into the resolved
/// [`FlowParams`]. Local flags always win; the hints fill every value the caller
/// left unset. Pure so the precedence is unit-testable without a network.
fn resolve_flow_params(args: &LoginArgs, hints: Option<LoginHintsResponse>) -> Result<FlowParams, LoginError> {
    let advertised = hints.map(|h| h.issuers).unwrap_or_default();

    // Pick the advertised hint this login uses. `--issuer` selects it by value;
    // with no `--issuer`, a single advertised issuer is used and several are
    // ambiguous.
    let selected: Option<LoginHintDto> = match &args.issuer {
        Some(iss) => {
            let iss = iss.trim_end_matches('/');
            advertised.into_iter().find(|h| h.issuer.trim_end_matches('/') == iss)
        }
        None => {
            if advertised.len() > 1 {
                let names = advertised
                    .iter()
                    .map(|h| h.issuer.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(LoginError::AmbiguousIssuer(names));
            }
            advertised.into_iter().next()
        }
    };

    let issuer = args
        .issuer
        .clone()
        .or_else(|| selected.as_ref().map(|h| h.issuer.clone()))
        .ok_or(LoginError::MissingConfig("--issuer"))?;
    let issuer = issuer.trim_end_matches('/').to_string();

    let client_id = args
        .client_id
        .clone()
        .or_else(|| selected.as_ref().map(|h| h.client_id.clone()))
        .ok_or(LoginError::MissingConfig("--client-id"))?;

    // scopes: explicit flags, then advertised scopes, then the CLI default (which
    // includes `offline_access` so the session can refresh).
    let scopes = if !args.scope.is_empty() {
        args.scope.clone()
    } else {
        match selected.as_ref().map(|h| h.scopes.clone()).unwrap_or_default() {
            hint_scopes if !hint_scopes.is_empty() => hint_scopes,
            _ => DEFAULT_LOGIN_SCOPES.iter().map(|s| s.to_string()).collect(),
        }
    };

    // bearer: `--bearer`, then the advertised recommendation, then `access`.
    let bearer_type = args
        .bearer
        .or_else(|| selected.as_ref().and_then(|h| BearerType::from_wire(&h.bearer_type)))
        .unwrap_or_default();

    // Append an advertised audience as an authorize `audience` param only when the
    // caller passed no explicit `audience`/`resource` of their own.
    let mut auth_params = args.auth_param.clone();
    if let Some(audience) = selected.as_ref().and_then(|h| h.audience.clone()) {
        let has_explicit = auth_params.iter().any(|(k, _)| k == "audience" || k == "resource");
        if !has_explicit {
            auth_params.push(("audience".to_string(), audience));
        }
    }

    Ok(FlowParams {
        discovery_url: format!("{issuer}/.well-known/openid-configuration"),
        issuer,
        client_id,
        scopes,
        bearer_type,
        auth_params,
    })
}

/// A source of the server-advertised login hints. In production this is an HTTP
/// GET against the instance; tests supply a fake.
#[async_trait::async_trait]
trait HintsFetcher {
    /// Fetch the instance's advertised login hints. `Ok(None)` when the server has
    /// no such endpoint (older server) or is unreachable, so the caller falls back
    /// to local flags rather than failing.
    async fn fetch_hints(&self, instance_url: &str) -> Result<Option<LoginHintsResponse>, String>;
}

/// Production [`HintsFetcher`]: a redirect-disabled HTTP GET of
/// `{instance}/login/hints`, mirroring the SSRF-hardened OIDC client.
struct HttpHintsFetcher {
    client: reqwest::Client,
}

impl HttpHintsFetcher {
    fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl HintsFetcher for HttpHintsFetcher {
    async fn fetch_hints(&self, instance_url: &str) -> Result<Option<LoginHintsResponse>, String> {
        let url = format!("{}/login/hints", instance_url.trim_end_matches('/'));
        // An unreachable server (down, or a bare IdP URL) is not fatal: fall back
        // to flags. Only a 2xx with an unparsable body is surfaced as an error,
        // since that is a live-but-broken endpoint the operator should see.
        let resp = match self.client.get(&url).send().await {
            Ok(resp) => resp,
            Err(_) => return Ok(None),
        };
        if !resp.status().is_success() {
            return Ok(None);
        }
        let hints = resp
            .json::<LoginHintsResponse>()
            .await
            .map_err(|e| format!("the server returned malformed login hints: {e}"))?;
        Ok(Some(hints))
    }
}

/// The provider-agnostic core of the flow, with the network, browser, clock, and
/// keychain all injected so it can be exercised end to end in tests.
async fn run_login_flow(
    params: &FlowParams,
    transport: &dyn AuthCodeTransport,
    receiver: Box<dyn CodeReceiver>,
    open_browser: &dyn Fn(&str),
    now: i64,
    persist: &dyn Fn(&LoginSession) -> Result<(), String>,
) -> Result<LoginSession, LoginError> {
    let endpoints = transport
        .fetch_endpoints(&params.discovery_url)
        .await
        .map_err(|e| LoginError::Discovery(e.to_string()))?;

    let pkce = generate_pkce();
    let state = random_token();
    let nonce = random_token();
    let redirect_uri = receiver.redirect_uri().to_string();

    let authorize_url = build_authorize_url(
        &endpoints.authorization_endpoint,
        &params.client_id,
        &redirect_uri,
        &params.scopes,
        &state,
        &nonce,
        &pkce.challenge,
        &params.auth_params,
    )
    .map_err(|e| LoginError::Authorize(e.to_string()))?;

    open_browser(&authorize_url);

    let callback = receiver.recv().await.map_err(LoginError::Callback)?;
    if let Some(err) = callback.error {
        return Err(LoginError::Idp(err));
    }
    let code = callback
        .code
        .ok_or_else(|| LoginError::Callback("callback carried no authorization code".to_string()))?;
    let returned_state = callback
        .state
        .ok_or_else(|| LoginError::Callback("callback carried no state".to_string()))?;
    if returned_state != state {
        return Err(LoginError::StateMismatch);
    }

    let token = transport
        .exchange_code(TokenExchangeParams {
            token_endpoint: &endpoints.token_endpoint,
            code: &code,
            redirect_uri: &redirect_uri,
            client_id: &params.client_id,
            // Native-app clients are public PKCE clients; no client secret.
            client_secret: None,
            code_verifier: &pkce.verifier,
        })
        .await
        .map_err(|e| LoginError::Exchange(e.to_string()))?;

    let session = session_from_token(params, endpoints.token_endpoint, token, now)?;
    persist(&session).map_err(LoginError::Persist)?;
    Ok(session)
}

/// Turn a token-endpoint response into a cacheable [`LoginSession`], shared by the
/// loopback and device flows so session shape is defined once. The token for the
/// selected bearer mode is required; the other token, expiry, and the display
/// identity are best-effort from the response.
fn session_from_token(
    params: &FlowParams,
    token_endpoint: String,
    token: TokenResponse,
    now: i64,
) -> Result<LoginSession, LoginError> {
    // The token being presented must be present; the other is kept when offered.
    match params.bearer_type {
        BearerType::Access if token.access_token.is_none() => return Err(LoginError::NoAccessToken),
        BearerType::Id if token.id_token.is_none() => return Err(LoginError::NoIdToken),
        _ => {}
    }
    let expires_at = bearer_expiry(params.bearer_type, &token, now);
    let identity = token.id_token.as_deref().and_then(identity_from_id_token);
    Ok(LoginSession {
        issuer: params.issuer.clone(),
        client_id: params.client_id.clone(),
        token_endpoint,
        scopes: params.scopes.clone(),
        bearer_type: params.bearer_type,
        // Empty in ID-token mode when the IdP returns no access token; `bearer()`
        // reads the ID token in that case.
        access_token: token.access_token.unwrap_or_default(),
        id_token: token.id_token,
        refresh_token: token.refresh_token,
        token_type: token.token_type,
        expires_at,
        identity,
        obtained_at: now,
    })
}

/// The default seconds between device-code polls when the IdP omits `interval`
/// (RFC 8628 §3.5). Also the increment applied on a `slow_down` response.
const DEFAULT_DEVICE_POLL_INTERVAL: i64 = 5;

/// A clock and sleeper for the device polling loop, injected so tests drive the
/// loop deterministically without real waits.
#[async_trait::async_trait]
trait DeviceFlowClock: Send + Sync {
    fn now_epoch_secs(&self) -> i64;
    async fn sleep_secs(&self, secs: u64);
}

/// Production clock: the wall clock plus a real timer.
struct SystemDeviceClock;

#[async_trait::async_trait]
impl DeviceFlowClock for SystemDeviceClock {
    fn now_epoch_secs(&self) -> i64 {
        elastane_core::now_epoch_secs()
    }

    async fn sleep_secs(&self, secs: u64) {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
    }
}

/// The provider-agnostic core of the Device Authorization Grant (RFC 8628), with
/// the network, prompt, clock, and keychain injected so it runs end to end in
/// tests. It requests a device/user code, shows the user where to approve, then
/// polls the token endpoint until approval, denial, or the code's expiry.
async fn run_device_flow(
    params: &FlowParams,
    transport: &dyn DeviceFlowTransport,
    clock: &dyn DeviceFlowClock,
    print_prompt: &dyn Fn(&DeviceAuthorization),
    persist: &dyn Fn(&LoginSession) -> Result<(), String>,
) -> Result<LoginSession, LoginError> {
    let endpoints = transport
        .fetch_endpoints(&params.discovery_url)
        .await
        .map_err(|e| LoginError::Discovery(e.to_string()))?;
    let device_endpoint = endpoints
        .device_authorization_endpoint
        .as_deref()
        .ok_or(LoginError::DeviceUnsupported)?;

    let authorization = transport
        .authorize_device(DeviceAuthorizationParams {
            device_authorization_endpoint: device_endpoint,
            client_id: &params.client_id,
            scopes: &params.scopes,
            extra_params: &params.auth_params,
        })
        .await
        .map_err(|e| LoginError::DeviceAuthorize(e.to_string()))?;

    print_prompt(&authorization);

    // The user/device code is valid only until `deadline`; stop polling then.
    let deadline = clock.now_epoch_secs() + authorization.expires_in;
    let mut interval = authorization
        .interval
        .unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL)
        .max(DEFAULT_DEVICE_POLL_INTERVAL);

    let token = loop {
        clock.sleep_secs(interval as u64).await;
        if clock.now_epoch_secs() >= deadline {
            return Err(LoginError::DeviceExpired);
        }
        match transport
            .poll_device_token(DeviceTokenParams {
                token_endpoint: &endpoints.token_endpoint,
                device_code: &authorization.device_code,
                client_id: &params.client_id,
            })
            .await
            .map_err(|e| LoginError::Exchange(e.to_string()))?
        {
            DeviceTokenStatus::Complete(token) => break *token,
            DeviceTokenStatus::Pending => {}
            // Back off on the IdP's request to avoid a rate-limit rejection.
            DeviceTokenStatus::SlowDown => interval += DEFAULT_DEVICE_POLL_INTERVAL,
        }
    };

    let now = clock.now_epoch_secs();
    let session = session_from_token(params, endpoints.token_endpoint, token, now)?;
    persist(&session).map_err(LoginError::Persist)?;
    Ok(session)
}

/// Print the device-flow verification URL and user code to stderr so the user can
/// approve the sign-in from any browser.
fn print_device_prompt(auth: &DeviceAuthorization) {
    eprintln!(
        "To sign in, open this page in a browser:\n\n    {}\n",
        auth.verification_uri
    );
    eprintln!("and enter the code:\n\n    {}\n", auth.user_code);
    if let Some(complete) = &auth.verification_uri_complete {
        eprintln!("Or open this URL, which has the code filled in:\n\n    {complete}\n");
    }
    eprintln!("Waiting for you to approve the sign-in...");
}

/// Extract a display-only identity from an ID token's claims.
///
/// This decodes the token's payload without verifying its signature — the value
/// is used only to label the session, never for a trust decision (the server
/// validates the bearer). Prefers `email`, then `preferred_username`, then `sub`.
fn identity_from_id_token(id_token: &str) -> Option<String> {
    let payload_b64 = id_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    for key in ["email", "preferred_username", "sub"] {
        if let Some(value) = claims.get(key).and_then(|v| v.as_str()) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn print_login_success(instance: &str, session: &LoginSession) {
    eprintln!("Logged in to {instance}.");
    eprintln!("  issuer:   {}", session.issuer);
    if let Some(identity) = &session.identity {
        eprintln!("  identity: {identity}");
    }
    let bearer = match session.bearer_type {
        BearerType::Access => "access token",
        BearerType::Id => "ID token",
    };
    eprintln!("  bearer:   {bearer}");
    match session.expires_at {
        Some(exp) => eprintln!("  expires:  {exp} (epoch seconds)"),
        None => eprintln!("  expires:  unknown"),
    }
}

/// Best-effort launch of the system browser. Failure is ignored: the authorize
/// URL is always printed, so a headless user can open it by hand.
fn spawn_browser(url: &str) {
    let _ = browser_command()
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(target_os = "macos")]
fn browser_command() -> std::process::Command {
    std::process::Command::new("open")
}

#[cfg(target_os = "linux")]
fn browser_command() -> std::process::Command {
    std::process::Command::new("xdg-open")
}

#[cfg(target_os = "windows")]
fn browser_command() -> std::process::Command {
    let mut command = std::process::Command::new("cmd");
    command.args(["/C", "start", ""]);
    command
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn browser_command() -> std::process::Command {
    // No known opener on this platform; `true` accepts the URL arg and does nothing.
    std::process::Command::new("true")
}

/// The loopback HTTP listener that catches the OAuth redirect on `127.0.0.1`.
struct LoopbackReceiver {
    listener: tokio::net::TcpListener,
    redirect_uri: String,
}

impl LoopbackReceiver {
    /// Bind the listener. `port` pins a fixed port (for IdPs that require an
    /// exact registered redirect URI); `None` takes an ephemeral one.
    async fn bind(port: Option<u16>) -> Result<Self, String> {
        let addr = format!("127.0.0.1:{}", port.unwrap_or(0));
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|e| format!("could not bind the loopback redirect listener on {addr}: {e}"))?;
        let local = listener
            .local_addr()
            .map_err(|e| format!("could not read the loopback listener address: {e}"))?;
        let redirect_uri = format!("http://127.0.0.1:{}/callback", local.port());
        Ok(Self { listener, redirect_uri })
    }
}

#[async_trait::async_trait]
impl CodeReceiver for LoopbackReceiver {
    fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    async fn recv(self: Box<Self>) -> Result<CallbackParams, String> {
        let (mut stream, _) = self
            .listener
            .accept()
            .await
            .map_err(|e| format!("loopback redirect accept failed: {e}"))?;
        let request_line = read_request_line(&mut stream).await?;
        let params = parse_callback_query(&request_line)?;
        write_callback_response(&mut stream, &params).await?;
        Ok(params)
    }
}

/// Read the HTTP request line (the first CRLF-terminated line) from the stream.
async fn read_request_line(stream: &mut tokio::net::TcpStream) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("loopback redirect read failed: {e}"))?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            return Ok(String::from_utf8_lossy(&buf[..pos]).into_owned());
        }
        // Guard against an unbounded read from a misbehaving client.
        if buf.len() > 8192 {
            break;
        }
    }
    Err("did not receive a complete redirect request".to_string())
}

/// Parse `code`/`state`/`error` from an HTTP request line's target query string.
fn parse_callback_query(request_line: &str) -> Result<CallbackParams, String> {
    let target = request_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed HTTP request line from the redirect".to_string())?;
    // The target is an origin-form path like `/callback?code=…&state=…`; give it
    // a dummy authority so it parses as an absolute URL whose query we can read.
    let url = reqwest::Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|e| format!("could not parse the redirect URL: {e}"))?;
    let mut params = CallbackParams::default();
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => params.code = Some(value.into_owned()),
            "state" => params.state = Some(value.into_owned()),
            "error" => params.error = Some(value.into_owned()),
            _ => {}
        }
    }
    Ok(params)
}

/// Send a small HTML page back to the browser so the user knows to return.
async fn write_callback_response(stream: &mut tokio::net::TcpStream, params: &CallbackParams) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let body = if params.error.is_some() {
        "<!doctype html><title>Login failed</title><h1>Login failed</h1>\
         <p>Return to your terminal for details.</p>"
    } else {
        "<!doctype html><title>Login complete</title><h1>Login complete</h1>\
         <p>You can close this tab and return to your terminal.</p>"
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|e| format!("loopback redirect response write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("loopback redirect response flush failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::{DeviceAuthorizer, DeviceTokenPoller, OidcEndpoints, TokenResponse};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    fn fake_id_token(payload: serde_json::Value) -> String {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"none"}"#);
        let claims = engine.encode(serde_json::to_vec(&payload).unwrap());
        format!("{header}.{claims}.")
    }

    struct FakeTransport {
        endpoints: OidcEndpoints,
        token: TokenResponse,
        seen: Mutex<Option<SeenExchange>>,
    }

    #[derive(Clone)]
    struct SeenExchange {
        code: String,
        redirect_uri: String,
        client_id: String,
        code_verifier: String,
    }

    #[async_trait::async_trait]
    impl crate::oidc::DiscoveryProvider for FakeTransport {
        async fn fetch_endpoints(&self, _discovery_url: &str) -> Result<OidcEndpoints, crate::oidc::OidcError> {
            Ok(self.endpoints.clone())
        }
    }

    #[async_trait::async_trait]
    impl crate::oidc::TokenExchanger for FakeTransport {
        async fn exchange_code(
            &self,
            params: TokenExchangeParams<'_>,
        ) -> Result<TokenResponse, crate::oidc::OidcError> {
            *self.seen.lock().unwrap() = Some(SeenExchange {
                code: params.code.to_string(),
                redirect_uri: params.redirect_uri.to_string(),
                client_id: params.client_id.to_string(),
                code_verifier: params.code_verifier.to_string(),
            });
            Ok(self.token.clone())
        }
    }

    struct FakeReceiver {
        redirect_uri: String,
        code: Option<String>,
        error: Option<String>,
        // When set, `recv` returns this state; otherwise it echoes whatever the
        // browser opener captured — i.e. the real state the flow generated.
        state_override: Option<String>,
        state_cell: Arc<Mutex<Option<String>>>,
    }

    #[async_trait::async_trait]
    impl CodeReceiver for FakeReceiver {
        fn redirect_uri(&self) -> &str {
            &self.redirect_uri
        }
        async fn recv(self: Box<Self>) -> Result<CallbackParams, String> {
            let state = self
                .state_override
                .clone()
                .or_else(|| self.state_cell.lock().unwrap().clone());
            Ok(CallbackParams {
                code: self.code.clone(),
                state,
                error: self.error.clone(),
            })
        }
    }

    fn token_response() -> TokenResponse {
        TokenResponse {
            id_token: Some(fake_id_token(serde_json::json!({ "email": "user@example.com" }))),
            access_token: Some("acc-token".to_string()),
            refresh_token: Some("ref-token".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
        }
    }

    fn endpoints() -> OidcEndpoints {
        OidcEndpoints {
            authorization_endpoint: "https://idp.example.com/authorize".to_string(),
            token_endpoint: "https://idp.example.com/token".to_string(),
            device_authorization_endpoint: Some("https://idp.example.com/device".to_string()),
            revocation_endpoint: Some("https://idp.example.com/revoke".to_string()),
        }
    }

    fn params() -> FlowParams {
        FlowParams {
            issuer: "https://idp.example.com".to_string(),
            client_id: "cli-client".to_string(),
            discovery_url: "https://idp.example.com/.well-known/openid-configuration".to_string(),
            scopes: vec!["openid".to_string(), "offline_access".to_string()],
            bearer_type: BearerType::Access,
            auth_params: Vec::new(),
        }
    }

    /// A `LoginArgs` with only `--instance` set — the zero-flag case.
    fn bare_args() -> LoginArgs {
        LoginArgs {
            instance: "https://elastane.corp".to_string(),
            issuer: None,
            client_id: None,
            scope: Vec::new(),
            bearer: None,
            auth_param: Vec::new(),
            device: false,
            redirect_port: None,
        }
    }

    fn hint(issuer: &str, client_id: &str) -> LoginHintDto {
        LoginHintDto {
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            scopes: vec!["openid".to_string(), "email".to_string()],
            bearer_type: "id".to_string(),
            audience: Some("https://elastane.corp/api".to_string()),
        }
    }

    #[test]
    fn resolve_uses_hints_when_no_flags() {
        let hints = LoginHintsResponse {
            issuers: vec![hint("https://idp.corp", "advertised-client")],
        };
        let resolved = resolve_flow_params(&bare_args(), Some(hints)).unwrap();
        assert_eq!(resolved.issuer, "https://idp.corp");
        assert_eq!(resolved.client_id, "advertised-client");
        assert_eq!(resolved.scopes, vec!["openid", "email"]);
        assert_eq!(resolved.bearer_type, BearerType::Id);
        assert_eq!(
            resolved.auth_params,
            vec![("audience".to_string(), "https://elastane.corp/api".to_string())]
        );
    }

    #[test]
    fn resolve_flags_override_hints() {
        let hints = LoginHintsResponse {
            issuers: vec![hint("https://idp.corp", "advertised-client")],
        };
        let args = LoginArgs {
            issuer: Some("https://idp.corp".to_string()),
            client_id: Some("flag-client".to_string()),
            scope: vec!["custom".to_string()],
            bearer: Some(BearerType::Access),
            ..bare_args()
        };
        let resolved = resolve_flow_params(&args, Some(hints)).unwrap();
        assert_eq!(resolved.client_id, "flag-client");
        assert_eq!(resolved.scopes, vec!["custom"]);
        assert_eq!(resolved.bearer_type, BearerType::Access);
    }

    #[test]
    fn resolve_falls_back_to_default_scopes_when_hint_scopes_empty() {
        let mut h = hint("https://idp.corp", "c");
        h.scopes = Vec::new();
        h.audience = None;
        let hints = LoginHintsResponse { issuers: vec![h] };
        let resolved = resolve_flow_params(&bare_args(), Some(hints)).unwrap();
        assert_eq!(resolved.scopes, vec!["openid", "email", "profile", "offline_access"]);
    }

    #[test]
    fn resolve_without_hints_or_flags_errors() {
        let err = resolve_flow_params(&bare_args(), None).unwrap_err();
        assert!(matches!(err, LoginError::MissingConfig("--issuer")));
    }

    #[test]
    fn resolve_with_flags_but_no_hints_succeeds() {
        let args = LoginArgs {
            issuer: Some("https://idp.corp/".to_string()),
            client_id: Some("flag-client".to_string()),
            ..bare_args()
        };
        let resolved = resolve_flow_params(&args, None).unwrap();
        // Trailing slash trimmed; default scopes applied; bearer defaults to access.
        assert_eq!(resolved.issuer, "https://idp.corp");
        assert_eq!(resolved.client_id, "flag-client");
        assert_eq!(resolved.bearer_type, BearerType::Access);
        assert!(resolved.auth_params.is_empty());
    }

    #[test]
    fn resolve_multiple_issuers_without_flag_is_ambiguous() {
        let hints = LoginHintsResponse {
            issuers: vec![hint("https://a.corp", "a"), hint("https://b.corp", "b")],
        };
        let err = resolve_flow_params(&bare_args(), Some(hints)).unwrap_err();
        assert!(matches!(err, LoginError::AmbiguousIssuer(_)));
    }

    #[test]
    fn resolve_selects_advertised_issuer_by_flag() {
        let hints = LoginHintsResponse {
            issuers: vec![hint("https://a.corp", "client-a"), hint("https://b.corp", "client-b")],
        };
        let args = LoginArgs {
            issuer: Some("https://b.corp".to_string()),
            ..bare_args()
        };
        let resolved = resolve_flow_params(&args, Some(hints)).unwrap();
        assert_eq!(resolved.issuer, "https://b.corp");
        assert_eq!(resolved.client_id, "client-b");
    }

    #[test]
    fn resolve_does_not_inject_audience_when_user_set_one() {
        let hints = LoginHintsResponse {
            issuers: vec![hint("https://idp.corp", "c")],
        };
        let args = LoginArgs {
            auth_param: vec![("resource".to_string(), "urn:mine".to_string())],
            ..bare_args()
        };
        let resolved = resolve_flow_params(&args, Some(hints)).unwrap();
        // Only the user's own param survives; the advertised audience is not added.
        assert_eq!(
            resolved.auth_params,
            vec![("resource".to_string(), "urn:mine".to_string())]
        );
    }

    #[tokio::test]
    async fn flow_stores_session_from_a_successful_exchange() {
        let now = 1_700_000_000;
        let captured_state: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let opener_cell = captured_state.clone();
        let open_browser = move |url: &str| {
            let parsed = reqwest::Url::parse(url).unwrap();
            let state = parsed
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned());
            *opener_cell.lock().unwrap() = state;
        };

        let receiver = Box::new(FakeReceiver {
            redirect_uri: "http://127.0.0.1:12345/callback".to_string(),
            code: Some("auth-code-123".to_string()),
            error: None,
            state_override: None,
            state_cell: captured_state.clone(),
        });

        let transport = FakeTransport {
            endpoints: endpoints(),
            token: token_response(),
            seen: Mutex::new(None),
        };

        let stored: Arc<Mutex<Option<LoginSession>>> = Arc::new(Mutex::new(None));
        let sink = stored.clone();
        let persist = move |session: &LoginSession| {
            *sink.lock().unwrap() = Some(session.clone());
            Ok(())
        };

        let session = run_login_flow(&params(), &transport, receiver, &open_browser, now, &persist)
            .await
            .unwrap();

        assert_eq!(session.access_token, "acc-token");
        assert_eq!(session.refresh_token.as_deref(), Some("ref-token"));
        assert_eq!(session.expires_at, Some(now + 3600));
        assert_eq!(session.identity.as_deref(), Some("user@example.com"));
        assert_eq!(session.token_endpoint, "https://idp.example.com/token");
        assert_eq!(session.obtained_at, now);

        // The exchange saw the real code, redirect URI, client id, and a PKCE verifier.
        let seen = transport.seen.lock().unwrap().clone().unwrap();
        assert_eq!(seen.code, "auth-code-123");
        assert_eq!(seen.redirect_uri, "http://127.0.0.1:12345/callback");
        assert_eq!(seen.client_id, "cli-client");
        assert!(!seen.code_verifier.is_empty());

        // The session was handed to the persist sink.
        assert_eq!(stored.lock().unwrap().as_ref().unwrap().access_token, "acc-token");
    }

    #[test]
    fn parse_auth_param_splits_on_the_first_equals() {
        assert_eq!(
            parse_auth_param("hd=corp.example.com").unwrap(),
            ("hd".to_string(), "corp.example.com".to_string())
        );
        // The value may itself contain `=`.
        assert_eq!(
            parse_auth_param("resource=https://api/?a=b").unwrap(),
            ("resource".to_string(), "https://api/?a=b".to_string())
        );
        // An empty value is allowed.
        assert_eq!(
            parse_auth_param("prompt=").unwrap(),
            ("prompt".to_string(), String::new())
        );
    }

    #[test]
    fn parse_auth_param_rejects_malformed_entries() {
        assert!(parse_auth_param("noequals").is_err());
        assert!(parse_auth_param("=novalue").is_err());
    }

    #[tokio::test]
    async fn flow_appends_auth_params_to_the_authorize_url() {
        let captured_url: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let url_cell = captured_url.clone();
        let open_browser = move |url: &str| {
            *url_cell.lock().unwrap() = Some(url.to_string());
        };
        let receiver = Box::new(FakeReceiver {
            redirect_uri: "http://127.0.0.1:12345/callback".to_string(),
            code: Some("auth-code".to_string()),
            error: None,
            state_override: None,
            state_cell: Arc::new(Mutex::new(None)),
        });
        let transport = FakeTransport {
            endpoints: endpoints(),
            token: token_response(),
            seen: Mutex::new(None),
        };
        let persist = |_: &LoginSession| Ok(());

        let mut flow_params = params();
        flow_params.auth_params = vec![
            ("hd".to_string(), "corp.example.com".to_string()),
            ("prompt".to_string(), "consent".to_string()),
        ];
        // The authorize URL is built and handed to the opener before the callback
        // is read, so the outcome (a state mismatch here) does not matter — the
        // opener has already captured the URL carrying the appended params.
        let _ = run_login_flow(
            &flow_params,
            &transport,
            receiver,
            &open_browser,
            1_700_000_000,
            &persist,
        )
        .await;

        let url = captured_url.lock().unwrap().clone().expect("browser opener saw a URL");
        let parsed = reqwest::Url::parse(&url).unwrap();
        let query: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(query.get("hd").map(String::as_str), Some("corp.example.com"));
        assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
    }

    #[tokio::test]
    async fn flow_in_id_mode_presents_the_id_token_and_tracks_its_expiry() {
        let now = 1_700_000_000;
        let captured_state: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let opener_cell = captured_state.clone();
        let open_browser = move |url: &str| {
            let parsed = reqwest::Url::parse(url).unwrap();
            let state = parsed
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned());
            *opener_cell.lock().unwrap() = state;
        };
        let receiver = Box::new(FakeReceiver {
            redirect_uri: "http://127.0.0.1:12345/callback".to_string(),
            code: Some("auth-code".to_string()),
            error: None,
            state_override: None,
            state_cell: captured_state.clone(),
        });
        // An ID token carrying its own `exp`, distinct from `expires_in`.
        let id_token = fake_id_token(serde_json::json!({ "email": "user@example.com", "exp": now + 900 }));
        let token = TokenResponse {
            id_token: Some(id_token.clone()),
            access_token: Some("acc-token".to_string()),
            refresh_token: Some("ref-token".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_in: Some(3600),
        };
        let transport = FakeTransport {
            endpoints: endpoints(),
            token,
            seen: Mutex::new(None),
        };
        let persist = |_: &LoginSession| Ok(());

        let mut flow_params = params();
        flow_params.bearer_type = BearerType::Id;

        let session = run_login_flow(&flow_params, &transport, receiver, &open_browser, now, &persist)
            .await
            .unwrap();

        assert_eq!(session.bearer_type, BearerType::Id);
        // The presented bearer is the ID token, not the access token.
        assert_eq!(session.bearer(), Some(id_token.as_str()));
        // Expiry follows the ID token's `exp`, not `now + expires_in`.
        assert_eq!(session.expires_at, Some(now + 900));
    }

    #[tokio::test]
    async fn flow_rejects_a_mismatched_state() {
        let receiver = Box::new(FakeReceiver {
            redirect_uri: "http://127.0.0.1:12345/callback".to_string(),
            code: Some("auth-code-123".to_string()),
            error: None,
            state_override: Some("forged-state".to_string()),
            state_cell: Arc::new(Mutex::new(None)),
        });
        let transport = FakeTransport {
            endpoints: endpoints(),
            token: token_response(),
            seen: Mutex::new(None),
        };
        let open_browser = |_: &str| {};
        let persist = |_: &LoginSession| Ok(());

        let err = run_login_flow(&params(), &transport, receiver, &open_browser, 0, &persist)
            .await
            .unwrap_err();
        assert!(matches!(err, LoginError::StateMismatch), "got {err:?}");
        // A forged callback must never reach the token endpoint.
        assert!(transport.seen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn flow_surfaces_an_idp_error_from_the_callback() {
        let receiver = Box::new(FakeReceiver {
            redirect_uri: "http://127.0.0.1:12345/callback".to_string(),
            code: None,
            error: Some("access_denied".to_string()),
            state_override: None,
            state_cell: Arc::new(Mutex::new(None)),
        });
        let transport = FakeTransport {
            endpoints: endpoints(),
            token: token_response(),
            seen: Mutex::new(None),
        };
        let open_browser = |_: &str| {};
        let persist = |_: &LoginSession| Ok(());

        let err = run_login_flow(&params(), &transport, receiver, &open_browser, 0, &persist)
            .await
            .unwrap_err();
        assert!(
            matches!(err, LoginError::Idp(ref reason) if reason == "access_denied"),
            "got {err:?}"
        );
    }

    #[test]
    fn identity_prefers_email_then_username_then_sub() {
        let email = fake_id_token(serde_json::json!({ "email": "e@x.com", "sub": "s" }));
        assert_eq!(identity_from_id_token(&email).as_deref(), Some("e@x.com"));

        let username = fake_id_token(serde_json::json!({ "preferred_username": "u", "sub": "s" }));
        assert_eq!(identity_from_id_token(&username).as_deref(), Some("u"));

        let sub = fake_id_token(serde_json::json!({ "sub": "s" }));
        assert_eq!(identity_from_id_token(&sub).as_deref(), Some("s"));

        let none = fake_id_token(serde_json::json!({ "unrelated": "x" }));
        assert_eq!(identity_from_id_token(&none), None);
        assert_eq!(identity_from_id_token("not-a-jwt"), None);
    }

    #[test]
    fn parse_callback_query_reads_code_and_state() {
        let params = parse_callback_query("GET /callback?code=abc&state=xyz HTTP/1.1").unwrap();
        assert_eq!(params.code.as_deref(), Some("abc"));
        assert_eq!(params.state.as_deref(), Some("xyz"));
        assert!(params.error.is_none());

        let err = parse_callback_query("GET /callback?error=denied HTTP/1.1").unwrap();
        assert_eq!(err.error.as_deref(), Some("denied"));
    }

    #[tokio::test]
    async fn loopback_receiver_captures_the_redirect() {
        let receiver = LoopbackReceiver::bind(None).await.unwrap();
        let redirect = receiver.redirect_uri().to_string();
        assert!(redirect.starts_with("http://127.0.0.1:"));
        let port = reqwest::Url::parse(&redirect).unwrap().port().unwrap();

        let client = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream
                .write_all(b"GET /callback?code=abc&state=xyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });

        let params = Box::new(receiver).recv().await.unwrap();
        assert_eq!(params.code.as_deref(), Some("abc"));
        assert_eq!(params.state.as_deref(), Some("xyz"));

        let response = client.await.unwrap();
        assert!(response.contains("200 OK"), "got {response}");
        assert!(response.contains("Login complete"), "got {response}");
    }

    /// One scripted outcome for a device-code poll.
    enum PollScript {
        Pending,
        SlowDown,
        Complete(TokenResponse),
        /// A terminal IdP error (e.g. `access_denied`), surfaced as an `OidcError`.
        Failed(String),
    }

    /// A fake device-flow transport: canned endpoints and authorization, plus a
    /// queue of poll outcomes consumed one per poll.
    struct DeviceFakeTransport {
        endpoints: OidcEndpoints,
        authorization: DeviceAuthorization,
        polls: Mutex<VecDeque<PollScript>>,
        seen_authorize: Mutex<Option<SeenAuthorize>>,
    }

    /// The `(endpoint, client id, extra params)` of the last authorization request.
    type SeenAuthorize = (String, String, Vec<(String, String)>);

    #[async_trait::async_trait]
    impl crate::oidc::DiscoveryProvider for DeviceFakeTransport {
        async fn fetch_endpoints(&self, _discovery_url: &str) -> Result<OidcEndpoints, crate::oidc::OidcError> {
            Ok(self.endpoints.clone())
        }
    }

    #[async_trait::async_trait]
    impl DeviceAuthorizer for DeviceFakeTransport {
        async fn authorize_device(
            &self,
            params: DeviceAuthorizationParams<'_>,
        ) -> Result<DeviceAuthorization, crate::oidc::OidcError> {
            *self.seen_authorize.lock().unwrap() = Some((
                params.device_authorization_endpoint.to_string(),
                params.client_id.to_string(),
                params.extra_params.to_vec(),
            ));
            Ok(self.authorization.clone())
        }
    }

    #[async_trait::async_trait]
    impl DeviceTokenPoller for DeviceFakeTransport {
        async fn poll_device_token(
            &self,
            _params: DeviceTokenParams<'_>,
        ) -> Result<DeviceTokenStatus, crate::oidc::OidcError> {
            let next = self
                .polls
                .lock()
                .unwrap()
                .pop_front()
                .expect("polled more times than scripted");
            match next {
                PollScript::Pending => Ok(DeviceTokenStatus::Pending),
                PollScript::SlowDown => Ok(DeviceTokenStatus::SlowDown),
                PollScript::Complete(token) => Ok(DeviceTokenStatus::Complete(Box::new(token))),
                PollScript::Failed(reason) => Err(crate::oidc::OidcError::Validation(reason)),
            }
        }
    }

    /// A fake clock that never really sleeps: it records each requested duration
    /// and advances its own `now` by it, so a poll deadline is reached in tests
    /// without wall-clock waits.
    struct FakeClock {
        now: Mutex<i64>,
        slept: Mutex<Vec<u64>>,
    }

    impl FakeClock {
        fn new(now: i64) -> Self {
            Self {
                now: Mutex::new(now),
                slept: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl DeviceFlowClock for FakeClock {
        fn now_epoch_secs(&self) -> i64 {
            *self.now.lock().unwrap()
        }
        async fn sleep_secs(&self, secs: u64) {
            self.slept.lock().unwrap().push(secs);
            *self.now.lock().unwrap() += secs as i64;
        }
    }

    fn device_authorization(expires_in: i64, interval: Option<i64>) -> DeviceAuthorization {
        DeviceAuthorization {
            device_code: "device-code-abc".to_string(),
            user_code: "WDJB-MJHT".to_string(),
            verification_uri: "https://idp.example.com/device".to_string(),
            verification_uri_complete: None,
            expires_in,
            interval,
        }
    }

    fn no_prompt(_: &DeviceAuthorization) {}

    #[tokio::test]
    async fn device_flow_stores_session_after_pending_polls() {
        let now = 1_700_000_000;
        let transport = DeviceFakeTransport {
            endpoints: endpoints(),
            authorization: device_authorization(600, None),
            polls: Mutex::new(VecDeque::from([
                PollScript::Pending,
                PollScript::Pending,
                PollScript::Complete(token_response()),
            ])),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(now);
        let stored: Arc<Mutex<Option<LoginSession>>> = Arc::new(Mutex::new(None));
        let sink = stored.clone();
        let persist = move |session: &LoginSession| {
            *sink.lock().unwrap() = Some(session.clone());
            Ok(())
        };

        let session = run_device_flow(&params(), &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap();

        assert_eq!(session.access_token, "acc-token");
        assert_eq!(session.refresh_token.as_deref(), Some("ref-token"));
        assert_eq!(session.identity.as_deref(), Some("user@example.com"));
        // Three 5s sleeps ran before the completing poll; obtained_at is the clock
        // after those, and the expiry is derived from that same instant.
        assert_eq!(*clock.slept.lock().unwrap(), vec![5, 5, 5]);
        assert_eq!(session.obtained_at, now + 15);
        assert_eq!(session.expires_at, Some(now + 15 + 3600));

        // The device authorize call saw the discovered endpoint and client id.
        let seen = transport.seen_authorize.lock().unwrap().clone().unwrap();
        assert_eq!(seen.0, "https://idp.example.com/device");
        assert_eq!(seen.1, "cli-client");
        assert_eq!(stored.lock().unwrap().as_ref().unwrap().access_token, "acc-token");
    }

    #[tokio::test]
    async fn device_flow_appends_auth_params_to_the_authorization_request() {
        let transport = DeviceFakeTransport {
            endpoints: endpoints(),
            authorization: device_authorization(600, None),
            polls: Mutex::new(VecDeque::from([PollScript::Complete(token_response())])),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(0);
        let persist = |_: &LoginSession| Ok(());

        let mut flow_params = params();
        flow_params.auth_params = vec![("audience".to_string(), "https://api.example.com".to_string())];

        run_device_flow(&flow_params, &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap();

        // The device authorization request carried the appended pass-through param.
        let seen = transport.seen_authorize.lock().unwrap().clone().unwrap();
        assert_eq!(
            seen.2,
            vec![("audience".to_string(), "https://api.example.com".to_string())]
        );
    }

    #[tokio::test]
    async fn device_flow_backs_off_on_slow_down() {
        let transport = DeviceFakeTransport {
            endpoints: endpoints(),
            authorization: device_authorization(600, Some(5)),
            polls: Mutex::new(VecDeque::from([
                PollScript::SlowDown,
                PollScript::Pending,
                PollScript::Complete(token_response()),
            ])),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(0);
        let persist = |_: &LoginSession| Ok(());

        run_device_flow(&params(), &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap();

        // The first poll (after a 5s wait) returns slow_down, lengthening the
        // interval to 10s for the remaining polls.
        assert_eq!(*clock.slept.lock().unwrap(), vec![5, 10, 10]);
    }

    #[tokio::test]
    async fn device_flow_times_out_when_the_code_expires() {
        let transport = DeviceFakeTransport {
            endpoints: endpoints(),
            authorization: device_authorization(12, Some(5)),
            polls: Mutex::new(VecDeque::from([PollScript::Pending, PollScript::Pending])),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(0);
        let persist = |_: &LoginSession| Ok(());

        let err = run_device_flow(&params(), &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap_err();
        assert!(matches!(err, LoginError::DeviceExpired), "got {err:?}");
    }

    #[tokio::test]
    async fn device_flow_surfaces_a_denied_login() {
        let transport = DeviceFakeTransport {
            endpoints: endpoints(),
            authorization: device_authorization(600, Some(5)),
            polls: Mutex::new(VecDeque::from([PollScript::Failed(
                "the login request was denied at the identity provider".to_string(),
            )])),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(0);
        let persist = |_: &LoginSession| Ok(());

        let err = run_device_flow(&params(), &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap_err();
        assert!(
            matches!(err, LoginError::Exchange(ref reason) if reason.contains("denied")),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn device_flow_errors_without_a_device_endpoint() {
        let mut endpoints = endpoints();
        endpoints.device_authorization_endpoint = None;
        let transport = DeviceFakeTransport {
            endpoints,
            authorization: device_authorization(600, None),
            polls: Mutex::new(VecDeque::new()),
            seen_authorize: Mutex::new(None),
        };
        let clock = FakeClock::new(0);
        let persist = |_: &LoginSession| Ok(());

        let err = run_device_flow(&params(), &transport, &clock, &no_prompt, &persist)
            .await
            .unwrap_err();
        assert!(matches!(err, LoginError::DeviceUnsupported), "got {err:?}");
    }
}
