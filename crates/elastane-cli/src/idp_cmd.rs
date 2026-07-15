use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};

use elastane_core::OidcIssuerRecord;
use elastane_protocol::{
    AdminIdpDeleteRequest, AdminIdpDeleteResponse, AdminIdpGetRequest, AdminIdpGetResponse, AdminIdpListResponse,
    AdminIdpRevocationsResponse, AdminIdpRevokeRequest, AdminIdpRevokeResponse, AdminIdpSetRequest,
    AdminIdpSetResponse, IdpAttributeClaimDto, IdpIssuerDto, IdpPrincipalTypeRuleDto, IdpRevocationDto,
};

use crate::oidc::IssuerConfig;
use crate::transport::{AdminTarget, Transport, connect_admin_transport, open_existing, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

/// Which token claim becomes the authenticated identity.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum IdentityClaimArg {
    /// `email` (requires `email_verified=true`; stored as-is).
    Email,
    /// `sub` (stored issuer-qualified as `{iss}#{sub}`).
    Sub,
    /// `preferred_username` (stored issuer-qualified).
    PreferredUsername,
}

impl IdentityClaimArg {
    fn as_claim(self) -> &'static str {
        match self {
            IdentityClaimArg::Email => "email",
            IdentityClaimArg::Sub => "sub",
            IdentityClaimArg::PreferredUsername => "preferred_username",
        }
    }
}

#[derive(Debug, Subcommand)]
// The `Set` variant carries the full issuer trust config (many optional flags),
// so it is larger than the lookup/revoke variants. This is a one-shot CLI parse
// tree built once, so the size spread does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum IdpAction {
    /// Register or replace an issuer's trust configuration (e.g.,
    /// `idp set https://idp.example.com --discovery-url ... --audience elastane`).
    Set {
        /// Database directory path (local escape hatch; conflicts with --instance).
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,

        /// Path to .elastane.toml for instance resolution.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,

        /// The expected `iss` claim value; also the config key.
        issuer: String,

        /// OIDC discovery document URL (`.../.well-known/openid-configuration`).
        #[arg(long, conflicts_with_all = ["jwks_url", "introspection_url"])]
        discovery_url: Option<String>,

        /// Direct JWKS document URL.
        #[arg(long, conflicts_with = "introspection_url")]
        jwks_url: Option<String>,

        /// RFC 7662 introspection endpoint URL. Selects introspection validation
        /// for opaque tokens instead of local JWT signature verification.
        #[arg(long)]
        introspection_url: Option<String>,

        /// Client identifier presented to the introspection endpoint (HTTP Basic).
        #[arg(long, requires = "introspection_url")]
        introspection_client_id: Option<String>,

        /// Name of the environment variable holding the introspection client
        /// secret. The secret itself is never stored on disk.
        #[arg(long, requires = "introspection_url")]
        introspection_client_secret_env: Option<String>,

        /// Upper bound, in seconds, on caching an introspection response.
        #[arg(long, requires = "introspection_url")]
        introspection_cache_max_secs: Option<u64>,

        /// Accepted `aud` value (repeatable).
        #[arg(long = "audience")]
        audiences: Vec<String>,

        /// Do not require an `aud` claim (relaxes the secure default).
        #[arg(long)]
        no_audience_required: bool,

        /// Accepted asymmetric signing algorithm (repeatable; defaults to RS256).
        #[arg(long = "algorithm")]
        algorithms: Vec<String>,

        /// Tolerated clock skew, in seconds.
        #[arg(long, default_value_t = crate::oidc::DEFAULT_LEEWAY_SECS)]
        leeway_secs: u64,

        /// Which claim becomes the identity.
        #[arg(long, value_enum, default_value_t = IdentityClaimArg::Email)]
        identity_claim: IdentityClaimArg,

        /// Principal-type elevation rule `claim=value:type` (repeatable), e.g.
        /// `roles=elastane-admin:admin`.
        #[arg(long = "principal-type-rule")]
        principal_type_rules: Vec<String>,

        /// Allow-listed attribute claim `name[:delimiter]` (repeatable), e.g.
        /// `groups` or `scope:` with a space delimiter.
        #[arg(long = "attribute-claim")]
        attribute_claims: Vec<String>,

        /// Hard maximum accepted token lifetime, in seconds. A token whose
        /// `exp - iat` exceeds this is rejected. Omit for no cap.
        #[arg(long)]
        max_token_lifetime_secs: Option<u64>,

        /// OAuth client id enabling browser (Authorization Code) login for this
        /// issuer. Requires --discovery-url. Omit to disable browser login.
        #[arg(long, requires = "discovery_url")]
        client_id: Option<String>,

        /// Name of the environment variable holding the browser-login client
        /// secret. The secret itself is never stored on disk. Omit for a public
        /// (PKCE-only) client.
        #[arg(long, requires = "client_id")]
        client_secret_env: Option<String>,

        /// Absolute redirect URL registered at the IdP (the server's
        /// `…/ui/callback`). Omit to derive it from the request origin.
        #[arg(long, requires = "client_id")]
        redirect_url: Option<String>,

        /// OAuth scope requested during browser login (repeatable). Omit to use
        /// the default `openid email profile`.
        #[arg(long = "scope", requires = "client_id")]
        scopes: Vec<String>,

        /// Recommended bearer for `elastane login` against this issuer: `access`
        /// (default) or `id`. Advertised by the login-hints endpoint so the CLI is
        /// zero-config even for an IdP whose access tokens are opaque (e.g. Google).
        #[arg(long = "login-bearer", value_enum, requires = "client_id")]
        login_bearer: Option<crate::credential::BearerType>,
    },

    /// Show one issuer's trust configuration.
    Get {
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(short, long)]
        instance: Option<String>,
        /// The issuer to show.
        issuer: String,
    },

    /// List all configured issuers.
    List {
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Remove an issuer's trust configuration.
    Delete {
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(short, long)]
        instance: Option<String>,
        /// The issuer to remove.
        issuer: String,
    },

    /// Revoke a still-valid token by its `jti`, adding it to the denylist.
    Revoke {
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(short, long)]
        instance: Option<String>,
        /// The issuer (`iss`) that minted the token.
        issuer: String,
        /// The token's `jti` claim.
        jti: String,
        /// Epoch seconds after which the denylist entry may be reclaimed; pass
        /// the token's `exp`. Defaults to the issuer's max lifetime (or 24h).
        #[arg(long)]
        expires_at: Option<i64>,
        /// Optional note recorded with the revocation.
        #[arg(long)]
        reason: Option<String>,
    },

    /// List active (not-yet-expired) token revocations.
    Revocations {
        #[arg(long, conflicts_with = "instance")]
        db_dir: Option<PathBuf>,
        #[arg(short, long)]
        project: Option<PathBuf>,
        #[arg(short, long)]
        instance: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub(crate) fn run_idp(action: IdpAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_idp_async(action))
}

async fn run_idp_async(action: IdpAction) -> CliResult<()> {
    match action {
        IdpAction::Set {
            db_dir,
            project,
            instance,
            issuer,
            discovery_url,
            jwks_url,
            introspection_url,
            introspection_client_id,
            introspection_client_secret_env,
            introspection_cache_max_secs,
            audiences,
            no_audience_required,
            algorithms,
            leeway_secs,
            identity_claim,
            principal_type_rules,
            attribute_claims,
            max_token_lifetime_secs,
            client_id,
            client_secret_env,
            redirect_url,
            scopes,
            login_bearer,
        } => {
            let dto = build_issuer_dto(BuildIssuerArgs {
                issuer,
                discovery_url,
                jwks_url,
                introspection_url,
                introspection_client_id,
                introspection_client_secret_env,
                introspection_cache_max_secs,
                audiences,
                audience_required: !no_audience_required,
                algorithms,
                leeway_secs,
                identity_claim,
                principal_type_rules: &principal_type_rules,
                attribute_claims: &attribute_claims,
                max_token_lifetime_secs,
                client_id,
                client_secret_env,
                redirect_url,
                scopes,
                login_bearer_type: login_bearer.map(|b| b.as_str().to_string()),
            })?;
            if let Some(dir) = db_dir {
                return cmd_set_local(&dir, dto);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_set_local(&db_dir, dto),
                AdminTarget::Remote(transport) => cmd_set_remote(&transport, dto).await,
            }
        }
        IdpAction::Get {
            db_dir,
            project,
            instance,
            issuer,
        } => {
            if let Some(dir) = db_dir {
                return cmd_get_local(&dir, &issuer);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_get_local(&db_dir, &issuer),
                AdminTarget::Remote(transport) => cmd_get_remote(&transport, &issuer).await,
            }
        }
        IdpAction::List {
            db_dir,
            project,
            instance,
        } => {
            if let Some(dir) = db_dir {
                return cmd_list_local(&dir);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_list_local(&db_dir),
                AdminTarget::Remote(transport) => cmd_list_remote(&transport).await,
            }
        }
        IdpAction::Delete {
            db_dir,
            project,
            instance,
            issuer,
        } => {
            if let Some(dir) = db_dir {
                return cmd_delete_local(&dir, &issuer);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_delete_local(&db_dir, &issuer),
                AdminTarget::Remote(transport) => cmd_delete_remote(&transport, &issuer).await,
            }
        }
        IdpAction::Revoke {
            db_dir,
            project,
            instance,
            issuer,
            jti,
            expires_at,
            reason,
        } => {
            if let Some(dir) = db_dir {
                return cmd_revoke_local(&dir, &issuer, &jti, expires_at, reason.as_deref());
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => {
                    cmd_revoke_local(&db_dir, &issuer, &jti, expires_at, reason.as_deref())
                }
                AdminTarget::Remote(transport) => {
                    cmd_revoke_remote(&transport, &issuer, &jti, expires_at, reason.as_deref()).await
                }
            }
        }
        IdpAction::Revocations {
            db_dir,
            project,
            instance,
        } => {
            if let Some(dir) = db_dir {
                return cmd_revocations_local(&dir);
            }
            match connect_admin_transport(project.as_deref(), instance.as_deref()).await? {
                AdminTarget::Local { db_dir } => cmd_revocations_local(&db_dir),
                AdminTarget::Remote(transport) => cmd_revocations_remote(&transport).await,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

/// Inputs to [`build_issuer_dto`], grouped to keep the call site readable as the
/// `idp set` surface grew a key-source mode plus the introspection knobs.
struct BuildIssuerArgs<'a> {
    issuer: String,
    discovery_url: Option<String>,
    jwks_url: Option<String>,
    introspection_url: Option<String>,
    introspection_client_id: Option<String>,
    introspection_client_secret_env: Option<String>,
    introspection_cache_max_secs: Option<u64>,
    audiences: Vec<String>,
    audience_required: bool,
    algorithms: Vec<String>,
    leeway_secs: u64,
    identity_claim: IdentityClaimArg,
    principal_type_rules: &'a [String],
    attribute_claims: &'a [String],
    max_token_lifetime_secs: Option<u64>,
    client_id: Option<String>,
    client_secret_env: Option<String>,
    redirect_url: Option<String>,
    scopes: Vec<String>,
    login_bearer_type: Option<String>,
}

fn build_issuer_dto(args: BuildIssuerArgs<'_>) -> CliResult<IdpIssuerDto> {
    if args.issuer.trim().is_empty() {
        return Err(CliError::Validation {
            reason: "issuer must not be empty".to_string(),
        });
    }

    // Introspection mode and local-JWT mode are mutually exclusive key sources;
    // clap rejects combining the flags, so only one of the three can be set here.
    let introspection = args.introspection_url.is_some();
    let (key_source_kind, key_source_url, validation_mode, algorithms) =
        match (args.introspection_url.clone(), args.discovery_url, args.jwks_url) {
            (Some(_), None, None) => (String::new(), String::new(), "introspection".to_string(), Vec::new()),
            (None, Some(url), None) => (
                "discovery".to_string(),
                url,
                "local_jwt".to_string(),
                default_algorithms(args.algorithms),
            ),
            (None, None, Some(url)) => (
                "jwks".to_string(),
                url,
                "local_jwt".to_string(),
                default_algorithms(args.algorithms),
            ),
            (None, None, None) => {
                return Err(CliError::Validation {
                    reason: "one of --discovery-url, --jwks-url, or --introspection-url is required".to_string(),
                });
            }
            _ => {
                return Err(CliError::Validation {
                    reason: "--discovery-url, --jwks-url, and --introspection-url are mutually exclusive".to_string(),
                });
            }
        };
    let introspection_endpoint = if introspection {
        args.introspection_url.unwrap_or_default()
    } else {
        String::new()
    };

    let principal_type_rules = args
        .principal_type_rules
        .iter()
        .map(|s| parse_principal_type_rule(s))
        .collect::<CliResult<Vec<_>>>()?;
    let attribute_claims = args
        .attribute_claims
        .iter()
        .map(|s| parse_attribute_claim(s))
        .collect::<CliResult<Vec<_>>>()?;

    Ok(IdpIssuerDto {
        issuer: args.issuer,
        key_source_kind,
        key_source_url,
        audiences: args.audiences,
        audience_required: args.audience_required,
        algorithms,
        leeway_secs: args.leeway_secs,
        identity_claim: args.identity_claim.as_claim().to_string(),
        principal_type_rules,
        attribute_claims,
        max_token_lifetime_secs: args.max_token_lifetime_secs,
        validation_mode,
        introspection_endpoint,
        introspection_client_id: args.introspection_client_id,
        introspection_client_secret_env: args.introspection_client_secret_env,
        introspection_cache_max_secs: args.introspection_cache_max_secs,
        client_id: args.client_id,
        client_secret_env: args.client_secret_env,
        redirect_url: args.redirect_url,
        scopes: args.scopes,
        login_bearer_type: args.login_bearer_type,
    })
}

/// Default the local-JWT algorithm allow-list to RS256 when none is given.
fn default_algorithms(algorithms: Vec<String>) -> Vec<String> {
    if algorithms.is_empty() {
        vec!["RS256".to_string()]
    } else {
        algorithms
    }
}

fn parse_principal_type_rule(raw: &str) -> CliResult<IdpPrincipalTypeRuleDto> {
    let invalid = || CliError::Validation {
        reason: format!("principal-type rule must be in claim=value:type format, got `{raw}`"),
    };
    let (claim, rest) = raw.split_once('=').ok_or_else(invalid)?;
    let (value, principal_type) = rest.rsplit_once(':').ok_or_else(invalid)?;
    if claim.is_empty() || value.is_empty() || principal_type.is_empty() {
        return Err(invalid());
    }
    Ok(IdpPrincipalTypeRuleDto {
        claim: claim.to_string(),
        value: value.to_string(),
        principal_type: principal_type.to_string(),
    })
}

fn parse_attribute_claim(raw: &str) -> CliResult<IdpAttributeClaimDto> {
    match raw.split_once(':') {
        Some((name, delimiter)) => {
            if name.is_empty() {
                return Err(CliError::Validation {
                    reason: format!("attribute claim name must not be empty, got `{raw}`"),
                });
            }
            Ok(IdpAttributeClaimDto {
                claim: name.to_string(),
                delimiter: if delimiter.is_empty() {
                    None
                } else {
                    Some(delimiter.to_string())
                },
            })
        }
        None => {
            if raw.is_empty() {
                return Err(CliError::Validation {
                    reason: "attribute claim name must not be empty".to_string(),
                });
            }
            Ok(IdpAttributeClaimDto {
                claim: raw.to_string(),
                delimiter: None,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Local handlers (direct DB access)
// ---------------------------------------------------------------------------

fn cmd_set_local(db_dir: &Path, dto: IdpIssuerDto) -> CliResult<()> {
    let record = OidcIssuerRecord::from(dto);
    // Reject a config that could never validate a token before persisting it.
    IssuerConfig::from_record(&record).map_err(|e| CliError::Validation { reason: e.to_string() })?;

    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    registry.store_oidc_issuer(&record).map_err(CliError::Core)?;
    print_issuer(&IdpIssuerDto::from(record));
    Ok(())
}

fn cmd_get_local(db_dir: &Path, issuer: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    match registry.load_oidc_issuer(issuer).map_err(CliError::Core)? {
        Some(record) => {
            print_issuer(&IdpIssuerDto::from(record));
            Ok(())
        }
        None => {
            eprintln!("No trust config found for issuer `{issuer}`.");
            std::process::exit(1);
        }
    }
}

fn cmd_list_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let issuers = registry.list_oidc_issuers().map_err(CliError::Core)?;
    print_issuer_list(issuers.into_iter().map(IdpIssuerDto::from));
    Ok(())
}

fn cmd_delete_local(db_dir: &Path, issuer: &str) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let deleted = registry.delete_oidc_issuer(issuer).map_err(CliError::Core)?;
    report_delete(deleted, issuer)
}

/// Default retention when `expires_at` is omitted: the issuer's configured max
/// lifetime if set, else 24h. Over-estimating only delays GC.
const DEFAULT_REVOCATION_TTL_SECS: i64 = 24 * 60 * 60;

fn resolve_revocation_expiry(registry: &elastane_core::LayerRegistry, issuer: &str, expires_at: Option<i64>) -> i64 {
    match expires_at {
        Some(at) => at,
        None => {
            let max = registry
                .load_oidc_issuer(issuer)
                .ok()
                .flatten()
                .and_then(|r| r.max_token_lifetime_secs)
                .map(|s| s as i64)
                .unwrap_or(DEFAULT_REVOCATION_TTL_SECS);
            elastane_core::now_epoch_secs() + max
        }
    }
}

fn cmd_revoke_local(
    db_dir: &Path,
    issuer: &str,
    jti: &str,
    expires_at: Option<i64>,
    reason: Option<&str>,
) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let resolved = resolve_revocation_expiry(registry, issuer, expires_at);
    registry
        .revoke_jti(issuer, jti, resolved, reason.unwrap_or_default())
        .map_err(CliError::Core)?;
    report_revoked(issuer, jti, resolved);
    Ok(())
}

fn cmd_revocations_local(db_dir: &Path) -> CliResult<()> {
    let manager = open_existing(db_dir)?;
    let registry = manager.registry().ok_or_else(|| CliError::Server {
        reason: "database has no registry".to_string(),
    })?;
    let revocations = registry.list_jti_revocations().map_err(CliError::Core)?;
    print_revocation_list(revocations.into_iter().map(IdpRevocationDto::from));
    Ok(())
}

// ---------------------------------------------------------------------------
// Remote handlers (admin API over HTTP)
// ---------------------------------------------------------------------------

async fn cmd_set_remote(transport: &Transport, dto: IdpIssuerDto) -> CliResult<()> {
    let request = AdminIdpSetRequest { issuer: dto };
    let body = post_json(transport, "/admin/idp/set", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpSetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-set response: {e}"),
    })?;
    print_issuer(&response.issuer);
    Ok(())
}

async fn cmd_get_remote(transport: &Transport, issuer: &str) -> CliResult<()> {
    let request = AdminIdpGetRequest {
        issuer: issuer.to_string(),
    };
    let body = post_json(transport, "/admin/idp/get", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpGetResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-get response: {e}"),
    })?;
    print_issuer(&response.issuer);
    Ok(())
}

async fn cmd_list_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/idp/list", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpListResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-list response: {e}"),
    })?;
    print_issuer_list(response.issuers.into_iter());
    Ok(())
}

async fn cmd_delete_remote(transport: &Transport, issuer: &str) -> CliResult<()> {
    let request = AdminIdpDeleteRequest {
        issuer: issuer.to_string(),
    };
    let body = post_json(transport, "/admin/idp/delete", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpDeleteResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-delete response: {e}"),
    })?;
    report_delete(response.deleted, issuer)
}

async fn cmd_revoke_remote(
    transport: &Transport,
    issuer: &str,
    jti: &str,
    expires_at: Option<i64>,
    reason: Option<&str>,
) -> CliResult<()> {
    let request = AdminIdpRevokeRequest {
        issuer: issuer.to_string(),
        jti: jti.to_string(),
        expires_at,
        reason: reason.map(str::to_string),
    };
    let body = post_json(transport, "/admin/idp/revoke", &request, None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpRevokeResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-revoke response: {e}"),
    })?;
    report_revoked(&response.issuer, &response.jti, response.expires_at);
    Ok(())
}

async fn cmd_revocations_remote(transport: &Transport) -> CliResult<()> {
    let body = post_json(transport, "/admin/idp/revocations", &serde_json::json!({}), None)
        .await
        .map_err(|reason| CliError::Server { reason })?;
    let response: AdminIdpRevocationsResponse = serde_json::from_slice(&body).map_err(|e| CliError::Server {
        reason: format!("failed to parse admin idp-revocations response: {e}"),
    })?;
    print_revocation_list(response.revocations.into_iter());
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared rendering helpers
// ---------------------------------------------------------------------------

fn print_issuer(dto: &IdpIssuerDto) {
    println!("Issuer:        {}", dto.issuer);
    if dto.validation_mode == "introspection" {
        println!("Validation:    introspection (RFC 7662)");
        println!("Introspect:    {}", dto.introspection_endpoint);
        match (&dto.introspection_client_id, &dto.introspection_client_secret_env) {
            (Some(id), Some(env)) => println!("Client:        {id} (secret from ${env})"),
            (Some(id), None) => println!("Client:        {id}"),
            _ => {}
        }
        match dto.introspection_cache_max_secs {
            Some(s) => println!("Cache max:     {s}s"),
            None => println!("Cache max:     default"),
        }
    } else {
        println!("Validation:    local JWT");
        println!("Key source:    {} {}", dto.key_source_kind, dto.key_source_url);
        println!("Algorithms:    {}", dto.algorithms.join(", "));
    }
    println!(
        "Audiences:     {} (required: {})",
        if dto.audiences.is_empty() {
            "<none>".to_string()
        } else {
            dto.audiences.join(", ")
        },
        dto.audience_required
    );
    println!("Leeway:        {}s", dto.leeway_secs);
    match dto.max_token_lifetime_secs {
        Some(s) => println!("Max lifetime:  {s}s"),
        None => println!("Max lifetime:  <none>"),
    }
    println!("Identity claim: {}", dto.identity_claim);
    if dto.principal_type_rules.is_empty() {
        println!("Principal rules: <none> (all tokens are interactive)");
    } else {
        println!("Principal rules:");
        for rule in &dto.principal_type_rules {
            println!("  {} contains {} -> {}", rule.claim, rule.value, rule.principal_type);
        }
    }
    if dto.attribute_claims.is_empty() {
        println!("Attribute claims: <none>");
    } else {
        println!("Attribute claims:");
        for claim in &dto.attribute_claims {
            match &claim.delimiter {
                Some(d) => println!("  {} (split on {:?})", claim.claim, d),
                None => println!("  {}", claim.claim),
            }
        }
    }
    if let Some(client_id) = &dto.client_id {
        println!("Login client:  {client_id}");
        if !dto.scopes.is_empty() {
            println!("Login scopes:  {}", dto.scopes.join(", "));
        }
        println!(
            "Login bearer:  {}",
            dto.login_bearer_type.as_deref().unwrap_or("access")
        );
    }
}

fn print_issuer_list(issuers: impl Iterator<Item = IdpIssuerDto>) {
    println!("{:<40} {:<10} {:<10} IDENTITY", "ISSUER", "KEYSRC", "ALGS");
    for dto in issuers {
        println!(
            "{:<40} {:<10} {:<10} {}",
            dto.issuer,
            dto.key_source_kind,
            dto.algorithms.join(","),
            dto.identity_claim
        );
    }
}

fn report_revoked(issuer: &str, jti: &str, expires_at: i64) {
    println!("Revoked jti `{jti}` for issuer `{issuer}` (denylisted until epoch {expires_at}).");
}

fn print_revocation_list(revocations: impl Iterator<Item = IdpRevocationDto>) {
    println!("{:<40} {:<24} {:<12} REASON", "ISSUER", "JTI", "EXPIRES_AT");
    for dto in revocations {
        println!(
            "{:<40} {:<24} {:<12} {}",
            dto.issuer, dto.jti, dto.expires_at, dto.reason
        );
    }
}

// "miss" path exits the process to preserve the CLI exit-code contract; it is
// intentionally not exercised by unit tests.
fn report_delete(deleted: bool, issuer: &str) -> CliResult<()> {
    if deleted {
        eprintln!("Deleted trust config for issuer `{issuer}`.");
        Ok(())
    } else {
        eprintln!("No trust config found for issuer `{issuer}`.");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve;
    use crate::serve::test_support::spawn_server_with_setup;
    use crate::transport::BOOTSTRAP_TOKEN_ENV;
    use crate::transport::test_support::TRANSPORT_ENV_LOCK;
    use elastane_core::PrincipalType;
    use elastane_engine::DatabaseManager;

    /// RAII helper: holds the global transport env lock and restores
    /// `ELASTANE_API_KEY` / `ELASTANE_BOOTSTRAP_TOKEN` on drop.
    struct EnvOverride {
        _lock: std::sync::MutexGuard<'static, ()>,
        prior: Vec<(&'static str, Option<String>)>,
    }

    impl EnvOverride {
        fn new() -> Self {
            let lock = TRANSPORT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let keys = ["ELASTANE_API_KEY", BOOTSTRAP_TOKEN_ENV];
            let prior = keys
                .into_iter()
                .map(|k| {
                    let v = std::env::var(k).ok();
                    unsafe { std::env::remove_var(k) };
                    (k, v)
                })
                .collect();
            Self { _lock: lock, prior }
        }

        fn set(self, key: &'static str, value: &str) -> Self {
            unsafe { std::env::set_var(key, value) };
            self
        }
    }

    impl Drop for EnvOverride {
        fn drop(&mut self) {
            for (k, v) in self.prior.drain(..) {
                match v {
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    None => unsafe { std::env::remove_var(k) },
                }
            }
        }
    }

    fn seed_db(dir: &Path) {
        crate::transport::ensure_database_exists(dir).unwrap();
    }

    fn seed_admin_token_in(dir: &Path, identity: &str) -> String {
        let hierarchy = serve::load_locked_hierarchy(dir).unwrap();
        let manager = DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        let registry = manager.registry().expect("registry");
        let raw = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw);
        registry
            .store_token(&hash, &format!("admin-{identity}"), identity, PrincipalType::Admin)
            .unwrap();
        raw
    }

    fn build_remote_transport(base_url: String, bearer_token: Option<String>) -> Transport {
        Transport::remote_static(base_url, bearer_token)
    }

    fn sample_dto(issuer: &str) -> IdpIssuerDto {
        build_issuer_dto(BuildIssuerArgs {
            issuer: issuer.to_string(),
            discovery_url: Some(format!("{issuer}/.well-known/openid-configuration")),
            jwks_url: None,
            introspection_url: None,
            introspection_client_id: None,
            introspection_client_secret_env: None,
            introspection_cache_max_secs: None,
            audiences: vec!["elastane".to_string()],
            audience_required: true,
            algorithms: vec!["RS256".to_string()],
            leeway_secs: 60,
            identity_claim: IdentityClaimArg::Email,
            principal_type_rules: &["roles=elastane-admin:admin".to_string()],
            attribute_claims: &["groups".to_string(), "scope: ".to_string()],
            max_token_lifetime_secs: Some(3600),
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        })
        .unwrap()
    }

    fn introspection_dto(issuer: &str) -> IdpIssuerDto {
        build_issuer_dto(BuildIssuerArgs {
            issuer: issuer.to_string(),
            discovery_url: None,
            jwks_url: None,
            introspection_url: Some(format!("{issuer}/oauth2/introspect")),
            introspection_client_id: Some("elastane-rs".to_string()),
            introspection_client_secret_env: Some("ELASTANE_INTROSPECT_SECRET".to_string()),
            introspection_cache_max_secs: Some(30),
            audiences: vec!["elastane".to_string()],
            audience_required: true,
            algorithms: Vec::new(),
            leeway_secs: 60,
            identity_claim: IdentityClaimArg::Email,
            principal_type_rules: &[],
            attribute_claims: &["scope: ".to_string()],
            max_token_lifetime_secs: None,
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        })
        .unwrap()
    }

    async fn fetch_get(transport: &Transport, issuer: &str) -> AdminIdpGetResponse {
        let body = post_json(
            transport,
            "/admin/idp/get",
            &AdminIdpGetRequest {
                issuer: issuer.to_string(),
            },
            None,
        )
        .await
        .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn fetch_list(transport: &Transport) -> AdminIdpListResponse {
        let body = post_json(transport, "/admin/idp/list", &serde_json::json!({}), None)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn local_set_writes_to_db_without_server() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), sample_dto("https://idp.example.com")).unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let stored = registry
            .load_oidc_issuer("https://idp.example.com")
            .unwrap()
            .expect("issuer stored");
        assert_eq!(stored.audiences, vec!["elastane".to_string()]);
        assert_eq!(stored.identity_claim, "email");
        assert_eq!(stored.principal_type_rules.len(), 1);
        assert_eq!(stored.principal_type_rules[0].principal_type, "admin");
        assert_eq!(stored.attribute_claims.len(), 2);
        assert_eq!(stored.attribute_claims[1].delimiter.as_deref(), Some(" "));
    }

    #[test]
    fn local_set_persists_max_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), sample_dto("https://idp.example.com")).unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let stored = registry
            .load_oidc_issuer("https://idp.example.com")
            .unwrap()
            .expect("issuer stored");
        assert_eq!(stored.max_token_lifetime_secs, Some(3600));
    }

    #[test]
    fn local_revoke_writes_denylist_row() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let future = elastane_core::now_epoch_secs() + 3600;
        cmd_revoke_local(
            dir.path(),
            "https://idp.example.com",
            "tok-1",
            Some(future),
            Some("compromised"),
        )
        .unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        assert!(registry.is_jti_revoked("https://idp.example.com", "tok-1").unwrap());
        let active = registry.list_jti_revocations().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].jti, "tok-1");
        assert_eq!(active[0].reason, "compromised");
    }

    #[test]
    fn local_set_rejects_invalid_config() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        // HMAC is not asymmetric; from_record must reject it before storing.
        let mut dto = sample_dto("https://idp.example.com");
        dto.algorithms = vec!["HS256".to_string()];
        let err = cmd_set_local(dir.path(), dto).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("asymmetric"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_round_trip_set_get_list_delete() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        cmd_set_remote(&transport, sample_dto("https://idp.example.com"))
            .await
            .unwrap();

        let got = fetch_get(&transport, "https://idp.example.com").await;
        assert_eq!(got.issuer.audiences, vec!["elastane".to_string()]);
        assert_eq!(got.issuer.principal_type_rules.len(), 1);

        // Exercise the print paths.
        cmd_get_remote(&transport, "https://idp.example.com").await.unwrap();
        cmd_list_remote(&transport).await.unwrap();

        let list = fetch_list(&transport).await;
        assert_eq!(list.issuers.len(), 1);

        cmd_delete_remote(&transport, "https://idp.example.com").await.unwrap();
        let list = fetch_list(&transport).await;
        assert!(list.issuers.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_revoke_then_revocations_round_trip() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let future = elastane_core::now_epoch_secs() + 3600;
        cmd_revoke_remote(
            &transport,
            "https://idp.example.com",
            "tok-9",
            Some(future),
            Some("leak"),
        )
        .await
        .unwrap();

        // Exercise the print path and confirm the entry lists.
        cmd_revocations_remote(&transport).await.unwrap();

        let body = post_json(&transport, "/admin/idp/revocations", &serde_json::json!({}), None)
            .await
            .unwrap();
        let response: AdminIdpRevocationsResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(response.revocations.len(), 1);
        assert_eq!(response.revocations[0].jti, "tok-9");
        assert_eq!(response.revocations[0].expires_at, future);
        assert_eq!(response.revocations[0].reason, "leak");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_invalid_config() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let bearer = seed_admin_token_in(dir.path(), "admin@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = build_remote_transport(server.base_url.clone(), Some(bearer));

        let mut dto = sample_dto("https://idp.example.com");
        dto.audience_required = true;
        dto.audiences = Vec::new();
        let err = cmd_set_remote(&transport, dto).await.unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(reason.contains("400"), "expected 400 for invalid config, got: {reason}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_rejects_bootstrap_token() {
        let _env = EnvOverride::new().set(BOOTSTRAP_TOKEN_ENV, "boot-secret");
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let err = cmd_set_remote(&transport, sample_dto("https://idp.example.com"))
            .await
            .unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when bootstrap token used outside token-create, got: {reason}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_set_fails_without_credential() {
        let _env = EnvOverride::new();
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        let _ = seed_admin_token_in(dir.path(), "someone-else");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});

        let target = connect_admin_transport(None, Some(&server.base_url)).await.unwrap();
        let transport = match target {
            AdminTarget::Remote(t) => t,
            AdminTarget::Local { .. } => panic!("expected remote target"),
        };

        let err = cmd_set_remote(&transport, sample_dto("https://idp.example.com"))
            .await
            .unwrap_err();
        let CliError::Server { reason } = &err else {
            panic!("expected CliError::Server, got {err:?}");
        };
        assert!(
            reason.contains("401"),
            "expected 401 when no credential present, got: {reason}"
        );
    }

    fn minimal_args(issuer: &str) -> BuildIssuerArgs<'static> {
        BuildIssuerArgs {
            issuer: issuer.to_string(),
            discovery_url: None,
            jwks_url: None,
            introspection_url: None,
            introspection_client_id: None,
            introspection_client_secret_env: None,
            introspection_cache_max_secs: None,
            audiences: vec!["elastane".to_string()],
            audience_required: true,
            algorithms: vec![],
            leeway_secs: 60,
            identity_claim: IdentityClaimArg::Email,
            principal_type_rules: &[],
            attribute_claims: &[],
            max_token_lifetime_secs: None,
            client_id: None,
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: None,
        }
    }

    #[test]
    fn build_dto_requires_a_key_source() {
        let err = build_issuer_dto(minimal_args("https://idp.example.com")).unwrap_err();
        let CliError::Validation { reason } = err else {
            panic!("expected Validation error");
        };
        assert!(reason.contains("--introspection-url"));
    }

    #[test]
    fn build_dto_carries_login_bearer_type() {
        let dto = build_issuer_dto(BuildIssuerArgs {
            discovery_url: Some("https://idp.example.com/.well-known/openid-configuration".to_string()),
            client_id: Some("elastane-cli".to_string()),
            login_bearer_type: Some("id".to_string()),
            ..minimal_args("https://idp.example.com")
        })
        .unwrap();
        assert_eq!(dto.client_id.as_deref(), Some("elastane-cli"));
        assert_eq!(dto.login_bearer_type.as_deref(), Some("id"));
    }

    #[test]
    fn build_dto_defaults_algorithms_to_rs256() {
        let dto = build_issuer_dto(BuildIssuerArgs {
            jwks_url: Some("https://idp.example.com/jwks".to_string()),
            ..minimal_args("https://idp.example.com")
        })
        .unwrap();
        assert_eq!(dto.algorithms, vec!["RS256".to_string()]);
        assert_eq!(dto.key_source_kind, "jwks");
        assert_eq!(dto.validation_mode, "local_jwt");
    }

    #[test]
    fn build_dto_introspection_sets_mode_and_fields() {
        let dto = introspection_dto("https://opaque.example.com");
        assert_eq!(dto.validation_mode, "introspection");
        assert_eq!(
            dto.introspection_endpoint,
            "https://opaque.example.com/oauth2/introspect"
        );
        assert_eq!(dto.introspection_client_id.as_deref(), Some("elastane-rs"));
        assert_eq!(
            dto.introspection_client_secret_env.as_deref(),
            Some("ELASTANE_INTROSPECT_SECRET")
        );
        assert_eq!(dto.introspection_cache_max_secs, Some(30));
        // Local-JWT key source and algorithms are left empty under introspection.
        assert!(dto.key_source_url.is_empty());
        assert!(dto.algorithms.is_empty());
    }

    #[test]
    fn local_set_persists_introspection_issuer() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path());

        cmd_set_local(dir.path(), introspection_dto("https://opaque.example.com")).unwrap();

        let hierarchy = serve::load_locked_hierarchy(dir.path()).unwrap();
        let manager = DatabaseManager::open_with_registry(dir.path(), hierarchy).unwrap();
        let registry = manager.registry().unwrap();
        let stored = registry
            .load_oidc_issuer("https://opaque.example.com")
            .unwrap()
            .expect("issuer stored");
        assert_eq!(stored.validation_mode, "introspection");
        assert_eq!(
            stored.introspection_endpoint,
            "https://opaque.example.com/oauth2/introspect"
        );
        assert_eq!(stored.introspection_cache_max_secs, Some(30));
    }

    #[test]
    fn parse_principal_type_rule_round_trips() {
        let rule = parse_principal_type_rule("roles=elastane-admin:admin").unwrap();
        assert_eq!(rule.claim, "roles");
        assert_eq!(rule.value, "elastane-admin");
        assert_eq!(rule.principal_type, "admin");
    }

    #[test]
    fn parse_principal_type_rule_rejects_malformed() {
        assert!(parse_principal_type_rule("roles").is_err());
        assert!(parse_principal_type_rule("roles=admin").is_err());
        assert!(parse_principal_type_rule("=value:admin").is_err());
    }

    #[test]
    fn parse_attribute_claim_handles_delimiter() {
        let plain = parse_attribute_claim("groups").unwrap();
        assert_eq!(plain.claim, "groups");
        assert!(plain.delimiter.is_none());

        let split = parse_attribute_claim("scope: ").unwrap();
        assert_eq!(split.claim, "scope");
        assert_eq!(split.delimiter.as_deref(), Some(" "));
    }

    #[test]
    fn parse_attribute_claim_rejects_empty_name() {
        assert!(parse_attribute_claim(":delim").is_err());
        assert!(parse_attribute_claim("").is_err());
    }
}
