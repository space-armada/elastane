//! Server-side OIDC/JWT validation engine.
//!
//! This module verifies OIDC-issued JSON Web Tokens and turns a valid one into
//! an [`elastane_core::AuthenticatedUser`], the same value the static API-key
//! path produces. It performs hardened validation: signing keys are fetched from
//! the issuer (JWKS, optionally via OIDC discovery) over a redirect-disabled
//! client, the token's algorithm is restricted to the issuer's asymmetric
//! allow-list (`none` and HMAC are rejected to close the algorithm-confusion
//! attack), and `iss`/`aud`/`exp`/`nbf`/`iat` are enforced within a configured
//! clock skew. Trust configuration is keyed by issuer so a single server can
//! accept tokens from several issuers.
//!
//! The server's auth middleware calls this engine for any bearer token shaped
//! like a JWT, producing the same [`AuthenticatedUser`](elastane_core::AuthenticatedUser)
//! the static API-key path produces. The middleware uses a subset of the surface
//! below; the builder helpers and constants are exercised by the engine's own
//! tests and the `elastane idp` config surface, so the module keeps a
//! `dead_code` allow rather than annotating each test-only helper.
#![allow(dead_code)]

mod authcode;
mod claims;
mod config;
mod introspect;
mod jwks;
mod validate;

#[cfg(test)]
pub(crate) mod test_support;

// OAuth 2.0 Authorization Code + PKCE client mechanics. Shared by the browser
// UI login (behind the `ui` feature) and the CLI `elastane login` command
// (always compiled), so the module itself is feature-independent.
#[allow(unused_imports)]
pub use authcode::{
    AuthCodeTransport, DeviceAuthorization, DeviceAuthorizationParams, DeviceAuthorizer, DeviceFlowTransport,
    DeviceTokenParams, DeviceTokenPoller, DeviceTokenStatus, DiscoveryProvider, HttpOidcClient, OidcEndpoints, Pkce,
    RefreshTokenParams, RevocationParams, TokenExchangeParams, TokenExchanger, TokenRefreshExchanger, TokenResponse,
    TokenRevoker, build_authorize_url, generate_pkce, pkce_challenge, random_token,
};

// The engine's public surface. A handful of the re-exports below are consumed
// only by tests or the config surface, so the unused-import allows stay; the
// validator itself is now imported by the request middleware.
#[allow(unused_imports)]
pub use config::{
    AttributeClaim, AuthCodeConfig, DEFAULT_AUTHCODE_SCOPES, DEFAULT_INTROSPECTION_CACHE_MAX_SECS, DEFAULT_LEEWAY_SECS,
    IdentityClaim, IntrospectionConfig, IssuerConfig, KeySource, OidcConfig, PrincipalTypeRule, algorithm_name,
    is_asymmetric, parse_algorithm,
};
#[allow(unused_imports)]
pub use introspect::{HttpTokenIntrospector, IntrospectionCache, IntrospectionResponse, TokenIntrospector};
#[allow(unused_imports)]
pub use jwks::{DEFAULT_JWKS_TTL_SECS, HttpJwksFetcher, JwksCache, JwksFetcher};
#[allow(unused_imports)]
pub use validate::{JtiDenylist, NoRevocations, OidcValidator, ValidatedIdToken};

use thiserror::Error;

/// A failure encountered while validating an OIDC/JWT bearer token.
#[derive(Debug, Error)]
pub enum OidcError {
    /// The token is not a well-formed JWT (bad structure, undecodable header,
    /// or an algorithm the JWT library does not recognize such as `none`).
    #[error("malformed token: {0}")]
    MalformedToken(String),

    /// The token's `iss` does not match any configured issuer.
    #[error("untrusted issuer: {0}")]
    UntrustedIssuer(String),

    /// The token's algorithm is not on the issuer's asymmetric allow-list.
    #[error("disallowed signing algorithm: {0:?}")]
    DisallowedAlgorithm(jsonwebtoken::Algorithm),

    /// No signing key matched the token's key id, even after a key refresh.
    #[error("no signing key matches key id {0:?}")]
    UnknownKeyId(Option<String>),

    /// Fetching or parsing the issuer's signing keys failed.
    #[error("signing key resolution failed: {0}")]
    KeyResolution(String),

    /// Signature or registered-claim (`iss`/`aud`/`exp`/`nbf`) validation failed.
    #[error("token validation failed: {0}")]
    Validation(String),

    /// The token's `iat` is further in the future than the allowed clock skew.
    #[error("token issued in the future beyond the allowed clock skew")]
    IssuedInFuture,

    /// No claim usable as an identity was present in the token.
    #[error("token carries no usable identity claim")]
    MissingIdentity,

    /// The identity claim is `email` but the token's `email_verified` is not
    /// `true`.
    #[error("token's email is not verified")]
    EmailNotVerified,

    /// A persisted trust-config record could not be turned into a usable
    /// [`IssuerConfig`] (unknown algorithm, symmetric algorithm, missing
    /// audience while required, unknown identity/principal-type, etc.).
    #[error("invalid issuer trust config for `{issuer}`: {reason}")]
    InvalidConfig { issuer: String, reason: String },

    /// The token's `jti` is on the issuer's revocation denylist.
    #[error("token has been revoked")]
    Revoked,

    /// The revocation denylist could not be consulted; the token is rejected
    /// (fail closed) rather than admitted on an unverifiable revocation state.
    #[error("revocation status unavailable: {0}")]
    RevocationUnavailable(String),

    /// The token's lifetime (`exp - iat`) exceeds the issuer's configured
    /// hard-maximum accepted lifetime.
    #[error("token lifetime exceeds the issuer's maximum accepted lifetime")]
    LifetimeExceeded,

    /// The issuer caps token lifetime but the token lacks an `iat` claim, so its
    /// lifetime cannot be proven within the bound.
    #[error("token lifetime cannot be verified: missing `iat` claim")]
    LifetimeUnverifiable,

    /// An RFC 7662 introspection call could not be completed (network, HTTP, auth,
    /// or response-parse failure). Treated as a rejection (fail closed) rather than
    /// admitting a token whose state could not be confirmed.
    #[error("token introspection failed: {0}")]
    IntrospectionFailed(String),

    /// No introspection-mode issuer reported the token as `active`.
    #[error("token is not active per introspection")]
    IntrospectionInactive,

    /// A refresh-token grant was rejected with `invalid_grant`: the refresh token
    /// is expired or revoked, so the session cannot be renewed without a new login.
    #[error("the refresh token is expired or revoked")]
    InvalidGrant,
}
