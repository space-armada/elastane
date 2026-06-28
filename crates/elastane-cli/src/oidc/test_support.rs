//! Shared fixtures and token helpers for the OIDC engine's tests.
//!
//! The keypair below is a throwaway RSA-2048 key generated solely for tests; the
//! private key signs test tokens and the JWKS exposes the matching public key.
//! It is not used anywhere outside `#[cfg(test)]`.

use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

/// Key id advertised by the test JWKS and stamped into test token headers.
pub const KID: &str = "test-key-1";

/// Issuer string used across the engine tests.
pub const ISSUER: &str = "https://idp.example.com";

/// Audience the test tokens are minted for.
pub const AUDIENCE: &str = "elastane";

/// Base64url (no padding) RSA modulus of the test key. `e` is the standard
/// `AQAB` (65537).
const MODULUS_B64URL: &str = "34msyr-jC-lZZeFdcAuHwuPvgvp5NuWk4RFGPOeylROKf2EO00IJljgyPcGMAlrBZhzAVTvyEPxvUySQy78QgqqnsghlSukNboWshmUGx46elU10ZuFLvHBLH327U0J0xSzCb016VvyMe_DF5d6ibHCWrT21gfzMMfAU2xczGT9F9Srq67LWtXhuziftRS6YyhBOq3jv6-0Gkkcsi5abKZLSaA8UWW8QNk3OQPNzJqMZbJBjaGDIfrbdVtTGL5QNIqaO2QsGVNxFEO-2mCBvLEoz8hAk-m4cStdWR2DQBraf-RYxxAFqpToFmk41fwbgwJaNWXb_9wPgLaownm5duw";

/// PKCS#8 PEM private key matching [`MODULUS_B64URL`].
pub const PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDfiazKv6ML6Vll
4V1wC4fC4++C+nk25aThEUY857KVE4p/YQ7TQgmWODI9wYwCWsFmHMBVO/IQ/G9T
JJDLvxCCqqeyCGVK6Q1uhayGZQbHjp6VTXRm4Uu8cEsffbtTQnTFLMJvTXpW/Ix7
8MXl3qJscJatPbWB/Mwx8BTbFzMZP0X1Kurrsta1eG7OJ+1FLpjKEE6reO/r7QaS
RyyLlpspktJoDxRZbxA2Tc5A83MmoxlskGNoYMh+tt1W1MYvlA0ipo7ZCwZU3EUQ
77aYIG8sSjPyECT6bhxK11ZHYNAGtp/5FjHEAWqlOgWaTjV/BuDAlo1Zdv/3A+At
qjCebl27AgMBAAECggEARbrhI1fXSSJwCCdeadK29VT8BEwU3sqQ/cJROjN+kiFH
3UdOBBl/+xOpnHkRLzTXSn6igpQSBTlxkqp/3obJ5DDO4erbihwb3AOn1z6ReFOl
ZWaFbohOA0i2LmsesbCz00QMnQK6rILYYdswKG4kFZajcgQjaBqPKe692sAoaPGu
JS6rKFR4Tz5Uq54kT/XOJitR1o8sAmBfM4xNM7wUqmUaVU/S035HknFJFs3S3kKs
6eXreb7bqPSq1waCdN+3BmSFI0iLKaP3/mL6ThIxv7TVrMc31z9GUAryNxiUshQA
zLSmnchr7aRKMDZeX/8UCIG6Ej/ai1/VS+IxPOQ70QKBgQDxU8r/lioWw3lwFBVQ
AqO0WY9h1y3LSEwmDGJA1srRGsQq/jBrKyMHbGrydM6/tW5+q7e2prmP/gIdlvhv
HWzX8dOoJ+Cmt/FPbC7rdLoCkFXjura2qDM96GqKK3AN+H09drJwNLldOx51DWsG
9rPsgDnZhyLv3ylRh3rzetAaawKBgQDtIP3wvmgwpLtLUGFkoGCHKToa5OXjBYkg
o2csu/LypJojhffHZkU74HwGYOJxdghEXf9OyXNPhWdx7vCznlnTAhVujJRM6jKZ
GWSAasCUuCwe26sk0mguEPbNctEMQSsxOaK4dPC2fXIW+Jwl1/3aIPi/kV0QDxvC
QDv1wS498QKBgQC2E0hnib57qkPnQd/KnBMzMRcy9IyCgSui0VkYHnarSYyT+3BA
iy1EnpIaF/MdRR/2xkw3rJb4gubJuGv8ObEzRCszBdNDNikEiVTlJQ5qfMewp+DO
8xymKsKnOJq0j7S+ON3sNntcUgxquBL2EBAz8ZK0Andjj3W3I4aqSRDVvQKBgG4f
+E8p3nFYz7K2bcSxxqJ+vwFmdGzuUTTbLjtUPgv57au5t8ze7iBUrMS5kfBnhIdb
sAoC/I5dwiDjet2wGL8qJJHmr6jYyw7XABmzeiSXM8ZQ9jZvkPpz3mqje/pY+Zou
zickB/Z4Y9fPNZVNrhLzZRJyi+m9WoLoGfCT+snBAoGBANbdAJDnRxuida5Jii/u
lDBTSquzACNQqm84zvrLcvpHtQUFjrg4t0hmEgRM6ycx4ped9ZN5/JgWDluPve4e
duXfk/dyc7UuRNaTJqwPSGy2hETR4rfFrZc6AW7+94NkX8/B+cmDBgLxUO7rOPwl
Y86iWGXfAXr0+wiDbUGSRTq+
-----END PRIVATE KEY-----
";

/// JWKS document exposing the test public key under [`KID`].
pub fn jwks_json() -> String {
    format!(r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{MODULUS_B64URL}","e":"AQAB"}}]}}"#)
}

/// A JWKS document for the same key under a different key id, so [`KID`] is
/// absent (used to exercise the unknown-key-id refresh path).
pub fn jwks_without_test_key() -> String {
    jwks_json().replace(KID, "other-key")
}

/// Current Unix time in seconds, via the shared core helper.
pub fn now_secs() -> i64 {
    elastane_core::now_epoch_secs()
}

/// A complete, valid claim set: configured issuer/audience, a verified `email`
/// and a `sub`, and timestamps that pass within the default skew.
pub fn base_claims() -> serde_json::Value {
    let now = now_secs();
    serde_json::json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice",
        "email": "alice@corp.example.com",
        "email_verified": true,
        "iat": now,
        "nbf": now - 10,
        "exp": now + 3600,
    })
}

/// Sign `claims` as an RS256 token with the test key, stamping `kid` into the
/// header.
pub fn encode_rs256(claims: &serde_json::Value, kid: Option<&str>) -> String {
    let key = EncodingKey::from_rsa_pem(PRIVATE_KEY_PEM.as_bytes()).expect("valid RSA PEM");
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(str::to_string);
    encode(&header, claims, &key).expect("encode RS256")
}

/// Sign `claims` as an HS256 token using an arbitrary shared secret. Models the
/// algorithm-confusion attack: the validator must reject it on the algorithm
/// gate before any signature verification.
pub fn encode_hs256(claims: &serde_json::Value) -> String {
    let key = EncodingKey::from_secret(b"public-key-treated-as-shared-secret");
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(KID.to_string());
    encode(&header, claims, &key).expect("encode HS256")
}

/// Hand-build an `alg: none` token (the JWT library cannot encode one).
pub fn encode_alg_none(claims: &serde_json::Value) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = b64.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = b64.encode(serde_json::to_vec(claims).expect("serialize claims"));
    format!("{header}.{payload}.")
}
