//! Per-request JWT authentication and role-based tool authorization.
//!
//! When a JWKS is configured, the incoming MCP request's `Authorization: Bearer`
//! JWT is verified against it and decoded. With `--inbound-role-mapper`, the
//! caller's roles are read from a configurable claim, and each `role` is mapped
//! to a regex over operation names (the `operationId` before `--rename`): a
//! tool is visible and callable only if one of the caller's roles maps to a
//! regex matching its operation. Without a
//! mapper, any authenticated caller may use every tool. A caller with no valid
//! token gets the public tools only, though with `--inbound-anonymous-discovery`
//! it lists every tool.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use http::HeaderMap;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use regex::Regex;
use serde_json::{Map, Value};

use crate::cli::{Cli, InboundArgs};
use crate::key_length::rsa_modulus_bits;

/// The role of a `--inbound-role-mapper` entry granting its tools to everyone,
/// with or without a token.
const PUBLIC_ROLE: &str = "*";

/// Clock skew tolerated on `exp`/`nbf` when none is configured. Matches
/// `jsonwebtoken`'s own default, so the flag changes nothing until it is set.
const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// One `role:operation_regex` mapping: a caller holding `role` may use the tool
/// of any operation whose name matches `pattern`.
struct RoleRule {
    role: String,
    pattern: Regex,
}

/// The claims read from a verified token: the caller's roles, the identity used
/// for delegated upstream tokens, and the `--trace-claim` claims selected for
/// tracing.
pub struct VerifiedClaims {
    pub roles: HashSet<String>,
    /// The `--trace-claim` claims that were present in the token, keeping their
    /// JSON shape. Empty when none are configured or none were present. Surfaced
    /// on the per-call tracing log, never in metric labels.
    pub traced: Map<String, Value>,
    /// Value of the delegation subject claim (`--upstream-oauth-subject-claim`,
    /// `sub` by default). `None` when the claim is absent or is not a string —
    /// which denies delegation rather than falling back to another identity.
    pub subject: Option<String>,
    /// The token's `iss`. Part of the delegated-token cache key: `sub` is only
    /// unique *within* an issuer, so two providers both minting `sub: alice`
    /// must not share a cache entry.
    pub issuer: Option<String>,
    /// The token's `exp`, in seconds since the Unix epoch. A delegated upstream
    /// token is never cached past the caller session it was minted for.
    pub expiry: Option<u64>,
}

/// Verifies incoming JWTs against a JWKS and decides which tools a caller may
/// use based on the roles in the token. Built once at startup and shared (via
/// an [`Arc`]) across every per-session server clone.
pub struct Authorizer {
    jwks: JwkSet,
    role_claim: String,
    /// Audiences the token's `aud` may match. Empty disables the check, which is
    /// the pre-existing behaviour and accepts a token addressed to any service
    /// the JWKS happens to cover.
    expected_audiences: Vec<String>,
    /// Issuers the token's `iss` may match. Empty disables the check.
    expected_issuers: Vec<String>,
    /// Skew tolerated on `exp`/`nbf`.
    clock_skew: Duration,
    /// Claim carrying the identity to delegate as. Lives here because this is
    /// where the token is decoded, even though the flag that sets it belongs to
    /// the upstream OAuth group.
    subject_claim: String,
    rules: Vec<RoleRule>,
    /// Tools anyone may use, with or without a token: the `*:` role mappings.
    public_tools: Vec<Regex>,
    /// Whether a caller without a valid token lists every tool, from
    /// `--inbound-anonymous-discovery`. It still calls the public ones alone.
    anonymous_discovery: bool,
    /// Names of the claims to copy into the per-call tracing log, from
    /// `--trace-claim`. Empty disables claim tracing.
    trace_claims: Vec<String>,
}

impl Authorizer {
    /// Build the authorizer from the CLI, or `None` when `--inbound-role-mapper`
    /// is not set (no authorization, every tool exposed). Fetches the JWKS from
    /// the configured URL or reads it from disk — this is why it is async.
    pub async fn from_cli(cli: &Cli) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(inbound) = cli.inbound() else {
            return Ok(None);
        };
        let Some(jwks) = load_jwks(cli, inbound).await? else {
            return Ok(None);
        };
        let jwks = without_short_rsa_keys(jwks, cli.min_rsa_key_bits);
        let (public, rules): (Vec<_>, Vec<_>) = parse_rules(&inbound.inbound_role_mapper)?
            .into_iter()
            .partition(|rule| rule.role == PUBLIC_ROLE);
        if inbound.inbound_expected_audiences.is_empty() {
            // Not an error: rejecting these tokens outright would break every
            // deployment that predates the flag. But it *is* worth saying, since
            // it means a token minted for another service passes here.
            tracing::warn!(
                "--inbound-expected-audience is not set; any JWT this JWKS can verify is accepted, \
                 including one issued for a different service. Set it to scope tokens to this \
                 server."
            );
        }
        Ok(Some(Arc::new(Self {
            jwks,
            role_claim: inbound.inbound_role_claim.clone(),
            expected_audiences: inbound.inbound_expected_audiences.clone(),
            expected_issuers: inbound.inbound_expected_issuers.clone(),
            clock_skew: inbound.inbound_clock_skew.unwrap_or(DEFAULT_CLOCK_SKEW),
            subject_claim: cli.upstream_oauth_subject_claim.clone(),
            rules,
            public_tools: public.into_iter().map(|rule| rule.pattern).collect(),
            anonymous_discovery: inbound.inbound_anonymous_discovery,
            trace_claims: inbound.trace_claims.clone(),
        })))
    }

    /// Verify `token` against the JWKS and return the claims it carries (roles
    /// and `sub`). Fails when the token is malformed, signed by an unknown key,
    /// expired, or otherwise fails verification.
    pub fn verify(&self, token: &str) -> anyhow::Result<VerifiedClaims> {
        let header = decode_header(token).context("decoding the JWT header")?;
        let kid = header
            .kid
            .context("the JWT has no `kid` header, cannot select a verification key")?;
        let jwk = self
            .jwks
            .find(&kid)
            .with_context(|| format!("no JWK in the set matches the token's kid `{kid}`"))?;
        if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)) {
            bail!("the JWK `{kid}` is published for encryption (`use: enc`), not signatures");
        }

        let key = DecodingKey::from_jwk(jwk).context("building a decoding key from the JWK")?;
        // Constrain the accepted algorithms to those the key allows so a forged
        // token cannot downgrade to e.g. HS256 against a public key.
        let mut validation = Validation::new(algorithm_for(jwk)?);
        validation.algorithms = algorithms_for(jwk)?;
        validation.leeway = self.clock_skew.as_secs();
        validation.validate_nbf = true;

        // `aud` and `iss` are only checked when an expectation is configured —
        // and whenever one is, the claim also becomes **mandatory**. Neither
        // `set_audience` nor `set_issuer` does that on its own, and without it a
        // token that simply omits the claim satisfies the constraint by default:
        // the check would be bypassable by leaving the claim out.
        let mut required = vec!["exp"];
        validation.validate_aud = !self.expected_audiences.is_empty();
        if !self.expected_audiences.is_empty() {
            validation.set_audience(&self.expected_audiences);
            required.push("aud");
        }
        if !self.expected_issuers.is_empty() {
            validation.set_issuer(&self.expected_issuers);
            required.push("iss");
        }
        validation.set_required_spec_claims(&required);

        let data = decode::<Value>(token, &key, &validation).context("verifying the JWT")?;
        Ok(VerifiedClaims {
            roles: extract_roles(&data.claims, &self.role_claim),
            traced: extract_traced_claims(&data.claims, &self.trace_claims),
            subject: extract_string(&data.claims, &self.subject_claim),
            issuer: extract_string(&data.claims, "iss"),
            expiry: data.claims.get("exp").and_then(Value::as_u64),
        })
    }

    /// Whether an authenticated caller holding `roles` may use the tool of
    /// `operation`. Without role rules, any authenticated caller may use any
    /// tool; a public tool is allowed whatever the roles.
    pub fn allows(&self, roles: &HashSet<String>, operation: &str) -> bool {
        self.rules.is_empty()
            || self.is_public(operation)
            || self
                .rules
                .iter()
                .any(|rule| roles.contains(&rule.role) && rule.pattern.is_match(operation))
    }

    /// Whether the tool of `operation` may be used without a token.
    pub fn is_public(&self, operation: &str) -> bool {
        self.public_tools
            .iter()
            .any(|pattern| pattern.is_match(operation))
    }

    pub fn has_public_tools(&self) -> bool {
        !self.public_tools.is_empty()
    }

    /// Whether a caller without a valid token lists every tool.
    pub fn anonymous_discovery(&self) -> bool {
        self.anonymous_discovery
    }

    /// Whether a request without a token has anything to do here: a public tool
    /// to call, or the catalogue to discover.
    pub fn admits_anonymous(&self) -> bool {
        self.has_public_tools() || self.anonymous_discovery
    }
}

/// Extract the bearer token from an `Authorization` header, if present and
/// well-formed (`Bearer <token>`, scheme case-insensitive).
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

/// Parse `role:operation_regex` entries, validating each regex at startup.
fn parse_rules(raw: &[String]) -> anyhow::Result<Vec<RoleRule>> {
    raw.iter()
        .map(|entry| {
            let (role, pattern) = entry.split_once(':').with_context(|| {
                format!("role mapping `{entry}` is not in `role:operation_regex` form")
            })?;
            let role = role.trim();
            if role.is_empty() {
                bail!("role mapping `{entry}` has an empty role");
            }
            let pattern = Regex::new(pattern)
                .with_context(|| format!("invalid operation regex in role mapping `{entry}`"))?;
            Ok(RoleRule {
                role: role.to_string(),
                pattern,
            })
        })
        .collect()
}

/// Load the JWKS from the configured URL (fetched at startup) or file, or
/// `None` when neither is set.
async fn load_jwks(cli: &Cli, inbound: &InboundArgs) -> anyhow::Result<Option<JwkSet>> {
    let bytes = match (&inbound.inbound_jwks_url, &inbound.inbound_jwks_file) {
        (Some(url), _) => {
            crate::http::warn_on_plaintext(
                "--inbound-jwks-url",
                url,
                "swap the keys and forge the callers' tokens",
            );
            tracing::debug!(%url, "fetching JWKS for JWT verification");
            let client = crate::http::client(cli).context("building the JWKS HTTP client")?;
            client
                .get(url.clone())
                .send()
                .await
                .with_context(|| format!("fetching JWKS from {url}"))?
                .error_for_status()
                .with_context(|| format!("JWKS request to {url} failed"))?
                .bytes()
                .await
                .with_context(|| format!("reading JWKS response body from {url}"))?
                .to_vec()
        }
        (None, Some(path)) => {
            tracing::debug!(path = %path.display(), "reading JWKS from file");
            tokio::fs::read(path)
                .await
                .with_context(|| format!("reading JWKS file {}", path.display()))?
        }
        (None, None) => return Ok(None),
    };

    let jwks: JwkSet = serde_json::from_slice(&bytes).context("parsing the JWKS document")?;
    tracing::debug!(keys = jwks.keys.len(), "loaded JWKS");
    Ok(Some(jwks))
}

/// Drop the RSA keys whose modulus is shorter than `min_rsa_bits`, warning about
/// each: a token one of them signs then matches no key and is refused.
fn without_short_rsa_keys(mut jwks: JwkSet, min_rsa_bits: u32) -> JwkSet {
    jwks.keys.retain(|jwk| match rsa_modulus_bits(jwk) {
        Some(bits) if bits < min_rsa_bits => {
            tracing::warn!(
                kid = jwk.common.key_id.as_deref().unwrap_or("-"),
                bits,
                min_bits = min_rsa_bits,
                "ignoring a JWKS key shorter than --min-rsa-key-bits; the tokens it signs are refused"
            );
            false
        }
        _ => true,
    });
    jwks
}

/// The primary verification algorithm for a JWK, picked from its key type.
fn algorithm_for(jwk: &Jwk) -> anyhow::Result<Algorithm> {
    Ok(match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Algorithm::RS256,
        AlgorithmParameters::EllipticCurve(_) => Algorithm::ES256,
        AlgorithmParameters::OctetKeyPair(_) => Algorithm::EdDSA,
        AlgorithmParameters::OctetKey(_) => {
            bail!("symmetric (oct) JWKs are not supported for token verification")
        }
        // `AlgorithmParameters` is `#[non_exhaustive]`: reject key types this
        // build does not know rather than guessing an algorithm for them.
        other => bail!("unsupported JWK key type {other:?} for token verification"),
    })
}

/// The algorithms a token verified with `jwk` may use: the one the JWK declares
/// in `alg` (RFC 7517 §4.4), or else every algorithm of its key family.
/// Restricting the validation to this set blocks algorithm-substitution attacks.
fn algorithms_for(jwk: &Jwk) -> anyhow::Result<Vec<Algorithm>> {
    let mut algorithms = family_algorithms(jwk)?;
    if let Some(declared) = jwk.common.key_algorithm {
        algorithms.retain(|&alg| KeyAlgorithm::from(alg) == declared);
        if algorithms.is_empty() {
            bail!(
                "the JWK declares `alg: {declared}`, which does not verify signatures with its key type"
            );
        }
    }
    Ok(algorithms)
}

/// Every algorithm a JWK's key family may legitimately use.
fn family_algorithms(jwk: &Jwk) -> anyhow::Result<Vec<Algorithm>> {
    Ok(match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => vec![
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
        ],
        AlgorithmParameters::EllipticCurve(_) => vec![Algorithm::ES256, Algorithm::ES384],
        AlgorithmParameters::OctetKeyPair(_) => vec![Algorithm::EdDSA],
        AlgorithmParameters::OctetKey(_) => {
            bail!("symmetric (oct) JWKs are not supported for token verification")
        }
        // See `algorithm_for`: unknown key types get no algorithm allow-list.
        other => bail!("unsupported JWK key type {other:?} for token verification"),
    })
}

/// Read the roles out of the configured claim. The claim may be a JSON array of
/// strings or a single whitespace-separated string; anything else yields no
/// roles.
fn extract_roles(claims: &Value, claim: &str) -> HashSet<String> {
    match claims.get(claim) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        _ => HashSet::new(),
    }
}

/// Read a claim that must be a string. A claim of any other shape yields `None`
/// rather than a stringified value: an identity derived from coercing a number
/// or an array is not an identity anyone registered with a provider.
fn extract_string(claims: &Value, claim: &str) -> Option<String> {
    match claims.get(claim) {
        Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
        _ => None,
    }
}

/// Pick the `--trace-claim` claims out of the token, preserving each value's
/// JSON shape (string, number, array, …). Claims absent from the token are
/// skipped — only what was actually present is traced.
fn extract_traced_claims(claims: &Value, names: &[String]) -> Map<String, Value> {
    names
        .iter()
        .filter_map(|name| claims.get(name).map(|value| (name.clone(), value.clone())))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::key_length::DEFAULT_MIN_RSA_KEY_BITS;
    use crate::test_keys::{keys, rsa_1024, rsa_2048};
    use http::HeaderValue;
    use serde_json::json;

    fn roles(values: &[&str]) -> HashSet<String> {
        values
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    }

    #[test]
    fn parse_rules_splits_on_the_first_colon() {
        // A regex may itself contain a colon; only the first one separates the
        // role from the pattern.
        let rules = parse_rules(&["admin:^get:.*".into()]).expect("valid mapping");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].role, "admin");
        assert!(rules[0].pattern.is_match("get:thing"));
    }

    #[test]
    fn a_star_mapping_is_public_and_not_a_role_rule() {
        let (public, rules): (Vec<_>, Vec<_>) =
            parse_rules(&["*:^get_public".into(), "admin:.*".into()])
                .expect("valid mappings")
                .into_iter()
                .partition(|rule| rule.role == PUBLIC_ROLE);
        assert_eq!(public.len(), 1);
        assert!(public[0].pattern.is_match("get_public_stats"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].role, "admin");
    }

    #[test]
    fn parse_rules_rejects_missing_colon_and_bad_regex() {
        assert!(parse_rules(&["adminonly".into()]).is_err());
        assert!(parse_rules(&["admin:(".into()]).is_err());
        assert!(parse_rules(&[":^get".into()]).is_err());
    }

    #[test]
    fn allows_matches_role_and_pattern() {
        let authz = Authorizer {
            jwks: JwkSet { keys: vec![] },
            role_claim: "roles".into(),
            subject_claim: "sub".into(),
            expected_audiences: Vec::new(),
            expected_issuers: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
            rules: parse_rules(&["admin:.*".into(), "reader:^get".into()]).expect("valid mappings"),
            public_tools: vec![],
            anonymous_discovery: false,
            trace_claims: vec![],
        };

        // admin can use anything.
        assert!(authz.allows(&roles(&["admin"]), "deletePet"));
        // reader only the read tools.
        assert!(authz.allows(&roles(&["reader"]), "getPet"));
        assert!(!authz.allows(&roles(&["reader"]), "deletePet"));
        // unknown role: nothing.
        assert!(!authz.allows(&roles(&["guest"]), "getPet"));
        // no roles at all: nothing.
        assert!(!authz.allows(&roles(&[]), "getPet"));
    }

    #[test]
    fn extract_roles_handles_array_string_and_absent() {
        assert_eq!(
            extract_roles(&json!({ "roles": ["a", "b"] }), "roles"),
            roles(&["a", "b"])
        );
        assert_eq!(
            extract_roles(&json!({ "roles": "a b" }), "roles"),
            roles(&["a", "b"])
        );
        assert!(extract_roles(&json!({ "roles": 42 }), "roles").is_empty());
        assert!(extract_roles(&json!({}), "roles").is_empty());
    }

    #[test]
    fn extract_traced_claims_keeps_present_claims_in_their_json_shape() {
        let claims = json!({
            "sub": "user-123",
            "email": "a@b.com",
            "tenant_id": 42,
            "groups": ["x", "y"],
        });
        let traced = extract_traced_claims(
            &claims,
            &[
                "sub".into(),
                "tenant_id".into(),
                "groups".into(),
                "missing".into(),
            ],
        );
        assert_eq!(traced.get("sub"), Some(&json!("user-123")));
        assert_eq!(traced.get("tenant_id"), Some(&json!(42)));
        assert_eq!(traced.get("groups"), Some(&json!(["x", "y"])));
        // Absent claims and claims not requested are left out.
        assert!(!traced.contains_key("missing"));
        assert!(!traced.contains_key("email"));
        // No names configured → nothing traced.
        assert!(extract_traced_claims(&claims, &[]).is_empty());
    }

    pub(crate) const TEST_KID: &str = "test-key";

    /// The test RSA key as a JWK, with `extra` members merged over it.
    fn test_jwk(extra: &Value) -> Value {
        let mut jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": TEST_KID,
            "n": crate::test_keys::keys().rsa_n,
            "e": "AQAB",
        });
        jwk.as_object_mut().expect("a JWK is an object").extend(
            extra
                .as_object()
                .expect("extra members are an object")
                .clone(),
        );
        jwk
    }

    pub(crate) fn test_authorizer() -> Authorizer {
        test_authorizer_with_jwk(&test_jwk(&json!({})))
    }

    fn test_authorizer_with_jwk(jwk: &Value) -> Authorizer {
        test_authorizer_with_min_rsa_bits(jwk, DEFAULT_MIN_RSA_KEY_BITS)
    }

    /// An authorizer whose JWKS holds `jwk` alone, filtered the way
    /// [`Authorizer::from_cli`] filters it under `--min-rsa-key-bits`.
    fn test_authorizer_with_min_rsa_bits(jwk: &Value, min_rsa_bits: u32) -> Authorizer {
        let jwks: JwkSet =
            serde_json::from_value(json!({ "keys": [jwk] })).expect("test JWKS parses");
        Authorizer {
            jwks: without_short_rsa_keys(jwks, min_rsa_bits),
            role_claim: "roles".into(),
            subject_claim: "sub".into(),
            expected_audiences: Vec::new(),
            expected_issuers: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
            rules: parse_rules(&["admin:.*".into()]).expect("valid mapping"),
            public_tools: vec![],
            anonymous_discovery: false,
            trace_claims: vec!["sub".into(), "email".into()],
        }
    }

    /// [`test_authorizer`] with `patterns` as its public tools.
    pub(crate) fn test_authorizer_with_public_tools(patterns: &[&str]) -> Authorizer {
        Authorizer {
            public_tools: patterns
                .iter()
                .map(|p| Regex::new(p).expect("valid regex"))
                .collect(),
            ..test_authorizer()
        }
    }

    /// [`test_authorizer`] with `--inbound-anonymous-discovery` on.
    pub(crate) fn test_authorizer_with_anonymous_discovery() -> Authorizer {
        Authorizer {
            anonymous_discovery: true,
            ..test_authorizer()
        }
    }

    #[test]
    fn anonymous_discovery_or_public_tools_admit_an_anonymous_caller() {
        assert!(!test_authorizer().admits_anonymous());
        assert!(test_authorizer_with_public_tools(&["^get_public"]).admits_anonymous());
        let discovery = test_authorizer_with_anonymous_discovery();
        assert!(discovery.admits_anonymous());
        // Discovery lists the tools, it does not make them public.
        assert!(!discovery.is_public("delete_pet"));
    }

    #[test]
    fn without_role_rules_an_authenticated_caller_may_use_every_tool() {
        let authz = Authorizer {
            rules: vec![],
            ..test_authorizer()
        };
        assert!(authz.allows(&roles(&[]), "delete_pet"));
        // Anonymous callers still get the public tools only.
        assert!(!authz.is_public("delete_pet"));
    }

    #[test]
    fn a_public_tool_is_allowed_without_roles_and_added_to_theirs() {
        let authz = test_authorizer_with_public_tools(&["^get_public"]);
        assert!(authz.has_public_tools());
        assert!(authz.allows(&roles(&[]), "get_public_stats"));
        assert!(!authz.allows(&roles(&[]), "delete_pet"));
        // Roles still grant what they granted; the public tools come on top.
        assert!(authz.allows(&roles(&["admin"]), "delete_pet"));
        assert!(authz.allows(&roles(&["guest"]), "get_public_stats"));
        assert!(!test_authorizer().has_public_tools());
    }

    /// Sign a token with the test key, `kid` header, a fixed `sub`, and the
    /// given expiry.
    pub(crate) fn sign(roles_claim: &Value, exp_unix: u64, kid: Option<&str>) -> String {
        sign_claims(
            &json!({ "roles": roles_claim, "sub": "user-123", "exp": exp_unix }),
            kid,
        )
    }

    /// Sign an arbitrary claim set with the test key.
    fn sign_claims(claims: &Value, kid: Option<&str>) -> String {
        sign_rsa(Algorithm::RS256, claims, kid)
    }

    /// Sign `claims` with the test RSA key under `alg`.
    fn sign_rsa(alg: Algorithm, claims: &Value, kid: Option<&str>) -> String {
        let key =
            jsonwebtoken::EncodingKey::from_rsa_pem(crate::test_keys::keys().rsa_pem.as_bytes())
                .expect("test key parses");
        sign_with(alg, &key, claims, kid)
    }

    fn sign_with(
        alg: Algorithm,
        key: &jsonwebtoken::EncodingKey,
        claims: &Value,
        kid: Option<&str>,
    ) -> String {
        let mut header = jsonwebtoken::Header::new(alg);
        header.kid = kid.map(str::to_string);
        jsonwebtoken::encode(&header, claims, key).expect("signing succeeds")
    }

    pub(crate) fn in_one_hour() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600
    }

    #[test]
    fn verify_reads_roles_and_traced_claims_from_a_valid_jwt() {
        let authz = test_authorizer();
        let token = sign(&json!(["admin", "reader"]), in_one_hour(), Some(TEST_KID));
        let claims = authz.verify(&token).expect("valid token verifies");
        assert_eq!(claims.roles, roles(&["admin", "reader"]));
        assert!(authz.allows(&claims.roles, "deletePet"));
        // `sub` is configured for tracing and present; `email` is configured but
        // absent from the token, so it is not traced.
        assert_eq!(claims.traced.get("sub"), Some(&json!("user-123")));
        assert!(!claims.traced.contains_key("email"));
    }

    #[test]
    fn verify_rejects_expired_and_tampered_tokens() {
        let authz = test_authorizer();

        // Expired: exp one hour in the past.
        let expired = sign(&json!(["admin"]), in_one_hour() - 7200, Some(TEST_KID));
        assert!(authz.verify(&expired).is_err());

        // Tampered signature: flip the last character of a valid token.
        let mut token = sign(&json!(["admin"]), in_one_hour(), Some(TEST_KID)).into_bytes();
        let last = token.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(token).unwrap();
        assert!(authz.verify(&tampered).is_err());

        // Unknown kid: no matching JWK.
        let unknown = sign(&json!(["admin"]), in_one_hour(), Some("other-key"));
        assert!(authz.verify(&unknown).is_err());
    }

    /// A token signed by the RSA key in `pem`, and a JWK carrying its modulus `n`.
    fn token_and_jwk_for(pem: &str, n: &str) -> (String, Value) {
        let encoding =
            jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("test key parses");
        let token = sign_with(
            Algorithm::RS256,
            &encoding,
            &json!({ "sub": "user-123", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        (token, test_jwk(&json!({ "n": n })))
    }

    #[test]
    fn a_1024_bit_jwks_key_is_ignored_by_default() {
        let (token, jwk) = token_and_jwk_for(&rsa_1024().pem, &rsa_1024().n);
        let authz = test_authorizer_with_jwk(&jwk);
        let Err(err) = authz.verify(&token) else {
            panic!("the token is refused");
        };
        let message = format!("{err:#}");
        assert!(message.contains("no JWK in the set matches"), "{message}");
    }

    #[test]
    fn a_1024_bit_jwks_key_verifies_once_the_minimum_is_lowered() {
        let (token, jwk) = token_and_jwk_for(&rsa_1024().pem, &rsa_1024().n);
        let authz = test_authorizer_with_min_rsa_bits(&jwk, 1024);
        authz
            .verify(&token)
            .expect("a lowered minimum accepts the key");
    }

    #[test]
    fn jwks_keys_of_2048_and_3072_bits_meet_the_default_minimum() {
        for (pem, n) in [
            (&rsa_2048().pem, &rsa_2048().n),
            (&keys().rsa_pem, &keys().rsa_n),
        ] {
            let (token, jwk) = token_and_jwk_for(pem, n);
            test_authorizer_with_jwk(&jwk)
                .verify(&token)
                .expect("the token verifies");
        }
    }

    #[test]
    fn the_minimum_leaves_non_rsa_jwks_keys_alone() {
        let ec: JwkSet = serde_json::from_value(json!({ "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "ec",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        }] }))
        .expect("an EC JWKS parses");
        assert_eq!(without_short_rsa_keys(ec, 4096).keys.len(), 1);
    }

    #[test]
    fn verify_reads_the_delegation_identity() {
        let authz = test_authorizer();
        let exp = in_one_hour();
        let token = sign_claims(
            &json!({
                "roles": ["admin"],
                "sub": "user-123",
                "iss": "https://idp.example.com/",
                "exp": exp,
            }),
            Some(TEST_KID),
        );
        let claims = authz.verify(&token).expect("valid token verifies");
        assert_eq!(claims.subject.as_deref(), Some("user-123"));
        // The issuer scopes the subject: it is half of the delegated cache key.
        assert_eq!(claims.issuer.as_deref(), Some("https://idp.example.com/"));
        assert_eq!(claims.expiry, Some(exp));
    }

    #[test]
    fn the_delegation_subject_can_come_from_another_claim() {
        // Many providers mint an opaque `sub` the upstream does not know, so the
        // claim is configurable.
        let mut authz = test_authorizer();
        authz.subject_claim = "email".into();
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "opaque-guid", "email": "a@b.com", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        let claims = authz.verify(&token).expect("valid token verifies");
        assert_eq!(claims.subject.as_deref(), Some("a@b.com"));
    }

    #[test]
    fn a_missing_or_non_string_subject_claim_denies_delegation() {
        let authz = test_authorizer();

        // Absent: no identity to act as.
        let token = sign_claims(
            &json!({ "roles": ["admin"], "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&token).expect("verifies").subject.is_none());

        // Empty is not an identity either.
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&token).expect("verifies").subject.is_none());

        // A non-string claim must never become an identity. Which layer refuses
        // it varies — `jsonwebtoken` types the registered claims itself and
        // rejects a composite value outright, while a scalar reaches our own
        // guard — so assert the property that matters rather than the mechanism.
        for shape in [json!(42), json!(["a"]), json!(null), json!({ "a": 1 })] {
            let token = sign_claims(
                &json!({ "roles": ["admin"], "sub": shape.clone(), "exp": in_one_hour() }),
                Some(TEST_KID),
            );
            let subject = authz.verify(&token).ok().and_then(|claims| claims.subject);
            assert!(
                subject.is_none(),
                "a `sub` of {shape} must not yield an identity, got {subject:?}"
            );
        }

        // A *custom* claim is not one `jsonwebtoken` knows about, so this is
        // where our own guard earns its keep: no identity, rather than a
        // stringified number.
        let mut authz = test_authorizer();
        authz.subject_claim = "tenant_id".into();
        for shape in [json!(42), json!(["a"]), json!(null)] {
            let token = sign_claims(
                &json!({ "roles": ["admin"], "sub": "user-123", "tenant_id": shape.clone(), "exp": in_one_hour() }),
                Some(TEST_KID),
            );
            assert!(
                authz.verify(&token).expect("verifies").subject.is_none(),
                "a claim of {shape} must not yield a subject"
            );
        }
    }

    #[test]
    fn without_an_expected_audience_any_verifiable_token_is_accepted() {
        // The pre-existing behaviour, pinned: a token addressed to another
        // service still verifies. This is why the flag exists, and why startup
        // warns when it is unset.
        let authz = test_authorizer();
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "aud": "some-other-service", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&token).is_ok());
    }

    #[test]
    fn an_expected_audience_rejects_a_token_addressed_elsewhere() {
        let mut authz = test_authorizer();
        authz.expected_audiences = vec!["oas2mcp".into()];

        let ours = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "aud": "oas2mcp", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&ours).is_ok(), "our own audience must pass");

        let theirs = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "aud": "some-other-service", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(
            authz.verify(&theirs).is_err(),
            "a token minted for another service must be refused"
        );
    }

    #[test]
    fn an_expected_audience_makes_the_claim_mandatory() {
        // Otherwise the check is bypassable by simply omitting `aud`.
        let mut authz = test_authorizer();
        authz.expected_audiences = vec!["oas2mcp".into()];
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(
            authz.verify(&token).is_err(),
            "a token with no `aud` is not addressed to us either"
        );
    }

    #[test]
    fn any_one_of_several_expected_audiences_is_enough() {
        let mut authz = test_authorizer();
        authz.expected_audiences = vec!["oas2mcp".into(), "oas2mcp-staging".into()];
        for aud in ["oas2mcp", "oas2mcp-staging"] {
            let token = sign_claims(
                &json!({ "roles": ["admin"], "sub": "u", "aud": aud, "exp": in_one_hour() }),
                Some(TEST_KID),
            );
            assert!(authz.verify(&token).is_ok(), "{aud} must pass");
        }
    }

    #[test]
    fn an_audience_array_matches_when_any_entry_does() {
        // `aud` is allowed to be an array (RFC 7519 §4.1.3), which is what a
        // token minted for several services looks like.
        let mut authz = test_authorizer();
        authz.expected_audiences = vec!["oas2mcp".into()];
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "aud": ["other", "oas2mcp"], "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&token).is_ok());
    }

    #[test]
    fn an_expected_issuer_rejects_another_issuer() {
        let mut authz = test_authorizer();
        authz.expected_issuers = vec!["https://idp.example.com/".into()];

        let ours = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "iss": "https://idp.example.com/", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&ours).is_ok());

        // A key shared between a staging and a production realm is the case this
        // catches: the JWKS verifies both, only `iss` tells them apart.
        let staging = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "iss": "https://staging-idp.example.com/", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&staging).is_err());

        // And a token with no `iss` cannot satisfy the constraint either.
        let anonymous = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "exp": in_one_hour() }),
            Some(TEST_KID),
        );
        assert!(authz.verify(&anonymous).is_err());
    }

    #[test]
    fn a_token_with_no_expiry_is_refused() {
        // A bearer token that never expires is not something to accept quietly.
        // `jsonwebtoken` requires `exp` by default; pinned so a future change to
        // the validation setup cannot silently drop it.
        let authz = test_authorizer();
        let token = sign_claims(&json!({ "roles": ["admin"], "sub": "u" }), Some(TEST_KID));
        assert!(authz.verify(&token).is_err());
    }

    #[test]
    fn an_unsigned_alg_none_token_is_refused() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let token = format!(
            "{}.{}.",
            encode(json!({ "alg": "none", "typ": "JWT", "kid": TEST_KID })),
            encode(json!({ "roles": ["admin"], "sub": "u", "exp": in_one_hour() })),
        );
        assert!(test_authorizer().verify(&token).is_err());
    }

    #[test]
    fn an_hmac_token_keyed_with_the_public_key_is_refused() {
        // RFC 8725 §2.1: a verifier that took the algorithm from the token would
        // check this HMAC with the public key it holds — which the forger has too.
        let public =
            jsonwebtoken::EncodingKey::from_secret(crate::test_keys::keys().rsa_n.as_bytes())
                .expect("an HMAC key builds");
        let claims = json!({ "roles": ["admin"], "sub": "u", "exp": in_one_hour() });
        for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            let token = sign_with(alg, &public, &claims, Some(TEST_KID));
            assert!(test_authorizer().verify(&token).is_err(), "{alg:?}");
        }
    }

    #[test]
    fn the_algorithm_declared_by_the_jwk_is_the_only_one_accepted() {
        let claims = json!({ "roles": ["admin"], "sub": "u", "exp": in_one_hour() });
        let pss = sign_rsa(Algorithm::PS256, &claims, Some(TEST_KID));
        // The test JWK declares `alg: RS256`.
        assert!(test_authorizer().verify(&pss).is_err());
        // Without `alg`, any algorithm of the key's family verifies.
        let any_rsa = test_authorizer_with_jwk(&test_jwk(&json!({ "alg": null })));
        assert!(any_rsa.verify(&pss).is_ok());
    }

    #[test]
    fn a_jwk_whose_alg_does_not_sign_verifies_nothing() {
        let authz = test_authorizer_with_jwk(&test_jwk(&json!({ "alg": "RSA-OAEP" })));
        let token = sign(&json!(["admin"]), in_one_hour(), Some(TEST_KID));
        assert!(authz.verify(&token).is_err());
    }

    #[test]
    fn an_encryption_jwk_verifies_nothing() {
        let authz = test_authorizer_with_jwk(&test_jwk(&json!({ "use": "enc" })));
        let token = sign(&json!(["admin"]), in_one_hour(), Some(TEST_KID));
        assert!(authz.verify(&token).is_err());
    }

    #[test]
    fn a_token_not_valid_yet_is_refused_beyond_the_clock_skew() {
        let now = in_one_hour() - 3600;
        let with_nbf = |nbf: u64| {
            sign_claims(
                &json!({ "roles": ["admin"], "sub": "u", "nbf": nbf, "exp": now + 7200 }),
                Some(TEST_KID),
            )
        };
        let authz = test_authorizer();
        assert!(authz.verify(&with_nbf(now - 10)).is_ok());
        // Inside the default 60s tolerance.
        assert!(authz.verify(&with_nbf(now + 30)).is_ok());
        assert!(authz.verify(&with_nbf(now + 3600)).is_err());
    }

    #[test]
    fn clock_skew_widens_the_expiry_window() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();

        // Expired 90 seconds ago: outside the default 60s tolerance...
        let token = sign_claims(
            &json!({ "roles": ["admin"], "sub": "u", "exp": now - 90 }),
            Some(TEST_KID),
        );
        let authz = test_authorizer();
        assert!(authz.verify(&token).is_err());

        // ...but inside a deliberately generous one. This is the knob for a
        // provider whose clock disagrees with ours.
        let mut authz = test_authorizer();
        authz.clock_skew = Duration::from_secs(300);
        assert!(authz.verify(&token).is_ok());
    }

    #[test]
    fn bearer_token_parses_scheme_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer abc.def.ghi"),
        );
        assert_eq!(bearer_token(&headers), Some("abc.def.ghi"));

        headers.insert("authorization", HeaderValue::from_static("bearer  spaced "));
        assert_eq!(bearer_token(&headers), Some("spaced"));

        // Non-bearer schemes and empty tokens yield nothing.
        headers.insert("authorization", HeaderValue::from_static("Basic Zm9v"));
        assert_eq!(bearer_token(&headers), None);
        headers.insert("authorization", HeaderValue::from_static("Bearer "));
        assert_eq!(bearer_token(&headers), None);
        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }
}
