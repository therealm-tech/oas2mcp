//! Command-line interface. Configuration resolves CLI flags → environment
//! variables → defaults, and every option carries an `env = "..."`.

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};
use regex::Regex;
use url::Url;

use crate::key_length::DEFAULT_MIN_RSA_KEY_BITS;
use crate::rename::{DEFAULT_MAX_NAME_LEN, RenameRule};
use crate::secret::Secret;

/// Signature algorithm for the JWT client assertions of RFC 7523. Only
/// asymmetric algorithms are offered: RFC 7523 §2.2 permits a MAC, but an HMAC
/// keyed on the client secret adds nothing over sending the secret itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum SigningAlg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl fmt::Display for SigningAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_value_name(self, f)
    }
}

/// Write the name clap parses `value` from, so `default_value_t` round-trips.
fn write_value_name(value: &impl ValueEnum, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let value = value
        .to_possible_value()
        .expect("no ValueEnum variant is skipped");
    f.write_str(value.get_name())
}

/// Which OAuth grant obtains the upstream token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum UpstreamGrant {
    /// RFC 6749 — the server acts as itself. One token for every caller.
    ClientCredentials,
    /// RFC 7523 §2.1 — a JWT assertion *is* the grant, so the token can be
    /// obtained on behalf of a subject rather than for the server itself.
    /// oas2mcp signs the assertion with its own key, naming the subject it
    /// speaks for; the authorization server must trust it to assert that
    /// subject.
    JwtBearer,
    /// RFC 7523 §2.1 with the caller's own verified JWT relayed as the
    /// assertion. No key needed, but the caller's token must be addressed
    /// (`aud`) to the authorization server, which most identity providers do
    /// not do by default.
    JwtBearerRelay,
}

impl fmt::Display for UpstreamGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_value_name(self, f)
    }
}

/// Which credentials authenticate the OpenAPI document fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum DocumentAuth {
    /// Its own: `--openapi-header` and `--openapi-oauth-*`.
    Own,
    /// The upstream API's: `--header` and the `--upstream-oauth-*` token.
    Upstream,
}

impl fmt::Display for DocumentAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_value_name(self, f)
    }
}

/// How log lines are written to stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable `key=value` lines.
    Text,
    /// One JSON object per line, for a log pipeline that parses it.
    Json,
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = self.to_possible_value().expect("no variant is skipped");
        f.write_str(value.get_name())
    }
}

fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8000))
}

#[derive(Debug, Clone, Parser)]
#[command(name = "oas2mcp", version, about, long_about = None)]
// A grant authenticates with a shared secret or a signed assertion, never both.
// That "exactly one" is not an `ArgGroup`: groups do not reach the subcommands
// that global args do, so clap would reject `oas2mcp http --openapi-oauth-*`.
// The pairs conflict here, and `TokenConfig` refuses a grant with neither.
pub struct Cli {
    /// Path to an OpenAPI document (JSON or YAML) on disk.
    #[arg(
        global = true,
        long,
        env = "OPENAPI_FILE",
        conflicts_with = "openapi_url"
    )]
    pub openapi_file: Option<PathBuf>,

    /// URL of an OpenAPI document (JSON or YAML) fetched at startup (and
    /// periodically when `--reload-every` is set).
    #[arg(
        global = true,
        long,
        env = "OPENAPI_URL",
        conflicts_with = "openapi_file"
    )]
    pub openapi_url: Option<Url>,

    /// Header to send when fetching the OpenAPI document from `--openapi-url`,
    /// as `Name: Value`. Repeatable; use it when the document URL is not public
    /// and needs auth (e.g. `Authorization: Bearer ...`). This is separate from
    /// `--header`, which targets the upstream API, not the document URL. When
    /// set via the environment variable, separate headers with newlines.
    #[arg(
        global = true,
        long = "openapi-header",
        env = "OPENAPI_HEADERS",
        hide_env_values = true,
        value_delimiter = '\n'
    )]
    pub openapi_headers: Vec<Secret>,

    /// Re-fetch the OpenAPI document from `--openapi-url` on this interval and
    /// rebuild the exposed tool set (e.g. `30s`, `5m`, `1h`). Omit to load the
    /// document only once at startup. Ignored when the document is loaded from a
    /// file rather than a URL.
    #[arg(global = true, long, env = "RELOAD_EVERY", value_parser = humantime::parse_duration)]
    pub reload_every: Option<Duration>,

    /// Expose the OpenAPI document as the MCP resource `openapi://document`
    /// (`application/json`), so a client can read the API contract. Each
    /// caller reads a copy cut down to the operations it can list — those the
    /// filters keep and its roles grant — with the components they reference.
    /// The rest (`info`, `servers`, security schemes in use, the shared schemas)
    /// is shown as written, so leave it off when those must stay private.
    #[arg(global = true, long = "openapi-resource", env = "OPENAPI_RESOURCE")]
    pub openapi_resource: bool,

    /// Which credentials fetch the document from `--openapi-url`. `own` (the
    /// default) uses `--openapi-header` and `--openapi-oauth-*`. `upstream`
    /// reuses those of the upstream API calls, `--header` and the
    /// `--upstream-oauth-*` token, for an API that serves its own document —
    /// then no `--openapi-header` or `--openapi-oauth-*` flag may be set, and
    /// the upstream token must not be obtained per caller.
    #[arg(global = true, long = "openapi-auth", env = "OPENAPI_AUTH", default_value_t = DocumentAuth::Own)]
    pub openapi_auth: DocumentAuth,

    /// OAuth 2.0 token endpoint for the `client_credentials` grant. When set,
    /// the OpenAPI document fetch (initial and every reload) authenticates with
    /// a bearer token obtained here, refreshed automatically before it expires —
    /// use it instead of a static `--openapi-header` token that would go stale
    /// on a long-running server. Requires `--openapi-oauth-client-id` plus one
    /// of `--openapi-oauth-client-secret`, `--openapi-oauth-client-secret-file`
    /// and `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-token-url",
        env = "OPENAPI_OAUTH_TOKEN_URL",
        requires = "openapi_oauth_client_id"
    )]
    pub openapi_oauth_token_url: Option<Url>,

    /// OAuth 2.0 client ID for the document-fetch `client_credentials` grant.
    #[arg(
        global = true,
        long = "openapi-oauth-client-id",
        env = "OPENAPI_OAUTH_CLIENT_ID"
    )]
    pub openapi_oauth_client_id: Option<String>,

    /// OAuth 2.0 client secret for the document-fetch `client_credentials`
    /// grant, sent over HTTP Basic. Prefer the environment variable over the
    /// command line so the secret does not leak into the process list. Mutually
    /// exclusive with `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-client-secret",
        env = "OPENAPI_OAUTH_CLIENT_SECRET",
        hide_env_values = true,
        conflicts_with = "openapi_oauth_private_key"
    )]
    pub openapi_oauth_client_secret: Option<Secret>,

    /// Path to a file holding the document-fetch client secret, read once at startup; a trailing newline
    /// is ignored. Keeps the secret out of the environment as well as of the
    /// process list. Mutually exclusive with `--openapi-oauth-client-secret` and
    /// `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-client-secret-file",
        env = "OPENAPI_OAUTH_CLIENT_SECRET_FILE",
        conflicts_with_all = ["openapi_oauth_client_secret", "openapi_oauth_private_key"]
    )]
    pub openapi_oauth_client_secret_file: Option<PathBuf>,

    /// Path to a PEM file holding the client's private key, to authenticate the
    /// document-fetch grant with a signed JWT assertion instead of a shared
    /// secret (`private_key_jwt`, RFC 7523 §2.2). Use it with providers that
    /// will not issue a client secret, or to keep the credential
    /// non-exportable. PKCS#8 PEM is expected; the algorithm is
    /// `--openapi-oauth-signing-alg`. Mutually exclusive with
    /// `--openapi-oauth-client-secret`.
    #[arg(
        global = true,
        long = "openapi-oauth-private-key",
        env = "OPENAPI_OAUTH_PRIVATE_KEY_FILE"
    )]
    pub openapi_oauth_private_key: Option<PathBuf>,

    /// `kid` header to put on the client assertion, so the provider can pick the
    /// right key from the ones it has registered for this client. Omit when the
    /// provider holds a single key. Only used with
    /// `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-key-id",
        env = "OPENAPI_OAUTH_KEY_ID",
        requires = "openapi_oauth_private_key"
    )]
    pub openapi_oauth_key_id: Option<String>,

    /// Algorithm used to sign the client assertion. Must match the key type of
    /// `--openapi-oauth-private-key` (an RSA key for `rs*`/`ps*`, an EC key for
    /// `es*`, an Ed25519 key for `eddsa`) and be one the provider accepts. Only
    /// used with `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-signing-alg",
        env = "OPENAPI_OAUTH_SIGNING_ALG",
        default_value_t = SigningAlg::Rs256
    )]
    pub openapi_oauth_signing_alg: SigningAlg,

    /// `aud` claim of the client assertion, identifying the authorization
    /// server. Defaults to the token endpoint URL, which is what RFC 7523
    /// suggests and what most providers expect; override it when the provider
    /// wants its issuer identifier instead. Only used with
    /// `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-assertion-audience",
        env = "OPENAPI_OAUTH_ASSERTION_AUDIENCE",
        requires = "openapi_oauth_private_key"
    )]
    pub openapi_oauth_assertion_audience: Option<String>,

    /// How long a client assertion stays valid (e.g. `30s`, `2m`). Defaults to
    /// `60s`. Keep it short — the assertion is minted per token request, so a
    /// long window only widens the replay opportunity. Only used with
    /// `--openapi-oauth-private-key`.
    #[arg(
        global = true,
        long = "openapi-oauth-assertion-lifetime",
        env = "OPENAPI_OAUTH_ASSERTION_LIFETIME",
        value_parser = humantime::parse_duration,
        requires = "openapi_oauth_private_key"
    )]
    pub openapi_oauth_assertion_lifetime: Option<Duration>,

    /// OAuth 2.0 scope requested for the document-fetch token. Repeatable; sent
    /// space-joined as the `scope` parameter. When set via the environment
    /// variable, separate scopes with newlines.
    #[arg(
        global = true,
        long = "openapi-oauth-scope",
        env = "OPENAPI_OAUTH_SCOPES",
        value_delimiter = '\n'
    )]
    pub openapi_oauth_scopes: Vec<String>,

    /// OAuth 2.0 `audience` parameter of the document-fetch token request, which
    /// some providers (e.g. Auth0) require to issue a token for the target API.
    /// It is the audience of the token obtained, not the `aud` of the client
    /// assertion, which is `--openapi-oauth-assertion-audience`.
    #[arg(
        global = true,
        long = "openapi-oauth-token-audience",
        env = "OPENAPI_OAUTH_TOKEN_AUDIENCE"
    )]
    pub openapi_oauth_token_audience: Option<String>,

    /// Base URL of the upstream API that tool calls are proxied to. Overrides
    /// the `servers` entry of the OpenAPI document.
    #[arg(global = true, long, env = "BASE_URL")]
    pub base_url: Option<Url>,

    /// Extra header attached to every upstream request, as `Name: Value`.
    /// Repeatable; use it for auth (e.g. `Authorization: Bearer ...`). When set
    /// via the environment variable, separate headers with newlines.
    #[arg(
        global = true,
        long = "header",
        env = "UPSTREAM_HEADERS",
        hide_env_values = true,
        value_delimiter = '\n'
    )]
    pub headers: Vec<Secret>,

    /// OAuth 2.0 token endpoint for the `client_credentials` grant used to
    /// authenticate **upstream API calls**. When set, every proxied tool call
    /// carries an `Authorization: Bearer` obtained here and refreshed
    /// automatically before it expires — use it instead of a static
    /// `--header Authorization` that would go stale on a long-running server.
    /// Independent of `--openapi-oauth-token-url`, which covers the document
    /// fetch: the two may target different providers. Requires
    /// `--upstream-oauth-client-id` plus one of
    /// `--upstream-oauth-client-secret` / `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-token-url",
        env = "UPSTREAM_OAUTH_TOKEN_URL",
        requires = "upstream_oauth_client_id"
    )]
    pub upstream_oauth_token_url: Option<Url>,

    /// OAuth 2.0 client ID for the upstream-API token.
    #[arg(
        global = true,
        long = "upstream-oauth-client-id",
        env = "UPSTREAM_OAUTH_CLIENT_ID"
    )]
    pub upstream_oauth_client_id: Option<String>,

    /// OAuth 2.0 client secret for the upstream-API token, sent over HTTP Basic.
    /// Prefer the environment variable over the command line so the secret does
    /// not leak into the process list. Mutually exclusive with
    /// `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-client-secret",
        env = "UPSTREAM_OAUTH_CLIENT_SECRET",
        hide_env_values = true,
        conflicts_with = "upstream_oauth_private_key"
    )]
    pub upstream_oauth_client_secret: Option<Secret>,

    /// Path to a file holding the upstream-API client secret, read once at startup; a trailing newline
    /// is ignored. Keeps the secret out of the environment as well as of the
    /// process list. Mutually exclusive with `--upstream-oauth-client-secret` and
    /// `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-client-secret-file",
        env = "UPSTREAM_OAUTH_CLIENT_SECRET_FILE",
        conflicts_with_all = ["upstream_oauth_client_secret", "upstream_oauth_private_key"]
    )]
    pub upstream_oauth_client_secret_file: Option<PathBuf>,

    /// Path to a PEM file holding the client's private key, to authenticate the
    /// upstream-API grant with a signed JWT assertion instead of a shared secret
    /// (`private_key_jwt`, RFC 7523 §2.2). PKCS#8 PEM is expected; the algorithm
    /// is `--upstream-oauth-signing-alg`. Mutually exclusive with
    /// `--upstream-oauth-client-secret`.
    #[arg(
        global = true,
        long = "upstream-oauth-private-key",
        env = "UPSTREAM_OAUTH_PRIVATE_KEY_FILE"
    )]
    pub upstream_oauth_private_key: Option<PathBuf>,

    /// `kid` header to put on the upstream-API client assertion. Only used with
    /// `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-key-id",
        env = "UPSTREAM_OAUTH_KEY_ID",
        requires = "upstream_oauth_private_key"
    )]
    pub upstream_oauth_key_id: Option<String>,

    /// Algorithm used to sign the upstream-API client assertion. Must match the
    /// key type of `--upstream-oauth-private-key`. Only used with that flag.
    #[arg(
        global = true,
        long = "upstream-oauth-signing-alg",
        env = "UPSTREAM_OAUTH_SIGNING_ALG",
        default_value_t = SigningAlg::Rs256
    )]
    pub upstream_oauth_signing_alg: SigningAlg,

    /// `aud` claim of the upstream-API client assertion. Defaults to the token
    /// endpoint URL. Only used with `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-assertion-audience",
        env = "UPSTREAM_OAUTH_ASSERTION_AUDIENCE",
        requires = "upstream_oauth_private_key"
    )]
    pub upstream_oauth_assertion_audience: Option<String>,

    /// How long an upstream-API client assertion stays valid (e.g. `30s`).
    /// Defaults to `60s`. Only used with `--upstream-oauth-private-key`.
    #[arg(
        global = true,
        long = "upstream-oauth-assertion-lifetime",
        env = "UPSTREAM_OAUTH_ASSERTION_LIFETIME",
        value_parser = humantime::parse_duration,
        requires = "upstream_oauth_private_key"
    )]
    pub upstream_oauth_assertion_lifetime: Option<Duration>,

    /// Which grant obtains the upstream token. `client-credentials` (the
    /// default) gets one token for the server itself, shared by every caller.
    /// `jwt-bearer` (RFC 7523 §2.1) presents a JWT assertion as the grant, which
    /// is what lets the token be obtained **on behalf of the caller** — so the
    /// upstream API sees who is really acting and can apply its own
    /// authorization, instead of every call arriving as one service account.
    /// oas2mcp signs that assertion with `--upstream-oauth-private-key`.
    /// `jwt-bearer-relay` relays the caller's own verified JWT as the assertion
    /// instead, which needs no key but requires the caller's token to be
    /// addressed to the authorization server.
    #[arg(
        global = true,
        long = "upstream-oauth-grant",
        env = "UPSTREAM_OAUTH_GRANT",
        default_value_t = UpstreamGrant::ClientCredentials
    )]
    pub upstream_oauth_grant: UpstreamGrant,

    /// `iss` claim of the `jwt-bearer` assertion, identifying oas2mcp to the
    /// authorization server. Defaults to `--upstream-oauth-client-id`. Only used
    /// with `--upstream-oauth-grant jwt-bearer`, where oas2mcp signs it. Not
    /// to be confused with `--inbound-expected-issuer`, the `iss` accepted on
    /// incoming caller tokens.
    #[arg(
        global = true,
        long = "upstream-oauth-assertion-issuer",
        env = "UPSTREAM_OAUTH_ASSERTION_ISSUER"
    )]
    pub upstream_oauth_assertion_issuer: Option<String>,

    /// Fixed `sub` for the `jwt-bearer` assertion: every call obtains a token for
    /// this one subject, whoever the caller is. Use it for a service account.
    /// Mutually exclusive with `--upstream-oauth-subject-claim`, which is the
    /// per-caller alternative and the default.
    #[arg(
        global = true,
        long = "upstream-oauth-subject",
        env = "UPSTREAM_OAUTH_SUBJECT",
        conflicts_with = "upstream_oauth_subject_claim"
    )]
    pub upstream_oauth_subject: Option<String>,

    /// Name of the claim in the **caller's verified JWT** whose value becomes the
    /// `sub` of the `jwt-bearer` assertion — i.e. the identity oas2mcp acts on
    /// behalf of. Defaults to `sub`; many providers need `email` or
    /// `preferred_username` instead, because their `sub` is an opaque identifier
    /// the upstream authorization server does not know.
    ///
    /// Delegation requires a verified caller identity, so this mode needs
    /// a JWKS (`--inbound-jwks-url`/`--inbound-jwks-file`) and the `http` transport. A
    /// call whose token lacks the claim is **rejected**: falling back to a
    /// broader identity would turn a configuration slip into a privilege
    /// escalation.
    #[arg(
        global = true,
        long = "upstream-oauth-subject-claim",
        env = "UPSTREAM_OAUTH_SUBJECT_CLAIM",
        default_value = "sub"
    )]
    pub upstream_oauth_subject_claim: String,

    /// OAuth 2.0 scope requested for the upstream-API token. Repeatable; sent
    /// space-joined as the `scope` parameter. When set via the environment
    /// variable, separate scopes with newlines.
    #[arg(
        global = true,
        long = "upstream-oauth-scope",
        env = "UPSTREAM_OAUTH_SCOPES",
        value_delimiter = '\n'
    )]
    pub upstream_oauth_scopes: Vec<String>,

    /// OAuth 2.0 `audience` parameter of the upstream-API token request, which
    /// some providers (e.g. Auth0) require to issue a token for the target API.
    /// It is the audience of the token obtained, not the `aud` of the client
    /// assertion, which is `--upstream-oauth-assertion-audience`.
    #[arg(
        global = true,
        long = "upstream-oauth-token-audience",
        env = "UPSTREAM_OAUTH_TOKEN_AUDIENCE"
    )]
    pub upstream_oauth_token_audience: Option<String>,

    /// Smallest RSA modulus, in bits, accepted for any RSA key: the
    /// `--openapi-oauth-private-key` and `--upstream-oauth-private-key` signing
    /// keys, and the keys of the inbound JWKS. Defaults to 2048, the NIST
    /// minimum through 2030. A signing key below it stops startup; a JWKS key
    /// below it is ignored with a warning, so the tokens it signs are refused.
    ///
    /// Lower it only to interoperate with a peer that cannot rotate to a longer
    /// key: a shorter RSA key is within reach of a well-funded attacker, who
    /// could then forge the tokens or assertions it signs. Keys under 1024 bits
    /// are never accepted.
    #[arg(
        global = true,
        long = "min-rsa-key-bits",
        env = "MIN_RSA_KEY_BITS",
        default_value_t = DEFAULT_MIN_RSA_KEY_BITS,
        value_parser = clap::value_parser!(u32).range(1024..)
    )]
    pub min_rsa_key_bits: u32,

    /// Base OTLP endpoint to push tool-call metrics to over HTTP/protobuf (e.g.
    /// `http://localhost:4318`). When set, metrics are exported to this
    /// collector; the `/v1/metrics` signal path is appended automatically.
    /// Honours the standard `OTEL_EXPORTER_OTLP_ENDPOINT` variable. Independent
    /// of `--metrics-addr`; enable either, both, or neither.
    #[arg(
        global = true,
        long = "otlp-endpoint",
        env = "OTEL_EXPORTER_OTLP_ENDPOINT"
    )]
    pub otlp_endpoint: Option<Url>,

    /// Address to serve a Prometheus `/metrics` endpoint on (e.g.
    /// `0.0.0.0:9090`). When set, tool-call metrics are exposed for scraping on
    /// a dedicated HTTP server, independent of the MCP transport.
    #[arg(global = true, long = "metrics-addr", env = "METRICS_ADDR")]
    pub metrics_addr: Option<SocketAddr>,

    /// `service.name` reported on exported metrics.
    #[arg(
        global = true,
        long = "otel-service-name",
        env = "OTEL_SERVICE_NAME",
        default_value = "oas2mcp"
    )]
    pub otel_service_name: String,

    /// Only expose operations whose name (operationId, or `<method>_<path>`)
    /// matches this regex (e.g. `^(get|post)ApiV4Projects`). Unanchored unless
    /// the pattern anchors itself. Repeatable; an operation is kept if it
    /// matches any `--include-regex` or carries any `--tag`. Use it to cut a
    /// huge API down to a usable tool set. Invalid patterns are rejected at startup. When set via
    /// the environment variable, separate patterns with newlines.
    #[arg(
        global = true,
        long = "include-regex",
        env = "INCLUDE_OPERATIONS_REGEX",
        value_delimiter = '\n',
        value_parser = Regex::new
    )]
    pub include_operations_regex: Vec<Regex>,

    /// Drop operations whose name matches this regex. Repeatable; takes
    /// precedence over the allowlist. Invalid patterns are rejected at startup.
    /// When set via the environment variable, separate patterns with newlines.
    #[arg(
        global = true,
        long = "exclude-regex",
        env = "EXCLUDE_OPERATIONS_REGEX",
        value_delimiter = '\n',
        value_parser = Regex::new
    )]
    pub exclude_operations_regex: Vec<Regex>,

    /// Only expose operations carrying this OpenAPI tag (case-insensitive).
    /// Repeatable; combines with `--include-regex` as an allowlist. When set via the
    /// environment variable, separate tags with newlines.
    #[arg(
        global = true,
        long = "tag",
        env = "INCLUDE_TAGS",
        value_delimiter = '\n'
    )]
    pub include_tags: Vec<String>,

    /// Drop operations carrying this OpenAPI tag (case-insensitive). Repeatable;
    /// takes precedence over the allowlist. When set via the environment
    /// variable, separate tags with newlines.
    #[arg(
        global = true,
        long = "exclude-tag",
        env = "EXCLUDE_TAGS",
        value_delimiter = '\n'
    )]
    pub exclude_tags: Vec<String>,

    /// Rewrite tool names, as `<regex>=<replacement>`, split on the **first**
    /// `=` (a pattern matching a literal `=` writes it `\x3D`). Repeatable, and
    /// the rules chain: each one rewrites the output of the previous, in
    /// declaration order, so a list of abbreviations composes. The replacement
    /// expands capture groups — write `${1}` rather than `$1` when the next
    /// character is a letter, digit or `_`, since the longest possible group
    /// name is taken.
    ///
    /// Renaming happens **after** filtering, which keeps matching the raw
    /// `operationId`: an existing `--include-regex`/`--exclude-regex` allowlist is unaffected
    /// by the rules added here. Invalid patterns are rejected at startup. When
    /// set via the environment variable, separate rules with newlines.
    ///
    /// Example, for GitLab:
    /// `--rename '^(get|post|put|delete|patch)ApiV4=${1}_' --rename 'Projects?Id=proj'`
    #[arg(
        global = true,
        long = "rename",
        env = "RENAME_OPERATIONS",
        value_delimiter = '\n',
        value_parser = RenameRule::parse
    )]
    pub rename_operations: Vec<RenameRule>,

    /// Maximum length of a tool name. A longer name is truncated and given a
    /// short hash of the full name, so two long names cannot collapse onto one
    /// tool; the rewrite is logged. The default matches the limit Anthropic and
    /// OpenAI enforce (`^[a-zA-Z0-9_-]{1,64}$`) — lower it when a gateway
    /// namespaces the tools it aggregates (Envoy AI Gateway prefixes every tool
    /// with `<backend>__`, which spends part of the same budget).
    #[arg(
        global = true,
        long = "max-name-len",
        env = "MAX_NAME_LEN",
        default_value_t = DEFAULT_MAX_NAME_LEN
    )]
    pub max_name_len: usize,

    /// Advertise each tool with the MCP behaviour hints its HTTP method implies
    /// (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`),
    /// so a client can tell a read from a write, e.g. to skip confirming a
    /// `GET`. Turn it off with `--auto-tool-annotations=false` when the
    /// document's methods do not match what its operations do.
    #[arg(
        global = true,
        long = "auto-tool-annotations",
        env = "AUTO_TOOL_ANNOTATIONS",
        default_value_t = true,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub auto_tool_annotations: bool,
    /// Maximum number of tools per `tools/list` reply. Set → the list is split
    /// into pages the client walks with the MCP `cursor`, for documents with
    /// thousands of operations. Unset → every tool in one reply, since many MCP
    /// clients read only the first page. A cursor outlives neither a reload that
    /// changes the tool set nor a change of the caller's roles: the client then
    /// gets an invalid-params error and must list again from the start.
    #[arg(global = true, long = "tools-page-size", env = "TOOLS_PAGE_SIZE")]
    pub tools_page_size: Option<NonZeroUsize>,

    /// Declare an MCP `outputSchema` on each tool whose operation documents a
    /// JSON object body, the same on every success (`2xx`) response.
    ///
    /// Off by default: a declared schema is a contract. `structuredContent`
    /// must then conform to it, and clients may validate it, so an upstream
    /// that strays from its own OpenAPI document makes the call fail on the
    /// client side instead of returning what the upstream sent.
    #[arg(global = true, long = "tool-output-schema", env = "TOOL_OUTPUT_SCHEMA")]
    pub tool_output_schema: bool,

    /// Path to a PEM file holding one or more extra CA certificates to trust
    /// when verifying TLS for every outbound connection (upstream API, OpenAPI
    /// document fetch, OAuth token endpoint, JWKS). Repeatable; a single file
    /// may bundle a whole chain. The platform's built-in roots stay trusted —
    /// these are added on top, so you only need to supply your private or
    /// corporate CA. When set via the environment variable, separate paths with
    /// newlines.
    #[arg(
        global = true,
        long = "ca-cert",
        env = "CA_CERT_FILE",
        value_delimiter = '\n'
    )]
    pub ca_certs: Vec<PathBuf>,

    /// `tracing` filter directive (e.g. `info`, `oas2mcp=debug,rmcp=warn`).
    /// Deliberately not `RUST_LOG`, which other crates read on their own.
    ///
    /// Syntax: <https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html#directives>
    #[arg(
        global = true,
        long = "log-filter",
        env = "LOG_FILTER",
        default_value = "info"
    )]
    pub log_filter: String,

    /// Format of the log lines written to stderr.
    #[arg(
        global = true,
        long = "log-format",
        env = "LOG_FORMAT",
        value_enum,
        default_value_t = LogFormat::Text
    )]
    pub log_format: LogFormat,

    /// The transport to serve over. Without one, `stdio`.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// The transport to serve the MCP server over, or a probe of one that is.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Standard input/output, for a local subprocess MCP client. The default.
    Stdio,
    /// The legacy HTTP+SSE transport (deprecated by the MCP spec, kept for
    /// compatibility with older clients).
    Sse(ListenArgs),
    /// Streamable HTTP, the current remote transport: a single `/mcp` endpoint.
    ///
    /// The only transport that sees the client's HTTP headers, hence its
    /// caller authentication and header forwarding flags.
    Http(Box<HttpArgs>),
    /// Exit 0 when something accepts TCP connections on `--bind-addr`, 1
    /// otherwise. For a container `HEALTHCHECK`, which has no shell or `curl`
    /// to probe with; it serves nothing.
    Healthcheck(ListenArgs),
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Sse(_) => "sse",
            Self::Http(_) => "http",
            Self::Healthcheck(_) => "healthcheck",
        }
    }
}

/// Where an HTTP transport listens.
#[derive(Debug, Clone, Args)]
pub struct ListenArgs {
    /// Address to bind for the `sse` and `http` transports.
    #[arg(long, env = "BIND_ADDR", default_value_t = default_bind_addr())]
    pub bind_addr: SocketAddr,
}

/// The flags only Streamable HTTP has a use for.
#[derive(Debug, Clone, Args)]
pub struct HttpArgs {
    #[command(flatten)]
    pub listen: ListenArgs,

    /// Name of an incoming-request header to forward verbatim to the upstream
    /// API (e.g. `Authorization`). Repeatable; use it to pass the MCP client's
    /// own credentials through to the API. Only the `http` transport
    /// exposes the client's HTTP headers; ignored for `stdio` and `sse`. A
    /// header also set with `--header`, or `Authorization` alongside
    /// `--upstream-oauth-token-url`, is refused at startup. When set via the
    /// environment variable, separate names with newlines.
    #[arg(
        long = "forward-header",
        env = "FORWARD_HEADERS",
        value_delimiter = '\n'
    )]
    pub forward_headers: Vec<String>,

    /// Hostname, or `host:port`, accepted in the `Host` header of an incoming
    /// `http` request. Repeatable; an entry without a port matches
    /// any port. `*` accepts any `Host` at all.
    ///
    /// The check exists to stop DNS rebinding: a web page the victim visits
    /// resolves its own domain to a loopback address and then talks to the MCP
    /// server listening there, with the browser happily attaching the caller's
    /// cookies. Validating `Host` breaks that, since the rebound request still
    /// carries the attacker's hostname.
    ///
    /// Unset, the default follows `--bind-addr`, because that is what decides
    /// whether the attack applies: bound to loopback, only `localhost`,
    /// `127.0.0.1` and `::1` are accepted; bound to anything routable, the
    /// server is deliberately reachable under a name it cannot guess (a
    /// Kubernetes Service, an Ingress host), so any `Host` is accepted. Set
    /// this to name those hosts explicitly. Only used by `http`;
    /// ignored for `stdio` and `sse`. When set via the environment variable,
    /// separate hosts with newlines.
    #[arg(long = "allowed-host", env = "ALLOWED_HOSTS", value_delimiter = '\n')]
    pub allowed_hosts: Vec<String>,

    /// Stream `http` replies as a `text/event-stream` (SSE) flow with
    /// stateful MCP sessions, instead of the default single `application/json`
    /// reply.
    ///
    /// By default oas2mcp answers each `http` request with one
    /// `application/json` body (running statelessly). That is the most
    /// compatible mode: rmcp's SSE framing prepends a priming event whose
    /// `data:` line is empty, which some strict proxies (e.g. Envoy AI Gateway)
    /// refuse to parse — they abort on the empty event and report
    /// `MCP message is not a response`. Turn this on only when you specifically
    /// want SSE streaming and stateful sessions, and you are not behind such a
    /// proxy. Only affects `http`; ignored for `stdio` and `sse`.
    #[arg(long = "stream-responses", env = "STREAM_RESPONSES")]
    pub stream_responses: bool,

    #[command(flatten)]
    pub inbound: InboundArgs,
}

/// How callers authenticate to oas2mcp, from their JWT.
#[derive(Debug, Clone, Args)]
// Verifying the caller's JWT is what the inbound auth flags build on, and a
// JWKS is what turns it on.
#[command(group(
    ArgGroup::new("inbound_jwks")
        .args(["inbound_jwks_url", "inbound_jwks_file"])
        .multiple(false)
))]
pub struct InboundArgs {
    /// Restrict which tools an authenticated caller may see and invoke based on
    /// the roles carried in their JWT, as `role:operation_regex` (e.g.
    /// `admin:.*`, `reader:^get`). Repeatable; a tool is allowed if any of the
    /// caller's roles maps to a regex matching its operation name: the
    /// `operationId` (or `<method>_<path>`) before `--rename`, like the
    /// filters. The roles are read from the `--inbound-role-claim` claim.
    ///
    /// The role `*` is reserved: `*:^get_public` makes those tools **public**,
    /// usable by anyone, token or not, and added to what every authenticated
    /// caller's roles grant. With `--inbound-resource`, an anonymous caller is let
    /// in and only challenged when it calls a tool that is not public.
    ///
    /// Without entries other than `*` ones, any authenticated caller may use
    /// every tool. Requires `--inbound-jwks-url` or `--inbound-jwks-file`.
    /// Invalid regexes are rejected at startup. When set via the environment
    /// variable, separate entries with newlines.
    #[arg(
        long = "inbound-role-mapper",
        env = "INBOUND_ROLE_MAPPER",
        value_delimiter = '\n',
        requires = "inbound_jwks"
    )]
    pub inbound_role_mapper: Vec<String>,

    /// List every tool to a caller without a valid token, so a service can
    /// discover the whole catalogue anonymously. Only `tools/list` is widened:
    /// an anonymous caller may still call the public tools alone, and a
    /// verified caller still lists only what its roles grant. With
    /// `--inbound-resource`, an anonymous caller is let in and only challenged
    /// when it calls a tool that is not public. Requires `--inbound-jwks-url`
    /// or `--inbound-jwks-file`.
    #[arg(
        long = "inbound-anonymous-discovery",
        env = "INBOUND_ANONYMOUS_DISCOVERY",
        requires = "inbound_jwks"
    )]
    pub inbound_anonymous_discovery: bool,

    /// URL of a JWKS document, fetched at startup, whose keys verify the
    /// incoming JWT signatures. Set (or `--inbound-jwks-file`) → every MCP request
    /// is authenticated from its `Authorization: Bearer` JWT, and a caller with
    /// no valid token gets only the public tools (`*:` role mappings). Only the
    /// `http` transport exposes the client's JWT: under `stdio` and
    /// `sse` every caller is anonymous.
    #[arg(
        long = "inbound-jwks-url",
        env = "INBOUND_JWKS_URL",
        conflicts_with = "inbound_jwks_file"
    )]
    pub inbound_jwks_url: Option<Url>,

    /// Path to a JWKS document on disk whose keys verify the incoming JWT
    /// signatures. Mutually exclusive with `--inbound-jwks-url`.
    #[arg(long = "inbound-jwks-file", env = "INBOUND_JWKS_FILE")]
    pub inbound_jwks_file: Option<PathBuf>,

    /// Audience the incoming JWT must be addressed to, checked against its `aud`
    /// claim. Repeatable; the token is accepted if its `aud` matches any of them.
    ///
    /// **Set this.** Unset, oas2mcp accepts any token its JWKS can verify — so a
    /// token your identity provider minted for a *different* service is good
    /// enough to call tools here. `aud` is what scopes a token to one audience,
    /// and checking it is what stops it being replayed against another. Left
    /// opt-in only because turning it on unconditionally would reject the tokens
    /// of anyone already running without it. Only used with a JWKS. When set
    /// via the environment variable, separate values with newlines.
    #[arg(
        long = "inbound-expected-audience",
        env = "INBOUND_EXPECTED_AUDIENCES",
        value_delimiter = '\n'
    )]
    pub inbound_expected_audiences: Vec<String>,

    /// Issuer the incoming JWT must come from, checked against its `iss` claim.
    /// Repeatable; the token is accepted if its `iss` matches any of them.
    ///
    /// Defence in depth next to the JWKS, which already pins *who signed* the
    /// token: it catches a key deliberately shared across logical issuers, such
    /// as a staging and a production realm behind one key set. Worth setting when
    /// delegation is on, since the issuer is half of the identity a delegated
    /// token is cached under. Only used with a JWKS. When set via the
    /// environment variable, separate values with newlines.
    #[arg(
        long = "inbound-expected-issuer",
        env = "INBOUND_EXPECTED_ISSUERS",
        value_delimiter = '\n'
    )]
    pub inbound_expected_issuers: Vec<String>,

    /// Clock skew tolerated when checking the incoming JWT's `exp` and `nbf`
    /// (e.g. `30s`, `2m`). Defaults to `60s`. Raise it if your provider and this
    /// server disagree about the time — the symptom is tokens that are rejected
    /// intermittently, right after being issued or right before expiring. Only
    /// used with a JWKS.
    #[arg(
        long = "inbound-clock-skew",
        env = "INBOUND_CLOCK_SKEW",
        value_parser = humantime::parse_duration
    )]
    pub inbound_clock_skew: Option<Duration>,

    /// Name of the JWT claim listing the caller's roles. The claim value may be
    /// an array of strings or a single whitespace-separated string. Only used
    /// with `--inbound-role-mapper`.
    #[arg(
        long = "inbound-role-claim",
        env = "INBOUND_ROLE_CLAIM",
        default_value = "roles"
    )]
    pub inbound_role_claim: String,

    /// Canonical URL MCP clients reach this server's endpoint under (e.g.
    /// `https://mcp.example.com/mcp`). Set → oas2mcp acts as an OAuth protected
    /// resource the way the MCP authorization spec describes: a request to
    /// `/mcp` without a valid bearer token is answered `401` with a
    /// `WWW-Authenticate` challenge (unless public tools or
    /// `--inbound-anonymous-discovery` let an anonymous one through), and the Protected Resource Metadata
    /// (RFC 9728) is served under `/.well-known/oauth-protected-resource`,
    /// naming the `--inbound-expected-issuer` values as the authorization servers.
    /// That is what lets a client discover where to obtain a token on its own.
    /// Requires a JWKS and at least one `--inbound-expected-issuer`.
    /// Only used by `http`.
    #[arg(
        long = "inbound-resource",
        env = "INBOUND_RESOURCE",
        requires = "inbound_jwks"
    )]
    pub inbound_resource: Option<Url>,

    /// Name of a JWT claim to surface in the per-call tracing log as a
    /// `jwt.claims` field (e.g. `sub`, `email`, `tenant_id`), for observability.
    /// Repeatable; each named claim that is present in the verified token is
    /// emitted, keeping its JSON shape. Claims are written to logs only, never
    /// added to metric labels, so this never inflates metric cardinality. Reads
    /// the claims from the verified caller JWT, so it only takes effect with a
    /// JWKS. When set via
    /// the environment variable, separate names with newlines.
    #[arg(long = "trace-claim", env = "TRACE_CLAIMS", value_delimiter = '\n')]
    pub trace_claims: Vec<String>,
}

impl Cli {
    /// The transport selected on the command line.
    pub fn command(&self) -> &Command {
        self.command.as_ref().unwrap_or(&Command::Stdio)
    }

    /// The Streamable HTTP flags, when that is the transport.
    pub fn http(&self) -> Option<&HttpArgs> {
        match self.command() {
            Command::Http(http) => Some(http),
            _ => None,
        }
    }

    /// The caller authentication flags, which only Streamable HTTP has.
    pub fn inbound(&self) -> Option<&InboundArgs> {
        self.http().map(|http| &http.inbound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_renders_no_credential() {
        let cli = Cli::try_parse_from([
            "oas2mcp",
            "--openapi-header",
            "Authorization: Bearer hunter2",
            "--header",
            "Authorization: Bearer hunter2",
            "--openapi-oauth-client-secret",
            "hunter2",
            "--upstream-oauth-client-secret",
            "hunter2",
        ])
        .expect("CLI parses");

        let rendered = format!("{cli:?}");

        assert!(!rendered.contains("hunter2"), "{rendered}");
    }

    #[test]
    fn help_hides_the_value_of_every_credential_variable() {
        let command = <Cli as clap::CommandFactory>::command();

        let shown: Vec<_> = command
            .get_arguments()
            .filter(|arg| {
                arg.get_env().is_some_and(|env| {
                    env.to_string_lossy().ends_with("CLIENT_SECRET")
                        || env == "OPENAPI_HEADERS"
                        || env == "UPSTREAM_HEADERS"
                }) && !arg.is_hide_env_values_set()
            })
            .collect();

        assert!(shown.is_empty(), "{shown:?}");
    }

    #[test]
    fn valid_operation_regex_is_compiled() {
        let cli = Cli::try_parse_from(["oas2mcp", "--include-regex", "^getApiV4Projects"])
            .expect("valid regex parses");
        assert_eq!(
            cli.include_operations_regex[0].as_str(),
            "^getApiV4Projects"
        );
    }

    #[test]
    fn invalid_operation_regex_is_rejected_by_clap() {
        let err = Cli::try_parse_from(["oas2mcp", "--include-regex", "("])
            .expect_err("invalid regex must fail at parse time");
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn rename_rules_are_compiled_at_parse_time() {
        let cli = Cli::try_parse_from([
            "oas2mcp",
            "--rename",
            "^(get|post)ApiV4=${1}_",
            "--rename",
            "Projects?Id=proj",
        ])
        .expect("valid rules parse");
        assert_eq!(cli.rename_operations.len(), 2);
        assert_eq!(
            cli.rename_operations[1].apply("getApiV4ProjectsIdIssues"),
            "getApiV4projIssues"
        );
    }

    #[test]
    fn a_malformed_rename_rule_is_rejected_by_clap() {
        for rule in ["noSeparator", "(unclosed=x", "=emptyPattern"] {
            let err = Cli::try_parse_from(["oas2mcp", "--rename", rule])
                .expect_err("a malformed rule must fail at parse time");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{rule}"
            );
        }
    }

    #[test]
    fn the_rsa_minimum_defaults_to_2048_and_never_goes_below_1024() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        assert_eq!(cli.min_rsa_key_bits, 2048);

        let cli = Cli::try_parse_from(["oas2mcp", "--min-rsa-key-bits", "1024"])
            .expect("the escape hatch parses");
        assert_eq!(cli.min_rsa_key_bits, 1024);

        let err = Cli::try_parse_from(["oas2mcp", "--min-rsa-key-bits", "512"])
            .expect_err("a minimum below 1024 is refused");
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn the_name_length_cap_defaults_to_the_provider_limit() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        assert_eq!(cli.max_name_len, 64);
        assert!(cli.rename_operations.is_empty());

        let cli =
            Cli::try_parse_from(["oas2mcp", "--max-name-len", "56"]).expect("the flag parses");
        assert_eq!(cli.max_name_len, 56);
    }

    #[test]
    fn tool_annotations_are_on_by_default_and_can_be_turned_off() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["oas2mcp"].iter().chain(args)).map(|cli| cli.auto_tool_annotations)
        };
        assert!(parse(&[]).expect("parses"));
        assert!(parse(&["--auto-tool-annotations"]).expect("parses"));
        assert!(parse(&["--auto-tool-annotations=true"]).expect("parses"));
        assert!(!parse(&["--auto-tool-annotations=false"]).expect("parses"));
        assert!(!parse(&["http", "--auto-tool-annotations=false"]).expect("parses"));
        assert!(parse(&["--auto-tool-annotations=maybe"]).is_err());
    }

    #[test]
    fn logs_are_text_by_default_and_json_on_request() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("minimal CLI parses");
        assert_eq!(cli.log_format, LogFormat::Text);
        let cli = Cli::try_parse_from(["oas2mcp", "http", "--log-format", "json"])
            .expect("json is offered");
        assert_eq!(cli.log_format, LogFormat::Json);
        assert_eq!(LogFormat::Json.to_string(), "json");
    }

    #[test]
    fn the_tools_page_size_is_unset_by_default_and_at_least_one() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        assert_eq!(cli.tools_page_size, None);

        for args in [
            &["oas2mcp", "--tools-page-size", "50"][..],
            &["oas2mcp", "http", "--tools-page-size", "50"],
        ] {
            let cli = Cli::try_parse_from(args).expect("the flag parses on any transport");
            assert_eq!(cli.tools_page_size.map(NonZeroUsize::get), Some(50));
        }

        for value in ["0", "many"] {
            let err = Cli::try_parse_from(["oas2mcp", "--tools-page-size", value])
                .expect_err("a page size below one must be refused");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{value}"
            );
        }
    }

    fn http(args: &[&str]) -> Result<HttpArgs, clap::Error> {
        let cli = Cli::try_parse_from(["oas2mcp", "http"].iter().chain(args))?;
        Ok(cli.http().expect("the http subcommand").clone())
    }

    #[test]
    fn stdio_is_the_default_transport() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        assert!(matches!(cli.command(), Command::Stdio));
        assert!(cli.http().is_none());
    }

    #[test]
    fn the_healthcheck_probes_the_bind_address() {
        let cli = Cli::try_parse_from(["oas2mcp", "healthcheck", "--bind-addr", "0.0.0.0:9000"])
            .expect("the healthcheck parses");
        let Command::Healthcheck(listen) = cli.command() else {
            panic!("expected the healthcheck subcommand");
        };
        assert_eq!(listen.bind_addr, "0.0.0.0:9000".parse().unwrap());
    }

    #[test]
    fn shared_flags_go_before_or_after_the_subcommand() {
        for args in [
            ["oas2mcp", "--openapi-file", "api.yaml", "http"],
            ["oas2mcp", "http", "--openapi-file", "api.yaml"],
        ] {
            let cli = Cli::try_parse_from(args).expect("parses");
            assert_eq!(cli.openapi_file.as_deref(), Some("api.yaml".as_ref()));
            assert!(cli.http().is_some());
        }
    }

    #[test]
    fn http_only_flags_are_refused_on_other_transports() {
        for transport in ["stdio", "sse"] {
            for flag in [
                &["--allowed-host", "mcp.example.com"][..],
                &["--stream-responses"],
                &["--forward-header", "Authorization"],
                &["--inbound-jwks-file", "jwks.json"],
            ] {
                let prefix = ["oas2mcp", transport];
                let args = prefix.iter().chain(flag);
                assert!(Cli::try_parse_from(args).is_err(), "{transport} {flag:?}");
            }
        }
        assert!(Cli::try_parse_from(["oas2mcp", "--stream-responses"]).is_err());
    }

    #[test]
    fn json_replies_are_the_default_and_streaming_is_opt_in() {
        assert!(!http(&[]).expect("parses").stream_responses);
        assert!(
            http(&["--stream-responses"])
                .expect("parses")
                .stream_responses
        );
    }

    #[test]
    fn allowed_hosts_are_repeatable_and_unset_by_default() {
        // Unset is meaningful: the transport then derives the list from the bind
        // address (see `transport::resolve_allowed_hosts`).
        assert_eq!(http(&[]).expect("parses").allowed_hosts, [""; 0]);
        let args = http(&[
            "--allowed-host",
            "mcp.example.com",
            "--allowed-host",
            "10.0.0.7:8000",
        ])
        .expect("repeated hosts parse");
        assert_eq!(args.allowed_hosts, ["mcp.example.com", "10.0.0.7:8000"]);
    }

    #[test]
    fn a_role_mapper_needs_a_jwks() {
        assert!(http(&["--inbound-role-mapper", "a:.*"]).is_err());
        http(&[
            "--inbound-role-mapper",
            "a:.*",
            "--inbound-jwks-url",
            "https://idp/jwks",
        ])
        .expect("with a JWKS it parses");
        http(&["--inbound-jwks-file", "jwks.json"]).expect("a JWKS alone is enough");
    }

    #[test]
    fn anonymous_discovery_needs_a_jwks() {
        // Without one every caller is unrestricted already.
        assert!(http(&["--inbound-anonymous-discovery"]).is_err());
        let args = http(&[
            "--inbound-anonymous-discovery",
            "--inbound-jwks-file",
            "jwks.json",
        ])
        .expect("with a JWKS it parses");
        assert!(args.inbound.inbound_anonymous_discovery);
    }

    #[test]
    fn the_protected_resource_needs_a_jwks() {
        // Without one no token could ever satisfy the challenge.
        let resource = ["--inbound-resource", "https://mcp.example.com/mcp"];
        assert!(http(&resource).is_err());

        let args = http(&[resource[0], resource[1], "--inbound-jwks-file", "jwks.json"])
            .expect("with a JWKS it parses");
        assert_eq!(
            args.inbound.inbound_resource.map(String::from).as_deref(),
            Some("https://mcp.example.com/mcp")
        );
    }

    /// The document-fetch OAuth flags, plus whatever the test adds.
    fn oauth_args(extra: &[&str]) -> Vec<String> {
        let mut args = vec![
            "oas2mcp".to_string(),
            "--openapi-oauth-token-url".to_string(),
            "https://idp.example.com/token".to_string(),
        ];
        args.extend(extra.iter().map(|arg| (*arg).to_string()));
        args
    }

    #[test]
    fn oauth_token_url_requires_a_client_id_and_one_credential() {
        // token-url alone is incomplete: it needs a client id *and* a credential.
        let err = Cli::try_parse_from(oauth_args(&[]))
            .expect_err("token-url without credentials must fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);

        // A client id with no credential parses, but is refused when the grant
        // is built.
        let cli =
            Cli::try_parse_from(oauth_args(&["--openapi-oauth-client-id", "id"])).expect("parses");
        assert!(crate::oauth::TokenProvider::for_document(&cli, reqwest::Client::new()).is_err());
    }

    #[test]
    fn either_client_credential_completes_the_oauth_config() {
        Cli::try_parse_from(oauth_args(&[
            "--openapi-oauth-client-id",
            "id",
            "--openapi-oauth-client-secret",
            "secret",
        ]))
        .expect("a client secret completes the config");

        Cli::try_parse_from(oauth_args(&[
            "--openapi-oauth-client-id",
            "id",
            "--openapi-oauth-private-key",
            "/keys/client.pem",
        ]))
        .expect("a private key completes the config");
    }

    #[test]
    fn the_two_client_credentials_are_mutually_exclusive() {
        let err = Cli::try_parse_from(oauth_args(&[
            "--openapi-oauth-client-id",
            "id",
            "--openapi-oauth-client-secret",
            "secret",
            "--openapi-oauth-private-key",
            "/keys/client.pem",
        ]))
        .expect_err("a secret and a key together must be rejected");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn the_assertion_flags_need_a_private_key() {
        // On their own, clap rejects them: they only mean something for
        // `private_key_jwt`.
        for (flag, value) in [
            ("--openapi-oauth-key-id", "kid-1"),
            ("--openapi-oauth-assertion-audience", "https://idp/"),
            ("--openapi-oauth-assertion-lifetime", "30s"),
        ] {
            let err = Cli::try_parse_from(["oas2mcp", flag, value])
                .expect_err("{flag} without a private key must be rejected");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{flag}"
            );
        }
    }

    #[test]
    fn an_assertion_flag_beside_a_client_secret_parses() {
        // clap suppresses a `requires` whose target conflicts with an argument
        // that *is* present: `--openapi-oauth-private-key` is mutually exclusive
        // with the secret, so the requirement is excused rather than reported.
        // The flag would therefore be silently ineffective — `oauth` warns about
        // it instead (see `oauth::ineffective_assertion_flags`).
        Cli::try_parse_from(oauth_args(&[
            "--openapi-oauth-client-id",
            "id",
            "--openapi-oauth-client-secret",
            "secret",
            "--openapi-oauth-key-id",
            "kid-1",
        ]))
        .expect("clap accepts this combination; the config layer warns");
    }

    #[test]
    fn a_client_secret_file_excludes_the_other_credentials() {
        for prefix in ["openapi", "upstream"] {
            let file = format!("--{prefix}-oauth-client-secret-file");
            for other in ["client-secret", "private-key"] {
                let other = format!("--{prefix}-oauth-{other}");

                let error = Cli::try_parse_from(["oas2mcp", &file, "a", &other, "b"])
                    .expect_err("two credentials for one client");

                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::ArgumentConflict,
                    "{other}"
                );
            }
        }
    }

    #[test]
    fn the_upstream_grant_has_the_same_credential_rules() {
        // Its own conflict rules, so it needs its own coverage: a typo in the
        // argument names would only show up here.
        let err = Cli::try_parse_from([
            "oas2mcp",
            "--upstream-oauth-token-url",
            "https://idp.example.com/token",
        ])
        .expect_err("token-url without a client id must fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);

        Cli::try_parse_from([
            "oas2mcp",
            "--upstream-oauth-token-url",
            "https://idp.example.com/token",
            "--upstream-oauth-client-id",
            "id",
            "--upstream-oauth-private-key",
            "/keys/client.pem",
        ])
        .expect("a private key completes the config");

        let err = Cli::try_parse_from([
            "oas2mcp",
            "--upstream-oauth-token-url",
            "https://idp.example.com/token",
            "--upstream-oauth-client-id",
            "id",
            "--upstream-oauth-client-secret",
            "secret",
            "--upstream-oauth-private-key",
            "/keys/client.pem",
        ])
        .expect_err("a secret and a key together must be rejected");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn the_two_grants_are_configured_independently() {
        // The document and the API may sit behind different providers, so the
        // two groups must not interfere.
        let cli = Cli::try_parse_from([
            "oas2mcp",
            "--openapi-oauth-token-url",
            "https://docs-idp.example.com/token",
            "--openapi-oauth-client-id",
            "docs",
            "--openapi-oauth-private-key",
            "/keys/docs.pem",
            "--upstream-oauth-token-url",
            "https://api-idp.example.com/token",
            "--upstream-oauth-client-id",
            "api",
            "--upstream-oauth-client-secret",
            "secret",
        ])
        .expect("both grants configured at once parses");

        assert_eq!(cli.openapi_oauth_client_id.as_deref(), Some("docs"));
        assert!(cli.openapi_oauth_private_key.is_some());
        assert_eq!(cli.upstream_oauth_client_id.as_deref(), Some("api"));
        assert!(cli.upstream_oauth_private_key.is_none());
    }

    #[test]
    fn a_fixed_subject_and_a_subject_claim_are_mutually_exclusive() {
        // Two different answers to "who do we act as" — accepting both would
        // leave the precedence up to a coin toss.
        let err = Cli::try_parse_from([
            "oas2mcp",
            "--upstream-oauth-subject",
            "service-acct",
            "--upstream-oauth-subject-claim",
            "email",
        ])
        .expect_err("a fixed subject and a claim together must be rejected");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn the_grant_defaults_to_the_safe_choice() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        // Delegation is opt-in: the default grant asks for nothing about callers.
        assert_eq!(cli.upstream_oauth_grant, UpstreamGrant::ClientCredentials);
        assert_eq!(cli.upstream_oauth_subject_claim, "sub");
        assert!(cli.upstream_oauth_subject.is_none());

        for (rendered, expected) in [
            ("client-credentials", UpstreamGrant::ClientCredentials),
            ("jwt-bearer", UpstreamGrant::JwtBearer),
            ("jwt-bearer-relay", UpstreamGrant::JwtBearerRelay),
        ] {
            let cli = Cli::try_parse_from(["oas2mcp", "--upstream-oauth-grant", rendered])
                .unwrap_or_else(|err| panic!("`{rendered}` must parse: {err}"));
            assert_eq!(cli.upstream_oauth_grant, expected);
        }
        // `default_value_t` renders through `Display`, so both names must parse back.
        for grant in [
            UpstreamGrant::ClientCredentials,
            UpstreamGrant::JwtBearer,
            UpstreamGrant::JwtBearerRelay,
        ] {
            let rendered = grant.to_string();
            Cli::try_parse_from(["oas2mcp", "--upstream-oauth-grant", &rendered])
                .unwrap_or_else(|err| panic!("`{rendered}` must round-trip: {err}"));
        }
    }

    #[test]
    fn the_signing_algorithm_defaults_to_rs256_and_parses_the_offered_names() {
        let cli = Cli::try_parse_from(["oas2mcp"]).expect("bare invocation parses");
        assert_eq!(cli.openapi_oauth_signing_alg, SigningAlg::Rs256);

        // `default_value_t` renders through `Display`, so the name it prints has
        // to be a name it can also parse back.
        for alg in [
            SigningAlg::Rs256,
            SigningAlg::Rs384,
            SigningAlg::Rs512,
            SigningAlg::Ps256,
            SigningAlg::Ps384,
            SigningAlg::Ps512,
            SigningAlg::Es256,
            SigningAlg::Es384,
            SigningAlg::EdDsa,
        ] {
            let rendered = alg.to_string();
            let cli = Cli::try_parse_from(["oas2mcp", "--openapi-oauth-signing-alg", &rendered])
                .unwrap_or_else(|err| panic!("`{rendered}` must parse back: {err}"));
            assert_eq!(cli.openapi_oauth_signing_alg, alg, "{rendered}");
        }
    }

    #[test]
    fn symmetric_signing_algorithms_are_not_offered() {
        // RFC 7523 §2.2 permits a MAC, but an HMAC keyed on the client secret is
        // no better than sending the secret. Not offering it is deliberate.
        let err = Cli::try_parse_from(["oas2mcp", "--openapi-oauth-signing-alg", "hs256"])
            .expect_err("hs256 must not be accepted");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn displayed_values_parse_back() {
        fn round_trips<T: ValueEnum + fmt::Display + PartialEq + fmt::Debug>() {
            for variant in T::value_variants() {
                let parsed = T::from_str(&variant.to_string(), false).expect("parses back");
                assert_eq!(&parsed, variant);
            }
        }
        round_trips::<SigningAlg>();
        round_trips::<UpstreamGrant>();
        round_trips::<DocumentAuth>();
        assert_eq!(SigningAlg::EdDsa.to_string(), "eddsa");
        assert_eq!(
            UpstreamGrant::JwtBearerRelay.to_string(),
            "jwt-bearer-relay"
        );
    }
}
