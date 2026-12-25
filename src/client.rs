//! A thin, hand-rolled admin client for the busbar gateway's `/api/v1/admin` surface.
//!
//! The request/response structs below mirror the frozen v1 contract
//! (`crates/busbar/src/admin/v1/contract`; the committed `openapi.json` at the repo root is the
//! canonical spec this client is audited against, refreshed from core's generated document). The
//! audit is not a one-off: `spec_contract_tests` below re-runs it on every `cargo test`, against
//! the committed spec by default. Release qualification repeats it against the paired core spec.
//! Only the fields busbar-admin renders are modelled; unknown fields are ignored (the contract is additive-only), so a newer gateway never
//! breaks an older CLI. To add an endpoint: add a typed response struct and a method on
//! [`Client`] that calls [`Client::get`] / [`Client::send`] (or, for pre-encoded or bodiless
//! mutations, `send_json_body` / `send_no_content`) with the relative path — every method funnels
//! through `Client::execute` for uniform auth, TLS, and error mapping.

use std::io::Read as _;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

use anyhow::{anyhow, Context, Result};
use reqwest::blocking::{Client as HttpClient, RequestBuilder, Response};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn open_regular_nonblocking(path: &std::path::Path, label: &str) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(OFlag::O_NONBLOCK.bits());
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening {label} {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    anyhow::ensure!(
        meta.is_file(),
        "{label} {} must be a regular file",
        path.display()
    );
    Ok(file)
}

pub(crate) fn read_local(
    path: &std::path::Path,
    limit: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = open_regular_nonblocking(path, label)?;
    let hint = size_hint(&file, limit + 1);
    let bytes =
        read_bounded(file, limit + 1, hint, None).with_context(|| format!("reading {label}"))?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "{label} exceeds its {limit}-byte limit"
    );
    Ok(bytes)
}

/// Read at most `cap` bytes, wiping each old allocation before freeing it on growth.
/// When `deadline` is `Some`, fails with `TimedOut` if reading runs past the end-to-end deadline.
fn read_bounded(
    reader: impl std::io::Read,
    cap: u64,
    hint: usize,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut reader = reader.take(cap);
    let cap = usize::try_from(cap).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "read limit exceeds address space",
        )
    })?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(hint.min(cap)));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request deadline exceeded while reading response body",
            ));
        }
        let n = match reader.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request deadline exceeded while reading response body",
            ));
        }
        let required = bytes.len() + n;
        if required > bytes.capacity() {
            let capacity = bytes.capacity().saturating_mul(2).min(cap).max(required);
            let mut replacement = Zeroizing::new(Vec::with_capacity(capacity));
            replacement.extend_from_slice(&bytes);
            // Both copies are guarded; assignment wipes and frees the old allocation.
            bytes = replacement;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    Ok(bytes)
}

/// The capacity to reserve for reading `file`: its length, capped at `cap`; 0 when unknown.
fn size_hint(file: &std::fs::File, cap: u64) -> usize {
    file.metadata()
        .map_or(0, |m| m.len().min(cap))
        .try_into()
        .unwrap_or(0)
}

/// Whether the client can be built without loading the platform's root store.
///
/// Loading the native roots is nearly the whole cost of a run (~170–770 ms on macOS, measured;
/// the request itself is single-digit ms), yet a plain-`http` endpoint never handshakes (redirects
/// are refused and proxies are disabled for loopback `http://`, so no request can hop to `https`
/// or an `https://` proxy) and `--insecure` installs `NoVerifier` without ever consulting the root
/// store (`--ca-cert` is already refused with `--insecure`).
fn skip_built_in_roots(scheme: &str, insecure: bool) -> bool {
    scheme == "http" || insecure
}

fn loopback_pin(parsed: &reqwest::Url) -> Option<(&str, [std::net::SocketAddr; 2])> {
    if parsed.scheme() != "http" {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return None;
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    Some((
        host,
        [
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        ],
    ))
}

/// Bytes of tarball read per base64 step: a multiple of 3, so no chunk but the last is padded.
const UPLOAD_CHUNK: usize = 3 * 16 * 1024;

/// Build the `POST /plugins` and `POST /plugins/inspect` body — `{"file":…,"tarball_b64":…}`,
/// byte-identical to `serde_json::to_vec` of [`InstallPluginReq`] / [`InspectPluginReq`] (pinned
/// by `transport_tests`) — by streaming the tarball through base64 straight into the body.
///
/// The serde route held the whole tarball, its base64 `String`, and then a second, growing copy
/// of that string inside the JSON body: roughly 4–5x the tarball at peak. This reads a fixed
/// chunk at a time into a body sized from the file metadata. If the file length is unknown or
/// grows, the request buffer grows as needed, capped at the maximum allowed body size. Base64
/// output needs no JSON escaping, so the bytes are the same.
///
/// Errors keep the old order and wording: the open and read failures and the size limit are
/// reported as `read_local` reports them, and only then a missing `file` name.
pub(crate) fn plugin_upload_body(
    tarball: &std::path::Path,
    file: Option<&str>,
    limit: u64,
    label: &str,
) -> Result<Vec<u8>> {
    use base64::Engine as _;
    const PREFIX: &[u8] = b"{\"file\":";
    const MIDDLE: &[u8] = b",\"tarball_b64\":\"";
    const SUFFIX: &[u8] = b"\"}";
    let reader = open_regular_nonblocking(tarball, label)?;
    let (mut body, max_body_len) = if let Some(name) = file {
        // Size the body from the escaped name so it can hold the full payload without growing.
        let name = serde_json::to_vec(name).context("encoding the plugin file name")?;
        let overhead = PREFIX.len() + name.len() + MIDDLE.len() + SUFFIX.len();
        let encoded_hint = base64::encoded_len(size_hint(&reader, limit), true).unwrap_or(0);
        let max_body_len = usize::try_from(limit)
            .ok()
            .and_then(|limit| base64::encoded_len(limit, true))
            .and_then(|encoded| overhead.checked_add(encoded))
            .unwrap_or(usize::MAX);
        let mut body = Vec::with_capacity(overhead + encoded_hint);
        body.extend_from_slice(PREFIX);
        body.extend_from_slice(&name);
        body.extend_from_slice(MIDDLE);
        (body, max_body_len)
    } else {
        // Read and enforce the limit even without a name to preserve the error order.
        (Vec::new(), 0)
    };

    let mut reader = reader.take(limit + 1);
    let mut chunk = Zeroizing::new(vec![0u8; UPLOAD_CHUNK]);
    let mut total: u64 = 0;
    loop {
        let mut filled = 0;
        while filled < UPLOAD_CHUNK {
            match reader.read(&mut chunk[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).with_context(|| format!("reading {label}")),
            }
        }
        total += filled as u64;
        anyhow::ensure!(total <= limit, "{label} exceeds its {limit}-byte limit");
        if filled > 0 && file.is_some() {
            let start = body.len();
            let encoded = base64::encoded_len(filled, true).context("plugin tarball too large")?;
            let end = start + encoded;
            let required = end + SUFFIX.len();
            if required > body.capacity() {
                // Keep geometric growth for inputs without a reliable size hint, but avoid
                // reserving a larger buffer than any request this upload can produce.
                let doubled = body.capacity().saturating_mul(2);
                let capacity = doubled.min(max_body_len).max(required);
                body.reserve_exact(capacity - start);
            }
            body.resize(end, 0);
            base64::engine::general_purpose::STANDARD
                .encode_slice(&chunk[..filled], &mut body[start..])
                .map_err(|_| anyhow!("encoding the plugin tarball"))?;
        }
        if filled < UPLOAD_CHUNK {
            break;
        }
    }
    anyhow::ensure!(
        file.is_some(),
        "tarball path has no usable filename; pass --file"
    );
    body.extend_from_slice(SUFFIX);
    Ok(body)
}

/// Header the admin plane authenticates on (the API also accepts `Authorization: Bearer <token>`).
const X_ADMIN_TOKEN: &str = "x-admin-token";
/// Header carrying a caller-supplied replay key for mutating admin operations (Busbar 1.6.0).
const IDEMPOTENCY_KEY: &str = "idempotency-key";
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
/// Header carrying a caller-supplied ETag for optimistic concurrency (`config apply`, `keys delete`).
const IF_MATCH: &str = "if-match";
const MAX_IF_MATCH_BYTES: usize = 512;
const ADMIN_PREFIX: &str = "/api/v1/admin";
const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// Validate an `Idempotency-Key` value against the Busbar 1.6.0 OpenAPI contract
/// (`1..=128` ASCII bytes matching `^[A-Za-z0-9._:-]+$`).
pub fn is_valid_idempotency_key(key: &str) -> bool {
    (1..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Generate a random RFC 4122 UUID v4 suitable for an `Idempotency-Key` header using AWS-LC's
/// CSPRNG (FIPS-approved under `--features fips`).
pub fn generate_idempotency_key() -> Result<String> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| anyhow!("generating random idempotency key failed"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

/// Validate a quoted Busbar 1.6.0 deployment configuration ETag (`^"dep_[0-9a-f]{32}\.[0-9]+"$`).
fn is_valid_config_etag(etag: &str) -> bool {
    let Some(inner) = etag
        .strip_prefix("\"dep_")
        .and_then(|s| s.strip_suffix('"'))
    else {
        return false;
    };
    let Some((hex, gen_str)) = inner.split_once('.') else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !gen_str.is_empty()
        && gen_str.bytes().all(|b| b.is_ascii_digit())
}

/// Validate an `If-Match` ETag header value (non-empty printable ASCII, bounded to 512 bytes).
pub fn is_valid_if_match(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_IF_MATCH_BYTES
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// TLS / transport knobs, mirroring the Terraform provider (`insecure`, `ca_cert_pem`,
/// `client_cert_pem` + `client_key_pem`) for parity — here the cert inputs are file paths.
#[derive(Default)]
pub struct Tls<'a> {
    pub insecure: bool,
    pub ca_cert: Option<&'a std::path::Path>,
    pub client_cert: Option<&'a std::path::Path>,
    pub client_key: Option<&'a std::path::Path>,
}

/// The admin client: an endpoint base URL, an admin token, and a configured HTTP client.
pub struct Client {
    http: HttpClient,
    endpoint: String,
    idempotency_key: Option<HeaderValue>,
    idempotency_key_auto: bool,
    if_match: Option<HeaderValue>,
    /// The loopback addresses `localhost` was pinned to for cleartext `http://` (asserted by tests
    /// so the trust-boundary wiring in `Client::new` cannot silently regress).
    #[cfg(test)]
    loopback_pin: Option<[std::net::SocketAddr; 2]>,
}

/// Maximum number of pages followed by `--all` list commands.
const MAX_LIST_PAGES: usize = 1000;
/// Maximum byte length of a pagination cursor returned by the gateway.
const MAX_LIST_CURSOR_BYTES: usize = 4096;
/// Cumulative wall-clock budget across all pages of a `--all` list command.
const MAX_LIST_ALL_BUDGET: Duration = Duration::from_secs(300);

/// Query parameters for `GET /api/v1/admin/keys`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListKeysQuery<'a> {
    pub enabled: Option<bool>,
    pub prefix: Option<&'a str>,
    pub group: Option<&'a str>,
    pub limit: Option<u32>,
    pub cursor: Option<&'a str>,
    pub include: Option<&'a str>,
}

/// Pagination query parameters for `GET /api/v1/admin/hooks` and `GET /api/v1/admin/plugins`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListPageQuery<'a> {
    pub limit: Option<u32>,
    pub cursor: Option<&'a str>,
}

fn validate_list_limit(limit: Option<u32>) -> Result<()> {
    if let Some(n) = limit {
        anyhow::ensure!(
            (1..=1000).contains(&n),
            "--limit must be between 1 and 1000 (got {n})"
        );
    }
    Ok(())
}

/// TCP + TLS connect deadline so dead or blackholed gateways fail predictably without starving
/// TLS setup on busy hosts.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total request timeout for ordinary metadata, key, and status calls.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Cumulative timeout budget across all pages of `GET /kinds?category=plane` grant discovery so
/// slow paginated responses cannot stall `keys create` indefinitely before minting.
const MAX_GRANT_DISCOVERY_BUDGET: Duration = Duration::from_secs(60);
/// Extended transfer timeout for large JSON transfers (plugin tarballs up to 128 MiB / ~171 MiB
/// base64, config applies up to 32 MiB, and reading that same config back via `GET /config`) so
/// legitimate transfers over slower links do not abort mid-transfer.
const LARGE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);

/// Extract a `rustls::Error` (or tokio-rustls handshake EOF) from anywhere in a
/// reqwest/hyper-rustls/std::io error chain so TLS handshake and certificate verification
/// failures are reported distinctly from unreachable hosts.
fn tls_error_detail(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    fn inspect(e: &(dyn std::error::Error + 'static)) -> Option<String> {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            return Some(tls.to_string());
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io.get_ref() {
                if let Some(found) = inspect(inner) {
                    return Some(found);
                }
            }
            if io.kind() == std::io::ErrorKind::UnexpectedEof
                && io.to_string().contains("tls handshake")
            {
                return Some(io.to_string());
            }
        }
        e.source().and_then(inspect)
    }
    inspect(err)
}

impl Client {
    /// Build a client. `endpoint` is the gateway base (e.g. `http://localhost:8081`); `token` is
    /// the admin token sent as `x-admin-token` and `Authorization: Bearer`. TLS knobs mirror the
    /// Terraform provider.
    pub fn new(endpoint: &str, token: &str, tls: Tls<'_>) -> Result<Self> {
        Self::new_inner(endpoint, token, tls, false)
    }

    #[cfg(test)]
    pub(crate) fn new_no_proxy(endpoint: &str, token: &str, tls: Tls<'_>) -> Result<Self> {
        Self::new_inner(endpoint, token, tls, true)
    }

    fn new_inner(endpoint: &str, token: &str, tls: Tls<'_>, force_no_proxy: bool) -> Result<Self> {
        let parsed = reqwest::Url::parse(endpoint)
            .map_err(|_| anyhow!("endpoint must be a valid HTTP(S) URL"))?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "endpoint must be HTTP(S), without userinfo, query or fragment"
        );
        if parsed.scheme() == "http" {
            let loopback = parsed.host_str().is_some_and(|h| {
                let bare = h
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(h);
                bare.trim_end_matches('.').eq_ignore_ascii_case("localhost")
                    || bare
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            anyhow::ensure!(
                loopback,
                "cleartext http:// is permitted only for loopback endpoints; use https://"
            );
        }
        anyhow::ensure!(
            !token.trim().is_empty() && !token.chars().any(char::is_control),
            "admin token must be nonempty and contain no control characters"
        );
        let endpoint = parsed.as_str().trim_end_matches('/').to_string();

        let mut headers = HeaderMap::new();
        let mut tok = HeaderValue::from_str(token)
            .context("admin token contains characters invalid for an HTTP header")?;
        tok.set_sensitive(true);
        headers.insert(X_ADMIN_TOKEN, tok);
        // Send both carriers; the gateway accepts either.
        let mut bearer = HeaderValue::from_str(&Zeroizing::new(format!("Bearer {token}")))
            .context("admin token contains characters invalid for an HTTP header")?;
        bearer.set_sensitive(true);
        headers.insert(AUTHORIZATION, bearer);

        // reqwest builds its TLS config from the process provider: Engine's (src/tls.rs).
        crate::tls::install()?;
        let mut builder = HttpClient::builder()
            .default_headers(headers)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            // Never follow redirects. The admin token rides as the custom `x-admin-token` header,
            // and reqwest strips `Authorization` across a cross-origin redirect but NOT custom
            // headers — so a malicious or MITM'd 3xx to another host would exfiltrate the token.
            // A CLI talking to one admin endpoint has no legitimate reason to follow a redirect.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("busbar-admin/", env!("CARGO_PKG_VERSION")));

        if tls.insecure {
            anyhow::ensure!(
                tls.ca_cert.is_none(),
                "--insecure cannot be combined with --ca-cert"
            );
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(ca) = tls.ca_cert {
            let pem = read_local(ca, MAX_PEM_BYTES, "--ca-cert")?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("parsing --ca-cert {} as PEM", ca.display()))?;
            anyhow::ensure!(
                !certs.is_empty(),
                "--ca-cert {} contains no PEM certificates",
                ca.display()
            );
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        match (tls.client_cert, tls.client_key) {
            (Some(cert), Some(key)) => {
                let certpem = read_local(cert, MAX_PEM_BYTES, "--client-cert")?;
                let keypem = read_local(key, MAX_PEM_BYTES, "--client-key")?;
                // One exact allocation: appending to `certpem` would reallocate and could leave
                // an un-zeroized copy of the private key behind in freed heap.
                let mut pem = Zeroizing::new(Vec::with_capacity(certpem.len() + 1 + keypem.len()));
                pem.extend_from_slice(&certpem);
                pem.push(b'\n');
                pem.extend_from_slice(&keypem);
                let identity = reqwest::Identity::from_pem(&pem)
                    .context("parsing --client-cert / --client-key as a PEM identity")?;
                builder = builder.identity(identity);
            }
            (None, None) => {}
            _ => {
                return Err(anyhow!(
                    "--client-cert and --client-key must be provided together (mTLS)"
                ))
            }
        }

        #[cfg(test)]
        let mut pinned = None;
        if parsed.scheme() == "http" || force_no_proxy {
            // Cleartext http:// is permitted only for loopback endpoints; disable inherited proxy
            // settings (and in-process HTTPS tests opt into `no_proxy` so ambient proxy env vars
            // cannot intercept loopback listeners).
            builder = builder.no_proxy();
        }
        if parsed.scheme() == "http" {
            // Pin `localhost` directly to loopback addresses (127.0.0.1 / ::1) so a poisoned
            // hosts file or DNS resolver can never route cleartext credentials off-host.
            if let Some((host, addrs)) = loopback_pin(&parsed) {
                builder = builder.resolve_to_addrs(host, &addrs);
                #[cfg(test)]
                {
                    pinned = Some(addrs);
                }
            }
        }
        if skip_built_in_roots(parsed.scheme(), tls.insecure) {
            builder = builder.tls_built_in_root_certs(false);
        }

        let http = builder.build().context("building the HTTP client")?;
        Ok(Self {
            http,
            endpoint,
            idempotency_key: None,
            idempotency_key_auto: false,
            if_match: None,
            #[cfg(test)]
            loopback_pin: pinned,
        })
    }

    /// Attach a caller-supplied `Idempotency-Key` header to mutating requests (and `plugins
    /// inspect`) so uncertain mutations (including `keys create` and `keys rotate`) can be safely
    /// replayed with identical request bytes to recover the original response within the gateway's
    /// replay window. Key revoke and delete accept the header but are never replayed.
    pub fn with_idempotency_key(mut self, key: &str) -> Result<Self> {
        anyhow::ensure!(
            is_valid_idempotency_key(key),
            "--idempotency-key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} ASCII characters matching ^[A-Za-z0-9._:-]+$"
        );
        let value = HeaderValue::from_str(key)
            .context("--idempotency-key contains characters invalid for an HTTP header")?;
        self.idempotency_key = Some(value);
        self.idempotency_key_auto = false;
        Ok(self)
    }

    /// Attach an automatically generated `Idempotency-Key` header for a replayable mutation when
    /// the caller did not supply `--idempotency-key`.
    pub fn with_auto_idempotency_key(mut self, key: &str) -> Result<Self> {
        self = self.with_idempotency_key(key)?;
        self.idempotency_key_auto = true;
        Ok(self)
    }

    /// The configured `Idempotency-Key` header value, if any (caller-supplied or auto-generated).
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_ref().and_then(|v| v.to_str().ok())
    }

    /// Whether the caller explicitly passed `--idempotency-key` (as opposed to an auto-generated
    /// key).
    pub fn has_explicit_idempotency_key(&self) -> bool {
        self.idempotency_key.is_some() && !self.idempotency_key_auto
    }

    /// Attach a caller-supplied `If-Match` ETag header to mutating requests that support
    /// optimistic concurrency control (`config apply`, `keys delete`).
    pub fn with_if_match(mut self, etag: &str) -> Result<Self> {
        anyhow::ensure!(
            is_valid_if_match(etag),
            "--if-match must be a nonempty printable ASCII ETag value (<= {MAX_IF_MATCH_BYTES} bytes)"
        );
        let value = HeaderValue::from_str(etag)
            .context("--if-match contains characters invalid for an HTTP header")?;
        self.if_match = Some(value);
        Ok(self)
    }

    fn uncertain_mutation_context(&self, method: &Method, rel: &str) -> String {
        format!(
            "mutation outcome is uncertain; {}",
            self.retry_guidance(method, rel)
        )
    }

    fn undecodable_mutation_context(&self, method: &Method, rel: &str) -> String {
        format!(
            "gateway acknowledged the operation, but its response could not be decoded; {}",
            self.retry_guidance(method, rel)
        )
    }

    /// The gateway accepts an `Idempotency-Key` on key revoke and delete but keeps no replay
    /// receipt for either, so only the other mutations may promise the original response.
    fn retry_guidance(&self, method: &Method, rel: &str) -> String {
        match self.idempotency_key() {
            None => "inspect gateway state before retrying; do not retry blindly".to_string(),
            Some(_) if method == Method::DELETE => {
                "a delete is not replayed by --idempotency-key; reread the key first, and guard any retry with --if-match".to_string()
            }
            Some(_) if rel.ends_with("/revoke") => {
                "a revoke is not replayed by --idempotency-key, but a revoke is idempotent; repeat it, or reread the key to confirm".to_string()
            }
            Some(key) => format!(
                "retry with the same --idempotency-key and identical request bytes (--idempotency-key {key}) to replay the original response within the gateway's replay window, or inspect gateway state first"
            ),
        }
    }

    fn url(&self, rel: &str) -> String {
        let mut url = String::with_capacity(self.endpoint.len() + ADMIN_PREFIX.len() + rel.len());
        url.push_str(&self.endpoint);
        url.push_str(ADMIN_PREFIX);
        url.push_str(rel);
        url
    }

    /// Build and dispatch a prepared request under a true end-to-end deadline, returning the raw
    /// HTTP response before status-code classification.
    fn execute_raw(
        &self,
        mut req: RequestBuilder,
        mutation: bool,
        rel: &str,
    ) -> Result<(Response, Method, std::time::Instant)> {
        if mutation {
            if let Some(key) = &self.idempotency_key {
                req = req.header(IDEMPOTENCY_KEY, key.clone());
            }
            if let Some(etag) = &self.if_match {
                req = req.header(IF_MATCH, etag.clone());
            }
        }
        // Building cannot dispatch a request, so it must never imply an uncertain mutation.
        let mut request = req.build().map_err(|e| self.transport_error(e))?;
        // Set an explicit per-request timeout on every request so reqwest applies its async
        // total-request deadline across headers + body (not only a per-chunk blocking read timer).
        let timeout = *request.timeout_mut().get_or_insert(DEFAULT_REQUEST_TIMEOUT);
        let deadline = std::time::Instant::now() + timeout;
        let method = request.method().clone();
        let resp = self.http.execute(request).map_err(|e| {
            let uncertain = mutation && !e.is_connect() && !e.is_builder();
            let error = self.transport_error(e);
            if uncertain {
                error.context(self.uncertain_mutation_context(&method, rel))
            } else {
                error
            }
        })?;
        Ok((resp, method, deadline))
    }

    fn execute_allowing_unexpected_status(
        &self,
        req: RequestBuilder,
        mutation: bool,
        rel: &str,
    ) -> Result<(Response, std::time::Instant)> {
        let (resp, method, deadline) = self.execute_raw(req, mutation, rel)?;
        let status = resp.status();
        let resp = self
            .check_status(resp, &method, rel, mutation, deadline)
            .map_err(|error| {
                // A 5xx (often a proxy's 502/504) can follow a mutation the gateway already
                // committed; only a 4xx is a definite refusal.
                if mutation && status.is_server_error() {
                    error.context(self.uncertain_mutation_context(&method, rel))
                } else {
                    error
                }
            })?;
        Ok((resp, deadline))
    }

    /// Execute a prepared request under a true end-to-end deadline, mapping transport + HTTP errors
    /// onto helpful messages.
    fn execute(
        &self,
        req: RequestBuilder,
        mutation: bool,
        rel: &str,
    ) -> Result<(Response, std::time::Instant)> {
        self.execute_allowing_unexpected_status(req, mutation, rel)
    }

    /// Turn a reqwest transport error into an actionable message (connection refused, DNS, TLS…).
    fn transport_error(&self, e: reqwest::Error) -> anyhow::Error {
        let e = e.without_url();
        if e.is_timeout() {
            return anyhow!("request to {} timed out", self.endpoint);
        }
        if e.is_connect() {
            if let Some(detail) = tls_error_detail(&e) {
                return anyhow!("TLS handshake with {} failed: {detail}", self.endpoint);
            }
            let endpoint = self.endpoint.clone();
            return anyhow::Error::new(e).context(format!(
                "no gateway reachable at {endpoint} (connection failed)"
            ));
        }
        let endpoint = self.endpoint.clone();
        anyhow::Error::new(e).context(format!("request to {endpoint} failed"))
    }

    /// Report HTTP status without echoing untrusted response bodies; 401/403/409/428 get
    /// dedicated fixed hints.
    fn check_status(
        &self,
        resp: Response,
        method: &Method,
        rel: &str,
        mutation: bool,
        deadline: std::time::Instant,
    ) -> Result<Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let retry_after_secs: Option<u64> = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&secs| secs >= 1);
        let committed_conflict_op =
            (method == Method::POST && rel.ends_with("/rotate")) || method == Method::DELETE;
        if status == StatusCode::CONFLICT {
            match Self::read_small_conflict_body(resp, deadline) {
                ConflictBody::Complete(body) => {
                    if self.if_match.is_some() {
                        if let Some(message) = Self::stale_if_match_conflict(&body) {
                            return Err(anyhow!(message));
                        }
                    }
                    if let Some(message) = Self::action_in_flight_conflict(&body) {
                        return Err(anyhow!(message));
                    }
                    if committed_conflict_op {
                        if let Some(message) = Self::committed_mutation(&body, method, rel) {
                            return Err(anyhow!(message));
                        }
                    }
                    if mutation {
                        if let Some(message) = Self::committed_reason_conflict(&body, method, rel) {
                            return Err(anyhow!(message));
                        }
                    }
                    if let Some(key) = self.idempotency_key() {
                        if let Some(message) =
                            Self::idempotency_conflict(&body, retry_after_secs, key)
                        {
                            return Err(anyhow!(message));
                        }
                    }
                    if committed_conflict_op {
                        if let Some(message) = Self::definite_conflict_refusal(&body) {
                            return Err(anyhow!(message));
                        }
                    }
                    if committed_conflict_op {
                        return Err(anyhow!(
                            "gateway returned {status}; response body withheld because it may contain credentials; {}",
                            self.uncertain_mutation_context(method, rel)
                        ));
                    }
                }
                ConflictBody::UnreadableOrOversized => {
                    if mutation || committed_conflict_op {
                        return Err(anyhow!(
                            "gateway returned {status}; response body withheld because it may contain credentials; {}",
                            self.uncertain_mutation_context(method, rel)
                        ));
                    }
                }
            }
        }
        let msg = match status {
            StatusCode::UNAUTHORIZED => format!("admin token rejected ({status})"),
            StatusCode::FORBIDDEN => format!("admin token lacks the required scope ({status})"),
            StatusCode::PRECONDITION_REQUIRED => format!(
                "gateway requires an --if-match ETag for this operation ({status})"
            ),
            StatusCode::TOO_MANY_REQUESTS => match retry_after_secs {
                Some(secs) => format!(
                    "gateway rate limited this request ({status}); wait {secs}s before retrying"
                ),
                None => format!(
                    "gateway rate limited this request ({status}); wait briefly before retrying"
                ),
            },
            _ => format!("gateway returned {status}; response body withheld because it may contain credentials"),
        };
        Err(anyhow!(msg))
    }

    /// Read a small bounded 409 error body into zeroized memory for fixed-code classification,
    /// distinguishing a complete body from one that was truncated, interrupted, timed out, or
    /// oversized.
    fn read_small_conflict_body(resp: Response, deadline: std::time::Instant) -> ConflictBody {
        const LIMIT: u64 = 16 * 1024;
        if resp.content_length().is_some_and(|length| length > LIMIT) {
            return ConflictBody::UnreadableOrOversized;
        }
        let Ok(body) = read_bounded(resp, LIMIT + 1, LIMIT as usize + 1, Some(deadline)) else {
            return ConflictBody::UnreadableOrOversized;
        };
        if body.len() as u64 > LIMIT {
            return ConflictBody::UnreadableOrOversized;
        }
        ConflictBody::Complete(body)
    }

    /// Classify Busbar 1.6.0's stale `If-Match` 409 `version_conflict` (`stale_if_match`) as a
    /// definite no-effect refusal without echoing server-supplied text.
    fn stale_if_match_conflict(body: &[u8]) -> Option<&'static str> {
        let value: ConflictEnvelope = serde_json::from_slice(body).ok()?;
        let code = value.error.code.expose();
        let reason = value.error.reason.as_ref().map(Secret::expose);
        if code == "version_conflict" || reason == Some("stale_if_match") {
            Some("version conflict (409 Conflict): target changed since the ETag supplied via --if-match; nothing changed — re-read the current ETag and retry")
        } else {
            None
        }
    }

    /// Recognize only the committed contract from a bounded, zeroized 409 body.
    /// All text rendered to the operator is fixed, never supplied by the server.
    fn committed_mutation(body: &[u8], method: &Method, rel: &str) -> Option<&'static str> {
        // Error bodies can carry credentials in any field. The same string type
        // used for minted credentials decodes JSON escapes and wipes on drop.
        #[derive(Deserialize)]
        struct ErrorCode {
            code: Secret,
            #[serde(rename = "message")]
            _message: Secret,
        }
        #[derive(Deserialize)]
        struct Applied {
            error: ErrorCode,
            effect: Secret,
            operation: Secret,
            resource: Secret,
            recovery: Secret,
            credential_recoverable: bool,
        }
        let value: Applied = serde_json::from_slice(body).ok()?;
        if value.error.code.expose() != "mutation_applied"
            || value.effect.expose() != "applied"
            || value.credential_recoverable
        {
            return None;
        }
        let id = value.resource.expose().strip_prefix("key:")?;
        if method == Method::POST
            && value.operation.expose() == "key.rotate"
            && value.recovery.expose() == "rotate_with_new_action"
            && Self::key_path(id, "/rotate").ok()?.as_str() == rel
        {
            Some("gateway committed key rotation, but the new credential is unrecoverable and the previous credential is invalid; reconcile the key and rotate with a new action to obtain a usable credential; do not retry the old action")
        } else if method == Method::DELETE
            && value.operation.expose() == "key.delete"
            && value.recovery.expose() == "reread_resource"
            && Self::key_path(id, "").ok()?.as_str() == rel
        {
            Some("gateway committed key deletion; reconcile gateway state by rereading the key before taking further action; do not retry blindly")
        } else {
            None
        }
    }

    /// Classify a 409 `Error` envelope carrying `mutation_applied` (by `error.reason`, or by
    /// `error.code` when not carrying `MutationAppliedError` discriminator fields) or the reason
    /// `idempotency_replayed` as a committed mutation across mutating endpoints. All text rendered
    /// to the operator is fixed.
    fn committed_reason_conflict(body: &[u8], method: &Method, rel: &str) -> Option<&'static str> {
        #[derive(Deserialize)]
        struct ReasonEnvelope {
            error: ConflictErrorBody,
            #[serde(default)]
            effect: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            operation: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            resource: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            recovery: Option<serde::de::IgnoredAny>,
            #[serde(default)]
            credential_recoverable: Option<serde::de::IgnoredAny>,
        }
        let value: ReasonEnvelope = serde_json::from_slice(body).ok()?;
        let code = value.error.code.expose();
        let reason = value.error.reason.as_ref().map(Secret::expose);
        let has_applied_envelope_fields = value.effect.is_some()
            || value.operation.is_some()
            || value.resource.is_some()
            || value.recovery.is_some()
            || value.credential_recoverable.is_some();
        // `idempotency_replayed`: applied before a restart, and its one-time secret is gone.
        let is_committed = matches!(reason, Some("mutation_applied" | "idempotency_replayed"))
            || (code == "mutation_applied" && !has_applied_envelope_fields);
        if !is_committed {
            return None;
        }
        if method == Method::POST && rel.ends_with("/rotate") {
            Some("gateway committed key rotation, but the new credential is unrecoverable and the previous credential is invalid; reconcile the key and rotate with a new action to obtain a usable credential; do not retry the old action")
        } else if method == Method::DELETE {
            Some("gateway committed key deletion; reconcile gateway state by rereading the key before taking further action; do not retry blindly")
        } else if method == Method::POST && rel == "/keys" {
            Some("gateway committed key creation, but its once-shown secret is unrecoverable; find and delete or rotate the created key before minting again; do not retry blindly")
        } else {
            Some("gateway committed the mutation, but a post-commit step failed; inspect gateway state before taking further action; do not retry blindly")
        }
    }

    /// Classify a well-formed Busbar `Error` 409 (catalog `code` `BUSBAR-NNNN`, complete `error`
    /// object, and a recognized no-effect reason) on `DELETE /keys/{id}` or
    /// `POST /keys/{id}/rotate` as a definite no-effect refusal (e.g. `governance_off` /
    /// `governance_disabled`). Incomplete error envelopes or unrecognized reasons fall through to
    /// uncertain-mutation handling. All text rendered to the operator is fixed, never server-supplied.
    fn definite_conflict_refusal(body: &[u8]) -> Option<&'static str> {
        struct JsonObjectOnly;
        impl<'de> serde::Deserialize<'de> for JsonObjectOnly {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Visitor;
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = JsonObjectOnly;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        while map.next_entry::<Secret, serde::de::IgnoredAny>()?.is_some() {}
                        Ok(JsonObjectOnly)
                    }
                }
                deserializer.deserialize_map(Visitor)
            }
        }
        #[derive(Deserialize)]
        struct CompleteErrorBody {
            code: Secret,
            reason: Secret,
            #[serde(rename = "message")]
            _message: Secret,
            #[serde(rename = "request_id")]
            _request_id: Secret,
            #[serde(rename = "retryable")]
            _retryable: bool,
            #[serde(rename = "details")]
            _details: JsonObjectOnly,
        }
        #[derive(Deserialize)]
        struct Refusal {
            code: Secret,
            error: CompleteErrorBody,
        }
        let value: Refusal = serde_json::from_slice(body).ok()?;
        let catalog = value.code.expose().strip_prefix("BUSBAR-")?;
        let error_code = value.error.code.expose();
        let reason = value.error.reason.expose();
        if catalog.len() != 4
            || !catalog.bytes().all(|b| b.is_ascii_digit())
            || error_code.trim().is_empty()
            || error_code == "mutation_applied"
            || error_code == "internal"
            || error_code == "unavailable"
        {
            return None;
        }
        if !matches!(
            reason,
            "governance_off"
                | "governance_disabled"
                | "state_conflict"
                | "stale_if_match"
                | "idempotency_mismatch"
                | "idempotency_in_flight"
                | "action_in_flight"
                | "bound_keys"
                | "still_parent"
                | "still_referenced"
                | "config_locked"
                | "at_key_cap"
                | "name_collision"
                | "outcome_not_applied"
                | "lockout_self"
                | "key_revoked"
                | "conflict"
        ) {
            return None;
        }
        Some("gateway refused the request (409 Conflict, for example because governance is not enabled on this server); nothing changed — response body withheld because it may contain credentials")
    }

    /// Classify Busbar 1.6.0's non-retryable concurrent action conflict (`error.reason =
    /// "action_in_flight"` / `retryable: false`) without echoing server-supplied text so recovery
    /// automation never retries a conflict the gateway marked non-retryable.
    fn action_in_flight_conflict(body: &[u8]) -> Option<&'static str> {
        let value: ConflictEnvelope = serde_json::from_slice(body).ok()?;
        let code = value.error.code.expose();
        let reason = value.error.reason.as_ref().map(Secret::expose);
        if reason == Some("action_in_flight") || code == "action_in_flight" {
            Some("another action on this resource is already in flight (409 Conflict, not retryable); inspect current gateway state before issuing a new request")
        } else {
            None
        }
    }

    /// Classify fixed Busbar 1.6.0 `Idempotency-Key` 409 conflict codes from a bounded zeroized
    /// error body without ever echoing server-supplied text.
    fn idempotency_conflict(
        body: &[u8],
        retry_after_secs: Option<u64>,
        key: &str,
    ) -> Option<String> {
        let value: ConflictEnvelope = serde_json::from_slice(body).ok()?;
        let code = value.error.code.expose();
        let reason = value.error.reason.as_ref().map(Secret::expose);
        if reason == Some("idempotency_in_flight") {
            let wait = match retry_after_secs {
                Some(secs) => format!("wait {secs}s"),
                None => "wait briefly".to_string(),
            };
            Some(format!(
                "request with this --idempotency-key is still in flight (409 Conflict); {wait} and retry with the same --idempotency-key and identical request bytes (--idempotency-key {key}), never a new key"
            ))
        } else if reason == Some("idempotency_mismatch") || code == "idempotency_mismatch" {
            Some("this --idempotency-key was already used with different request bytes (409 Conflict); inspect gateway state or choose a new --idempotency-key if starting a different action".to_string())
        } else {
            None
        }
    }

    /// GET a relative admin path and decode the JSON body into `T`.
    fn get<T: DeserializeOwned>(&self, rel: &str) -> Result<T> {
        let (resp, deadline) = self.execute(self.http.get(self.url(rel)), false, rel)?;
        Self::decode(resp, deadline)
    }

    /// Send a mutation request expecting `expected_status`, returning the raw response status,
    /// decoded value (or `None` when unexpected status had a non-matching body), and headers.
    fn send_expected<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        rel: &str,
        body: Option<&B>,
        expected_status: StatusCode,
    ) -> Result<T> {
        match self.send_expected_raw::<B, T>(method, rel, body, expected_status)? {
            ExpectedOutcome::Confirmed(value) => Ok(value),
            ExpectedOutcome::UnexpectedStatus { status, .. } => Err(anyhow!(
                "gateway returned {status}; mutation not confirmed (expected {expected_status}); inspect gateway state before retrying; do not retry blindly"
            )),
        }
    }

    fn send_expected_raw<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        rel: &str,
        body: Option<&B>,
        expected_status: StatusCode,
    ) -> Result<ExpectedOutcome<T>> {
        let is_post = method == Method::POST;
        let mut req = self.http.request(method.clone(), self.url(rel));
        if let Some(b) = body {
            req = req.json(b);
        } else if is_post {
            req = req.header(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        let (resp, deadline) = self.execute_allowing_unexpected_status(req, true, rel)?;
        let status = resp.status();
        if status == expected_status {
            let value = Self::decode(resp, deadline)
                .with_context(|| self.undecodable_mutation_context(&method, rel))?;
            Ok(ExpectedOutcome::Confirmed(value))
        } else {
            let decoded = Self::decode(resp, deadline).ok();
            Ok(ExpectedOutcome::UnexpectedStatus { status, decoded })
        }
    }

    /// Send an already-encoded JSON body expecting `expected_status` and decode into `T`.
    fn send_json_body_expected<T: DeserializeOwned>(
        &self,
        method: Method,
        rel: &str,
        body: Zeroizing<Vec<u8>>,
        mutation: bool,
        expected_status: StatusCode,
    ) -> Result<(T, HeaderMap)> {
        let req = self
            .http
            .request(method.clone(), self.url(rel))
            .timeout(LARGE_TRANSFER_TIMEOUT)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(reqwest::blocking::Body::from(bytes::Bytes::from_owner(
                body,
            )));
        let (resp, deadline) = self.execute_allowing_unexpected_status(req, mutation, rel)?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if status != expected_status {
            anyhow::bail!(
                "gateway returned {status}; mutation not confirmed (expected {expected_status}); inspect gateway state before retrying; do not retry blindly"
            );
        }
        let decoded = Self::decode(resp, deadline);
        let value = if !mutation {
            decoded?
        } else {
            decoded.with_context(|| self.undecodable_mutation_context(&method, rel))?
        };
        Ok((value, headers))
    }

    /// Send a request expecting NO body back (204). Returns Ok(()) on success.
    fn send_no_content(&self, method: Method, rel: &str) -> Result<()> {
        let req = self.http.request(method, self.url(rel));
        let (resp, _) = self.execute(req, true, rel)?;
        anyhow::ensure!(
            resp.status() == StatusCode::NO_CONTENT,
            "gateway returned {}; deletion not confirmed (expected 204 No Content); inspect gateway state before retrying; do not retry blindly",
            resp.status()
        );
        Ok(())
    }

    /// Decode a JSON body. The error NEVER carries the body or serde's own message: a mint or
    /// rotate body holds a once-shown credential, and serde quotes the offending value
    /// (`invalid type: string "…"`). Only the error class, its position and the body length are
    /// reported, which is enough to diagnose a version skew without printing a secret.
    fn decode_json_error(e: &serde_json::Error, len: usize) -> anyhow::Error {
        let class = match e.classify() {
            serde_json::error::Category::Io => "an I/O error",
            serde_json::error::Category::Syntax => "invalid JSON",
            serde_json::error::Category::Data => "an unexpected shape",
            serde_json::error::Category::Eof => "a truncated body",
        };
        anyhow!(
            "decoding the gateway response: {class} at line {} column {} ({len} bytes; the body \
             is withheld because it may carry a credential)",
            e.line(),
            e.column(),
        )
    }

    fn decode<T: DeserializeOwned>(resp: Response, deadline: std::time::Instant) -> Result<T> {
        let body = Self::read_body(resp, deadline)?;
        serde_json::from_slice(&body).map_err(|e| Self::decode_json_error(&e, body.len()))
    }

    fn read_body(resp: Response, deadline: std::time::Instant) -> Result<Zeroizing<Vec<u8>>> {
        const LIMIT: u64 = 32 * 1024 * 1024;
        let length = resp.content_length().unwrap_or(0);
        anyhow::ensure!(length <= LIMIT, "gateway response exceeds the 32 MiB limit");
        let hint = usize::try_from(length).unwrap_or(0);
        let body = read_bounded(resp, LIMIT + 1, hint, Some(deadline))
            .map_err(|e| anyhow!("reading the gateway response body failed ({})", e.kind()))?;
        anyhow::ensure!(
            body.len() as u64 <= LIMIT,
            "gateway response exceeds the 32 MiB limit"
        );
        Ok(body)
    }

    // ── Typed endpoint methods ───────────────────────────────────────────────────────────────

    /// `GET /api/v1/admin/info`.
    pub fn info(&self) -> Result<InfoView> {
        self.get("/info")
    }

    /// `GET /api/v1/admin/keys` — one page (default 200).
    #[cfg(test)]
    pub fn list_keys(&self) -> Result<KeyPage> {
        self.list_keys_with(&ListKeysQuery::default())
    }

    /// `GET /api/v1/admin/keys` — one page with optional filters, limit, and cursor.
    pub fn list_keys_with(&self, query: &ListKeysQuery<'_>) -> Result<KeyPage> {
        validate_list_limit(query.limit)?;
        self.list_keys_page(query, None)
    }

    fn list_keys_page(
        &self,
        query: &ListKeysQuery<'_>,
        timeout: Option<Duration>,
    ) -> Result<KeyPage> {
        let mut req = self.http.get(self.url("/keys"));
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(enabled) = query.enabled {
            params.push(("enabled", enabled.to_string()));
        }
        if let Some(prefix) = query.prefix {
            params.push(("prefix", prefix.to_string()));
        }
        if let Some(group) = query.group {
            params.push(("group", group.to_string()));
        }
        if let Some(limit) = query.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(cursor) = query.cursor.filter(|c| !c.is_empty()) {
            params.push(("cursor", cursor.to_string()));
        }
        if let Some(include) = query.include {
            params.push(("include", include.to_string()));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }
        let (resp, deadline) = self.execute(req, false, "/keys")?;
        Self::decode(resp, deadline)
    }

    /// `GET /api/v1/admin/keys` — follow `next_cursor` across all pages.
    pub fn list_keys_all(&self, query: &ListKeysQuery<'_>) -> Result<KeyPage> {
        validate_list_limit(query.limit)?;
        let deadline = std::time::Instant::now() + MAX_LIST_ALL_BUDGET;
        let mut items = Vec::new();
        let mut cursor = query.cursor.filter(|c| !c.is_empty()).map(str::to_owned);
        let mut seen_cursors = std::collections::BTreeSet::new();
        if let Some(ref initial) = cursor {
            seen_cursors.insert(initial.clone());
        }
        let mut pages = 0usize;
        loop {
            anyhow::ensure!(
                pages < MAX_LIST_PAGES,
                "GET /keys pagination exceeded {MAX_LIST_PAGES} pages"
            );
            pages += 1;
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    anyhow!(
                        "GET /keys pagination exceeded {}s cumulative timeout",
                        MAX_LIST_ALL_BUDGET.as_secs()
                    )
                })?;
            let page_query = ListKeysQuery {
                cursor: cursor.as_deref(),
                ..*query
            };
            let page =
                self.list_keys_page(&page_query, Some(remaining.min(DEFAULT_REQUEST_TIMEOUT)))?;
            items.extend(page.items);
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    anyhow::ensure!(
                        next.len() <= MAX_LIST_CURSOR_BYTES,
                        "GET /keys pagination cursor exceeded {MAX_LIST_CURSOR_BYTES} bytes"
                    );
                    anyhow::ensure!(
                        seen_cursors.insert(next.clone()),
                        "GET /keys pagination returned a repeated cursor"
                    );
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(KeyPage {
            items,
            next_cursor: None,
        })
    }

    /// `POST /api/v1/admin/keys` — mint a key. Returns the once-shown secret.
    pub fn create_key(&self, req: &CreateKeyReq<'_>) -> Result<CreatedKeyView> {
        let view = match self.send_expected_raw::<_, CreatedKeyView>(
            Method::POST,
            "/keys",
            Some(req),
            StatusCode::CREATED,
        )? {
            ExpectedOutcome::Confirmed(view) => view,
            ExpectedOutcome::UnexpectedStatus { status, decoded } => {
                let message = format!(
                    "gateway returned {status}; key creation not confirmed (expected 201 Created); inspect gateway state before retrying; do not retry blindly"
                );
                if let Some(view) = decoded.filter(Self::created_view_has_usable_credential) {
                    return Err(anyhow::Error::new(RecoveredMutationError::unconfirmed(
                        message,
                        MutationRecovery::Created(view),
                    )));
                }
                anyhow::bail!("{message}");
            }
        };
        let usable_aws = Self::created_view_has_usable_aws(&view);
        let has_any_usable = Self::created_view_has_usable_credential(&view);
        let missing_issued: Vec<&str> = req
            .issue
            .iter()
            .copied()
            .filter(|&kind| {
                let in_issued = view.issued.iter().any(|cred| {
                    cred.kind == kind
                        && !cred.public_id.trim().is_empty()
                        && !cred.secret.expose().trim().is_empty()
                });
                let in_legacy_aws = kind == "sigv4" && usable_aws;
                !in_issued && !in_legacy_aws
            })
            .collect();
        if !missing_issued.is_empty() {
            if has_any_usable {
                let message = format!(
                    "gateway created the key, but requested issued credential(s) ({}) were missing or unusable; key creation already occurred — inspect or delete the created key before retrying; do not retry blindly",
                    missing_issued.join(", ")
                );
                return Err(anyhow::Error::new(RecoveredMutationError::partial_create(
                    message, view,
                )));
            }
            anyhow::bail!(
                "gateway acknowledged key creation without returning requested issued credential(s) ({}) or any usable credential; inspect gateway state before retrying; do not retry blindly",
                missing_issued.join(", ")
            );
        }
        anyhow::ensure!(
            has_any_usable,
            "gateway acknowledged key creation but returned no usable credential; inspect gateway state before retrying; do not retry blindly"
        );
        Ok(view)
    }

    fn created_view_has_usable_aws(view: &CreatedKeyView) -> bool {
        view.aws_access_key_id
            .as_ref()
            .is_some_and(|id| !id.trim().is_empty())
            && view
                .aws_secret_access_key
                .as_ref()
                .is_some_and(|secret| !secret.expose().trim().is_empty())
    }

    fn created_view_has_usable_credential(view: &CreatedKeyView) -> bool {
        let usable_issued = view.issued.iter().any(|cred| {
            !cred.public_id.trim().is_empty() && !cred.secret.expose().trim().is_empty()
        });
        !view.token.expose().trim().is_empty()
            || Self::created_view_has_usable_aws(view)
            || usable_issued
    }

    fn rotated_view_has_usable_credential(view: &RotatedKeyView) -> bool {
        view.token
            .as_ref()
            .is_some_and(|token| !token.expose().trim().is_empty())
            || view
                .secret
                .as_ref()
                .is_some_and(|secret| !secret.expose().trim().is_empty())
    }

    fn key_path(id: &str, suffix: &str) -> Result<String> {
        anyhow::ensure!(
            !id.is_empty() && !matches!(id, "." | "..") && !id.chars().any(char::is_control),
            "key id must be a nonempty identifier without control characters or dot path segments"
        );
        let mut url = reqwest::Url::parse("http://localhost/keys/")?;
        url.path_segments_mut()
            .map_err(|_| anyhow!("cannot construct key path"))?
            .pop_if_empty()
            .push(id);
        Ok(format!("{}{suffix}", url.path()))
    }

    /// `GET /api/v1/admin/keys/{id}` — one key's metadata (never the secret).
    pub fn get_key(&self, id: &str) -> Result<KeyView> {
        let view: KeyView = self.get(&Self::key_path(id, "")?)?;
        anyhow::ensure!(
            view.id == id,
            "gateway returned metadata for a different key than requested on GET /keys/{id}; inspect gateway state"
        );
        Ok(view)
    }

    /// `POST /api/v1/admin/keys/{id}/revoke` — durably denylist a key WITHOUT deleting the
    /// binding (the record stays visible for audit/usage attribution). Idempotent.
    pub fn revoke_key(&self, id: &str) -> Result<RevokeView> {
        let view: RevokeView = self.send_expected(
            Method::POST,
            &Self::key_path(id, "/revoke")?,
            None::<&()>,
            StatusCode::OK,
        )?;
        anyhow::ensure!(
            view.revoked == id,
            "gateway returned a mismatched key id on key revocation; revocation is unconfirmed; inspect gateway state before retrying; do not retry blindly"
        );
        Ok(view)
    }

    /// `POST /api/v1/admin/keys/{id}/rotate` — mint a fresh credential in place (same id,
    /// budgets, usage). The new token/secret is shown once.
    pub fn rotate_key(&self, id: &str) -> Result<RotatedKeyView> {
        let view = match self.send_expected_raw::<_, RotatedKeyView>(
            Method::POST,
            &Self::key_path(id, "/rotate")?,
            None::<&()>,
            StatusCode::OK,
        )? {
            ExpectedOutcome::Confirmed(view) => view,
            ExpectedOutcome::UnexpectedStatus { status, decoded } => {
                let message = format!(
                    "gateway returned {status}; key rotation not confirmed (expected 200 OK); inspect gateway state before retrying; do not retry blindly"
                );
                if let Some(view) = decoded.filter(Self::rotated_view_has_usable_credential) {
                    return Err(anyhow::Error::new(RecoveredMutationError::unconfirmed(
                        message,
                        MutationRecovery::Rotated(view),
                    )));
                }
                anyhow::bail!("{message}");
            }
        };
        if view.id != id {
            let message = format!(
                "gateway returned a mismatched key id when rotating key {id}; rotation is unconfirmed and destination credentials were not overwritten; inspect gateway state before retrying; do not retry blindly"
            );
            if Self::rotated_view_has_usable_credential(&view) {
                return Err(anyhow::Error::new(RecoveredMutationError::unconfirmed(
                    message,
                    MutationRecovery::Rotated(view),
                )));
            }
            anyhow::bail!("{message}");
        }
        anyhow::ensure!(
            Self::rotated_view_has_usable_credential(&view),
            "gateway acknowledged key rotation but returned no usable credential; the previous credential may already be invalid; inspect gateway state before retrying; do not retry blindly"
        );
        Ok(view)
    }

    /// `DELETE /api/v1/admin/keys/{id}` — revoke AND forget (tombstone) a key (204).
    pub fn delete_key(&self, id: &str) -> Result<()> {
        self.send_no_content(Method::DELETE, &Self::key_path(id, "")?)
    }

    /// `GET /api/v1/admin/plugins?type=` — the plugin catalog for one plugin type
    /// (`auth` | `hooks` | `secret` | `store` | `export` | `plane` | `transport`).
    #[cfg(test)]
    pub fn list_plugins(&self, plugin_type: &str) -> Result<PluginPage> {
        self.list_plugins_with(plugin_type, &ListPageQuery::default())
    }

    /// `GET /api/v1/admin/plugins?type=` — one page with optional limit and cursor.
    pub fn list_plugins_with(
        &self,
        plugin_type: &str,
        query: &ListPageQuery<'_>,
    ) -> Result<PluginPage> {
        validate_list_limit(query.limit)?;
        self.list_plugins_page(plugin_type, query, None)
    }

    fn list_plugins_page(
        &self,
        plugin_type: &str,
        query: &ListPageQuery<'_>,
        timeout: Option<Duration>,
    ) -> Result<PluginPage> {
        let mut req = self.http.get(self.url("/plugins"));
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let mut params: Vec<(&str, String)> = vec![("type", plugin_type.to_string())];
        if let Some(limit) = query.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(cursor) = query.cursor.filter(|c| !c.is_empty()) {
            params.push(("cursor", cursor.to_string()));
        }
        req = req.query(&params);
        let (resp, deadline) = self.execute(req, false, "/plugins")?;
        Self::decode(resp, deadline)
    }

    /// `GET /api/v1/admin/plugins?type=` — follow `next_cursor` across all pages.
    pub fn list_plugins_all(
        &self,
        plugin_type: &str,
        query: &ListPageQuery<'_>,
    ) -> Result<PluginPage> {
        validate_list_limit(query.limit)?;
        let deadline = std::time::Instant::now() + MAX_LIST_ALL_BUDGET;
        let mut items = Vec::new();
        let mut cursor = query.cursor.filter(|c| !c.is_empty()).map(str::to_owned);
        let mut seen_cursors = std::collections::BTreeSet::new();
        if let Some(ref initial) = cursor {
            seen_cursors.insert(initial.clone());
        }
        let mut pages = 0usize;
        loop {
            anyhow::ensure!(
                pages < MAX_LIST_PAGES,
                "GET /plugins pagination exceeded {MAX_LIST_PAGES} pages"
            );
            pages += 1;
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    anyhow!(
                        "GET /plugins pagination exceeded {}s cumulative timeout",
                        MAX_LIST_ALL_BUDGET.as_secs()
                    )
                })?;
            let page_query = ListPageQuery {
                cursor: cursor.as_deref(),
                ..*query
            };
            let page = self.list_plugins_page(
                plugin_type,
                &page_query,
                Some(remaining.min(DEFAULT_REQUEST_TIMEOUT)),
            )?;
            items.extend(page.items);
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    anyhow::ensure!(
                        next.len() <= MAX_LIST_CURSOR_BYTES,
                        "GET /plugins pagination cursor exceeded {MAX_LIST_CURSOR_BYTES} bytes"
                    );
                    anyhow::ensure!(
                        seen_cursors.insert(next.clone()),
                        "GET /plugins pagination returned a repeated cursor"
                    );
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(PluginPage {
            items,
            next_cursor: None,
        })
    }

    /// `POST /api/v1/admin/plugins` — install a signed plugin tarball (bytes ride as base64;
    /// the engine re-verifies the signed manifest server-side).
    pub fn install_plugin(&self, body: Vec<u8>) -> Result<PluginInstallView> {
        let (view, _) = self.send_json_body_expected(
            Method::POST,
            "/plugins",
            Zeroizing::new(body),
            true,
            StatusCode::CREATED,
        )?;
        Ok(view)
    }

    /// `POST /api/v1/admin/plugins/inspect` — STATELESS preview of a candidate plugin tarball
    /// (bytes ride as base64). The engine verifies the signature and parses the manifest WITHOUT
    /// installing anything, returning the manifest's settings schema plus name/version/kind/trust.
    /// An untrusted/rejected candidate is reported (via `trust`), never refused. Supports optional
    /// `Idempotency-Key` per OpenAPI without classifying transport failures as uncertain mutations.
    pub fn inspect_plugin(&self, body: Vec<u8>) -> Result<InspectView> {
        let mut req = self
            .http
            .request(Method::POST, self.url("/plugins/inspect"))
            .timeout(LARGE_TRANSFER_TIMEOUT)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body);
        if let Some(key) = &self.idempotency_key {
            req = req.header(IDEMPOTENCY_KEY, key.clone());
        }
        let (resp, deadline) = self.execute(req, false, "/plugins/inspect")?;
        Self::decode(resp, deadline)
    }

    /// `POST /api/v1/admin/plugins/reload` — re-scan the plugins directory and return the
    /// reconciled dynamic-library inventory.
    pub fn reload_plugins(&self) -> Result<PluginReloadView> {
        self.send_expected(Method::POST, "/plugins/reload", None::<&()>, StatusCode::OK)
    }

    /// `GET /api/v1/admin/hooks` — the hook registry (a `{items, next_cursor}` page).
    #[cfg(test)]
    pub fn list_hooks(&self) -> Result<HookPage> {
        self.list_hooks_with(&ListPageQuery::default())
    }

    /// `GET /api/v1/admin/hooks` — one page with optional limit and cursor.
    pub fn list_hooks_with(&self, query: &ListPageQuery<'_>) -> Result<HookPage> {
        validate_list_limit(query.limit)?;
        self.list_hooks_page(query, None)
    }

    fn list_hooks_page(
        &self,
        query: &ListPageQuery<'_>,
        timeout: Option<Duration>,
    ) -> Result<HookPage> {
        let mut req = self.http.get(self.url("/hooks"));
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(limit) = query.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(cursor) = query.cursor.filter(|c| !c.is_empty()) {
            params.push(("cursor", cursor.to_string()));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }
        let (resp, deadline) = self.execute(req, false, "/hooks")?;
        Self::decode(resp, deadline)
    }

    /// `GET /api/v1/admin/hooks` — follow `next_cursor` across all pages.
    pub fn list_hooks_all(&self, query: &ListPageQuery<'_>) -> Result<HookPage> {
        validate_list_limit(query.limit)?;
        let deadline = std::time::Instant::now() + MAX_LIST_ALL_BUDGET;
        let mut items = Vec::new();
        let mut cursor = query.cursor.filter(|c| !c.is_empty()).map(str::to_owned);
        let mut seen_cursors = std::collections::BTreeSet::new();
        if let Some(ref initial) = cursor {
            seen_cursors.insert(initial.clone());
        }
        let mut pages = 0usize;
        loop {
            anyhow::ensure!(
                pages < MAX_LIST_PAGES,
                "GET /hooks pagination exceeded {MAX_LIST_PAGES} pages"
            );
            pages += 1;
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    anyhow!(
                        "GET /hooks pagination exceeded {}s cumulative timeout",
                        MAX_LIST_ALL_BUDGET.as_secs()
                    )
                })?;
            let page_query = ListPageQuery {
                cursor: cursor.as_deref(),
                ..*query
            };
            let page =
                self.list_hooks_page(&page_query, Some(remaining.min(DEFAULT_REQUEST_TIMEOUT)))?;
            items.extend(page.items);
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    anyhow::ensure!(
                        next.len() <= MAX_LIST_CURSOR_BYTES,
                        "GET /hooks pagination cursor exceeded {MAX_LIST_CURSOR_BYTES} bytes"
                    );
                    anyhow::ensure!(
                        seen_cursors.insert(next.clone()),
                        "GET /hooks pagination returned a repeated cursor"
                    );
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(HookPage {
            items,
            next_cursor: None,
        })
    }

    /// `GET /api/v1/admin/kinds?category=plane` — discover every declared plane's `grant_field`
    /// (`allowed_<root term>`), paginating across all pages.
    pub fn plane_grant_fields(&self) -> Result<Vec<String>> {
        self.plane_grant_fields_within(MAX_GRANT_DISCOVERY_BUDGET)
    }

    /// Grant discovery under an explicit cumulative `budget` (injectable so tests can exercise the
    /// deadline without waiting out the production budget).
    fn plane_grant_fields_within(&self, budget: Duration) -> Result<Vec<String>> {
        const MAX_PLANE_GRANT_FIELDS: usize = 4096;
        const MAX_CURSOR_BYTES: usize = 4096;
        let deadline = std::time::Instant::now() + budget;
        let mut seen_fields = std::collections::BTreeSet::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let mut pages = 0usize;
        loop {
            anyhow::ensure!(pages < 100, "GET /kinds pagination exceeded 100 pages");
            pages += 1;
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    anyhow!(
                        "GET /kinds pagination exceeded {}s cumulative timeout",
                        budget.as_secs()
                    )
                })?;
            let mut req = self
                .http
                .get(self.url("/kinds"))
                .timeout(remaining.min(DEFAULT_REQUEST_TIMEOUT))
                .query(&[("category", "plane")]);
            if let Some(ref c) = cursor {
                req = req.query(&[("cursor", c.as_str())]);
            }
            let (resp, page_deadline) = self.execute(req, false, "/kinds")?;
            let page: KindsPage = Self::decode(resp, page_deadline)?;
            for item in page.items {
                if let Some(field) = item.grant_field {
                    anyhow::ensure!(
                        is_plane_grant_field(&field),
                        "GET /kinds returned invalid or oversized plane grant_field (must match ^allowed_[a-z][a-z0-9_]*$ and be <= {MAX_PLANE_GRANT_FIELD_BYTES} bytes)"
                    );
                    if !seen_fields.contains(&field) {
                        anyhow::ensure!(
                            seen_fields.len() < MAX_PLANE_GRANT_FIELDS,
                            "GET /kinds returned more than {MAX_PLANE_GRANT_FIELDS} plane grant fields"
                        );
                        seen_fields.insert(field);
                    }
                }
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    anyhow::ensure!(
                        next.len() <= MAX_CURSOR_BYTES,
                        "GET /kinds pagination cursor exceeded {MAX_CURSOR_BYTES} bytes"
                    );
                    anyhow::ensure!(
                        seen_cursors.insert(next.clone()),
                        "GET /kinds pagination returned a repeated cursor"
                    );
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(seen_fields.into_iter().collect())
    }

    /// `GET /api/v1/admin/config` request carrying the same extended deadline as `config apply`, so
    /// any config the CLI can push (up to 32 MiB) can also be read back over the same link.
    fn config_request(&self) -> RequestBuilder {
        self.http
            .get(self.url("/config"))
            .timeout(LARGE_TRANSFER_TIMEOUT)
    }

    /// `GET /api/v1/admin/config` — the effective running config as validated raw UTF-8 JSON.
    ///
    /// Returned verbatim (without `serde_json::Value` round-tripping) so opaque plane settings
    /// (including keys colliding with `serde_json`'s `arbitrary_precision` internals) and exact
    /// numeric tokens are preserved unchanged.
    pub fn config(&self) -> Result<Zeroizing<String>> {
        let (resp, deadline) = self.execute(self.config_request(), false, "/config")?;
        let mut body = Self::read_body(resp, deadline)?;
        let body_len = body.len();
        let text = std::str::from_utf8(&body).map_err(|_| {
            anyhow!("decoding the gateway response: invalid UTF-8 ({body_len} bytes)")
        })?;
        serde_json::from_str::<serde::de::IgnoredAny>(text)
            .map_err(|e| Self::decode_json_error(&e, body_len))?;
        anyhow::ensure!(
            text.trim_start().starts_with('{'),
            "decoding the gateway response: expected a JSON object for GET /config ({body_len} bytes; the body is withheld because it may carry a credential)",
        );
        let raw = std::mem::take(&mut *body);
        let owned = String::from_utf8(raw).map_err(|_| {
            anyhow!("decoding the gateway response: invalid UTF-8 ({body_len} bytes)")
        })?;
        Ok(Zeroizing::new(owned))
    }

    /// `GET /api/v1/admin/config` — return the `ETag` response header verbatim for `--if-match`
    /// on `config apply`.
    pub fn config_etag(&self) -> Result<String> {
        let (resp, _) = self.execute(self.http.get(self.url("/config")), false, "/config")?;
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .ok_or_else(|| {
                anyhow!("gateway response for GET /config did not include an ETag header")
            })?
            .to_str()
            .map_err(|_| anyhow!("gateway returned a non-ASCII ETag header"))?;
        anyhow::ensure!(
            is_valid_if_match(etag) && is_valid_config_etag(etag),
            "gateway returned an invalid, wildcard, or malformed deployment ETag header"
        );
        Ok(etag.to_owned())
    }

    /// `POST /api/v1/admin/config/apply` — apply a full config carried in the body.
    #[cfg(test)]
    pub fn config_apply(&self, body: impl Into<Zeroizing<Vec<u8>>>) -> Result<ConfigApplyView> {
        Ok(self.config_apply_outcome(body)?.view)
    }

    pub(crate) fn config_apply_outcome(
        &self,
        body: impl Into<Zeroizing<Vec<u8>>>,
    ) -> Result<ConfigApplyOutcome> {
        let (view, headers) = self.send_json_body_expected(
            Method::POST,
            "/config/apply",
            body.into(),
            true,
            StatusCode::OK,
        )?;
        let idempotent_replayed = headers
            .get("idempotent-replayed")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("false") && *v != "0")
            .map(str::to_owned);
        Ok(ConfigApplyOutcome {
            view,
            idempotent_replayed,
        })
    }
}

enum ExpectedOutcome<T> {
    Confirmed(T),
    UnexpectedStatus {
        status: StatusCode,
        decoded: Option<T>,
    },
}

pub(crate) enum MutationRecovery {
    Created(CreatedKeyView),
    Rotated(RotatedKeyView),
}

pub(crate) struct RecoveredMutationError {
    pub(crate) message: String,
    pub(crate) partial_create: bool,
    pub(crate) recovery: MutationRecovery,
}

impl RecoveredMutationError {
    fn unconfirmed(message: String, recovery: MutationRecovery) -> Self {
        Self {
            message,
            partial_create: false,
            recovery,
        }
    }

    fn partial_create(message: String, created: CreatedKeyView) -> Self {
        Self {
            message,
            partial_create: true,
            recovery: MutationRecovery::Created(created),
        }
    }
}

impl std::fmt::Debug for RecoveredMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredMutationError")
            .field("message", &self.message)
            .field("partial_create", &self.partial_create)
            .finish()
    }
}

impl std::fmt::Display for RecoveredMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RecoveredMutationError {}

pub(crate) struct ConfigApplyOutcome {
    pub(crate) view: ConfigApplyView,
    pub(crate) idempotent_replayed: Option<String>,
}

enum ConflictBody {
    Complete(Zeroizing<Vec<u8>>),
    UnreadableOrOversized,
}

#[derive(Deserialize)]
struct ConflictErrorBody {
    code: Secret,
    #[serde(default)]
    reason: Option<Secret>,
}

#[derive(Deserialize)]
struct ConflictEnvelope {
    error: ConflictErrorBody,
}

/// `POST /config/apply` response (`ConfigApplyView`). `applied` is REQUIRED by the contract (since 1.5.2)
/// and carries the in-band success signal: a 200 with `applied: false` is an ACCEPTED-BUT-NOT-
/// APPLIED soft failure (the HTTP status alone does not tell the whole story), so a scriptable
/// caller must branch on it rather than treat any 2xx as success.
#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigApplyView {
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_to_apply: Vec<String>,
    pub config_version: u64,
    #[serde(default)]
    pub note: String,
}

// ── Contract-mirroring request/response types ────────────────────────────────────────────────

/// A once-shown credential the gateway minted (a signed token, an AWS secret, a legacy secret).
///
/// It (de)serializes as the bare string, so `--json` output stays byte-identical, but its `Debug`
/// prints `<redacted>` and it has no `Display`: rendering it takes an explicit [`Secret::expose`].
#[derive(Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// The credential itself. Every call site is a deliberate print or write of the secret.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

/// `GET /info` — mirrors `contract::InfoView` (supports both Busbar 1.6.0 and 1.5.x shapes).
#[derive(Debug, Deserialize, Serialize)]
pub struct InfoView {
    pub version: String,
    /// Admin API revision (Busbar 1.6.0; absent on 1.5.x servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_revision: Option<u32>,
    pub build: BuildInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    /// Process start time in epoch milliseconds (Busbar 1.6.0; absent on 1.5.x servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    /// Opaque identity of this process, stable across reload and absent on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_boot_nonce: Option<String>,
    /// Random 128-bit process incarnation (Busbar 1.6.0; replaces `process_boot_nonce`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    /// Process node identity (`node_...`, Busbar 1.6.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Store-backed deployment identity (`dep_...`, Busbar 1.6.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    /// 1.5.x topology counts; removed in Busbar 1.6.0 (`GET /kinds` reports counts instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<TopologyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_persistence: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<u64>,
    /// Store-backed durable config generation (Busbar 1.6.0; monotonic across restarts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_generation: Option<u64>,
    /// Canonical SHA-256 digest of the effective configuration (Busbar 1.6.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    /// Admission readiness matching `GET /readyz` (Busbar 1.6.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<InfoReadiness>,
}

/// `InfoView.readiness` (Busbar 1.6.0).
#[derive(Debug, Deserialize, Serialize)]
pub struct InfoReadiness {
    pub ready: bool,
    #[serde(default)]
    pub reasons: Vec<InfoReadinessReason>,
}

/// One `InfoReadiness.reasons` entry (Busbar 1.6.0).
#[derive(Debug, Deserialize, Serialize)]
pub struct InfoReadinessReason {
    pub code: String,
    #[serde(default)]
    pub since_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct BuildInfo {
    #[serde(default)]
    pub auth_modules: Vec<String>,
    #[serde(default)]
    pub hook_plugins: Vec<String>,
    #[serde(default)]
    pub weighted_floor: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TopologyInfo {
    pub pools: usize,
    pub models: usize,
    pub providers: usize,
}

/// Maximum byte length of a plane grant field name (`allowed_<root term>`).
const MAX_PLANE_GRANT_FIELD_BYTES: usize = 128;

/// True iff `field` matches the Busbar 1.6.0 plane grant field syntax (`^allowed_[a-z][a-z0-9_]*$`),
/// without applying the client-side length bound.
fn matches_plane_grant_syntax(field: &str) -> bool {
    field.strip_prefix("allowed_").is_some_and(|rest| {
        let mut chars = rest.chars();
        chars.next().is_some_and(|c| c.is_ascii_lowercase())
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    })
}

/// True iff `field` matches the bounded Busbar 1.6.0 plane grant field grammar
/// (`^allowed_[a-z][a-z0-9_]*$`, at most 128 bytes).
pub fn is_plane_grant_field(field: &str) -> bool {
    field.len() <= MAX_PLANE_GRANT_FIELD_BYTES && matches_plane_grant_syntax(field)
}

/// Plane grant map (`allowed_<root term>` -> `Option<Vec<String>>`) captured via `#[serde(flatten)]`
/// without rejecting unrelated additive fields on key views.
///
/// In Busbar 1.6.0, `["*"]` grants every item of that plane, while `[]`, `null`, or absent grants
/// none.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PlaneGrants(pub std::collections::BTreeMap<String, Option<Vec<String>>>);

impl PlaneGrants {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, String, Option<Vec<String>>> {
        self.0.iter()
    }

    #[cfg(test)]
    pub fn get(&self, field: &str) -> Option<&Option<Vec<String>>> {
        self.0.get(field)
    }

    #[cfg(test)]
    pub fn insert(&mut self, field: String, items: Option<Vec<String>>) {
        self.0.insert(field, items);
    }
}

impl Serialize for PlaneGrants {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for PlaneGrants {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct PlaneGrantsVisitor;
        impl<'de> serde::de::Visitor<'de> for PlaneGrantsVisitor {
            type Value = PlaneGrants;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with optional allowed_* plane grants")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut grants = std::collections::BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if is_plane_grant_field(&key) {
                        let value = map.next_value::<Option<Vec<String>>>()?;
                        grants.insert(key, value);
                    } else if matches_plane_grant_syntax(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "plane grant field exceeds {MAX_PLANE_GRANT_FIELD_BYTES} bytes (refusing to drop grant silently)"
                        )));
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(PlaneGrants(grants))
            }
        }
        deserializer.deserialize_map(PlaneGrantsVisitor)
    }
}

/// One row of `GET /api/v1/admin/kinds` (`KindsPage.items[]`).
#[derive(Debug, Deserialize, Serialize)]
pub struct KindRow {
    pub kind: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_term: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<bool>,
}

/// `GET /api/v1/admin/kinds` — cursor-paginated kind catalog envelope.
#[derive(Debug, Deserialize, Serialize)]
pub struct KindsPage {
    pub items: Vec<KindRow>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// `KeyView.admin` (`CreatedKeyView.admin`, `RotatedKeyView.admin`): the grant that makes a key
/// an admin credential (scope ceiling plus authorized verbs).
#[derive(Debug, Deserialize, Serialize)]
pub struct KeyAdminView {
    pub scope: String,
    #[serde(default)]
    pub verbs: Vec<String>,
    #[serde(default)]
    pub verbs_all: bool,
}

/// A virtual-key metadata row (`GET /keys` item, `GET /keys/{id}`; the `key_meta()` shape).
/// Plane grants ride as dynamic `allowed_<root term>` fields (`["*"]` = all, `[]`/absent = none).
#[derive(Debug, Deserialize, Serialize)]
pub struct KeyView {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    /// `active` | `disabled` | `revoked` | `tombstoned` (derived, additive).
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: u64,
    /// Unix seconds the key expires (`None` = never).
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Optional protected-resource audience bound to every token of this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Quoted optimistic-concurrency ETag for `keys delete --if-match` (Busbar 1.6.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Admin credential grant (`{scope, verbs, verbs_all}`); `None` on data-plane keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<KeyAdminView>,
    /// Passthrough caller-credential grants (`["*"]` = all, `[]`/absent = none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_caller_credential: Option<Vec<String>>,
    #[serde(flatten)]
    pub grants: PlaneGrants,
}

/// `GET /keys` — the cursor-paginated envelope.
#[derive(Debug, Deserialize, Serialize)]
pub struct KeyPage {
    pub items: Vec<KeyView>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// `POST /keys` request body (1.6.0 `CreateKeyReq`). The server rejects unknown fields
/// (`deny_unknown_fields`). Plane grants ride as dynamic `allowed_<root term>` fields declared
/// by `GET /kinds?category=plane` (`["*"]` = all items, `[]` or absent = none).
#[derive(Debug, Serialize)]
pub struct CreateKeyReq<'a> {
    pub name: &'a str,
    /// Dynamic plane grant map (`allowed_<root term>` -> item list).
    #[serde(flatten)]
    pub grants: std::collections::BTreeMap<String, Vec<String>>,
    /// The `groups:` bucket this key binds to (at most one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<&'a str>,
    /// Auto-provision target: create `group` as a leaf under this existing parent group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<&'a str>,
    /// Token lifetime as a duration string (`7d`, `24h`, `30m`, `3600s`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<&'a str>,
    /// Token expiry as absolute Unix seconds (mutually exclusive with `expires_in`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Mint-time labels echoed onto the key's metric series.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub labels: std::collections::BTreeMap<&'a str, &'a str>,
    /// 1.6.0 issued credential kinds to mint beside the token (e.g. `["sigv4"]`). Always
    /// serialized (including `[]`) so pre-1.6.0 gateways (`deny_unknown_fields`, where omitted
    /// `allowed_pools` meant all pools) always fail closed with HTTP 400 on `POST /keys`.
    pub issue: Vec<&'a str>,
}

/// One credential returned in `CreatedKeyView.issued` (Busbar 1.6.0).
#[derive(Debug, Deserialize, Serialize)]
pub struct IssuedCredentialView {
    pub kind: String,
    pub public_id: String,
    pub secret: Secret,
}

/// `POST /keys` response (`CreatedKeyView`): key metadata + the ONCE-shown signed `token`
/// (1.5.0 — the credential is a busbar-signed expiring token, not a `secret`) + issued
/// credentials (`issued` on 1.6.0, or legacy `aws_access_key_id`/`aws_secret_access_key` on 1.5.x).
#[derive(Debug, Deserialize, Serialize)]
pub struct CreatedKeyView {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: u64,
    /// The busbar-signed token — shown exactly once. Missing tokens are accepted only when
    /// the endpoint can preserve a usable once-shown secondary credential instead.
    #[serde(default)]
    pub token: Secret,
    /// Unix-seconds expiry of the signed token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Optional protected-resource audience bound to every token of this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Whether this mint auto-provisioned its bound group leaf.
    #[serde(default)]
    pub group_provisioned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_secret_access_key: Option<Secret>,
    /// 1.6.0 credentials issued beside the token when the mint named `issue`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issued: Vec<IssuedCredentialView>,
    /// Admin credential grant (`{scope, verbs, verbs_all}`); `None` on data-plane keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<KeyAdminView>,
    /// Passthrough caller-credential grants (`["*"]` = all, `[]`/absent = none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_caller_credential: Option<Vec<String>>,
    #[serde(flatten)]
    pub grants: PlaneGrants,
}

/// `RotatedKeyView.rotation` (`KeyRotationView` in OpenAPI): monotonic generation & count as
/// decimal strings plus optional timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct KeyRotationView {
    pub generation: String,
    #[serde(default)]
    pub rotated_at: Option<u64>,
    pub count: String,
}

/// `POST /keys/{id}/rotate` response: metadata + the once-shown fresh credential — exactly one
/// of `token` (+ `expires_at`; signed-token keys) or `secret` (legacy hashed-secret keys).
#[derive(Debug, Deserialize, Serialize)]
pub struct RotatedKeyView {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub token: Option<Secret>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Optional protected-resource audience bound to every token of this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(default)]
    pub secret: Option<Secret>,
    /// Admin credential grant (`{scope, verbs, verbs_all}`); `None` on data-plane keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<KeyAdminView>,
    /// Passthrough caller-credential grants (`["*"]` = all, `[]`/absent = none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_caller_credential: Option<Vec<String>>,
    /// Gateway-reported rotation generation (`KeyRotationView`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<KeyRotationView>,
    #[serde(flatten)]
    pub grants: PlaneGrants,
}

/// `POST /keys/{id}/revoke` response: the id, now durably denylisted.
#[derive(Debug, Deserialize, Serialize)]
pub struct RevokeView {
    pub revoked: String,
}

/// Signed admin image trust evidence (Busbar 1.6.0 `PluginTrustView`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PluginTrustView {
    pub signature_present: bool,
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    pub verdict: String,
    #[serde(default)]
    pub keys_doc_version: Option<u64>,
}

/// Plugin trust field across Busbar 1.6.0 (structured [`PluginTrustView`]) and 1.5.x (bare verdict string).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PluginTrust {
    Structured(PluginTrustView),
    Legacy(String),
}

impl PluginTrust {
    pub fn verdict(&self) -> &str {
        match self {
            Self::Structured(v) => &v.verdict,
            Self::Legacy(s) => s,
        }
    }
}

impl Default for PluginTrust {
    fn default() -> Self {
        Self::Legacy(String::new())
    }
}

impl std::fmt::Display for PluginTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.verdict())
    }
}

/// One plugin catalog row (`GET /plugins?type=` item; `contract::PluginView`). Only the fields
/// busbar-admin renders are modelled; the contract is additive-only.
#[derive(Debug, Deserialize, Serialize)]
pub struct PluginView {
    pub name: String,
    #[serde(rename = "type")]
    pub plugin_type: String,
    /// `compiled-in` or `plugin` (a dlopen'd dynamic-library plugin).
    pub loader: String,
    #[serde(default)]
    pub active: Option<bool>,
    /// For a dynamic-library plugin, its NAME — NOT a socket path or URL (that was the retired
    /// 1.4.x transport target). `null` for a compiled-in row.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    /// SHA-256 of the complete installed archive bytes, when supplied by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    /// The C-ABI version the manifest declares — the operator-facing name for the ABI the engine
    /// speaks. `null` for a compiled-in row or a plugin with no manifest.
    #[serde(default)]
    pub interface_version: Option<u32>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    /// Structured trust evidence (1.6.0) or legacy trust verdict string (1.5.x).
    #[serde(default)]
    pub trust: Option<PluginTrust>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub has_schema: bool,
}

/// `GET /plugins?type=` — the cursor-paginated plugin-catalog envelope.
#[derive(Debug, Deserialize, Serialize)]
pub struct PluginPage {
    pub items: Vec<PluginView>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// `POST /plugins` request body: install a signed plugin tarball (bytes as base64).
///
/// The wire body is streamed by [`plugin_upload_body`] instead of serialized from this struct (a
/// whole-tarball base64 `String` is the copy that path removes); this type stays the contract
/// reference the spec tests audit, and `transport_tests` pins the streamed bytes to its
/// `serde_json` encoding.
#[cfg(test)]
#[derive(Debug, Serialize)]
pub struct InstallPluginReq {
    /// The bare `.tar.gz` filename to store the artifact under.
    pub file: String,
    pub tarball_b64: String,
}

/// `POST /plugins` response (`PluginInstallView`).
#[derive(Debug, Deserialize, Serialize)]
pub struct PluginInstallView {
    pub file: String,
    pub name: String,
    /// The C-ABI version the installed manifest declares (see [`PluginView::interface_version`]).
    #[serde(default)]
    pub interface_version: Option<u32>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub trust: PluginTrust,
    #[serde(default)]
    pub note: String,
}

/// `POST /plugins/inspect` request body (`InspectPluginReq`): SAME shape as `InstallPluginReq`
/// (`file` + `tarball_b64`). Inspect never writes to disk, so `file` is accepted only for shape
/// parity with the install flow and is otherwise unused server-side. Streamed on the wire by
/// [`plugin_upload_body`], like [`InstallPluginReq`].
#[cfg(test)]
#[derive(Debug, Serialize)]
pub struct InspectPluginReq {
    pub file: String,
    pub tarball_b64: String,
}

/// `POST /plugins/inspect` response (`PluginSchemaView`): a stateless preview of the candidate's
/// signed manifest — the same shape `GET /plugins/{file}/schema` carries, plus `version`/`kind`.
/// `schema_error` is set (distinctly from a bare `schema: null`) only when the manifest DID set a
/// `settings_schema` that failed to parse. Only the fields busbar-admin renders are modelled.
#[derive(Debug, Deserialize, Serialize)]
pub struct InspectView {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    /// The plugin's `kind` (`hook` | `secret` | `auth` | `store` | …); `null` when the candidate
    /// cannot be resolved to a manifest.
    #[serde(default)]
    pub kind: Option<String>,
    /// Structured trust evidence (1.6.0) or legacy trust verdict string (1.5.x).
    pub trust: PluginTrust,
    /// Server-reported provenance: describe, statement, manifest, or installed_archive.
    #[serde(default)]
    pub source: String,
    /// Explicit installed-archive lookup identity; absent on ordinary inspection/loaded reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_state: Option<String>,
    /// The kind-derived restart-scoping default; `null` when there is no resolvable manifest/kind.
    #[serde(default)]
    pub restart_required_default: Option<bool>,
    /// The plugin's settings JSON Schema verbatim (raw JSON token stream so opaque property names
    /// and exact numbers above `u64::MAX` are preserved unchanged), or `null` (no schema, or one
    /// that failed to parse — see `schema_error`).
    #[serde(default)]
    pub schema: Option<Box<serde_json::value::RawValue>>,
    /// Set only when the manifest's `settings_schema` was present but failed to parse.
    #[serde(default)]
    pub schema_error: Option<String>,
}

/// `POST /plugins/reload` response: the reconciled dynamic-library inventory.
#[derive(Debug, Deserialize, Serialize)]
pub struct PluginReloadView {
    pub plugins: Vec<PluginView>,
    #[serde(default)]
    pub note: String,
}

/// A hook definition row (`GET /hooks` item; `contract::HookView`).
#[derive(Debug, Deserialize, Serialize)]
pub struct HookView {
    pub name: String,
    pub kind: String,
    pub transport: HookTransportView,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub priority: u16,
    #[serde(default)]
    pub on_error: String,
    /// Authored empty-ranking policy; null preserves the omitted policy.
    #[serde(default)]
    pub on_empty: Option<String>,
    /// Authored signal names, preserving their configured order.
    #[serde(default)]
    pub signals: Vec<String>,
    /// Whether this hook is the configured default.
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub timeout_ms: u64,
    /// The KEY NAMES of the hook's opaque `settings:` bag, sorted, WITHOUT their values.
    ///
    /// This field USED to be the bag itself. A hook's settings bag is a secret-reference carrier
    /// by design and a literal credential in it is fully supported, while `GET /hooks` is served
    /// at READ-ONLY admin scope — so the gateway now projects key names only, and this client
    /// models the redacted projection. Reading the bag verbatim is not something a newer gateway
    /// will do, and this CLI must not model a shape that would invite it back.
    #[serde(default)]
    pub settings_keys: Vec<String>,
    #[serde(default)]
    pub global: bool,
    /// The `phase:` stage list as configured (empty selects the four fixed core stages).
    #[serde(default)]
    pub phase: Vec<String>,
    /// The stages the hook actually fires at, in pipeline order (the effective answer).
    #[serde(default)]
    pub fires_at: Vec<String>,
    /// The `groups:` caller scope as configured; empty means every caller.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Effective attach points (`target`, optional plane `instance`, zero-based `position`).
    #[serde(default)]
    pub attachments: Vec<HookAttachmentView>,
}

/// One place a hook is attached (`contract::HookAttachment`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HookAttachmentView {
    pub target: String,
    #[serde(default)]
    pub instance: Option<String>,
    pub position: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct HookTransportView {
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
}

/// `GET /hooks` — the cursor-paginated hook-registry envelope.
#[derive(Debug, Deserialize, Serialize)]
pub struct HookPage {
    pub items: Vec<HookView>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// Compare the modeled fields against the OpenAPI document in both directions:
///
///   * **no phantom fields** — every field this client models must exist in the schema. This is
///     the anti-RENAME arm: `settings` → `settings_keys` goes red here.
///   * **no ignored REQUIRED fields** — every field the schema marks `required` must be modelled,
///     unless it is named in [`DELIBERATELY_UNRENDERED`] with a written reason. This is the
///     anti-BLIND-SPOT arm: core adding a required field this CLI silently drops goes red, and the
///     only way to quiet it is to record the decision.
///
/// The modelled field set is not a hand-maintained list — it is derived by SERIALIZING a real
/// instance of each struct, so the table cannot drift away from the types it claims to describe.
///
/// By default, tests read the committed `openapi.json`. Release qualification also sets
/// `BUSBAR_SPEC` to the paired core document and repeats the checks.
#[cfg(test)]
#[path = "spec_contract_tests.rs"]
pub(crate) mod spec_contract_tests;

#[cfg(test)]
#[path = "spec_shape_tests.rs"]
mod spec_shape_tests;

/// Credential-echo canaries (CREDENTIAL-LOCKDOWN H1, H11). Each plants a known credential where
/// the gateway would put a minted one and asserts it never reaches an error chain or a `Debug`
/// rendering — the two places a CLI's output ends up in CI logs and bug reports.
#[cfg(test)]
#[path = "credential_echo_tests.rs"]
mod credential_echo_tests;

#[cfg(test)]
#[path = "transport_tests.rs"]
mod transport_tests;
