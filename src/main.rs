// SPDX-License-Identifier: Apache-2.0
#![deny(unsafe_code)]

//! busbar-admin — a human-facing CLI for the busbar gateway's admin API (`/api/v1/admin`).
//!
//! Config resolution is CLI flag > env var > a clear error. The thin admin client lives in
//! [`client`]; this module is the clap surface + human/JSON rendering.

macro_rules! human_println {
    ($($arg:tt)*) => { write_terminal_line(&mut std::io::stdout().lock(), format_args!($($arg)*))? };
}

/// Unicode bidi override/isolate and invisible zero-width/tag format characters that can spoof
/// rendered names or IDs on a terminal.
fn is_unsafe_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Control and invisible/bidi format characters escaped in human terminal output and error messages.
fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control() || is_unsafe_format_char(c)
}

/// Characters escaped as `\uXXXX` inside JSON output (`--json` and `config show`): DEL, C1
/// controls (`U+0080..=U+009F`), and invisible/bidi format controls. C0 controls are already
/// JSON-escaped by RFC 8259 / `serde_json`.
fn is_unsafe_json_terminal_char(c: char) -> bool {
    matches!(c, '\u{007f}'..='\u{009f}') || is_unsafe_format_char(c)
}

/// Write `args` and a newline to `out`, escaping control and bidi characters as each formatter
/// fragment arrives. This avoids copying a complete line and lets stdout flush at the trailing newline.
fn write_terminal_line(out: &mut dyn Write, args: std::fmt::Arguments<'_>) -> std::io::Result<()> {
    struct Escaper<'a> {
        out: &'a mut dyn Write,
        error: Option<std::io::Error>,
    }
    impl Escaper<'_> {
        fn put(&mut self, bytes: &[u8]) -> std::fmt::Result {
            self.out.write_all(bytes).map_err(|e| {
                self.error = Some(e);
                std::fmt::Error
            })
        }
    }
    impl std::fmt::Write for Escaper<'_> {
        fn write_str(&mut self, mut s: &str) -> std::fmt::Result {
            while let Some((i, c)) = s.char_indices().find(|(_, c)| is_unsafe_terminal_char(*c)) {
                self.put(&s.as_bytes()[..i])?;
                for e in c.escape_default() {
                    // `escape_default` of a control or bidi character yields ASCII only.
                    self.put(&[e as u8])?;
                }
                s = &s[i + c.len_utf8()..];
            }
            self.put(s.as_bytes())
        }
    }
    let mut escaper = Escaper { out, error: None };
    if std::fmt::Write::write_fmt(&mut escaper, args).is_err() {
        return Err(escaper
            .error
            .unwrap_or_else(|| std::io::Error::other("formatter error")));
    }
    escaper.out.write_all(b"\n")
}

mod client;
mod tls;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use anyhow::{Context, Result};
use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use client::{
    Client, CreateKeyReq, CreatedKeyView, InfoView, KeyAdminView, KeyView, ListKeysQuery,
    ListPageQuery, PlaneGrants, PluginView, RotatedKeyView, Secret, Tls,
};

const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;
const MAX_CONFIG_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PLUGIN_TARBALL_BYTES: u64 = 128 * 1024 * 1024;

/// Resolve 1.6.0 plane grants against the `grant_field` names declared by `GET /kinds?category=plane`.
///
/// In Busbar 1.6.0, `["*"]` grants every item of a plane, while `[]` or absent grants none.
/// Omitting all grant flags produces an empty map (least privilege, no plane access).
#[cfg(test)]
fn resolve_plane_grants(
    allow_all: bool,
    no_pools: bool,
    allowed_pools: &[String],
    raw_grants: &[String],
    declared_fields: &[String],
) -> Result<BTreeMap<String, Vec<String>>> {
    resolve_plane_grants_opt(
        allow_all,
        no_pools,
        allowed_pools,
        raw_grants,
        Some(declared_fields),
    )
}

fn resolve_plane_grants_opt(
    allow_all: bool,
    no_pools: bool,
    allowed_pools: &[String],
    raw_grants: &[String],
    declared_fields: Option<&[String]>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut grants: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let declared = declared_fields.unwrap_or(&[]);
    let format_declared = || {
        if declared.is_empty() {
            "(none)".to_string()
        } else {
            declared.join(", ")
        }
    };

    if allow_all {
        anyhow::ensure!(
            !declared.is_empty(),
            "--allow-all requested, but the gateway declared no plane grant fields on GET /kinds?category=plane"
        );
        for field in declared {
            grants.insert(field.clone(), vec!["*".to_string()]);
        }
        return Ok(grants);
    }

    if no_pools {
        for field in declared {
            grants.insert(field.clone(), Vec::new());
        }
        return Ok(grants);
    }

    if !allowed_pools.is_empty() {
        let target = if declared.iter().any(|f| f == "allowed_pools") {
            "allowed_pools"
        } else if declared.len() == 1 {
            declared[0].as_str()
        } else {
            anyhow::bail!(
                "--allowed-pool cannot be mapped unambiguously (gateway declared grant fields: {}); use --grant <FIELD>=<ITEM>",
                format_declared()
            );
        };
        grants.insert(target.to_string(), allowed_pools.to_vec());
    }

    for entry in raw_grants {
        let (field, item) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--grant must be FIELD=ITEM, got {entry:?}"))?;
        anyhow::ensure!(
            client::is_plane_grant_field(field),
            "invalid plane grant field {field:?}: expected allowed_<root_term>"
        );
        anyhow::ensure!(
            !item.is_empty(),
            "--grant {field}= requires a non-empty item or '*' (use --no-pools for an empty allow-list)"
        );
        if let Some(fields) = declared_fields {
            anyhow::ensure!(
                fields.iter().any(|f| f == field),
                "gateway does not declare plane grant field {field:?} (declared: {})",
                format_declared()
            );
        }
        grants
            .entry(field.to_string())
            .or_default()
            .push(item.to_string());
    }

    Ok(grants)
}

/// busbar-admin — talk to a busbar gateway's admin API.
#[derive(Parser)]
#[command(name = "busbar-admin", version, about, long_about = None)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,

    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct GlobalOpts {
    /// Gateway base URL, e.g. http://localhost:8081 (or $BUSBAR_ENDPOINT).
    #[arg(long, global = true, env = "BUSBAR_ENDPOINT")]
    endpoint: Option<String>,

    /// Admin token, sent as `x-admin-token` and `Authorization: Bearer` (or $BUSBAR_ADMIN_TOKEN).
    #[arg(
        long,
        global = true,
        env = "BUSBAR_ADMIN_TOKEN",
        hide_env_values = true
    )]
    token: Option<String>,

    /// Read the admin token from this file (trailing newline ignored). Keeps the token out of
    /// argv (`ps`, shell history); takes precedence over $BUSBAR_ADMIN_TOKEN.
    #[arg(long, global = true, value_name = "PATH")]
    token_file: Option<std::path::PathBuf>,

    /// Write a minted or rotated credential (keys create / keys rotate) to this file (mode 0600 on Unix)
    /// instead of stdout, as the full JSON view. `/dev/fd/N` writes to an inherited descriptor.
    /// The summary shows its location; `--json` omits credentials. Shared inherited stdout suppresses
    /// the summary, and shared inherited stderr suppresses optional success warnings.
    #[arg(long, global = true, value_name = "PATH")]
    output_secret_to: Option<std::path::PathBuf>,

    /// Caller-supplied `Idempotency-Key` header for mutating operations (1..=128 of [A-Za-z0-9._:-]).
    /// Retrying an uncertain mutation (such as `keys create` or `keys rotate`) with the same key
    /// and identical request bytes replays the original response within the gateway's replay window.
    #[arg(long, global = true, value_name = "KEY")]
    idempotency_key: Option<String>,

    /// Caller-supplied `If-Match` ETag header for optimistic concurrency on `config apply` and
    /// `keys delete`. Fails with 409 `version_conflict` if the target changed since that ETag.
    #[arg(long, global = true, value_name = "ETAG")]
    if_match: Option<String>,

    /// Skip TLS certificate verification (DEV ONLY).
    #[arg(long, global = true)]
    insecure: bool,

    /// Trust a private admin CA (PEM file) for TLS verification.
    #[arg(long, global = true, value_name = "PATH")]
    ca_cert: Option<std::path::PathBuf>,

    /// Client certificate (PEM) for mTLS. Requires --client-key.
    #[arg(long, global = true, value_name = "PATH")]
    client_cert: Option<std::path::PathBuf>,

    /// Client private key (PEM) for mTLS. Requires --client-cert.
    #[arg(long, global = true, value_name = "PATH")]
    client_key: Option<std::path::PathBuf>,

    /// Emit the modeled JSON view instead of a human table/summary.
    #[arg(long, global = true)]
    json: bool,
}

impl Drop for GlobalOpts {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Subcommand)]
enum Command {
    /// Gateway version, readiness, config generation, node identity, and build modules (GET /info).
    Info,

    /// Manage governance virtual keys.
    #[command(subcommand)]
    Keys(KeysCmd),

    /// Inspect registered hooks.
    #[command(subcommand)]
    Hooks(HooksCmd),

    /// Inspect / manage the running config.
    #[command(subcommand)]
    Config(ConfigCmd),

    /// Inspect and manage plugins (auth / hooks / secret / store / export / plane / transport).
    #[command(subcommand)]
    Plugins(PluginsCmd),
}

#[derive(Subcommand)]
enum KeysCmd {
    /// List virtual keys.
    List(KeysListArgs),
    /// Mint a new virtual key. The signed token is shown ONCE.
    Create(KeyCreateArgs),
    /// Show one key's metadata (never the secret).
    Get {
        /// The virtual-key id (e.g. vk_0123456789abcdef).
        id: String,
    },
    /// Rotate a key: mint a fresh credential in place (shown once); the old stops resolving.
    Rotate {
        /// The virtual-key id.
        id: String,
    },
    /// Revoke a key: denylist it durably WITHOUT deleting the record (POST /keys/{id}/revoke).
    Revoke {
        /// The virtual-key id (e.g. vk_0123456789abcdef).
        id: String,
    },
    /// Delete a key: revoke AND forget it (tombstone; DELETE /keys/{id}).
    Delete {
        /// The virtual-key id.
        id: String,
    },
}

#[derive(Args, Default)]
struct KeysListArgs {
    /// Fetch all pages by following next_cursor until exhausted.
    #[arg(long)]
    all: bool,
    /// Page size (1..=1000; gateway default 200).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
    /// Opaque continuation cursor from a previous page's next_cursor.
    #[arg(long)]
    cursor: Option<String>,
    /// Filter by enabled state (`true` or `false`).
    #[arg(long)]
    enabled: Option<bool>,
    /// Filter by key-id prefix.
    #[arg(long)]
    prefix: Option<String>,
    /// Filter by bound group.
    #[arg(long)]
    group: Option<String>,
    /// Include additional key states (e.g. `tombstoned` to include hard-deleted keys).
    #[arg(long)]
    include: Option<String>,
}

#[derive(Args, Default)]
struct ListPageArgs {
    /// Fetch all pages by following next_cursor until exhausted.
    #[arg(long)]
    all: bool,
    /// Page size (1..=1000; gateway default 200).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    limit: Option<u32>,
    /// Opaque continuation cursor from a previous page's next_cursor.
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Args)]
struct KeyCreateArgs {
    /// Human-readable label for the key.
    name: String,
    /// Bind the key to this `groups:` bucket (budgets/limits flow through the group).
    #[arg(long)]
    group: Option<String>,
    /// Auto-provision --group as a leaf under this EXISTING parent group if it doesn't exist.
    #[arg(long, requires = "group")]
    parent: Option<String>,
    /// Token lifetime as a duration string (e.g. 7d, 24h, 30m, 3600s).
    #[arg(long, value_name = "DURATION", conflicts_with = "expires_at")]
    expires_in: Option<String>,
    /// Token expiry as an absolute Unix-seconds timestamp.
    #[arg(long, value_name = "EPOCH_SECS")]
    expires_at: Option<u64>,
    /// Mint-time metric label (repeatable): KEY=VALUE.
    #[arg(long = "label", value_name = "KEY=VALUE")]
    labels: Vec<String>,
    /// Grant access to items on a declared plane grant field (repeatable): FIELD=ITEM or FIELD=*.
    /// In Busbar 1.6.0, omitting grants grants no plane access; pass --allow-all for ["*"] on all planes.
    #[arg(long = "grant", value_name = "FIELD=ITEM", conflicts_with_all = ["allow_all", "no_pools"])]
    grants: Vec<String>,
    /// Grant wildcard access (`["*"]`) on every plane grant field declared by GET /kinds?category=plane.
    #[arg(long, conflicts_with_all = ["allowed_pools", "no_pools", "grants"])]
    allow_all: bool,
    /// Grant access to these items on the gateway's declared plane grant field (repeatable;
    /// maps onto `allowed_pools` when declared, or the single declared plane grant field).
    #[arg(long = "allowed-pool", value_name = "ITEM")]
    allowed_pools: Vec<String>,
    /// Mint a key with explicit empty allow-lists (`[]`) on declared plane grant fields (NO access).
    #[arg(long, conflicts_with_all = ["allowed_pools", "allow_all", "grants"])]
    no_pools: bool,
    /// Also issue one plugin-declared credential kind beside the token (e.g. `sigv4`; at most one per mint).
    #[arg(long = "issue", value_name = "KIND")]
    issue: Vec<String>,
    /// Also issue an AWS SigV4 credential (AccessKeyId + secret, shown once).
    /// Sends `issue: ["sigv4"]` for Busbar 1.6.0 compatibility.
    #[arg(long)]
    issue_aws_credential: bool,
}

#[derive(Subcommand)]
enum PluginsCmd {
    /// List the plugin catalog for one plugin type.
    List {
        /// Plugin type: auth | hooks | secret | store | export | plane | transport.
        #[arg(long = "type", value_name = "TYPE", default_value = "store")]
        plugin_type: String,
        #[command(flatten)]
        page: ListPageArgs,
    },
    /// Install a signed plugin tarball (.tar.gz). The engine re-verifies the signature.
    Install {
        /// Path to the signed plugin tarball.
        tarball: std::path::PathBuf,
        /// Filename to store the artifact under (defaults to the tarball's basename).
        #[arg(long, value_name = "FILE")]
        file: Option<String>,
    },
    /// Preview a candidate plugin tarball WITHOUT installing it (stateless): verify its
    /// signature, parse its manifest, and report its name/version/kind/trust and settings schema.
    Inspect {
        /// Path to the candidate plugin tarball (.tar.gz).
        tarball: std::path::PathBuf,
        /// Filename to report the artifact under (defaults to the tarball's basename). Unused
        /// server-side — inspect never writes to disk — but sent for shape parity with install.
        #[arg(long, value_name = "FILE")]
        file: Option<String>,
    },
    /// Re-scan the plugins directory and show the reconciled inventory.
    Reload,
}

#[derive(Subcommand)]
enum HooksCmd {
    /// List registered hooks and their transports.
    List(ListPageArgs),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show the durable config generation and digest (or legacy config_version + persistence on 1.5.x).
    Version,
    /// Print the current config ETag (from GET /config) verbatim for `config apply --if-match`.
    Etag,
    /// Show the effective running config (GET /config).
    Show,
    /// Apply a full config from a JSON file (POST /config/apply).
    Apply {
        /// Path to a JSON file: {"config": {...}, "providers": {...}}.
        file: std::path::PathBuf,
    },
}

static SECRET_WRITTEN_TO_STDERR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn main() {
    if let Err(e) = run() {
        if SECRET_WRITTEN_TO_STDERR.load(std::sync::atomic::Ordering::SeqCst)
            && e.downcast_ref::<SummaryOutputFailed>().is_some()
        {
            let _ = write_stderr_line_bounded(format_args!(
                "error: credential delivered to stderr; summary output failed"
            ));
        } else {
            let _ = write_stderr_line_bounded(format_args!("error: {e:#}"));
        }
        std::process::exit(1);
    }
}

/// Warning printed (to stderr) when the admin token arrives on the command line.
const ARGV_TOKEN_WARNING: &str = "warning: --token puts the admin token in the process list and \
shell history; prefer --token-file or BUSBAR_ADMIN_TOKEN";

/// Resolve the admin token: `--token-file` > `--token` / $BUSBAR_ADMIN_TOKEN. Returns the token
/// and whether it came from argv (the caller warns). The token-file's contents never appear in an
/// error.
fn resolve_token(
    token: Option<String>,
    source: Option<ValueSource>,
    token_file: Option<&Path>,
) -> Result<(Zeroizing<String>, bool)> {
    let token = token.map(Zeroizing::new);
    let from_argv = source == Some(ValueSource::CommandLine);
    if let Some(path) = token_file {
        if from_argv {
            anyhow::bail!("--token and --token-file are mutually exclusive");
        }
        let bytes = client::read_local(path, MAX_TOKEN_FILE_BYTES, "--token-file")?;
        let raw = std::str::from_utf8(&bytes).context("--token-file must be UTF-8")?;
        let tok = raw.trim_end_matches(['\r', '\n']);
        if tok.is_empty() {
            anyhow::bail!("--token-file {} is empty", path.display());
        }
        return Ok((Zeroizing::new(tok.to_string()), false));
    }
    let tok = token.context("no admin token: pass --token or set BUSBAR_ADMIN_TOKEN")?;
    Ok((tok, from_argv))
}

fn wipe_arg_tokens(matches: &mut clap::ArgMatches) {
    if let Some(mut token) = matches.remove_one::<String>("token") {
        token.zeroize();
    }
    if let Some((_, mut child)) = matches.remove_subcommand() {
        wipe_arg_tokens(&mut child);
    }
}

fn run() -> Result<()> {
    let mut matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let token_source = matches.value_source("token");
    wipe_arg_tokens(&mut matches);
    // Check credential output handles before token files or the HTTP client can
    // allocate a descriptor whose inherited number was closed.
    #[cfg(unix)]
    let captured_inherited = match (&cli.command, cli.global.output_secret_to.as_deref()) {
        (Command::Keys(KeysCmd::Create(_) | KeysCmd::Rotate { .. }), Some(path))
            if inherited_secret_fd(path)?.is_some() =>
        {
            Some(duplicate_secret_fd(path)?)
        }
        _ => None,
    };
    #[cfg(unix)]
    let suppress_token_warning = captured_inherited
        .as_ref()
        .is_some_and(|f| shares_standard_fd(f, 2));
    #[cfg(not(unix))]
    let suppress_token_warning = false;
    let g = &mut cli.global;

    let endpoint = g.endpoint.as_deref().context(
        "no endpoint: pass --endpoint or set BUSBAR_ENDPOINT (e.g. http://localhost:8081)",
    )?;
    let (token, from_argv) = resolve_token(g.token.take(), token_source, g.token_file.as_deref())?;
    if from_argv && !suppress_token_warning {
        // Advisory only: an unwritable or stalled stderr must not block the authenticated command.
        let _ = write_stderr_line_bounded(format_args!("{ARGV_TOKEN_WARNING}"));
    }
    let secret_to = g.output_secret_to.as_deref();
    if secret_to.is_some()
        && !matches!(
            cli.command,
            Command::Keys(KeysCmd::Create(_) | KeysCmd::Rotate { .. })
        )
    {
        anyhow::bail!("--output-secret-to is only valid with `keys create` and `keys rotate`");
    }
    let idempotency_key = g.idempotency_key.as_deref();
    if idempotency_key.is_some() && !command_supports_idempotency_key(&cli.command) {
        anyhow::bail!(
            "--idempotency-key is only valid with mutating commands and `plugins inspect` (keys create/rotate/revoke/delete, config apply, plugins install/inspect/reload)"
        );
    }
    let if_match = g.if_match.as_deref();
    if if_match.is_some() && !command_supports_if_match(&cli.command) {
        anyhow::bail!("--if-match is only valid with `config apply` and `keys delete`");
    }

    if g.insecure && !suppress_token_warning {
        // Advisory only: an unwritable or stalled stderr must not block the authenticated command.
        let _ = write_stderr_line_bounded(format_args!(
            "warning: --insecure disables TLS certificate and hostname verification (dev only)"
        ));
    }
    let tls = Tls {
        insecure: g.insecure,
        ca_cert: g.ca_cert.as_deref(),
        client_cert: g.client_cert.as_deref(),
        client_key: g.client_key.as_deref(),
    };
    let mut c = Client::new(endpoint, &token, tls)?;
    if let Some(key) = idempotency_key {
        c = c.with_idempotency_key(key)?;
    } else if command_auto_generates_idempotency_key(&cli.command) {
        let generated = client::generate_idempotency_key()?;
        c = c.with_auto_idempotency_key(&generated)?;
    }
    if let Some(etag) = if_match {
        c = c.with_if_match(etag)?;
    }
    drop(token);
    let json = g.json;

    match &cli.command {
        Command::Info => cmd_info(&c, json),
        Command::Keys(k) => match k {
            KeysCmd::List(a) => cmd_keys_list(&c, a, json),
            KeysCmd::Create(a) => cmd_keys_create(&c, a, json, secret_to),
            KeysCmd::Get { id } => cmd_keys_get(&c, id, json),
            KeysCmd::Rotate { id } => cmd_keys_rotate(&c, id, json, secret_to),
            KeysCmd::Revoke { id } => cmd_keys_revoke(&c, id, json),
            KeysCmd::Delete { id } => cmd_keys_delete(&c, id, json),
        },
        Command::Hooks(h) => match h {
            HooksCmd::List(a) => cmd_hooks_list(&c, a, json),
        },
        Command::Config(cfg) => match cfg {
            ConfigCmd::Version => cmd_config_version(&c, json),
            ConfigCmd::Etag => cmd_config_etag(&c, json),
            ConfigCmd::Show => cmd_config_show(&c),
            ConfigCmd::Apply { file } => cmd_config_apply(&c, file, json),
        },
        Command::Plugins(p) => match p {
            PluginsCmd::List { plugin_type, page } => cmd_plugins_list(&c, plugin_type, page, json),
            PluginsCmd::Install { tarball, file } => {
                cmd_plugins_install(&c, tarball, file.as_deref(), json)
            }
            PluginsCmd::Inspect { tarball, file } => {
                cmd_plugins_inspect(&c, tarball, file.as_deref(), json)
            }
            PluginsCmd::Reload => cmd_plugins_reload(&c, json),
        },
    }
}

fn command_supports_idempotency_key(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Keys(
            KeysCmd::Create(_)
                | KeysCmd::Rotate { .. }
                | KeysCmd::Revoke { .. }
                | KeysCmd::Delete { .. }
        ) | Command::Config(ConfigCmd::Apply { .. })
            | Command::Plugins(
                PluginsCmd::Install { .. } | PluginsCmd::Inspect { .. } | PluginsCmd::Reload
            )
    )
}

fn command_auto_generates_idempotency_key(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Keys(KeysCmd::Create(_) | KeysCmd::Rotate { .. })
            | Command::Config(ConfigCmd::Apply { .. })
            | Command::Plugins(PluginsCmd::Install { .. } | PluginsCmd::Reload)
    )
}

fn command_supports_if_match(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Config(ConfigCmd::Apply { .. }) | Command::Keys(KeysCmd::Delete { .. })
    )
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    write_json(v, &mut std::io::stdout().lock())
}

/// Pretty JSON plus a newline, streamed through a fixed zeroizing buffer rather than rendered to
/// one whole `String` first: a large view no longer holds a full second copy of itself, the buffer
/// is wiped on drop, and DEL/C1/bidi controls are JSON-escaped as `\uXXXX` consistently with
/// `config show` while preserving identical JSON semantics.
fn write_json<T: serde::Serialize>(v: &T, out: &mut dyn Write) -> Result<()> {
    let mut sanitized = JsonSanitizingWriter::new(ZeroizingBufWriter::new(out));
    serde_json::to_writer_pretty(&mut sanitized, v).map_err(std::io::Error::from)?;
    sanitized.write_all(b"\n")?;
    sanitized.flush()?;
    Ok(())
}

/// Streaming `Write` adapter that JSON-escapes DEL, C1, and bidi controls (`\uXXXX`) across
/// arbitrary UTF-8 chunk boundaries while keeping any partial-char scratch bytes zeroized on drop.
struct JsonSanitizingWriter<'a> {
    inner: ZeroizingBufWriter<'a>,
    pending: [u8; 4],
    pending_len: usize,
}

impl<'a> JsonSanitizingWriter<'a> {
    fn new(inner: ZeroizingBufWriter<'a>) -> Self {
        Self {
            inner,
            pending: [0; 4],
            pending_len: 0,
        }
    }
}

impl Write for JsonSanitizingWriter<'_> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        if self.pending_len > 0 {
            while !data.is_empty() && self.pending_len < self.pending.len() {
                self.pending[self.pending_len] = data[0];
                self.pending_len += 1;
                data = &data[1..];
                match std::str::from_utf8(&self.pending[..self.pending_len]) {
                    Ok(s) => {
                        write_json_sanitized_str(s, &mut self.inner)?;
                        self.pending.zeroize();
                        self.pending_len = 0;
                        break;
                    }
                    Err(err) if err.error_len().is_none() => {}
                    Err(_) => {
                        self.inner.write_all(&self.pending[..self.pending_len])?;
                        self.pending.zeroize();
                        self.pending_len = 0;
                        break;
                    }
                }
            }
        }
        if !data.is_empty() {
            match std::str::from_utf8(data) {
                Ok(s) => write_json_sanitized_str(s, &mut self.inner)?,
                Err(err) => {
                    let valid = err.valid_up_to();
                    if valid > 0 {
                        let prefix = std::str::from_utf8(&data[..valid])
                            .expect("valid_up_to guarantees valid UTF-8");
                        write_json_sanitized_str(prefix, &mut self.inner)?;
                    }
                    let rest = &data[valid..];
                    if err.error_len().is_none() && rest.len() <= self.pending.len() {
                        self.pending[..rest.len()].copy_from_slice(rest);
                        self.pending_len = rest.len();
                    } else {
                        self.inner.write_all(rest)?;
                    }
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.pending_len > 0 {
            self.inner.write_all(&self.pending[..self.pending_len])?;
            self.pending.zeroize();
            self.pending_len = 0;
        }
        self.inner.flush()
    }
}

impl Drop for JsonSanitizingWriter<'_> {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

/// A `BufWriter` whose buffer is zeroized on drop (rendered views can carry a credential).
struct ZeroizingBufWriter<'a> {
    out: &'a mut dyn Write,
    buf: Zeroizing<Vec<u8>>,
}

impl<'a> ZeroizingBufWriter<'a> {
    const CAPACITY: usize = 64 * 1024;

    fn new(out: &'a mut dyn Write) -> Self {
        Self {
            out,
            buf: Zeroizing::new(Vec::with_capacity(Self::CAPACITY)),
        }
    }

    fn drain(&mut self) -> std::io::Result<()> {
        let result = self.out.write_all(&self.buf);
        self.buf.clear();
        result
    }
}

impl Write for ZeroizingBufWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + data.len() > Self::CAPACITY {
            self.drain()?;
        }
        if data.len() >= Self::CAPACITY {
            self.out.write_all(data)?;
        } else {
            self.buf.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.drain()?;
        self.out.flush()
    }
}

fn cmd_info(c: &Client, json: bool) -> Result<()> {
    let info = c.info()?;
    write_info(&info, json, &mut std::io::stdout().lock())
}

fn write_info(info: &InfoView, json: bool, out: &mut dyn Write) -> Result<()> {
    if json {
        return write_json(info, out);
    }
    write_terminal_line(out, format_args!("busbar {}", info.version))?;
    if let Some(rev) = info.api_revision {
        write_terminal_line(out, format_args!("  api revision:     {rev}"))?;
    }
    if let Some(s) = info.uptime_seconds {
        write_terminal_line(
            out,
            format_args!("  uptime:           {}", HumanDuration(s)),
        )?;
    } else if info.started_at_ms.is_none() {
        write_terminal_line(out, format_args!("  uptime:           (unknown)"))?;
    }
    if let Some(ms) = info.started_at_ms {
        write_terminal_line(out, format_args!("  started_at_ms:    {ms}"))?;
    }
    if let Some(generation) = info.config_generation {
        write_terminal_line(out, format_args!("  config gen:       {generation}"))?;
    } else if info.config_version.is_some() || info.config_persistence.is_some() {
        if let Some(version) = info.config_version {
            write_terminal_line(out, format_args!("  config version:   {version}"))?;
        }
        if let Some(persistence) = info.config_persistence {
            write_terminal_line(
                out,
                format_args!(
                    "  config persist:   {}",
                    if persistence {
                        "on (durable)"
                    } else {
                        "off (mutations locked)"
                    }
                ),
            )?;
        }
    }
    if let Some(digest) = &info.config_digest {
        write_terminal_line(out, format_args!("  config digest:    {digest}"))?;
    }
    if let Some(node_id) = &info.node_id {
        write_terminal_line(out, format_args!("  node id:          {node_id}"))?;
    }
    if let Some(deployment_id) = &info.deployment_id {
        write_terminal_line(out, format_args!("  deployment id:    {deployment_id}"))?;
    }
    if let Some(readiness) = &info.readiness {
        if readiness.ready {
            write_terminal_line(out, format_args!("  readiness:        ready"))?;
        } else {
            let codes: Vec<String> = readiness.reasons.iter().map(|r| r.code.clone()).collect();
            write_terminal_line(
                out,
                format_args!("  readiness:        not ready ({})", CommaList(&codes)),
            )?;
        }
    }
    if let Some(topology) = &info.topology {
        write_terminal_line(
            out,
            format_args!(
                "  topology:         {} pools, {} models, {} providers",
                topology.pools, topology.models, topology.providers
            ),
        )?;
    }
    write_terminal_line(
        out,
        format_args!(
            "  auth modules:     {}",
            CommaList(&info.build.auth_modules)
        ),
    )?;
    write_terminal_line(
        out,
        format_args!(
            "  hook plugins:     {}",
            CommaList(&info.build.hook_plugins)
        ),
    )?;
    write_terminal_line(
        out,
        format_args!("  weighted floor:   {}", info.build.weighted_floor),
    )?;
    Ok(())
}

fn cmd_keys_list(c: &Client, a: &KeysListArgs, json: bool) -> Result<()> {
    let query = ListKeysQuery {
        enabled: a.enabled,
        prefix: a.prefix.as_deref(),
        group: a.group.as_deref(),
        limit: a.limit,
        cursor: a.cursor.as_deref(),
        include: a.include.as_deref(),
    };
    let page = if a.all {
        c.list_keys_all(&query)?
    } else {
        c.list_keys_with(&query)?
    };
    if json {
        return print_json(&page);
    }
    if page.items.is_empty() {
        if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
            human_println!(
                "(no virtual keys on this page; pass --cursor {next} for the next page, or --all to fetch all pages)"
            );
        } else {
            human_println!("no virtual keys");
        }
        return Ok(());
    }
    human_println!(
        "{:<22} {:<20} {:<16} {:<10} {:<8} GRANTS",
        "ID",
        "NAME",
        "GROUP",
        "STATE",
        "ENABLED"
    );
    for k in &page.items {
        human_println!(
            "{:<22} {:<20} {:<16} {:<10} {:<8} {}",
            k.id,
            truncate(&k.name, 20),
            truncate(k.group.as_deref().unwrap_or("-"), 16),
            if k.state.is_empty() { "-" } else { &k.state },
            k.enabled,
            key_grants_summary(k),
        );
    }
    if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
        human_println!(
            "(more keys available; pass --cursor {next} for the next page, or --all to fetch all pages)"
        );
    }
    Ok(())
}

/// Parse `--label KEY=VALUE` pairs. A repeated KEY keeps its last value, as before, but is
/// reported on `warn`: labels are fixed at mint time, so a silently dropped value is lost.
fn parse_labels<'a>(
    pairs: &'a [String],
    warn: &mut dyn Write,
) -> Result<BTreeMap<&'a str, &'a str>> {
    let mut labels = BTreeMap::new();
    for p in pairs {
        let (key, value) = p
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--label must be KEY=VALUE, got {p:?}"))?;
        if labels.insert(key, value).is_some() {
            // Advisory only: an unwritable stderr must not block the mint.
            let _ = write_terminal_line(
                warn,
                format_args!("warning: --label {key} given more than once; keeping the last value"),
            );
        }
    }
    Ok(labels)
}

/// The GRANTS cell in `keys list`: `(none)` when plane grants, passthrough
/// `allow_caller_credential`, and `admin` grants are all empty/absent, `*` for wildcard-only,
/// or the full semicolon-joined grants (never truncated so elevated admin or passthrough grants
/// cannot be hidden behind long plane lists).
struct GrantsSummary<'a>(
    &'a PlaneGrants,
    Option<&'a [String]>,
    Option<&'a KeyAdminView>,
);

impl std::fmt::Display for GrantsSummary<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if let Some(admin) = self.2 {
            parts.push(format!("admin:{}", admin.scope));
        }
        let non_empty: Vec<(&str, &[String])> = self
            .0
            .iter()
            .filter_map(|(field, items)| {
                items
                    .as_deref()
                    .filter(|list| !list.is_empty())
                    .map(|list| (field.as_str(), list))
            })
            .collect();
        if parts.is_empty()
            && self.1.filter(|list| !list.is_empty()).is_none()
            && non_empty.len() == 1
            && non_empty[0].0 == "allowed_pools"
        {
            let summary = non_empty[0].1.join(",");
            return f.pad(&summary);
        }
        for (field, items) in non_empty {
            let short = field.strip_prefix("allowed_").unwrap_or(field);
            parts.push(format!("{short}:{}", items.join(",")));
        }
        if let Some(passthrough) = self.1.filter(|list| !list.is_empty()) {
            parts.push(format!("caller:{}", passthrough.join(",")));
        }
        if parts.is_empty() {
            return f.pad("(none)");
        }
        let summary = parts.join(";");
        f.pad(&summary)
    }
}

#[cfg(test)]
fn grants_summary(grants: &PlaneGrants) -> GrantsSummary<'_> {
    GrantsSummary(grants, None, None)
}

fn key_grants_summary(k: &KeyView) -> GrantsSummary<'_> {
    GrantsSummary(
        &k.grants,
        k.allow_caller_credential.as_deref(),
        k.admin.as_ref(),
    )
}

/// Map `--issue <KIND>` and the legacy `--issue-aws-credential` flag onto the 1.6.0
/// `CreateKeyReq.issue` list (`issue_aws_credential` was removed in Busbar 1.6.0 and is
/// rejected under `deny_unknown_fields`). The frozen 1.6.0 contract issues at most one kind per mint.
fn resolve_issued_kinds(issue: &[String], issue_aws_credential: bool) -> Result<Vec<&str>> {
    let mut kinds: Vec<&str> = Vec::new();
    for kind in issue {
        let s = kind.as_str();
        if !kinds.contains(&s) {
            kinds.push(s);
        }
    }
    if issue_aws_credential && !kinds.contains(&"sigv4") {
        kinds.push("sigv4");
    }
    anyhow::ensure!(
        kinds.len() <= 1,
        "a key mint issues at most one credential kind (got: {})",
        kinds.join(", ")
    );
    Ok(kinds)
}

#[cfg(test)]
fn build_create_key_req<'a>(
    a: &'a KeyCreateArgs,
    declared_grant_fields: &[String],
    warnings: &mut dyn Write,
) -> Result<CreateKeyReq<'a>> {
    build_create_key_req_opt(a, Some(declared_grant_fields), warnings)
}

fn build_create_key_req_opt<'a>(
    a: &'a KeyCreateArgs,
    declared_grant_fields: Option<&[String]>,
    warnings: &mut dyn Write,
) -> Result<CreateKeyReq<'a>> {
    Ok(CreateKeyReq {
        name: &a.name,
        grants: resolve_plane_grants_opt(
            a.allow_all,
            a.no_pools,
            &a.allowed_pools,
            &a.grants,
            declared_grant_fields,
        )?,
        group: a.group.as_deref(),
        parent: a.parent.as_deref(),
        expires_in: a.expires_in.as_deref(),
        expires_at: a.expires_at,
        labels: parse_labels(&a.labels, warnings)?,
        issue: resolve_issued_kinds(&a.issue, a.issue_aws_credential)?,
    })
}

fn cmd_keys_create(
    c: &Client,
    a: &KeyCreateArgs,
    json: bool,
    secret_to: Option<&Path>,
) -> Result<()> {
    let mut sink = secret_to.map(SecretSink::open).transpose()?;
    let shared_stdout = sink.as_ref().is_some_and(|s| s.shares_stdout);
    let summary_out = if shared_stdout {
        None
    } else {
        Some(BoundedStdout::prepare(sink.is_none())?)
    };
    let mut discard = std::io::sink();
    let mut warning_buf = Vec::new();
    let warnings: &mut dyn Write = if sink.as_ref().is_some_and(|s| s.shares_stderr) {
        &mut discard
    } else {
        &mut warning_buf
    };
    // `CreateKeyReq` always serializes the Busbar 1.6.0 `"issue"` field (including `[]`), so any
    // pre-1.6.0 gateway (`deny_unknown_fields`, where omitted `allowed_pools` meant all pools)
    // rejects `POST /keys` with HTTP 400 directly — never failing open even without a `/kinds`
    // preflight. Discovery-dependent shorthands (`--allow-all`, `--no-pools`, `--allowed-pool`)
    // depend on live `GET /kinds?category=plane` output and therefore cannot guarantee byte-exact
    // replay under `--idempotency-key`; refuse that combination before dispatch so every idempotent
    // `keys create` is 100% deterministic and never blocked by `/kinds` outages or plane drift.
    // Explicit `--grant FIELD=ITEM` flags are validated directly by `POST /keys`, so neither
    // grantless nor explicit-`--grant` mints require the separate `get_kinds` permission.
    let uses_discovery_shorthand = a.allow_all || a.no_pools || !a.allowed_pools.is_empty();
    if c.has_explicit_idempotency_key() && uses_discovery_shorthand {
        anyhow::bail!(
            "--idempotency-key cannot be combined with discovery-dependent flags (--allow-all, --no-pools, --allowed-pool) because GET /kinds outages or catalog changes can block or alter replay; omit grant flags for no access or pass explicit --grant <FIELD>=<ITEM> flags for deterministic replay"
        );
    }
    let declared_grant_fields = if uses_discovery_shorthand {
        Some(c.plane_grant_fields()?)
    } else {
        None
    };
    let req = build_create_key_req_opt(a, declared_grant_fields.as_deref(), warnings)?;
    if !warning_buf.is_empty() {
        // Advisory only: an unwritable or stalled stderr must not block the mint.
        let _ = write_stderr_bytes_bounded(Zeroizing::new(warning_buf));
    }
    let idempotency_key = c.idempotency_key();
    let created = match c.create_key(&req) {
        Ok(created) => created,
        Err(err) => {
            if let Some(rec) = err.downcast_ref::<client::RecoveredMutationError>() {
                if let client::MutationRecovery::Created(created) = &rec.recovery {
                    if rec.partial_create {
                        // The key exists: every outcome below keeps the partial-create error.
                        let saved = match save_created_credential(
                            created,
                            sink.as_mut(),
                            idempotency_key,
                        ) {
                            Ok(saved) => saved,
                            Err(e) => anyhow::bail!(
                                "{err}; saving the already-minted primary credential failed: {e:#}"
                            ),
                        };
                        let summary = match summary_out {
                            None => Ok(()),
                            Some(out) => out.with_writer(|w| {
                                write_created(created, json, saved, w)
                                    .and_then(|()| w.flush().map_err(Into::into))
                            }),
                        };
                        match (saved, summary) {
                            (Some(path), Ok(())) => anyhow::bail!(
                                "{err}; already-minted primary credential was saved to {}",
                                path.display()
                            ),
                            (Some(path), Err(e)) => anyhow::bail!(
                                "{err}; already-minted primary credential was saved to {}; the summary could not be written: {e:#}",
                                path.display()
                            ),
                            (None, Ok(())) => anyhow::bail!(
                                "{err}; already-minted primary credential was written above"
                            ),
                            (None, Err(e)) => anyhow::bail!(
                                "{err}; {:#}",
                                summary_failure(e, None, idempotency_key)
                            ),
                        }
                    } else if let Some(s) = sink.as_mut() {
                        match s.write_recovery(created, "unconfirmed") {
                            Ok(Some(recovery_path)) => anyhow::bail!(
                                "{err}; any response material was saved to private recovery file {}",
                                recovery_path.display()
                            ),
                            Ok(None) => {}
                            Err(e) => anyhow::bail!("{err}; {RECOVERY_WRITE_FAILED}: {e:#}"),
                        }
                    }
                }
            }
            return Err(err);
        }
    };
    let saved = save_created_credential(&created, sink.as_mut(), idempotency_key)?;
    match summary_out {
        None => Ok(()),
        Some(out) => out
            .with_writer(|w| {
                write_created(&created, json, saved, w).and_then(|()| w.flush().map_err(Into::into))
            })
            .map_err(|e| summary_failure(e, saved, idempotency_key)),
    }
}

/// Introduces a failed recovery write; always follows the error it must not replace.
const RECOVERY_WRITE_FAILED: &str =
    "saving the response material to a private recovery file also failed";

/// Context for a failure to deliver a credential the gateway has already minted or rotated:
/// the mutation is committed, so the error must say so rather than look like a refusal.
const UNDELIVERED_CREDENTIAL: &str =
    "the gateway committed the change, but its once-shown credential could not be delivered; \
inspect gateway state before retrying; do not retry blindly";

fn undelivered_credential_context(idempotency_key: Option<&str>) -> String {
    match idempotency_key {
        Some(key) => format!(
            "the gateway committed the change, but its once-shown credential could not be delivered; \
             retry with the same --idempotency-key and identical request bytes (--idempotency-key {key}) \
             to replay the original response within the gateway's replay window, or inspect gateway state first"
        ),
        None => UNDELIVERED_CREDENTIAL.to_string(),
    }
}

/// The JSON object names that carry a once-shown credential in a mint or rotate view.
const SECRET_FIELDS: [&str; 4] = ["token", "aws_secret_access_key", "secret", "issued"];

/// One entry of a `SinkDirectory`: a single plain path component (no separators, no `..`, no
/// root). It is the only name form `SinkDirectory` accepts, so every entry it creates, renames
/// or removes stays inside the directory the sink was opened on.
#[derive(Clone, Debug, PartialEq)]
struct EntryName(std::ffi::OsString);

impl EntryName {
    fn new(name: impl AsRef<std::ffi::OsStr>) -> Result<Self> {
        let name = name.as_ref();
        // Checked on the raw bytes, before the name is ever treated as a path: a separator
        // (or, on Windows, a drive or stream colon), `.`, `..` or an empty name is refused.
        let bytes = name.as_encoded_bytes();
        let separator = |b: &u8| *b == b'/' || (cfg!(windows) && (*b == b'\\' || *b == b':'));
        anyhow::ensure!(
            !bytes.is_empty() && bytes != b"." && bytes != b".." && !bytes.iter().any(separator),
            "refusing {}: not a plain file name inside the credential output directory",
            name.to_string_lossy()
        );
        Ok(Self(name.to_os_string()))
    }

    fn as_path(&self) -> &Path {
        self.0.as_ref()
    }
}

/// A private destination prepared before a once-only credential is minted.
#[derive(Clone)]
struct SinkDirectory {
    #[cfg(unix)]
    file: std::sync::Arc<std::fs::File>,
    path: std::path::PathBuf,
}

impl SinkDirectory {
    #[cfg(unix)]
    fn search_handle_flag() -> nix::libc::c_int {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            nix::fcntl::OFlag::O_PATH.bits()
        }
        #[cfg(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "fuchsia",
            target_os = "emscripten",
            target_os = "aix"
        ))]
        {
            nix::fcntl::OFlag::O_SEARCH.bits()
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "fuchsia",
            target_os = "emscripten",
            target_os = "aix"
        )))]
        {
            0
        }
    }

    fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use nix::fcntl::OFlag;
            use std::os::unix::fs::OpenOptionsExt as _;
            let flags = OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
            let search = Self::search_handle_flag();
            let open = |extra| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(flags.bits() | extra)
                    .open(path)
            };
            let file = match open(search) {
                Err(e) if search != 0 && e.raw_os_error() == Some(nix::libc::EINVAL) => open(0)?,
                result => result?,
            };
            Ok(Self {
                file: std::sync::Arc::new(file),
                path: path.to_path_buf(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                path: path.canonicalize()?,
            })
        }
    }

    fn remove_checked(&self, name: &EntryName) -> Result<()> {
        let name = name.as_path();
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            match nix::unistd::unlinkat(
                Some(self.file.as_raw_fd()),
                name,
                nix::unistd::UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()),
                Err(e) => Err(std::io::Error::from(e))
                    .with_context(|| format!("removing {}", self.path.join(name).display())),
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::remove_file(self.path.join(name)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => {
                    Err(e).with_context(|| format!("removing {}", self.path.join(name).display()))
                }
            }
        }
    }

    fn remove(&self, name: &EntryName) {
        let _ = self.remove_checked(name);
    }

    fn create(&self, entry: &EntryName) -> Result<(std::fs::File, SinkLock)> {
        let name = entry.as_path();
        #[cfg(unix)]
        {
            use nix::fcntl::{openat, OFlag};
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::PermissionsExt as _;
            // Allocate the owned destination before the raw source; no unsafe ownership conversion.
            let target = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
            let raw = RawSecretFd(openat(
                Some(self.file.as_raw_fd()),
                name,
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NOFOLLOW,
                nix::sys::stat::Mode::from_bits_truncate(0o600),
            )?);
            let entry = SinkLock {
                directory: self.clone(),
                name: Some(entry.clone()),
            };
            duplicate_onto(raw.0, &target)?;
            // Enforce mode 0600 on the open descriptor regardless of process umask (for example
            // umask 0777 would otherwise create an unreadable 0000 credential file).
            target.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Ok((target, entry))
        }
        #[cfg(not(unix))]
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.path.join(name))?;
            Ok((
                file,
                SinkLock {
                    directory: self.clone(),
                    name: Some(entry.clone()),
                },
            ))
        }
    }
}

struct SinkLock {
    directory: SinkDirectory,
    name: Option<EntryName>,
}

impl SinkLock {
    fn release(mut self) -> Result<()> {
        if let Some(name) = self.name.take() {
            self.directory.remove_checked(&name)?;
        }
        Ok(())
    }
}

impl Drop for SinkLock {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            self.directory.remove(name);
        }
    }
}

#[cfg(unix)]
struct RawSecretFd(std::os::fd::RawFd);
#[cfg(unix)]
impl Drop for RawSecretFd {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}

#[cfg(unix)]
fn shares_standard_fd(file: &std::fs::File, standard: std::os::fd::RawFd) -> bool {
    use std::os::fd::AsRawFd as _;
    match (
        nix::sys::stat::fstat(file.as_raw_fd()),
        nix::sys::stat::fstat(standard),
    ) {
        (Ok(a), Ok(b)) => a.st_dev == b.st_dev && a.st_ino == b.st_ino,
        _ => true,
    }
}

#[cfg(unix)]
fn inherited_secret_fd(path: &Path) -> Result<Option<std::os::fd::RawFd>> {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    let Some(number) = path.strip_prefix("/dev/fd").ok().and_then(|p| p.to_str()) else {
        return Ok(None);
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let fd = number
        .parse::<std::os::fd::RawFd>()
        .context("invalid inherited secret descriptor")?;
    let flags = OFlag::from_bits_retain(
        fcntl(fd, FcntlArg::F_GETFL).context("checking inherited secret descriptor")?,
    );
    anyhow::ensure!(
        (flags & OFlag::O_ACCMODE) == OFlag::O_WRONLY
            || (flags & OFlag::O_ACCMODE) == OFlag::O_RDWR,
        "inherited secret descriptor is not writable"
    );
    Ok(Some(fd))
}

#[cfg(unix)]
fn check_writable_secret_fd(
    file: &std::fs::File,
    meta: &std::fs::Metadata,
    label: &str,
) -> Result<()> {
    use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
    use std::io::IsTerminal as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::FileTypeExt as _;
    // Reject every non-TTY character device (/dev/null, /dev/zero, /dev/full, etc.) as well as
    // block devices and directories; valid secret sinks are regular files, pipes/FIFOs, sockets,
    // or interactive terminals.
    let ft = meta.file_type();
    anyhow::ensure!(
        !((ft.is_char_device() && !file.is_terminal()) || ft.is_block_device() || ft.is_dir()),
        "{label} points to a non-terminal device or directory (e.g. /dev/null, /dev/zero, or \
         closed at startup); refusing to discard once-shown credential"
    );
    if ft.is_fifo() || ft.is_socket() {
        let mut fds = [PollFd::new(file.as_fd(), PollFlags::POLLOUT)];
        if let Ok(n) = poll(&mut fds, PollTimeout::ZERO) {
            if n > 0
                && fds[0].revents().is_some_and(|r| {
                    r.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL)
                })
            {
                anyhow::bail!(
                    "{label} pipe or socket already has no reader; refusing to discard once-shown \
                     credential"
                );
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn duplicate_secret_fd(path: &Path) -> Result<std::fs::File> {
    // Validate before allocating the owned target, so a closed source cannot
    // accidentally become the /dev/null handle we just allocated.
    let source = inherited_secret_fd(path)?.context("invalid inherited secret descriptor")?;
    let file = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    duplicate_onto(source, &file)?;
    if let Ok(meta) = file.metadata() {
        check_writable_secret_fd(&file, &meta, "inherited secret descriptor")?;
    }
    Ok(file)
}

#[cfg(unix)]
fn duplicate_onto(source: std::os::fd::RawFd, file: &std::fs::File) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let target = file.as_raw_fd();
    anyhow::ensure!(source != target, "inherited secret descriptor is closed");
    // Replace a valid, exclusively owned descriptor. File continues to own the
    // target on both success and failure; no raw descriptor escapes RAII.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "fuchsia",
        target_os = "hurd"
    ))]
    nix::unistd::dup3(source, target, nix::fcntl::OFlag::O_CLOEXEC)
        .context("duplicating inherited secret descriptor")?;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "fuchsia",
        target_os = "hurd"
    )))]
    {
        nix::unistd::dup2(source, target).context("duplicating inherited secret descriptor")?;
        nix::fcntl::fcntl(
            target,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        )
        .context("protecting inherited secret descriptor")?;
    }
    Ok(())
}

fn secret_entry_exists(error: &anyhow::Error) -> bool {
    #[cfg(unix)]
    if error.downcast_ref::<nix::errno::Errno>() == Some(&nix::errno::Errno::EEXIST) {
        return true;
    }
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
}

#[cfg(windows)]
fn validate_windows_secret_name(name: &std::ffi::OsStr) -> Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    let units: Vec<u16> = name.encode_wide().collect();
    anyhow::ensure!(
        !units
            .last()
            .is_some_and(|u| *u == b'.' as u16 || *u == b' ' as u16)
            && !units
                .iter()
                .any(|u| [b':' as u16, b'/' as u16, b'\\' as u16].contains(u)),
        "--output-secret-to filename has an ambiguous Windows spelling"
    );
    let stem = units
        .split(|u| *u == b'.' as u16)
        .next()
        .unwrap_or_default();
    let ascii_eq = |text: &[u8]| {
        stem.len() == text.len()
            && stem
                .iter()
                .zip(text)
                .all(|(a, b)| *a <= 127 && (*a as u8).eq_ignore_ascii_case(b))
    };
    let device = [
        b"CON".as_slice(),
        b"PRN",
        b"AUX",
        b"NUL",
        b"CONIN$",
        b"CONOUT$",
    ]
    .iter()
    .any(|n| ascii_eq(n))
        || (stem.len() == 4
            && (stem[..3]
                .iter()
                .zip(b"COM")
                .all(|(a, b)| *a <= 127 && (*a as u8).eq_ignore_ascii_case(b))
                || stem[..3]
                    .iter()
                    .zip(b"LPT")
                    .all(|(a, b)| *a <= 127 && (*a as u8).eq_ignore_ascii_case(b)))
            && ((b'1' as u16..=b'9' as u16).contains(&stem[3])
                || [0x00b9, 0x00b2, 0x00b3].contains(&stem[3])));
    anyhow::ensure!(
        !device,
        "--output-secret-to filename is a reserved Windows device"
    );
    Ok(())
}

#[cfg(all(test, unix))]
thread_local! {
    /// Test-only fault injection: fail `SecretSink::write` right after `renameat` publishes the
    /// credential, standing in for a post-rename `fstatat` error (ESTALE/EIO on network mounts).
    static FAIL_POST_RENAME_VERIFICATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct SecretSink<'a> {
    path: &'a Path,
    file: std::fs::File,
    temporary: Option<std::path::PathBuf>,
    /// The staging entry and the published entry, inside `directory`.
    staging: Option<EntryName>,
    target: Option<EntryName>,
    _lock: Option<SinkLock>,
    directory: Option<SinkDirectory>,
    shares_stdout: bool,
    shares_stderr: bool,
}

impl<'a> SecretSink<'a> {
    fn open(path: &'a Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            // Path::components normalizes trailing separators and literal `.` away.
            // Reject those spellings before recognizing /dev/fd/N as well.
            let bytes = path.as_os_str().as_bytes();
            anyhow::ensure!(
                !bytes.is_empty()
                    && !bytes.ends_with(b"/")
                    && bytes.rsplit(|b| *b == b'/').next() != Some(b".".as_slice()),
                "--output-secret-to requires a filename"
            );
        }
        #[cfg(unix)]
        {
            let inherited = path
                .strip_prefix("/dev/fd")
                .ok()
                .and_then(|p| p.to_str())
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            if inherited {
                let file = duplicate_secret_fd(path)?;
                let (shares_stdout, shares_stderr) =
                    (shares_standard_fd(&file, 1), shares_standard_fd(&file, 2));
                return Ok(Self {
                    path,
                    file,
                    directory: None,
                    shares_stdout,
                    shares_stderr,
                    temporary: None,
                    staging: None,
                    target: None,
                    _lock: None,
                });
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .context("--output-secret-to requires a filename")?;
        let bytes = name.as_encoded_bytes();
        anyhow::ensure!(
            !bytes
                .get(..15)
                .is_some_and(|p| p.eq_ignore_ascii_case(b".busbar-secret-"))
                && !(bytes.starts_with(b".")
                    && bytes.len() >= 12
                    && bytes[bytes.len() - 12..].eq_ignore_ascii_case(b".busbar-lock")),
            "--output-secret-to filename uses a reserved internal namespace"
        );
        #[cfg(windows)]
        validate_windows_secret_name(name)?;
        let target = EntryName::new(name)?;
        let directory =
            SinkDirectory::open(parent).context("opening credential output directory")?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            match nix::sys::stat::fstatat(
                Some(directory.file.as_raw_fd()),
                target.as_path(),
                nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(stat) => anyhow::ensure!(
                    (stat.st_mode & nix::sys::stat::SFlag::S_IFMT.bits())
                        == nix::sys::stat::SFlag::S_IFREG.bits(),
                    "--output-secret-to must be a regular file or /dev/fd/N"
                ),
                Err(nix::errno::Errno::ENOENT) => {}
                Err(e) => return Err(e).context("checking --output-secret-to"),
            }
        }
        #[cfg(not(unix))]
        match std::fs::symlink_metadata(directory.path.join(target.as_path())) {
            Ok(m) => anyhow::ensure!(
                m.is_file(),
                "--output-secret-to must be a regular file or /dev/fd/N"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("checking --output-secret-to"),
        }
        let mut lock_name = std::ffi::OsString::from(".");
        lock_name.push(name);
        lock_name.push(".busbar-lock");
        let lock_entry = EntryName::new(&lock_name)?;
        let (mut lock_file, lock) = directory.create(&lock_entry).map_err(|err| {
            let lock_path = directory.path.join(&lock_name);
            if secret_entry_exists(&err) {
                err.context(format!(
                    "locking --output-secret-to {} via {}; another writer or stale lock may exist (stop all writers and prevent restarts before removing a stale lock; the recorded PID is only a clue)",
                    path.display(),
                    lock_path.display()
                ))
            } else {
                err.context(format!(
                    "locking --output-secret-to {} via {}",
                    path.display(),
                    lock_path.display()
                ))
            }
        })?;
        let pid = std::process::id();
        writeln!(lock_file, "{pid}").context("recording credential writer")?;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        const TEMP_FILE_ATTEMPTS: usize = 128;
        for _ in 0..TEMP_FILE_ATTEMPTS {
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let staging = EntryName::new(format!(".busbar-secret-{pid}-{serial}"))?;
            let temporary = directory.path.join(staging.as_path());
            match directory.create(&staging) {
                Ok((file, mut entry)) => {
                    let sink = Self {
                        path,
                        file,
                        temporary: Some(temporary),
                        staging: Some(staging),
                        target: Some(target.clone()),
                        _lock: Some(lock),
                        directory: Some(directory),
                        shares_stdout: false,
                        shares_stderr: false,
                    };
                    entry.name.take();
                    return Ok(sink);
                }
                Err(e) if secret_entry_exists(&e) => continue,
                Err(e) => return Err(e).context("preparing --output-secret-to"),
            }
        }
        anyhow::bail!("cannot allocate a private --output-secret-to file")
    }

    fn write<T: serde::Serialize>(&mut self, view: &T) -> Result<()> {
        let temporary = self.temporary.take();
        let staging = self.staging.take();
        let mut published = false;
        #[cfg(unix)]
        let mut renamed = false;
        let result = (|| -> Result<()> {
            // Stream through the fixed-capacity zeroizing buffer (never reallocating) with
            // consistent DEL/C1/bidi escaping, and bound non-regular inherited Unix descriptors
            // with a synchronous deadline writer.
            {
                #[cfg(unix)]
                let mut deadline_writer;
                #[cfg(unix)]
                let out: &mut dyn Write = if staging.is_none()
                    && !self.file.metadata().map(|m| m.is_file()).unwrap_or(false)
                {
                    deadline_writer = DeadlineWriter::new(
                        &mut self.file,
                        std::time::Instant::now() + INHERITED_SINK_WRITE_TIMEOUT,
                        "credential to inherited descriptor",
                    );
                    &mut deadline_writer
                } else {
                    &mut self.file
                };
                #[cfg(not(unix))]
                let out: &mut dyn Write = &mut self.file;
                let mut sanitized = JsonSanitizingWriter::new(ZeroizingBufWriter::new(out));
                serde_json::to_writer_pretty(&mut sanitized, view)
                    .context("writing credential JSON")?;
                sanitized
                    .write_all(b"\n")
                    .context("writing credential newline")?;
                sanitized.flush().context("flushing credential output")?;
            }
            if let Some(staging) = &staging {
                self.file.sync_all().context("syncing credential output")?;
                let directory = self.directory.as_ref().expect("regular sink directory");
                #[cfg(unix)]
                {
                    use nix::fcntl::AtFlags;
                    use nix::sys::stat::{fstat, fstatat, SFlag};
                    use std::os::fd::AsRawFd as _;
                    use std::os::unix::fs::MetadataExt as _;
                    let fd = directory.file.as_raw_fd();
                    let written_stat = fstat(self.file.as_raw_fd())
                        .context("checking staged credential inode before publication")?;
                    let written_meta = self
                        .file
                        .metadata()
                        .context("reading written credential metadata")?;
                    let written_id = (written_stat.st_dev, written_stat.st_ino);
                    let staging_stat =
                        fstatat(Some(fd), staging.as_path(), AtFlags::AT_SYMLINK_NOFOLLOW)
                            .context("verifying staged credential entry before publication")?;
                    anyhow::ensure!(
                        (staging_stat.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG.bits()
                            && (staging_stat.st_dev, staging_stat.st_ino) == written_id,
                        "staged credential file was replaced before publication; refusing to publish"
                    );
                    let target_name = self.target.as_ref().expect("output entry").as_path();
                    nix::fcntl::renameat(Some(fd), staging.as_path(), Some(fd), target_name)
                        .context("publishing --output-secret-to")?;
                    renamed = true;
                    #[cfg(test)]
                    {
                        anyhow::ensure!(
                            !FAIL_POST_RENAME_VERIFICATION.with(std::cell::Cell::get),
                            "injected post-rename verification failure"
                        );
                    }
                    let published_stat =
                        fstatat(Some(fd), target_name, AtFlags::AT_SYMLINK_NOFOLLOW)
                            .context("verifying published credential inode")?;
                    anyhow::ensure!(
                        (published_stat.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG.bits()
                            && (published_stat.st_dev, published_stat.st_ino) == written_id,
                        "published credential path no longer matches the written credential inode"
                    );
                    published = true;
                    let path_matches = std::fs::symlink_metadata(self.path).ok().is_some_and(|m| {
                        m.file_type().is_file()
                            && m.dev() == written_meta.dev()
                            && m.ino() == written_meta.ino()
                    });
                    if !path_matches {
                        let dir_id = directory
                            .file
                            .metadata()
                            .ok()
                            .map(|m| format!("device {}, inode {}", m.dev(), m.ino()))
                            .unwrap_or_else(|| "identity unavailable".into());
                        anyhow::bail!(
                            "credential was published in the directory originally opened for {} ({dir_id}), but {} now resolves elsewhere; recover the credential from the moved directory rather than reopening {}",
                            self.path.display(),
                            self.path.display(),
                            self.path.display()
                        );
                    }
                    let sync = (|| -> Result<()> {
                        let target = std::fs::OpenOptions::new().read(true).open("/dev/null")?;
                        let raw = RawSecretFd(nix::fcntl::openat(
                            Some(fd),
                            ".",
                            nix::fcntl::OFlag::O_RDONLY
                                | nix::fcntl::OFlag::O_DIRECTORY
                                | nix::fcntl::OFlag::O_CLOEXEC,
                            nix::sys::stat::Mode::empty(),
                        )?);
                        duplicate_onto(raw.0, &target)?;
                        target.sync_all()?;
                        Ok(())
                    })();
                    if let Err(error) = sync {
                        if !self.shares_stderr {
                            let _ = write_stderr_line_bounded(format_args!(
                                "warning: credential published at {}. Could not sync the directory entry to disk: {error}",
                                self.path.display()
                            ));
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    std::fs::rename(
                        directory.path.join(staging.as_path()),
                        directory
                            .path
                            .join(self.target.as_ref().expect("output entry").as_path()),
                    )
                    .context("publishing --output-secret-to")?;
                    published = true;
                }
            }
            Ok(())
        })();
        if result.is_ok() && self.shares_stderr {
            SECRET_WRITTEN_TO_STDERR.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let final_result = match temporary {
            Some(_) if published => result,
            Some(path) => result.with_context(|| {
                #[cfg(unix)]
                {
                    use nix::fcntl::AtFlags;
                    use nix::sys::stat::{fstat, fstatat, SFlag};
                    use std::os::fd::AsRawFd as _;
                    use std::os::unix::fs::MetadataExt as _;
                    let staging_verified = self
                        .directory
                        .as_ref()
                        .zip(staging.as_ref())
                        .and_then(|(dir, name)| {
                            let written = fstat(self.file.as_raw_fd()).ok()?;
                            let entry = fstatat(
                                Some(dir.file.as_raw_fd()),
                                name.as_path(),
                                AtFlags::AT_SYMLINK_NOFOLLOW,
                            )
                            .ok()?;
                            Some(
                                (entry.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG.bits()
                                    && (entry.st_dev, entry.st_ino)
                                        == (written.st_dev, written.st_ino),
                            )
                        })
                        .unwrap_or(false);
                    if renamed {
                        format!(
                            "credential output failed after the credential was renamed onto {} in the directory originally opened for it, but post-publication verification failed; inspect that path (it may hold the complete credential) before minting or rotating again",
                            self.path.display()
                        )
                    } else if staging_verified {
                        let identity = self
                            .directory
                            .as_ref()
                            .and_then(|d| d.file.metadata().ok())
                            .map(|m| format!("device {}, inode {}", m.dev(), m.ino()))
                            .unwrap_or_else(|| "identity unavailable".into());
                        format!(
                            "credential output failed; private recovery file retained as {:?} in the directory opened for {} ({identity}; its current pathname may differ if moved; it may be incomplete)",
                            path.file_name().unwrap_or_default(),
                            self.path.display()
                        )
                    } else {
                        format!(
                            "credential output failed; no verified recovery file remains at the staging name for {} (inspect gateway state or replay with the same --idempotency-key if supplied)",
                            self.path.display()
                        )
                    }
                }
                #[cfg(not(unix))]
                {
                    format!(
                        "credential output failed; private recovery file retained at {} (it may be incomplete)",
                        path.display()
                    )
                }
            }),
            None => result,
        };
        self.release_lock_with_warning();
        final_result
    }

    fn release_lock_with_warning(&mut self) {
        if let Some(lock) = self._lock.take() {
            if let Err(err) = lock.release() {
                if !self.shares_stderr {
                    let _ = write_stderr_line_bounded(format_args!(
                        "warning: failed to remove credential lock file for {}: {err} (subsequent operations may be blocked until the lock file is removed)",
                        self.path.display()
                    ));
                }
            }
        }
    }

    /// The credential document already at the target, or `None` when there is no readable one.
    fn read_existing_credential(&self) -> Option<CredentialDocument> {
        let directory = self.directory.as_ref()?;
        let target = self.target.as_ref()?;
        let file = {
            #[cfg(unix)]
            {
                use nix::fcntl::{openat, OFlag};
                use std::os::fd::AsRawFd as _;
                let fd = openat(
                    Some(directory.file.as_raw_fd()),
                    target.as_path(),
                    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    nix::sys::stat::Mode::empty(),
                )
                .ok()?;
                let dup = std::fs::OpenOptions::new()
                    .read(true)
                    .open("/dev/null")
                    .ok()?;
                duplicate_onto(fd, &dup).ok()?;
                let _ = nix::unistd::close(fd);
                dup
            }
            #[cfg(not(unix))]
            {
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(directory.path.join(target.as_path()))
                    .ok()?
            }
        };
        const MAX_EXISTING_BYTES: usize = 1024 * 1024;
        let mut buf = Zeroizing::new(Vec::new());
        if std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_EXISTING_BYTES as u64 + 1),
            &mut buf,
        )
        .is_err()
            || buf.len() > MAX_EXISTING_BYTES
        {
            return None;
        }
        serde_json::from_slice(&buf).ok().map(CredentialDocument)
    }

    fn write_recovery<T: serde::Serialize>(
        &mut self,
        view: &T,
        tag: &str,
    ) -> Result<Option<std::path::PathBuf>> {
        let Some(directory) = self.directory.clone() else {
            return Ok(None);
        };
        if let (Some(staging), Some(dir)) = (self.staging.take(), self.directory.as_ref()) {
            let _ = dir.remove_checked(&staging);
        }
        self.temporary.take();
        let pid = std::process::id();
        static NEXT_RECOVERY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        const RECOVERY_ATTEMPTS: usize = 128;
        let clean_tag: String = tag
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(32)
            .collect();
        for _ in 0..RECOVERY_ATTEMPTS {
            let serial = NEXT_RECOVERY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let entry_name =
                EntryName::new(format!(".busbar-recovery-{clean_tag}-{pid}-{serial}"))?;
            let recovery_path = directory.path.join(entry_name.as_path());
            match directory.create(&entry_name) {
                Ok((mut file, mut entry_guard)) => {
                    entry_guard.name.take();
                    {
                        let mut sanitized =
                            JsonSanitizingWriter::new(ZeroizingBufWriter::new(&mut file));
                        serde_json::to_writer_pretty(&mut sanitized, view)
                            .context("writing recovery credential JSON")?;
                        sanitized
                            .write_all(b"\n")
                            .context("writing recovery credential newline")?;
                        sanitized
                            .flush()
                            .context("flushing recovery credential output")?;
                    }
                    file.sync_all()
                        .context("syncing recovery credential output")?;
                    self.release_lock_with_warning();
                    return Ok(Some(recovery_path));
                }
                Err(e) if secret_entry_exists(&e) => continue,
                Err(e) => return Err(e).context("preparing recovery credential file"),
            }
        }
        anyhow::bail!("cannot allocate a private recovery credential file")
    }
}

fn parse_decimal_u128(raw: &str) -> Option<u128> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u128>().ok()
}

impl Drop for SecretSink<'_> {
    fn drop(&mut self) {
        if let (Some(staging), Some(directory)) = (&self.staging, &self.directory) {
            directory.remove(staging);
        }
    }
}

const INHERITED_SINK_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const STDERR_DIAGNOSTIC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Attempt to open an independent `O_NONBLOCK` open file description for a pipe or FIFO `file` via
/// `/proc/self/fd/<fd>` on Linux.
///
/// Only pipes and FIFOs (`is_fifo()`) are reopened: reopening character devices such as a `/dev/ptmx`
/// PTY master allocates a fresh PTY on the same inode instead of targeting the caller's sink.
/// Unlike `fcntl(F_SETFL, O_NONBLOCK)` on a duplicated descriptor, reopening a pipe/FIFO via
/// `/proc/self/fd/<fd>` allocates a fresh kernel open file description whose `O_NONBLOCK` flag is
/// private to this handle and never leaks `EAGAIN` or flag-restoration races to sibling processes
/// sharing the inherited descriptor. Returns `None` on non-Linux Unix, non-FIFO descriptors, or
/// when `/proc` cannot be reopened independently.
#[cfg(unix)]
fn open_private_nonblocking_handle(file: &std::fs::File) -> Option<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

        let raw_fd = file.as_raw_fd();
        let orig_meta = file.metadata().ok()?;
        if !orig_meta.file_type().is_fifo() {
            return None;
        }
        let orig_flags = OFlag::from_bits_retain(fcntl(raw_fd, FcntlArg::F_GETFL).ok()?);
        let flags = (orig_flags & OFlag::O_APPEND) | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let reopened = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(flags.bits())
            .open(format!("/proc/self/fd/{raw_fd}"))
            .ok()?;
        let new_meta = reopened.metadata().ok()?;
        if !new_meta.file_type().is_fifo()
            || new_meta.dev() != orig_meta.dev()
            || new_meta.ino() != orig_meta.ino()
        {
            return None;
        }
        Some(reopened)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        None
    }
}

#[cfg(unix)]
extern "C" fn noop_sigusr2_handler(_: std::ffi::c_int) {}

#[cfg(unix)]
fn install_sigusr2_interrupt_handler() -> std::io::Result<()> {
    use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
    use std::sync::OnceLock;
    static INSTALLED: OnceLock<std::result::Result<(), i32>> = OnceLock::new();
    let res = *INSTALLED.get_or_init(|| {
        let action = SigAction::new(
            SigHandler::Handler(noop_sigusr2_handler),
            SaFlags::empty(),
            SigSet::empty(),
        );
        // SAFETY: `noop_sigusr2_handler` is an empty async-signal-safe `extern "C"` handler
        // installed without `SA_RESTART` solely so `pthread_kill(worker_tid, SIGUSR2)` can
        // interrupt a blocking `write(2)` on our scoped worker thread with `EINTR` at deadline.
        #[allow(unsafe_code)]
        let r = unsafe { sigaction(Signal::SIGUSR2, &action) };
        r.map(|_| ()).map_err(|e| e as i32)
    });
    res.map_err(std::io::Error::from_raw_os_error)
}

/// Issue a single bounded `write(2)` against `file` without mutating shared `O_NONBLOCK` flags.
///
/// Runs `write(2)` on a scoped worker thread and, if `deadline` expires while `write(2)` is
/// blocked (for example when a concurrent writer filled a shared pipe between `poll(POLLOUT)` and
/// `write(2)` on macOS), sends `pthread_kill(..., SIGUSR2)` (installed without `SA_RESTART`) until
/// the worker exits and joins before returning `TimedOut`. If `write(2)` completed only after the
/// deadline had already expired, `TimedOut` is still returned so the caller never treats a late
/// completion as clean. The shared open file description's flags are never touched.
#[cfg(unix)]
fn write_once_interruptible(
    file: &std::fs::File,
    data: &[u8],
    deadline: std::time::Instant,
    label: &'static str,
) -> std::io::Result<usize> {
    use nix::sys::pthread::{pthread_kill, pthread_self, Pthread};
    use nix::sys::signal::{pthread_sigmask, SigSet, SigmaskHow, Signal};
    use std::os::fd::AsFd as _;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex,
    };

    install_sigusr2_interrupt_handler()?;
    let timeout_err = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("timed out writing {label}"),
        )
    };
    if std::time::Instant::now() >= deadline {
        return Err(timeout_err());
    }

    struct WorkerState {
        tid: Option<Pthread>,
        done: bool,
    }

    let state = Mutex::new(WorkerState {
        tid: None,
        done: false,
    });
    let cvar = Condvar::new();
    let cancelled = AtomicBool::new(false);
    let fd = file.as_fd();

    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("busbar-admin-write".into())
            .spawn_scoped(scope, || -> std::io::Result<usize> {
                let mut usr2 = SigSet::empty();
                usr2.add(Signal::SIGUSR2);
                let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&usr2), None);
                {
                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if cancelled.load(Ordering::SeqCst) {
                        st.done = true;
                        cvar.notify_all();
                        return Err(timeout_err());
                    }
                    st.tid = Some(pthread_self());
                    cvar.notify_all();
                }
                let result = loop {
                    if cancelled.load(Ordering::SeqCst) {
                        break Err(timeout_err());
                    }
                    match nix::unistd::write(fd, data) {
                        Ok(n) => {
                            if cancelled.load(Ordering::SeqCst)
                                || std::time::Instant::now() >= deadline
                            {
                                break Err(timeout_err());
                            }
                            break Ok(n);
                        }
                        Err(nix::errno::Errno::EINTR) => {
                            if cancelled.load(Ordering::SeqCst)
                                || std::time::Instant::now() >= deadline
                            {
                                break Err(timeout_err());
                            }
                        }
                        Err(e) => break Err(std::io::Error::from(e)),
                    }
                };
                {
                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                    st.tid = None;
                    st.done = true;
                    cvar.notify_all();
                }
                result
            })?;

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.done {
            let Some(remaining) = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
            else {
                cancelled.store(true, Ordering::SeqCst);
                if let Some(tid) = st.tid {
                    let _ = pthread_kill(tid, Signal::SIGUSR2);
                }
                let (guard, _) = cvar
                    .wait_timeout(st, std::time::Duration::from_millis(2))
                    .unwrap_or_else(|e| e.into_inner());
                st = guard;
                continue;
            };
            let (guard, _) = cvar
                .wait_timeout(st, remaining)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        drop(st);

        match handle.join() {
            Ok(res) => res,
            Err(_) => Err(std::io::Error::other(format!(
                "{label} writer worker panicked"
            ))),
        }
    })
}

#[cfg(unix)]
struct InterruptibleWriteRequest {
    data: Vec<u8>,
    deadline: std::time::Instant,
}

#[cfg(unix)]
struct InterruptibleWriteState {
    tid: Option<nix::sys::pthread::Pthread>,
    request: Option<InterruptibleWriteRequest>,
    result: Option<std::io::Result<usize>>,
    cancelled: bool,
    shutdown: bool,
    exited: bool,
}

#[cfg(unix)]
struct InterruptibleWriteShared {
    mutex: std::sync::Mutex<InterruptibleWriteState>,
    cvar: std::sync::Condvar,
}

/// Persistent single-worker thread for bounded blocking writes on descriptors that lack a private
/// `O_NONBLOCK` handle (e.g. macOS pipes/FIFOs). Reusing one worker across all chunks avoids
/// spawning thousands of threads during large bounded writes.
#[cfg(unix)]
struct InterruptibleWriteWorker {
    shared: std::sync::Arc<InterruptibleWriteShared>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl InterruptibleWriteWorker {
    fn new(file: std::fs::File, label: &'static str) -> std::io::Result<Self> {
        use nix::sys::pthread::pthread_self;
        use nix::sys::signal::{pthread_sigmask, SigSet, SigmaskHow, Signal};
        use std::os::fd::AsFd as _;
        use std::sync::{Arc, Condvar, Mutex};

        install_sigusr2_interrupt_handler()?;
        let shared = Arc::new(InterruptibleWriteShared {
            mutex: Mutex::new(InterruptibleWriteState {
                tid: None,
                request: None,
                result: None,
                cancelled: false,
                shutdown: false,
                exited: false,
            }),
            cvar: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("busbar-admin-write".into())
            .spawn(move || {
                let mut usr2 = SigSet::empty();
                usr2.add(Signal::SIGUSR2);
                let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&usr2), None);
                let timeout_err = || {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out writing {label}"),
                    )
                };
                let mut st = worker_shared
                    .mutex
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.tid = Some(pthread_self());
                worker_shared.cvar.notify_all();
                let fd = file.as_fd();
                loop {
                    while st.request.is_none() && !st.shutdown {
                        st = worker_shared
                            .cvar
                            .wait(st)
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    if st.shutdown {
                        break;
                    }
                    let Some(mut req) = st.request.take() else {
                        continue;
                    };
                    let res = if st.cancelled || std::time::Instant::now() >= req.deadline {
                        Err(timeout_err())
                    } else {
                        drop(st);
                        let write_res = loop {
                            {
                                let guard = worker_shared
                                    .mutex
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if guard.cancelled || guard.shutdown {
                                    break Err(timeout_err());
                                }
                            }
                            match nix::unistd::write(fd, &req.data) {
                                Ok(n) => {
                                    let guard = worker_shared
                                        .mutex
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if guard.cancelled || std::time::Instant::now() >= req.deadline
                                    {
                                        break Err(timeout_err());
                                    }
                                    break Ok(n);
                                }
                                Err(nix::errno::Errno::EINTR) => {
                                    let guard = worker_shared
                                        .mutex
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if guard.cancelled || std::time::Instant::now() >= req.deadline
                                    {
                                        break Err(timeout_err());
                                    }
                                }
                                Err(e) => break Err(std::io::Error::from(e)),
                            }
                        };
                        st = worker_shared
                            .mutex
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        write_res
                    };
                    req.data.zeroize();
                    st.result = Some(res);
                    worker_shared.cvar.notify_all();
                }
                st.tid = None;
                st.exited = true;
                worker_shared.cvar.notify_all();
            })?;
        Ok(Self {
            shared,
            handle: Some(handle),
        })
    }

    fn write_chunk(
        &mut self,
        data: &[u8],
        deadline: std::time::Instant,
        label: &'static str,
    ) -> std::io::Result<usize> {
        use nix::sys::pthread::pthread_kill;
        use nix::sys::signal::Signal;
        let timeout_err = || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timed out writing {label}"),
            )
        };
        if std::time::Instant::now() >= deadline {
            self.shutdown_and_join();
            return Err(timeout_err());
        }
        let mut st = self.shared.mutex.lock().unwrap_or_else(|e| e.into_inner());
        while st.tid.is_none() && !st.exited {
            let Some(rem) = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
            else {
                st.cancelled = true;
                st.shutdown = true;
                self.shared.cvar.notify_all();
                drop(st);
                self.join_handle();
                return Err(timeout_err());
            };
            let (guard, _) = self
                .shared
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        if st.exited {
            drop(st);
            self.join_handle();
            return Err(std::io::Error::other(format!(
                "{label} writer worker exited unexpectedly"
            )));
        }
        st.cancelled = false;
        st.result = None;
        st.request = Some(InterruptibleWriteRequest {
            data: data.to_vec(),
            deadline,
        });
        self.shared.cvar.notify_all();

        while st.result.is_none() && !st.exited {
            let Some(remaining) = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
            else {
                st.cancelled = true;
                st.shutdown = true;
                self.shared.cvar.notify_all();
                while !st.exited {
                    if let Some(tid) = st.tid {
                        let _ = pthread_kill(tid, Signal::SIGUSR2);
                    }
                    let (guard, _) = self
                        .shared
                        .cvar
                        .wait_timeout(st, std::time::Duration::from_millis(2))
                        .unwrap_or_else(|e| e.into_inner());
                    st = guard;
                }
                drop(st);
                self.join_handle();
                return Err(timeout_err());
            };
            let (guard, _) = self
                .shared
                .cvar
                .wait_timeout(st, remaining)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        if let Some(res) = st.result.take() {
            drop(st);
            if matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut) {
                self.shutdown_and_join();
            }
            return res;
        }
        drop(st);
        self.join_handle();
        Err(std::io::Error::other(format!(
            "{label} writer worker panicked"
        )))
    }

    fn shutdown_and_join(&mut self) {
        use nix::sys::pthread::pthread_kill;
        use nix::sys::signal::Signal;
        {
            let mut st = self.shared.mutex.lock().unwrap_or_else(|e| e.into_inner());
            st.cancelled = true;
            st.shutdown = true;
            self.shared.cvar.notify_all();
            if let Some(tid) = st.tid {
                let _ = pthread_kill(tid, Signal::SIGUSR2);
            }
        }
        self.join_handle();
    }

    fn join_handle(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
impl Drop for InterruptibleWriteWorker {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

/// Synchronous `Write` wrapper for non-regular Unix descriptors (pipes, FIFOs, sockets, terminals)
/// bounded by one cumulative wall-clock deadline.
///
/// Never mutates `O_NONBLOCK` via `F_SETFL` on the caller's or inherited open file description, so
/// parallel processes sharing `stderr` or an inherited pipe never observe unexpected `EAGAIN` or
/// flag-restoration races. On Linux, reopens an independent private `O_NONBLOCK` handle via
/// `/proc/self/fd/<fd>` when supported; on macOS (or descriptors that cannot be reopened
/// independently), reuses a single interruptible worker thread across all writes so a concurrent
/// writer filling the pipe between `poll(POLLOUT)` and `write(2)` still aborts at the deadline
/// with `TimedOut` and zero bytes emitted after timeout.
#[cfg(unix)]
struct DeadlineWriter<'a> {
    file: &'a mut std::fs::File,
    private_nonblock: Option<std::fs::File>,
    worker: Option<InterruptibleWriteWorker>,
    deadline: std::time::Instant,
    label: &'static str,
}

#[cfg(unix)]
impl<'a> DeadlineWriter<'a> {
    fn new(file: &'a mut std::fs::File, deadline: std::time::Instant, label: &'static str) -> Self {
        let private_nonblock = open_private_nonblocking_handle(file);
        Self {
            file,
            private_nonblock,
            worker: None,
            deadline,
            label,
        }
    }
}

#[cfg(unix)]
impl Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
        use std::os::fd::AsFd as _;
        if buf.is_empty() {
            return Ok(0);
        }
        const PIPE_CHUNK: usize = 512;
        loop {
            let remaining = self
                .deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out writing {}", self.label),
                    )
                })?;
            let ms = u16::try_from(remaining.as_millis().max(1)).unwrap_or(u16::MAX);
            let poll_fd = self
                .private_nonblock
                .as_ref()
                .map_or_else(|| self.file.as_fd(), |nb| nb.as_fd());
            let mut fds = [PollFd::new(poll_fd, PollFlags::POLLOUT)];
            match poll(&mut fds, PollTimeout::from(ms)) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out writing {}", self.label),
                    ));
                }
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(std::io::Error::from(e)),
            }
            let revents = fds[0].revents().unwrap_or(PollFlags::empty());
            let darwin_char_dev_nval = {
                use std::os::unix::fs::FileTypeExt as _;
                revents == PollFlags::POLLNVAL
                    && self
                        .file
                        .metadata()
                        .ok()
                        .is_some_and(|m| m.file_type().is_char_device())
            };
            if !darwin_char_dev_nval
                && revents.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL)
                && !revents.contains(PollFlags::POLLOUT)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    format!(
                        "{} descriptor became unwritable (broken pipe or error)",
                        self.label
                    ),
                ));
            }
            let chunk = buf.len().min(PIPE_CHUNK);
            let write_result = match self.private_nonblock.as_mut() {
                Some(nb) => nb.write(&buf[..chunk]),
                None => {
                    if self.worker.is_none() {
                        self.worker = self
                            .file
                            .try_clone()
                            .ok()
                            .and_then(|f| InterruptibleWriteWorker::new(f, self.label).ok());
                    }
                    match self.worker.as_mut() {
                        Some(worker) => {
                            let res = worker.write_chunk(&buf[..chunk], self.deadline, self.label);
                            if matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut) {
                                self.worker = None;
                            }
                            res
                        }
                        None => write_once_interruptible(
                            self.file,
                            &buf[..chunk],
                            self.deadline,
                            self.label,
                        ),
                    }
                }
            };
            match write_result {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        format!("{} descriptor accepted zero bytes", self.label),
                    ));
                }
                Ok(n) => return Ok(n),
                Err(e)
                    if e.kind() == std::io::ErrorKind::Interrupted
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Pre-opened `stdout` handle that bounds non-regular Unix descriptors (pipes, FIFOs, sockets,
/// terminals) with [`DeadlineWriter`] so a stalled reader never hangs credential delivery after a
/// committed `keys create` or `keys rotate`.
///
/// Preparing the handle before calling the gateway avoids any post-commit descriptor-duplication
/// failure (such as `EMFILE`) after a mutation has already been committed.
struct BoundedStdout {
    #[cfg(unix)]
    non_regular: Option<std::fs::File>,
    #[cfg(windows)]
    non_disk: bool,
}

#[cfg(windows)]
fn windows_stdout_file_type(handle: *mut std::ffi::c_void) -> (u32, bool) {
    const FILE_TYPE_CHAR: u32 = 0x0002;
    #[allow(unsafe_code)]
    extern "system" {
        fn GetFileType(h_file: *mut std::ffi::c_void) -> u32;
        fn GetConsoleMode(h_console_handle: *mut std::ffi::c_void, lp_mode: *mut u32) -> i32;
    }
    #[allow(unsafe_code)]
    let ftype = unsafe { GetFileType(handle) };
    let is_console = if ftype == FILE_TYPE_CHAR {
        let mut mode: u32 = 0;
        #[allow(unsafe_code)]
        unsafe {
            GetConsoleMode(handle, &mut mode) != 0
        }
    } else {
        false
    };
    (ftype, is_console)
}

impl BoundedStdout {
    fn prepare(stdout_holds_secret: bool) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            let stdout = std::io::stdout();
            Self::prepare_fd(stdout.as_fd(), stdout_holds_secret)
        }
        #[cfg(windows)]
        {
            const FILE_TYPE_UNKNOWN: u32 = 0x0000;
            const FILE_TYPE_DISK: u32 = 0x0001;
            const FILE_TYPE_CHAR: u32 = 0x0002;
            use std::os::windows::io::AsRawHandle as _;
            let handle = std::io::stdout().as_raw_handle();
            let attached = !handle.is_null() && handle != (-1isize as *mut std::ffi::c_void);
            if stdout_holds_secret {
                anyhow::ensure!(
                    attached,
                    "stdout has no attached handle: refusing to discard once-shown credential (pass --output-secret-to <PATH>)"
                );
                let (ftype, is_console) = windows_stdout_file_type(handle);
                anyhow::ensure!(
                    ftype != FILE_TYPE_UNKNOWN && (ftype != FILE_TYPE_CHAR || is_console),
                    "stdout is a non-console character device (e.g. NUL): refusing to discard once-shown credential (pass --output-secret-to <PATH>)"
                );
            }
            let non_disk = attached && windows_stdout_file_type(handle).0 != FILE_TYPE_DISK;
            Ok(Self { non_disk })
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            let _ = stdout_holds_secret;
            Ok(Self {})
        }
    }

    #[cfg(unix)]
    fn prepare_fd(fd: std::os::fd::BorrowedFd<'_>, stdout_holds_secret: bool) -> Result<Self> {
        use nix::fcntl::{fcntl, FcntlArg, OFlag};
        use std::os::fd::AsRawFd as _;
        let owned = fd
            .try_clone_to_owned()
            .context("duplicating stdout descriptor")?;
        let flags = OFlag::from_bits_retain(
            fcntl(owned.as_raw_fd(), FcntlArg::F_GETFL)
                .context("checking stdout descriptor flags")?,
        );
        anyhow::ensure!(
            (flags & OFlag::O_ACCMODE) == OFlag::O_WRONLY
                || (flags & OFlag::O_ACCMODE) == OFlag::O_RDWR,
            "stdout descriptor is not writable"
        );
        let file = std::fs::File::from(owned);
        let meta = file.metadata().ok();
        if stdout_holds_secret {
            if let Some(m) = meta.as_ref() {
                check_writable_secret_fd(&file, m, "stdout")?;
            }
        }
        let non_regular = if meta.is_some_and(|m| m.is_file()) {
            None
        } else {
            Some(file)
        };
        Ok(Self { non_regular })
    }

    fn with_writer<R>(mut self, f: impl FnOnce(&mut dyn Write) -> Result<R>) -> Result<R> {
        #[cfg(unix)]
        if let Some(file) = self.non_regular.as_mut() {
            let mut bounded = DeadlineWriter::new(
                file,
                std::time::Instant::now() + INHERITED_SINK_WRITE_TIMEOUT,
                "stdout",
            );
            let mut buffered = ZeroizingBufWriter::new(&mut bounded);
            let result = f(&mut buffered)?;
            buffered.flush()?;
            return Ok(result);
        }
        #[cfg(windows)]
        if self.non_disk {
            // Note: on Windows a synchronous `WriteFile` blocked on a stalled pipe cannot be
            // interrupted safely from a pure-std worker without Win32 `CancelSynchronousIo`, so a
            // timed-out write reports `UNDELIVERED_CREDENTIAL` (which instructs the operator to
            // inspect gateway state rather than retry blindly). Checking a shared `cancelled` flag
            // before acquiring stdout/writing prevents a queued worker from starting a late write
            // after the caller has already timed out.
            struct WindowsBoundedStdout {
                deadline: std::time::Instant,
                cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
            }
            impl Write for WindowsBoundedStdout {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    if buf.is_empty() {
                        return Ok(0);
                    }
                    let Some(rem) = self
                        .deadline
                        .checked_duration_since(std::time::Instant::now())
                    else {
                        self.cancelled
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out writing stdout",
                        ));
                    };
                    let owned = Zeroizing::new(buf.to_vec());
                    let len = owned.len();
                    let cancelled = std::sync::Arc::clone(&self.cancelled);
                    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<()>>(1);
                    std::thread::spawn(move || {
                        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                            return;
                        }
                        let mut lock = std::io::stdout().lock();
                        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                            return;
                        }
                        let res = lock.write_all(&owned);
                        let _ = tx.send(res);
                    });
                    match rx.recv_timeout(rem) {
                        Ok(Ok(())) => Ok(len),
                        Ok(Err(e)) => Err(e),
                        Err(_) => {
                            self.cancelled
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "timed out writing stdout",
                            ))
                        }
                    }
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    let Some(rem) = self
                        .deadline
                        .checked_duration_since(std::time::Instant::now())
                    else {
                        self.cancelled
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out flushing stdout",
                        ));
                    };
                    let cancelled = std::sync::Arc::clone(&self.cancelled);
                    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<()>>(1);
                    std::thread::spawn(move || {
                        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                            return;
                        }
                        let mut lock = std::io::stdout().lock();
                        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                            return;
                        }
                        let _ = tx.send(lock.flush());
                    });
                    match rx.recv_timeout(rem) {
                        Ok(res) => res,
                        Err(_) => {
                            self.cancelled
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "timed out flushing stdout",
                            ))
                        }
                    }
                }
            }
            let mut bounded = WindowsBoundedStdout {
                deadline: std::time::Instant::now() + INHERITED_SINK_WRITE_TIMEOUT,
                cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            let mut buffered = ZeroizingBufWriter::new(&mut bounded);
            let result = f(&mut buffered)?;
            buffered.flush()?;
            return Ok(result);
        }
        let mut lock = std::io::stdout().lock();
        f(&mut lock)
    }
}

/// Write pre-formatted diagnostic bytes to `stderr`, bounding non-regular Unix descriptors (such as
/// a stalled `/dev/fd/2` pipe shared with `--output-secret-to`) so diagnostics never hang `exit(1)`.
fn write_stderr_bytes_bounded(data: Zeroizing<Vec<u8>>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        let stderr = std::io::stderr();
        let owned = stderr
            .as_fd()
            .try_clone_to_owned()
            .context("duplicating stderr descriptor")?;
        let file = std::fs::File::from(owned);
        write_bytes_to_fd_bounded(&file, &data, STDERR_DIAGNOSTIC_TIMEOUT, "stderr")
    }
    #[cfg(not(unix))]
    {
        let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<()>>(1);
        std::thread::spawn(move || {
            let mut lock = std::io::stderr().lock();
            let res = lock.write_all(&data).and_then(|()| lock.flush());
            let _ = tx.send(res);
        });
        match rx.recv_timeout(STDERR_DIAGNOSTIC_TIMEOUT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e).context("writing stderr diagnostic"),
            Err(_) => anyhow::bail!("timed out writing stderr diagnostic"),
        }
    }
}

/// Write a sanitized terminal line to `stderr` with a bounded deadline on non-regular Unix fds.
fn write_stderr_line_bounded(args: std::fmt::Arguments<'_>) -> Result<()> {
    let mut buf = Zeroizing::new(Vec::with_capacity(256));
    write_terminal_line(&mut *buf, args).context("formatting stderr diagnostic")?;
    write_stderr_bytes_bounded(buf)
}

#[cfg(unix)]
fn write_bytes_to_fd_bounded(
    file: &std::fs::File,
    data: &[u8],
    timeout: std::time::Duration,
    label: &'static str,
) -> Result<()> {
    let mut handle = file
        .try_clone()
        .with_context(|| format!("duplicating {label} descriptor"))?;
    if handle.metadata().map(|m| m.is_file()).unwrap_or(false) {
        handle
            .write_all(data)
            .with_context(|| format!("writing {label}"))?;
        return Ok(());
    }
    let mut bounded = DeadlineWriter::new(&mut handle, std::time::Instant::now() + timeout, label);
    bounded
        .write_all(data)
        .with_context(|| format!("writing {label}"))
}

fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(values) => values.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(values) => values.values_mut().for_each(wipe_json),
        _ => {}
    }
}

/// The `--json` rendering with the credential fields dropped (they went to the secret sink).
fn json_without_secrets<T: serde::Serialize>(view: &T) -> Result<serde_json::Value> {
    let mut v = serde_json::to_value(view)?;
    if let Some(o) = v.as_object_mut() {
        for k in SECRET_FIELDS {
            if let Some(mut value) = o.remove(k) {
                wipe_json(&mut value);
            }
        }
    }
    Ok(v)
}

fn write_credential_line(
    out: &mut dyn Write,
    secret_path: Option<&Path>,
    prefix: &str,
    credential: &Secret,
    suffix: &str,
) -> std::io::Result<()> {
    match secret_path {
        Some(path) => write_terminal_line(
            out,
            format_args!("{prefix}(written to {}){suffix}", path.display()),
        ),
        None => write_terminal_line(out, format_args!("{prefix}{}{suffix}", credential.expose())),
    }
}

/// A parsed mint or rotate view whose strings are wiped on drop.
struct CredentialDocument(serde_json::Value);

impl Drop for CredentialDocument {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}

impl CredentialDocument {
    fn id(&self) -> Option<&str> {
        self.0.get("id")?.as_str()
    }

    fn is_rotated(&self) -> bool {
        self.0.get("rotation").is_some_and(|r| !r.is_null())
    }

    fn generation(&self) -> Option<u128> {
        parse_decimal_u128(self.0.get("rotation")?.get("generation")?.as_str()?)
    }

    /// The named credential field; the views spell "none" as absent, `null`, `""` or `[]`.
    fn credential(&self, field: &str) -> Option<&serde_json::Value> {
        self.0.get(field).filter(|value| match value {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.is_empty(),
            serde_json::Value::Array(items) => !items.is_empty(),
            _ => true,
        })
    }

    fn holds_same_credentials(&self, other: &Self) -> bool {
        SECRET_FIELDS
            .iter()
            .all(|field| self.credential(field) == other.credential(field))
    }
}

/// Refuse to replace the credential at the target: the incoming response goes to a private
/// recovery file, and a failure to write that file is reported after the refusal.
fn refuse_overwrite<T: serde::Serialize>(
    sink: &mut SecretSink<'_>,
    view: &T,
    tag: &str,
    refusal: &str,
) -> anyhow::Error {
    let target = sink.path;
    match sink.write_recovery(view, tag) {
        Ok(Some(recovery_path)) => anyhow::anyhow!(
            "{refusal}; preserved newer credential at {} and wrote stale replay to {}",
            target.display(),
            recovery_path.display()
        ),
        Ok(None) => anyhow::anyhow!("{refusal}"),
        Err(e) => anyhow::anyhow!(
            "{refusal}; preserved newer credential at {}; {RECOVERY_WRITE_FAILED}: {e:#}",
            target.display()
        ),
    }
}

/// Save a minted key to the secret sink. A mint is the first credential a key id ever has, so a
/// target already holding a rotated or different credential for the same id is newer than this
/// replayed response and is kept.
fn save_created_credential<'a>(
    created: &CreatedKeyView,
    secret_to: Option<&mut SecretSink<'a>>,
    idempotency_key: Option<&str>,
) -> Result<Option<&'a Path>> {
    let Some(sink) = secret_to else {
        return Ok(None);
    };
    if let Some(existing) = sink.read_existing_credential() {
        if existing.id() == Some(created.id.as_str()) {
            let incoming = serde_json::to_value(created)
                .map(CredentialDocument)
                .with_context(|| undelivered_credential_context(idempotency_key))?;
            if existing.is_rotated() || !existing.holds_same_credentials(&incoming) {
                let refusal = format!(
                    "refusing to overwrite the credential for key {} at {} with a replayed key creation response",
                    created.id,
                    sink.path.display()
                );
                return Err(refuse_overwrite(sink, created, "stale-create", &refusal));
            }
        }
    }
    save_credential(created, Some(sink), idempotency_key)
}

/// Save `view` to the secret sink, if any. A failure says the change is already committed.
fn save_credential<'a, T: serde::Serialize>(
    view: &T,
    secret_to: Option<&mut SecretSink<'a>>,
    idempotency_key: Option<&str>,
) -> Result<Option<&'a Path>> {
    match secret_to {
        Some(sink) => {
            sink.write(view)
                .with_context(|| undelivered_credential_context(idempotency_key))?;
            Ok(Some(sink.path))
        }
        None => Ok(None),
    }
}

/// Save a rotated key to the secret sink, refusing to overwrite a newer rotation generation for
/// the same key under the exclusive writer lock (H1). Stale replays are preserved in a separate
/// private recovery file so the current credential is never clobbered.
fn save_rotated_credential<'a>(
    rotated: &client::RotatedKeyView,
    secret_to: Option<&mut SecretSink<'a>>,
    idempotency_key: Option<&str>,
) -> Result<Option<&'a Path>> {
    let Some(sink) = secret_to else {
        return Ok(None);
    };
    let incoming_gen = rotated
        .rotation
        .as_ref()
        .and_then(|rot| parse_decimal_u128(&rot.generation));
    if let Some(existing) = sink.read_existing_credential() {
        if existing.id() == Some(rotated.id.as_str()) {
            if let Some(existing_gen) = existing.generation() {
                let id = &rotated.id;
                let target = sink.path.display();
                match incoming_gen {
                    Some(new_gen) if new_gen < existing_gen => {
                        let refusal = format!(
                            "refusing to overwrite newer rotation generation {existing_gen} for key {id} at {target} with older replayed generation {new_gen}"
                        );
                        let tag = format!("stale-gen-{new_gen}");
                        return Err(refuse_overwrite(sink, rotated, &tag, &refusal));
                    }
                    None => {
                        let refusal = format!(
                            "refusing to overwrite rotation generation {existing_gen} for key {id} at {target} with a response missing rotation generation"
                        );
                        let tag = "stale-unknown-gen";
                        return Err(refuse_overwrite(sink, rotated, tag, &refusal));
                    }
                    _ => {}
                }
            }
        }
    }
    save_credential(rotated, Some(sink), idempotency_key)
}

/// Context for a failed summary: undelivered unless the credential was already saved.
fn summary_failure(
    error: anyhow::Error,
    saved: Option<&Path>,
    idempotency_key: Option<&str>,
) -> anyhow::Error {
    match saved {
        None => error.context(undelivered_credential_context(idempotency_key)),
        Some(path) => error.context(SummaryOutputFailed(path.to_path_buf())),
    }
}

/// Marks an error where the credential was delivered and only the summary was lost.
#[derive(Debug)]
struct SummaryOutputFailed(std::path::PathBuf);

impl std::fmt::Display for SummaryOutputFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the gateway committed the change and the credential was written to {}; only the \
             summary output failed",
            self.0.display()
        )
    }
}

/// Deliver a minted key's view; a delivery failure says the mint is already committed.
#[cfg(test)]
fn render_created(
    created: &CreatedKeyView,
    json: bool,
    secret_to: Option<&mut SecretSink<'_>>,
    out: &mut dyn Write,
) -> Result<()> {
    let shared = secret_to.as_ref().is_some_and(|s| s.shares_stdout);
    let saved = save_created_credential(created, secret_to, None)?;
    if shared {
        return Ok(());
    }
    write_created(created, json, saved, out)
        .and_then(|()| out.flush().map_err(Into::into))
        .map_err(|e| summary_failure(e, saved, None))
}

fn write_created(
    created: &CreatedKeyView,
    json: bool,
    secret_path: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    if json {
        return match secret_path {
            None => write_json(created, out),
            Some(_) => write_json(&json_without_secrets(created)?, out),
        };
    }
    write_terminal_line(
        out,
        format_args!("created key {} ({})", created.id, created.name),
    )?;
    if let Some(g) = &created.group {
        let note = if created.group_provisioned {
            "  (auto-provisioned)"
        } else {
            ""
        };
        write_terminal_line(out, format_args!("  group: {g}{note}"))?;
    }
    match created.expires_at {
        Some(exp) => writeln!(out, "  expires_at: {exp} (unix seconds)")?,
        None => writeln!(out, "  expires_at: unavailable (omitted by gateway)")?,
    }
    writeln!(out)?;
    writeln!(
        out,
        "  ┌─────────────────────────────────────────────────────────────┐"
    )?;
    writeln!(
        out,
        "  │  TOKEN (shown once — store it now, it cannot be retrieved)  │"
    )?;
    writeln!(
        out,
        "  └─────────────────────────────────────────────────────────────┘"
    )?;
    // An AWS-only mint (accepted by `create_key`) has no signed token to show or store.
    if !created.token.expose().is_empty() {
        write_credential_line(out, secret_path, "  token: ", &created.token, "")?;
    }
    if let Some(id) = &created.aws_access_key_id {
        write_terminal_line(out, format_args!("  aws_access_key_id:     {id}"))?;
    }
    if let Some(sk) = &created.aws_secret_access_key {
        write_credential_line(
            out,
            secret_path,
            "  aws_secret_access_key: ",
            sk,
            "  (shown once)",
        )?;
    }
    for cred in &created.issued {
        write_terminal_line(
            out,
            format_args!("  issued ({}) public_id: {}", cred.kind, cred.public_id),
        )?;
        let prefix = format!("  issued ({}) secret:    ", cred.kind);
        write_credential_line(out, secret_path, &prefix, &cred.secret, "  (shown once)")?;
    }
    Ok(())
}

fn write_key_view(k: &KeyView, json: bool, out: &mut dyn Write) -> Result<()> {
    if json {
        return write_json(k, out);
    }
    write_terminal_line(out, format_args!("key {} ({})", k.id, k.name))?;
    write_terminal_line(
        out,
        format_args!(
            "  state:      {}",
            if k.state.is_empty() { "-" } else { &k.state }
        ),
    )?;
    write_terminal_line(out, format_args!("  enabled:    {}", k.enabled))?;
    if let Some(exp) = k.expires_at {
        write_terminal_line(out, format_args!("  expires_at: {exp} (unix seconds)"))?;
    }
    if let Some(aud) = k.aud.as_deref().filter(|s| !s.is_empty()) {
        write_terminal_line(out, format_args!("  aud:        {aud}"))?;
    }
    write_terminal_line(
        out,
        format_args!("  group:      {}", k.group.as_deref().unwrap_or("(none)")),
    )?;
    let has_passthrough = k
        .allow_caller_credential
        .as_deref()
        .is_some_and(|list| !list.is_empty());
    let has_admin = k.admin.is_some();
    if k.grants.is_empty() && !has_passthrough && !has_admin {
        write_terminal_line(out, format_args!("  grants:     (none)"))?;
    } else {
        if let Some(admin) = &k.admin {
            if admin.verbs_all {
                write_terminal_line(
                    out,
                    format_args!("  admin:      {} (all verbs)", admin.scope),
                )?;
            } else if admin.verbs.is_empty() {
                write_terminal_line(
                    out,
                    format_args!("  admin:      {} (no verbs)", admin.scope),
                )?;
            } else {
                write_terminal_line(
                    out,
                    format_args!(
                        "  admin:      {} ({})",
                        admin.scope,
                        CommaList(&admin.verbs)
                    ),
                )?;
            }
        }
        for (field, items) in k.grants.iter() {
            match items.as_deref() {
                None | Some([]) => {
                    write_terminal_line(out, format_args!("  {field}: (none)"))?;
                }
                Some(list) if list.len() == 1 && list[0] == "*" => {
                    write_terminal_line(out, format_args!("  {field}: * (all)"))?;
                }
                Some(list) => {
                    write_terminal_line(out, format_args!("  {field}: {}", CommaList(list)))?;
                }
            }
        }
        if let Some(list) = k.allow_caller_credential.as_deref() {
            match list {
                [] => {
                    write_terminal_line(out, format_args!("  allow_caller_credential: (none)"))?;
                }
                [single] if single == "*" => {
                    write_terminal_line(out, format_args!("  allow_caller_credential: * (all)"))?;
                }
                items => {
                    write_terminal_line(
                        out,
                        format_args!("  allow_caller_credential: {}", CommaList(items)),
                    )?;
                }
            }
        }
    }
    write_terminal_line(out, format_args!("  created_at: {}", k.created_at))?;
    if let Some(etag) = &k.etag {
        write_terminal_line(out, format_args!("  etag:       {etag}"))?;
    }
    if !k.labels.is_empty() {
        write_terminal_line(out, format_args!("  labels:     {}", KeyLabels(&k.labels)))?;
    }
    Ok(())
}

fn cmd_keys_get(c: &Client, id: &str, json: bool) -> Result<()> {
    let k: KeyView = c.get_key(id)?;
    write_key_view(&k, json, &mut std::io::stdout().lock())
}

fn cmd_keys_rotate(c: &Client, id: &str, json: bool, secret_to: Option<&Path>) -> Result<()> {
    let mut sink = secret_to.map(SecretSink::open).transpose()?;
    let shared_stdout = sink.as_ref().is_some_and(|s| s.shares_stdout);
    let summary_out = if shared_stdout {
        None
    } else {
        Some(BoundedStdout::prepare(sink.is_none())?)
    };
    let idempotency_key = c.idempotency_key();
    let rotated = match c.rotate_key(id) {
        Ok(rotated) => rotated,
        Err(err) => {
            if let Some(rec) = err.downcast_ref::<client::RecoveredMutationError>() {
                if let client::MutationRecovery::Rotated(rotated) = &rec.recovery {
                    if let Some(s) = sink.as_mut() {
                        match s.write_recovery(rotated, "unconfirmed") {
                            Ok(Some(recovery_path)) => anyhow::bail!(
                                "{err}; recovered response written to private file {}",
                                recovery_path.display()
                            ),
                            Ok(None) => {}
                            Err(e) => anyhow::bail!("{err}; {RECOVERY_WRITE_FAILED}: {e:#}"),
                        }
                    }
                }
            }
            return Err(err);
        }
    };
    let saved = save_rotated_credential(&rotated, sink.as_mut(), idempotency_key)?;
    match summary_out {
        None => Ok(()),
        Some(out) => out
            .with_writer(|w| {
                write_rotated(&rotated, json, saved, w).and_then(|()| w.flush().map_err(Into::into))
            })
            .map_err(|e| summary_failure(e, saved, idempotency_key)),
    }
}

/// Deliver a rotated key's view; a delivery failure says the rotation is already committed.
#[cfg(test)]
fn render_rotated(
    rotated: &RotatedKeyView,
    json: bool,
    secret_to: Option<&mut SecretSink<'_>>,
    out: &mut dyn Write,
) -> Result<()> {
    let shared = secret_to.as_ref().is_some_and(|s| s.shares_stdout);
    let saved = save_rotated_credential(rotated, secret_to, None)?;
    if shared {
        return Ok(());
    }
    write_rotated(rotated, json, saved, out)
        .and_then(|()| out.flush().map_err(Into::into))
        .map_err(|e| summary_failure(e, saved, None))
}

fn write_rotated(
    rotated: &RotatedKeyView,
    json: bool,
    secret_path: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    if json {
        return match secret_path {
            None => write_json(rotated, out),
            Some(_) => write_json(&json_without_secrets(rotated)?, out),
        };
    }
    write_terminal_line(
        out,
        format_args!("rotated key {} ({})", rotated.id, rotated.name),
    )?;
    if rotated.state == "revoked" {
        write_terminal_line(
            out,
            format_args!(
                "warning: key is permanently revoked (enabled: {}) — the new credential cannot be used",
                rotated.enabled
            ),
        )?;
    } else if !rotated.state.is_empty() && (rotated.state != "active" || !rotated.enabled) {
        write_terminal_line(
            out,
            format_args!(
                "warning: key remains {} (enabled: {}) — the new credential cannot be used until the key is active and enabled",
                rotated.state, rotated.enabled
            ),
        )?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "  ┌─────────────────────────────────────────────────────────────────┐"
    )?;
    writeln!(
        out,
        "  │  NEW CREDENTIAL (shown once — the old one no longer resolves)  │"
    )?;
    writeln!(
        out,
        "  └─────────────────────────────────────────────────────────────────┘"
    )?;
    if let Some(t) = rotated.token.as_ref().filter(|t| !t.expose().is_empty()) {
        write_credential_line(out, secret_path, "  token: ", t, "")?;
        if let Some(exp) = rotated.expires_at {
            writeln!(out, "  expires_at: {exp} (unix seconds)")?;
        }
    }
    if let Some(s) = rotated.secret.as_ref().filter(|s| !s.expose().is_empty()) {
        write_credential_line(out, secret_path, "  secret: ", s, "")?;
    }
    Ok(())
}

fn cmd_keys_revoke(c: &Client, id: &str, json: bool) -> Result<()> {
    let summary_out = BoundedStdout::prepare(false)?;
    let v = c.revoke_key(id)?;
    summary_out
        .with_writer(|out| {
            if json {
                return write_json(&v, out);
            }
            write_terminal_line(
                out,
                format_args!(
                    "revoked key {} (denylisted; the record remains for audit)",
                    v.revoked
                ),
            )?;
            Ok(())
        })
        .context(
            "the gateway acknowledged key revocation, but summary output failed; inspect gateway state before retrying",
        )
}

fn cmd_keys_delete(c: &Client, id: &str, json: bool) -> Result<()> {
    let summary_out = BoundedStdout::prepare(false)?;
    c.delete_key(id)?;
    summary_out
        .with_writer(|out| {
            if json {
                return write_json(&serde_json::json!({"deleted": id}), out);
            }
            write_terminal_line(
                out,
                format_args!("deleted key {id} (revoked and tombstoned)"),
            )?;
            Ok(())
        })
        .context(
            "the gateway acknowledged key deletion, but summary output failed; inspect gateway state before retrying",
        )
}

fn cmd_plugins_list(c: &Client, plugin_type: &str, a: &ListPageArgs, json: bool) -> Result<()> {
    let query = ListPageQuery {
        limit: a.limit,
        cursor: a.cursor.as_deref(),
    };
    let page = if a.all {
        c.list_plugins_all(plugin_type, &query)?
    } else {
        c.list_plugins_with(plugin_type, &query)?
    };
    if json {
        return print_json(&page);
    }
    if page.items.is_empty() {
        if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
            human_println!(
                "(no {plugin_type} plugins on this page; pass --cursor {next} for the next page, or --all to fetch all pages)"
            );
        } else {
            human_println!("no {plugin_type} plugins");
        }
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    write_plugin_rows(&page.items, &mut out)?;
    if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
        write_terminal_line(
            &mut out,
            format_args!(
                "(more {plugin_type} plugins available; pass --cursor {next} for the next page, or --all to fetch all pages)"
            ),
        )?;
    }
    Ok(())
}

fn write_plugin_rows(items: &[PluginView], out: &mut dyn Write) -> Result<()> {
    write_terminal_line(
        out,
        format_args!(
            "{:<20} {:<7} {:<12} {:<8} {:<7} {:<10} {:<10} FILE",
            "NAME", "TYPE", "LOADER", "ACTIVE", "VALID", "VERSION", "TRUST"
        ),
    )?;
    for p in items {
        let valid_cell = match p.valid {
            Some(true) => "true",
            Some(false) => "false",
            None => "-",
        };
        let file_cell = match p.error.as_deref().filter(|e| !e.is_empty()) {
            Some(err) => format!("{} (error: {err})", p.file.as_deref().unwrap_or("-")),
            None => p.file.as_deref().unwrap_or("-").to_string(),
        };
        write_terminal_line(
            out,
            format_args!(
                "{:<20} {:<7} {:<12} {:<8} {:<7} {:<10} {:<10} {}",
                truncate(&p.name, 20),
                p.plugin_type,
                p.loader,
                opt(p.active),
                valid_cell,
                p.version.as_deref().unwrap_or("-"),
                p.trust
                    .as_ref()
                    .map(client::PluginTrust::verdict)
                    .unwrap_or("-"),
                file_cell,
            ),
        )?;
    }
    Ok(())
}

/// The streamed install/inspect body; `file` defaults to the tarball's basename.
fn plugin_body(tarball: &Path, file: Option<&str>) -> Result<Vec<u8>> {
    let file = file.or_else(|| tarball.file_name().and_then(|f| f.to_str()));
    client::plugin_upload_body(tarball, file, MAX_PLUGIN_TARBALL_BYTES, "plugin tarball")
}

fn cmd_plugins_install(
    c: &Client,
    tarball: &std::path::Path,
    file: Option<&str>,
    json: bool,
) -> Result<()> {
    let body = plugin_body(tarball, file)?;
    let summary_out = BoundedStdout::prepare(false)?;
    let installed = c.install_plugin(body)?;
    summary_out
        .with_writer(|out| {
            if json {
                return write_json(&installed, out);
            }
            write_terminal_line(
                out,
                format_args!(
                    "installed {} (plugin {} v{}, trust: {})",
                    installed.file,
                    installed.name,
                    installed.version.as_deref().unwrap_or("?"),
                    installed.trust,
                ),
            )?;
            if !installed.note.is_empty() {
                write_terminal_line(out, format_args!("note: {}", installed.note))?;
            }
            Ok(())
        })
        .context(
            "the gateway acknowledged plugin installation, but summary output failed; inspect gateway state before retrying",
        )
}

fn cmd_plugins_inspect(
    c: &Client,
    tarball: &std::path::Path,
    file: Option<&str>,
    json: bool,
) -> Result<()> {
    let preview = c.inspect_plugin(plugin_body(tarball, file)?)?;
    if json {
        return print_json(&preview);
    }
    human_println!(
        "plugin {} v{} (kind: {}, trust: {})",
        preview.name,
        preview.version.as_deref().unwrap_or("?"),
        preview.kind.as_deref().unwrap_or("-"),
        preview.trust,
    );
    human_println!(
        "  restart required (default): {}",
        opt(preview.restart_required_default)
    );
    human_println!(
        "  settings schema: {}",
        if preview.schema.is_some() {
            "present (pass --json to print the full schema)"
        } else {
            "(none)"
        }
    );
    if let Some(err) = &preview.schema_error {
        human_println!("  schema error: {err}");
    }
    human_println!("(preview only — nothing was installed)");
    Ok(())
}

fn cmd_plugins_reload(c: &Client, json: bool) -> Result<()> {
    let summary_out = BoundedStdout::prepare(false)?;
    let v = c.reload_plugins()?;
    summary_out
        .with_writer(|out| {
            if json {
                return write_json(&v, out);
            }
            if v.plugins.is_empty() {
                write_terminal_line(
                    out,
                    format_args!("no dynamic-library plugins in the plugins directory"),
                )?;
            } else {
                write_plugin_rows(&v.plugins, out)?;
            }
            if !v.note.is_empty() {
                write_terminal_line(out, format_args!("note: {}", v.note))?;
            }
            Ok(())
        })
        .context(
            "the gateway acknowledged plugin reload, but summary output failed; inspect gateway state before retrying",
        )
}

fn cmd_hooks_list(c: &Client, a: &ListPageArgs, json: bool) -> Result<()> {
    let query = ListPageQuery {
        limit: a.limit,
        cursor: a.cursor.as_deref(),
    };
    let page = if a.all {
        c.list_hooks_all(&query)?
    } else {
        c.list_hooks_with(&query)?
    };
    if json {
        return print_json(&page);
    }
    if page.items.is_empty() {
        if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
            human_println!(
                "(no hooks on this page; pass --cursor {next} for the next page, or --all to fetch all pages)"
            );
        } else {
            human_println!("no hooks registered");
        }
        return Ok(());
    }
    human_println!(
        "{:<20} {:<6} {:<9} {:<8} {:<7} TARGET",
        "NAME",
        "KIND",
        "TRANSPORT",
        "PROMPT",
        "GLOBAL"
    );
    for h in &page.items {
        human_println!(
            "{:<20} {:<6} {:<9} {:<8} {:<7} {}",
            truncate(&h.name, 20),
            h.kind,
            h.transport.kind,
            h.prompt,
            h.global,
            h.transport.target.as_deref().unwrap_or("-"),
        );
    }
    if let Some(next) = page.next_cursor.as_deref().filter(|s| !s.is_empty()) {
        human_println!(
            "(more hooks available; pass --cursor {next} for the next page, or --all to fetch all pages)"
        );
    }
    Ok(())
}

fn write_config_version(info: &InfoView, json: bool, out: &mut dyn Write) -> Result<()> {
    if let Some(generation) = info.config_generation {
        if json {
            return write_json(
                &serde_json::json!({
                    "config_generation": generation,
                    "config_digest": info.config_digest,
                }),
                out,
            );
        }
        write_terminal_line(out, format_args!("config generation: {generation}"))?;
        if let Some(digest) = &info.config_digest {
            write_terminal_line(out, format_args!("config digest:     {digest}"))?;
        }
        return Ok(());
    }
    let (Some(version), Some(persistence)) = (info.config_version, info.config_persistence) else {
        anyhow::bail!(
            "gateway /info response omitted both modern config_generation and legacy configuration metadata"
        );
    };
    if json {
        return write_json(
            &serde_json::json!({
                "config_version": version,
                "config_persistence": persistence,
            }),
            out,
        );
    }
    write_terminal_line(out, format_args!("config version: {version}"))?;
    write_terminal_line(
        out,
        format_args!(
            "persistence:    {}",
            if persistence {
                "on (durable across restart)"
            } else {
                "off (mutations locked)"
            }
        ),
    )?;
    Ok(())
}

fn cmd_config_version(c: &Client, json: bool) -> Result<()> {
    // config_generation (1.6.0, durable) / config_version + persistence (1.5.x) come from /info.
    let info = c.info()?;
    write_config_version(&info, json, &mut std::io::stdout().lock())
}

/// Single-pass O(n) check ensuring pretty-printing stays within linear output bounds (max nesting
/// depth 64 and at most 2x+4096 extra whitespace bytes). Deeply nested inputs fall back to
/// verbatim validated JSON so a 32 MiB response can never expand quadratically.
fn should_pretty_print_raw_json(input: &str) -> bool {
    const MAX_PRETTY_DEPTH: usize = 64;
    let bytes = input.as_bytes();
    let max_extra = bytes.len().saturating_mul(2).saturating_add(4096);
    let mut extra = 0usize;
    let mut depth = 0usize;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'{' | b'[' => {
                let open = bytes[i];
                let mut j = i + 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                let closing = if open == b'{' { b'}' } else { b']' };
                if j < bytes.len() && bytes[j] == closing {
                    i = j + 1;
                } else {
                    depth += 1;
                    if depth > MAX_PRETTY_DEPTH {
                        return false;
                    }
                    extra = extra.saturating_add(1 + depth * 2);
                    if extra > max_extra {
                        return false;
                    }
                    i += 1;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                extra = extra.saturating_add(1 + depth * 2);
                if extra > max_extra {
                    return false;
                }
                i += 1;
            }
            b',' => {
                extra = extra.saturating_add(1 + depth * 2);
                if extra > max_extra {
                    return false;
                }
                i += 1;
            }
            b':' => {
                extra = extra.saturating_add(1);
                if extra > max_extra {
                    return false;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    true
}

/// Write a UTF-8 JSON slice while JSON-escaping DEL (`U+007F`), C1 controls (`U+0080..=U+009F`),
/// and Unicode invisible/bidi format controls as `\uXXXX`, and normalizing raw `\r` whitespace to
/// a space so a terminal carriage return can never overwrite prior output. Valid RFC 8259 JSON
/// never contains those controls unescaped inside string literals (`\r` is only valid as whitespace
/// between tokens), so this preserves exact JSON semantics.
fn write_json_sanitized_str(s: &str, out: &mut dyn Write) -> std::io::Result<()> {
    let mut last = 0;
    for (idx, ch) in s.char_indices() {
        if ch == '\r' {
            if idx > last {
                out.write_all(&s.as_bytes()[last..idx])?;
            }
            out.write_all(b" ")?;
            last = idx + 1;
        } else if is_unsafe_json_terminal_char(ch) {
            if idx > last {
                out.write_all(&s.as_bytes()[last..idx])?;
            }
            let code = ch as u32;
            if code <= 0xffff {
                write!(out, "\\u{code:04x}")?;
            } else {
                // RFC 8259 encodes supplementary plane characters (> U+FFFF) as a UTF-16 surrogate pair.
                let mut units = [0u16; 2];
                for u in ch.encode_utf16(&mut units) {
                    write!(out, "\\u{u:04x}")?;
                }
            }
            last = idx + ch.len_utf8();
        }
    }
    if last < s.len() {
        out.write_all(&s.as_bytes()[last..])?;
    }
    Ok(())
}

/// Pretty-print an already-validated UTF-8 RFC 8259 JSON document without deserializing through
/// `serde_json::Value`, preserving opaque object keys (including `$serde_json::private::Number`)
/// and exact numeric tokens verbatim while writing contiguous slices. Falls back to compact
/// output if pretty-printing would exceed linear depth/size bounds.
fn write_pretty_raw_json(input: &str, out: &mut dyn Write) -> Result<()> {
    if !should_pretty_print_raw_json(input) {
        write_json_sanitized_str(input, out)?;
        if !input.ends_with('\n') {
            out.write_all(b"\n")?;
        }
        return Ok(());
    }
    fn write_indent(out: &mut dyn Write, depth: usize) -> std::io::Result<()> {
        const SPACES: &[u8] = b"                                ";
        let mut remaining = depth * 2;
        while remaining > 0 {
            let chunk = remaining.min(SPACES.len());
            out.write_all(&SPACES[..chunk])?;
            remaining -= chunk;
        }
        Ok(())
    }

    let bytes = input.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                write_json_sanitized_str(&input[start..i], out)?;
            }
            b'{' | b'[' => {
                let open = bytes[i];
                out.write_all(&[open])?;
                let mut j = i + 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                let closing = if open == b'{' { b'}' } else { b']' };
                if j < bytes.len() && bytes[j] == closing {
                    out.write_all(&[closing])?;
                    i = j + 1;
                } else {
                    depth += 1;
                    out.write_all(b"\n")?;
                    write_indent(out, depth)?;
                    i += 1;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                out.write_all(b"\n")?;
                write_indent(out, depth)?;
                out.write_all(&[bytes[i]])?;
                i += 1;
            }
            b',' => {
                out.write_all(b",\n")?;
                write_indent(out, depth)?;
                i += 1;
            }
            b':' => {
                out.write_all(b": ")?;
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t'
                            | b'\r'
                            | b'\n'
                            | b'"'
                            | b'{'
                            | b'}'
                            | b'['
                            | b']'
                            | b','
                            | b':'
                    )
                {
                    i += 1;
                }
                write_json_sanitized_str(&input[start..i], out)?;
            }
        }
    }
    out.write_all(b"\n")?;
    Ok(())
}

fn cmd_config_etag(c: &Client, json: bool) -> Result<()> {
    let etag = c.config_etag()?;
    if json {
        return print_json(&serde_json::json!({ "etag": etag }));
    }
    human_println!("{etag}");
    Ok(())
}

fn cmd_config_show(c: &Client) -> Result<()> {
    let cfg = c.config()?;
    // The effective config is a rich nested doc that may carry literal provider secrets;
    // pretty-print verbatim through a 64 KiB zeroizing buffer.
    let mut stdout = std::io::stdout().lock();
    let mut out = ZeroizingBufWriter::new(&mut stdout);
    write_pretty_raw_json(&cfg, &mut out)?;
    out.flush()?;
    Ok(())
}

fn cmd_config_apply(c: &Client, file: &std::path::Path, json: bool) -> Result<()> {
    let encoded = client::read_local(file, MAX_CONFIG_FILE_BYTES, "config file")?;
    // Validate UTF-8 and JSON syntax without building or re-serializing a serde_json::Value so
    // opaque objects (including keys colliding with serde_json's arbitrary_precision internals)
    // and exact numeric tokens are forwarded verbatim, and no extra copy of secrets is allocated.
    let text = std::str::from_utf8(&encoded)
        .with_context(|| format!("parsing {} as UTF-8 JSON", file.display()))?;
    serde_json::from_str::<serde::de::IgnoredAny>(text)
        .with_context(|| format!("parsing {} as JSON", file.display()))?;
    let summary_out = BoundedStdout::prepare(false)?;
    let outcome = c.config_apply_outcome(encoded)?;
    let current_info = if outcome.idempotent_replayed.is_some() && outcome.view.applied {
        c.info().ok()
    } else {
        None
    };
    deliver_config_apply_with_replay(
        &outcome.view,
        json,
        outcome.idempotent_replayed.as_deref(),
        current_info.as_ref(),
        summary_out,
    )
}

fn format_config_not_applied(resp: &client::ConfigApplyView) -> String {
    if resp.note.is_empty() {
        "gateway did NOT apply the config (applied=false)".to_string()
    } else {
        format!(
            "gateway did NOT apply the config (applied=false): {}",
            resp.note
        )
    }
}

#[cfg(test)]
fn deliver_config_apply(
    resp: &client::ConfigApplyView,
    json: bool,
    summary_out: BoundedStdout,
) -> Result<()> {
    deliver_config_apply_with_replay(resp, json, None, None, summary_out)
}

fn deliver_config_apply_with_replay(
    resp: &client::ConfigApplyView,
    json: bool,
    replayed_header: Option<&str>,
    current_info: Option<&client::InfoView>,
    summary_out: BoundedStdout,
) -> Result<()> {
    let not_applied = (!resp.applied).then(|| format_config_not_applied(resp));
    let is_replayed = replayed_header.is_some();
    if json {
        summary_out
            .with_writer(|out| {
                if !is_replayed {
                    return write_json(resp, out);
                }
                let mut value = serde_json::to_value(resp)?;
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("idempotent_replayed".into(), serde_json::json!(true));
                    if let Some(hdr) = replayed_header {
                        obj.insert("idempotent_replayed_header".into(), serde_json::json!(hdr));
                    }
                    obj.insert(
                        "historical_config_version".into(),
                        serde_json::json!(resp.config_version),
                    );
                    if let Some(info) = current_info {
                        if let Some(generation) = info.config_generation {
                            obj.insert(
                                "current_config_generation".into(),
                                serde_json::json!(generation),
                            );
                        }
                        if let Some(digest) = &info.config_digest {
                            obj.insert("current_config_digest".into(), serde_json::json!(digest));
                        }
                        if let Some(ver) = info.config_version {
                            obj.insert("current_config_version".into(), serde_json::json!(ver));
                        }
                    }
                }
                write_json(&value, out)
            })
            .with_context(|| match &not_applied {
                None => "the gateway applied the config, but its response could not be written; \
                         inspect gateway state before re-applying"
                    .to_string(),
                Some(msg) => format!("{msg} (and writing the config apply response failed)"),
            })?;
        if let Some(msg) = not_applied {
            anyhow::bail!("{msg}");
        }
    } else {
        // The server signals ACCEPTED-BUT-NOT-APPLIED in-band via `applied: false` on a 200 — a soft
        // failure the HTTP status alone doesn't convey. A scriptable caller (`... && echo ok`) must
        // see a nonzero exit here, not a "config applied" success line.
        if let Some(msg) = not_applied {
            anyhow::bail!("{msg}");
        }
        summary_out
            .with_writer(|out| {
                if is_replayed {
                    write_terminal_line(
                        out,
                        format_args!(
                            "config apply replayed (idempotent-replayed; no change applied by this retry) — original request recorded historical version {}",
                            resp.config_version
                        ),
                    )?;
                    if let Some(info) = current_info {
                        if let Some(generation) = info.config_generation {
                            write_terminal_line(
                                out,
                                format_args!("current config generation: {generation}"),
                            )?;
                            if let Some(digest) = &info.config_digest {
                                write_terminal_line(
                                    out,
                                    format_args!("current config digest:     {digest}"),
                                )?;
                            }
                        } else if let Some(ver) = info.config_version {
                            write_terminal_line(
                                out,
                                format_args!("current config version:    {ver}"),
                            )?;
                        }
                    } else {
                        write_terminal_line(
                            out,
                            format_args!(
                                "current config generation: unavailable (could not read GET /info)"
                            ),
                        )?;
                    }
                } else {
                    write_terminal_line(
                        out,
                        format_args!("config applied — now at version {}", resp.config_version),
                    )?;
                }
                if !resp.reload_to_apply.is_empty() {
                    write_terminal_line(
                        out,
                        format_args!(
                            "restart required to apply: {}",
                            CommaList(&resp.reload_to_apply)
                        ),
                    )?;
                }
                if !resp.note.is_empty() {
                    write_terminal_line(out, format_args!("note: {}", resp.note))?;
                }
                Ok(())
            })
            .context(
                "the gateway applied the config, but its response could not be written; \
                 inspect gateway state before re-applying",
            )?;
    }
    Ok(())
}

// ── small render helpers ─────────────────────────────────────────────────────────────────────

struct CommaList<'a>(&'a [String]);

impl std::fmt::Display for CommaList<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Some((first, rest)) = self.0.split_first() else {
            return f.write_str("(none)");
        };
        f.write_str(first)?;
        for item in rest {
            write!(f, ", {item}")?;
        }
        Ok(())
    }
}

struct KeyLabels<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Display for KeyLabels<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (key, value)) in self.0.iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{key}={value}")?;
        }
        Ok(())
    }
}

/// `v` rendered, or `-` when absent — a borrowed `Display` (no per-cell `String`). The value's
/// own `Display` applies the caller's width/alignment, as the `String` it replaces did.
struct Opt<T>(Option<T>);

impl<T: std::fmt::Display> std::fmt::Display for Opt<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(v) => v.fmt(f),
            None => f.pad("-"),
        }
    }
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> Opt<T> {
    Opt(v)
}

/// The longest cell [`Cell`] is asked to cut to; bounds its stack buffer (4 bytes per char).
const MAX_CELL_CHARS: usize = 32;

/// A table cell cut to at most `max` characters, the last an ellipsis when cut — rendered on the
/// stack so a row costs no allocation. Width/alignment apply to the cut text via `pad`.
struct Cell {
    buf: [u8; MAX_CELL_CHARS * 4],
    len: usize,
}

impl Cell {
    /// The characters of `chars`, which the caller knows number at most [`MAX_CELL_CHARS`].
    fn whole(chars: impl Iterator<Item = char>) -> Self {
        let mut cell = Self {
            buf: [0; MAX_CELL_CHARS * 4],
            len: 0,
        };
        for c in chars.take(MAX_CELL_CHARS) {
            cell.len += c.encode_utf8(&mut cell.buf[cell.len..]).len();
        }
        cell
    }

    /// Cut the character stream `chars` (already known to exceed `max`) to `max` characters.
    fn cut(chars: impl Iterator<Item = char>, max: usize) -> Self {
        let keep = max.min(MAX_CELL_CHARS).saturating_sub(1);
        Self::whole(chars.take(keep).chain(std::iter::once('…')))
    }

    fn as_str(&self) -> &str {
        // Only whole encoded characters are ever appended.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

/// `s` cut to at most `max` characters (see [`Cell`]); borrowed when it already fits.
struct Truncated<'a> {
    s: &'a str,
    max: usize,
}

impl std::fmt::Display for Truncated<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.s.chars().nth(self.max).is_none() {
            f.pad(self.s)
        } else {
            f.pad(Cell::cut(self.s.chars(), self.max).as_str())
        }
    }
}

fn truncate(s: &str, max: usize) -> Truncated<'_> {
    debug_assert!(max <= MAX_CELL_CHARS);
    Truncated { s, max }
}

struct HumanDuration(u64);

impl std::fmt::Display for HumanDuration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SECONDS_PER_MINUTE: u64 = 60;
        const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
        const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
        let secs = self.0;
        let days = secs / SECONDS_PER_DAY;
        let hours = (secs % SECONDS_PER_DAY) / SECONDS_PER_HOUR;
        let mins = (secs % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
        for (amount, unit) in [(days, 'd'), (hours, 'h'), (mins, 'm')] {
            if amount > 0 {
                write!(f, "{amount}{unit} ")?;
            }
        }
        write!(f, "{}s", secs % SECONDS_PER_MINUTE)
    }
}

#[cfg(test)]
#[path = "cli_logic_tests.rs"]
mod cli_logic_tests;
