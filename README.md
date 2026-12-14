# busbar-admin

A human-facing CLI for the [busbar](https://github.com/GetBusbar) gateway's **admin API**
(`/api/v1/admin`). It speaks the frozen v1 contract over HTTP/HTTPS with a thin, hand-rolled
client (no OpenAPI generator), so it's small and easy to extend.

The contract it targets is committed at [`openapi.json`](openapi.json) (busbar **1.6.0**, the core version pinned in [`.busbar-core`](.busbar-core)). Contract tests compare the client's
modeled fields with that document during `cargo test`. Release qualification also checks the
specification supplied by the paired core checkout, including shape changes that retain the same
version number.

## Install

From source (published later on crates.io / as a GitHub release + Homebrew tap):

```sh
cargo install --locked --path .
# FIPS mode (AWS-LC FIPS cryptographic module; mutually exclusive with default non-fips):
# cargo install --locked --path . --no-default-features --features fips
# or, once published:
# cargo install --locked busbar-admin
```

The default build uses software AWS-LC (`non-fips`) with hybrid post-quantum TLS key exchange
(`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` preferred in that order before
classical groups). Building with `--no-default-features --features fips` switches rustls and
`aws-lc-rs` to FIPS-approved suites and groups only (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
`X25519MLKEM768`, then P-384 and P-256; requires a C/CMake/Go toolchain for `aws-lc-fips-sys`).

Prebuilt binaries and Homebrew updates are published through the internal release pipeline.
GitHub is a public source mirror; it runs no release workflow.

Run `bash scripts/release-upstream.sh [--new-release] <core-tag> <paired-core-checkout>` (requiring
`gh`, `jq`, `ssh-keygen`, `curl`, a Git SSH signing key authorized by `release/allowed_signers`,
and a Rust + C/CMake/Go toolchain for FIPS qualification; CI policy scripts also use `ruby`) from a
dedicated, clean, exclusively owned `main` release
checkout. Both the index and working tree — including `openapi.json` and `.busbar-core` — must be
completely clean and unstaged at invocation; untracked files must be absent outside the root
`target/` build-output directory, which remains ignored. Throughout the run, keep its
qualification inputs (including the paired core checkout and `release/allowed_signers`), index,
HEAD/branch, and release tags unchanged by other writers, including other worktrees and Git hooks.
The script checks for staged changes, tracked edits, and untracked inputs outside `target/`, but
those checks do not lock out other Git commands. Publication verifies SSH-signed release tags
against `release/allowed_signers` and pushes fixed commit and tag object IDs atomically.

## Configuration

The endpoint and token have environment-variable fallbacks. An explicit flag takes precedence
over the corresponding environment variable.

| Flag            | Env var               | Purpose                                                        |
| --------------- | --------------------- | -------------------------------------------------------------- |
| `--endpoint`    | `BUSBAR_ENDPOINT`     | Gateway base URL, e.g. `http://localhost:8081`                 |
| `--token`       | `BUSBAR_ADMIN_TOKEN`  | Admin token (sent as `x-admin-token` and `Authorization: Bearer`) |
| `--token-file` | —                     | Read the admin token from a file (keeps it out of `ps` and shell history; `--token` on argv prints a warning) |
| `--output-secret-to` | —               | `keys create` / `keys rotate`: write the minted credential (full JSON view, mode 0600 on Unix) to this file or `/dev/fd/N` instead of stdout |
| `--idempotency-key` | —                | Mutating commands: send `Idempotency-Key` (`1..=128` of `[A-Za-z0-9._:-]`) so an uncertain mutation can be safely replayed with identical request bytes |
| `--if-match`    | —                     | `config apply` / `keys delete`: send `If-Match` ETag for optimistic concurrency (fails with `409 version_conflict` on stale ETag) |
| `--insecure`    | —                     | Skip TLS certificate verification (**dev only**)               |
| `--ca-cert`     | —                     | Trust a private admin CA (PEM file)                            |
| `--client-cert` | —                     | Client certificate (PEM) for mTLS (with `--client-key`)        |
| `--client-key`  | —                     | Client private key (PEM) for mTLS (with `--client-cert`)       |
| `--json`        | —                     | Emit the modeled JSON view instead of the human table/summary               |

The TLS knobs mirror the busbar Terraform provider (`insecure`, `ca_cert_pem`,
`client_cert_pem`/`client_key_pem`) so the same trust setup works for both.

```sh
export BUSBAR_ENDPOINT=http://localhost:8081
export BUSBAR_ADMIN_TOKEN=your-admin-token
```

## Usage

### `info` — gateway status

```sh
busbar-admin info
```

```
busbar 1.6.0
  api revision:     1
  started_at_ms:    1735689600000
  config gen:       1
  config digest:    0123456789abcdef...
  node id:          node_1
  deployment id:    dep_1
  readiness:        ready
  auth modules:     admin-tokens, keys
  hook plugins:     (none)
  weighted floor:   true
```

### `keys` — governance virtual keys

```sh
busbar-admin keys list
busbar-admin keys create my-service \
  --group team-a --expires-in 30d \
  --label team=platform \
  --grant 'allowed_models=*' --issue-aws-credential
busbar-admin keys get vk_0123456789abcdef       # metadata + state (never the secret)
busbar-admin keys rotate vk_0123456789abcdef    # fresh credential in place, shown once
busbar-admin keys revoke vk_0123456789abcdef    # denylist; the record stays for audit
busbar-admin keys delete vk_0123456789abcdef    # revoke AND forget (tombstone)
```

As of busbar 1.5.0, keys are **pure auth**: a minted key is a busbar-signed expiring
token, and budgets/rate limits flow through the bound `--group` (a `groups:` bucket)
rather than per-key `--budget-cents`/`--rpm`/`--tpm` flags. `keys create` prints the
signed token (and any issued credential such as AWS SigV4) **once** — store it immediately
(it can only be replayed within the gateway's process-local replay window if `--idempotency-key`
was supplied and re-sent with identical request bytes).

In busbar 1.6.0, plane access is least-privilege by default: omitting grant flags grants **no**
plane items (absent or `[]` = none). Every `keys create` request always serializes the 1.6.0
`"issue"` field (including `"issue": []`), so pre-1.6.0 gateways (`deny_unknown_fields`, where
omitted `allowed_pools` meant all pools) fail closed with HTTP 400 directly and can never
silently grant all pools — even for `post_keys`-only credentials or `--idempotency-key` replays.
Pass `--grant FIELD=ITEM` (repeatable, e.g. `--grant allowed_models=gpt-4` or
`--grant allowed_models=*`) for specific plane grants declared by
`GET /api/v1/admin/kinds?category=plane`, `--allow-all` to grant `["*"]` on every declared plane
grant field, or `--no-pools` to send explicit empty allow-lists (`[]`). `--allowed-pool <ITEM>`
maps onto `allowed_pools` when declared or onto the sole declared plane grant field.

### `hooks` — hook registry

```sh
busbar-admin hooks list
```

> `hooks create` / `hooks remove` are intentionally not implemented: the register
> endpoint (`POST /api/v1/admin/hooks`) takes a full transport/grants definition better
> expressed in config.yaml or the Terraform provider. `hooks list` covers inspection.

### `plugins` — signed plugin catalog (1.5.2)

```sh
busbar-admin plugins list --type store    # auth | hooks | secret | store | export | plane | transport (default: store)
busbar-admin plugins install ./my-store-plugin.tar.gz
busbar-admin plugins inspect ./my-store-plugin.tar.gz   # preview WITHOUT installing (add --json for full settings schema)
busbar-admin plugins reload               # re-scan the plugins directory
```

`plugins install` uploads a **signed** plugin tarball; the gateway re-verifies the
signature against its running trust posture (the client is never trusted).

`plugins inspect` (added in busbar 1.5.2) is a **stateless** preview: the gateway verifies
the tarball's signature and parses its manifest **without installing anything**, reporting
the plugin's name/version/kind, trust verdict, restart-scoping default, and whether a
settings schema is present (pass `--json` to emit the full settings schema verbatim). An
untrusted or rejected candidate is reported (never refused), so you can vet an artifact
before committing to `plugins install`.

### `config` — running config

```sh
busbar-admin config version          # durable config_generation + config_digest (1.6.0; legacy config_version + persistence on 1.5.x)
busbar-admin config etag             # current config ETag verbatim (for `config apply --if-match`)
busbar-admin config show             # the effective running config (redacted, no secrets)
busbar-admin config apply cfg.json   # POST /api/v1/admin/config/apply
```

The apply file is JSON of the shape `{"config": {...}}` with an optional `"providers": {...}`
member (the `config.yaml` / `providers.yaml` shapes). An applied config is **live but not written
to disk** — the next reload/restart returns to disk truth. Pass `--if-match <ETAG>` on `config apply`
(using `busbar-admin config etag`) or `keys delete` (using the `etag` shown by `busbar-admin keys get`)
to guard against concurrent updates (`409 version_conflict`, with nothing changed, if the target
moved). If the gateway returns HTTP 200 with `"applied": false`, `config apply --json` prints
the JSON response view and then exits with status `1`, while human mode exits with status `1` and
writes a diagnostic (including any server note) to stderr.

### Safe mutation replay (`--idempotency-key`)

For any mutating command or `plugins inspect` (`keys create`, `keys rotate`, `keys revoke`,
`keys delete`, `config apply`, `plugins install`, `plugins inspect`, `plugins reload`), pass
`--idempotency-key <KEY>` (`1..=128` characters from `[A-Za-z0-9._:-]`). If a transport
interruption, truncated body, or `5xx` leaves a mutation's outcome uncertain — especially
`keys create` or `keys rotate`, whose credentials are only shown once — re-running with the same
`--idempotency-key` and **identical request bytes** replays the original settled response while
it remains in the gateway's replay window (~10 minutes; secret replay is process-local). Keep the
input file unchanged across `config apply` retries; grantless `keys create` and explicit
`--grant FIELD=ITEM` replays with `--idempotency-key` skip `GET /kinds` preflight so replay
recovery is never blocked by transient discovery errors, while `--allow-all`, `--no-pools`, and
`--allowed-pool` query `GET /kinds?category=plane` (a concurrent plane-catalog change can alter
the generated body and produce `409 idempotency_mismatch`).

### JSON output

Add `--json` to any command (other than `config show`, which always emits JSON) to get its
modeled JSON view for scripting. List commands (`keys list`, `hooks list`, `plugins list`)
surface the first page (default 200 items) and report when `next_cursor` indicates additional
pages. Unknown additive response fields are ignored by typed commands; `config show` preserves
the gateway's JSON view:

```sh
busbar-admin --json info | jq .version
busbar-admin --json keys list | jq '.items[].id'
```

## Errors

busbar-admin turns the common failure modes into actionable messages:

- connection refused → `no gateway reachable at <endpoint>`
- `401` → `admin token rejected`
- `403` → `admin token lacks the required scope`
- other gateway errors report their HTTP status; response bodies are withheld because they can contain credentials.

## Credential handling and limits

`--output-secret-to` is prepared before minting or rotating a key. Regular files are
replaced atomically, so readers holding the previous file open retain its old contents.
On Unix, the CLI requests mode `0600` for the replacement file and lock. Other platforms
inherit host access controls: use a directory restricted to the intended credential readers.
Symlinks and nonregular final paths are refused; inherited `/dev/fd/N` sinks remain supported
with their existing access settings. If an inherited sink shares stdout, the CLI omits the
separate summary. If it shares stderr, optional warnings are suppressed so successful output
remains one credential JSON document. Identity comparison uses device/inode pairs; distinct
device nodes feeding the same terminal cannot always be recognized as shared.

Unix file operations are relative to the directory opened before the gateway request, so
retargeting a parent symlink or renaming the directory does not redirect publication or cleanup.
Search-only directory handles are used where available; other platforms and older kernels may
also require directory read permission. On non-Unix platforms, the parent is resolved once and
the resolved directory and its ancestors must stay in place throughout the command.

A sibling `.NAME.busbar-lock` prevents simultaneous writers. Filenames beginning with
`.busbar-secret-`, or beginning with `.` and ending in `.busbar-lock`, are reserved, including
ASCII case variants. Windows final names must also avoid trailing dots/spaces, colons, separators
and reserved DOS device names. To remove a leftover lock, stop all writers that could use it and
prevent them from restarting until removal is complete; a recorded PID is only a clue.
A crash can leave a `.busbar-secret-PID-N` staging file. Output errors retain the recovery file
and report its location, or its original directory identity if that directory moved. Failed
writes can leave it incomplete, so verify it before using the credential.

Responses and config inputs are limited to 32 MiB, plugin tarballs to 128 MiB,
PEM inputs to 1 MiB each, and token files to 64 KiB. Standard requests use a 30 s
connect/request timeout; large JSON uploads (`plugins install`, `plugins inspect`,
and `config apply`) allow up to 600 s for transfer. Endpoints must be HTTPS — or cleartext
HTTP on loopback addresses only (`localhost`, `127.0.0.0/8`, `::1`) — without userinfo, query
strings or fragments. Tokens cannot contain control characters.
Human output escapes terminal and bidi controls; JSON output (`--json` and `config show`)
preserves values while escaping C0, DEL, C1, and bidi controls via `\uXXXX`.
Application-owned credential and private-key buffers are wiped when released; HTTP
and TLS library internals manage their own copies.

## Differences from 1.5.5

The key mint/rotate and admin response surfaces existed in core 1.5.5. The CLI now
bounds hostile or mistaken inputs, treats key IDs as literal URL segments, withholds
error bodies that might echo credentials, and escapes terminal controls. Credential
files are prepared before a mutation and replaced atomically with Unix mode `0600`, preventing
the old open-after-rotation failure. Other platforms require restrictive host permissions. Valid
credential values and successful command behavior are preserved.

`config apply` also reports the newer `reload_to_apply` plane list when supplied by
the gateway. This field was absent from the 1.5.5 full-config apply response.

## License

Apache-2.0. See [LICENSE](LICENSE).
