# busbar-cli-admin

`busbar-admin` is a command-line client for the Busbar 1.6.0 gateway's admin API (`/api/v1/admin`). It ships as its own standalone binary, separate from the gateway. It speaks the frozen v1 admin contract over HTTPS, or over plaintext HTTP on loopback only. The client is small, hand-written (not generated from OpenAPI) and easy to extend.

| | |
| --- | --- |
| **Kind** | Admin CLI (standalone binary) |
| **Binary** | `busbar-admin` |
| **Crate** | `busbar-admin` |
| **Busbar** | 1.6.0 (admin API v1) |
| **License** | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) · [Security](SECURITY.md)

The contract it targets is committed at [`openapi.json`](openapi.json) (Busbar **1.6.0**). During `cargo test`, contract tests compare the fields the client models with that document.

## Install

### Prebuilt binaries and Homebrew

Prebuilt `busbar-admin` binaries and Homebrew updates are published for each release. On macOS and Linux, install through the [Busbar Homebrew tap](https://github.com/GetBusbar/homebrew-busbar):

```sh
brew install getbusbar/busbar/busbar-admin
brew upgrade busbar-admin
```

### From source

```sh
cargo install --locked --path .
# FIPS mode (AWS-LC FIPS cryptographic module; mutually exclusive with the default non-fips build):
cargo install --locked --path . --no-default-features --features fips
```

### TLS and FIPS

The default build uses software AWS-LC (`non-fips`) with hybrid post-quantum TLS key exchange. It prefers `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, in that order, before classical groups.

Building with `--no-default-features --features fips` switches rustls and `aws-lc-rs` to FIPS-approved suites and groups only, in this order:

1. `SecP256r1MLKEM768`
2. `SecP384r1MLKEM1024`
3. `X25519MLKEM768`
4. P-384
5. P-256

At startup, the binary checks that the provider reports FIPS mode. A FIPS build needs a C, CMake and Go toolchain for `aws-lc-fips-sys`.

## Configuration

The endpoint and token can also come from environment variables. An explicit flag takes precedence over the corresponding environment variable.

| Flag            | Env var               | Purpose                                                        |
| --------------- | --------------------- | -------------------------------------------------------------- |
| `--endpoint`    | `BUSBAR_ENDPOINT`     | Gateway base URL, e.g. `https://busbar.example.com:8081` (or `http://localhost:8081` for local development) |
| `--token`       | `BUSBAR_ADMIN_TOKEN`  | Admin token (sent as `x-admin-token` and `Authorization: Bearer`) |
| `--token-file`  | —                     | Read the admin token from a file. This keeps it out of `ps` and shell history; passing `--token` on the command line prints a warning |
| `--output-secret-to` | —                | `keys create` / `keys rotate`: write the minted credential (full JSON view, mode 0600 on Unix) to this file or `/dev/fd/N` instead of stdout |
| `--idempotency-key` | —                 | Mutating commands: send `Idempotency-Key` (`1..=128` of `[A-Za-z0-9._:-]`) so you can safely replay a mutation with an uncertain outcome, using identical request bytes |
| `--if-match`    | —                     | `config apply` / `keys delete`: send an `If-Match` ETag for optimistic concurrency (fails with `409 version_conflict` if the ETag is stale) |
| `--insecure`    | —                     | Skip TLS certificate verification (**dev only**)               |
| `--ca-cert`     | —                     | Trust a private admin CA (PEM file)                            |
| `--client-cert` | —                     | Client certificate (PEM) for mTLS (with `--client-key`)        |
| `--client-key`  | —                     | Client private key (PEM) for mTLS (with `--client-cert`)       |
| `--json`        | —                     | Print the modeled JSON view instead of the human-readable table or summary |

The TLS options mirror the Busbar [Terraform provider](https://github.com/GetBusbar/terraform-provider-busbar) (`insecure`, `ca_cert_pem`, `client_cert_pem`/`client_key_pem`), so both tools can use the same trust setup.

```sh
export BUSBAR_ENDPOINT=https://busbar.example.com:8081
busbar-admin --token-file /path/to/admin.token info
```

For local development against a loopback gateway:

```sh
export BUSBAR_ENDPOINT=http://localhost:8081
export BUSBAR_ADMIN_TOKEN=your-admin-token
```

Plaintext HTTP is accepted on loopback addresses only. Use HTTPS (TLS) for every other endpoint.

## Usage

### `info`: gateway status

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

### `keys`: governance virtual keys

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

Since Busbar 1.5.0, keys handle **authentication only**. A minted key is an expiring token signed by Busbar. Budgets and rate limits come from the group bound with `--group` (a `groups:` bucket), not from per-key `--budget-cents`/`--rpm`/`--tpm` flags.

`keys create` prints the signed token, and any issued credential such as AWS SigV4, **once**. Store it immediately. It can be shown again only by replaying the request within the gateway's process-local replay window, and only if you supplied `--idempotency-key` and re-send identical request bytes.

#### Plane grants

In Busbar 1.6.0, plane access is least-privilege by default. If you omit grant flags, the key gets **no** plane items (an absent field or `[]` means none).

Every `keys create` request includes the 1.6.0 `"issue"` field, even when it is empty (`"issue": []`). This makes pre-1.6.0 gateways fail closed: they use `deny_unknown_fields`, so they reject the request with HTTP 400. On those gateways an omitted `allowed_pools` meant all pools, so without this the key could silently get every pool. The rejection also applies to `post_keys`-only credentials and `--idempotency-key` replays.

To grant plane access:

- `--grant FIELD=ITEM` (repeatable, e.g. `--grant allowed_models=gpt-4` or `--grant allowed_models=*`) grants specific items. The valid fields are the plane grant fields declared by `GET /api/v1/admin/kinds?category=plane`.
- `--allow-all` grants `["*"]` on every declared plane grant field.
- `--no-pools` sends explicit empty allow-lists (`[]`).
- `--allowed-pool <ITEM>` maps onto `allowed_pools` if that field is declared, or otherwise onto the only declared plane grant field.

### `hooks`: hook registry

```sh
busbar-admin hooks list
```

> `hooks create` and `hooks remove` are intentionally not implemented. The register endpoint (`POST /api/v1/admin/hooks`) takes a full transport and grants definition, which is better expressed in `config.yaml` or the Terraform provider. Use `hooks list` for inspection.

### `plugins`: signed plugin catalog

```sh
busbar-admin plugins list --type store    # auth | hooks | secret | store | export | plane | transport (default: store)
busbar-admin plugins install ./my-store-plugin.tar.gz
busbar-admin plugins inspect ./my-store-plugin.tar.gz   # preview WITHOUT installing (add --json for full settings schema)
busbar-admin plugins reload               # re-scan the plugins directory
```

`plugins install` uploads a **signed** plugin tarball. The gateway re-verifies the signature against its current trust posture; it never trusts the client.

`plugins inspect` (added in Busbar 1.5.2) previews a tarball **without installing anything**, and it changes no gateway state. The gateway verifies the signature and parses the manifest, then reports:

- the plugin's name, version and kind
- the trust verdict
- the default restart scope
- whether a settings schema is present (pass `--json` to print the full schema verbatim)

Untrusted or rejected candidates are reported rather than refused, so you can check an artifact before you run `plugins install`.

### `config`: running config

```sh
busbar-admin config version          # durable config_generation + config_digest (1.6.0; legacy config_version + persistence on 1.5.x)
busbar-admin config etag             # current config ETag verbatim (for `config apply --if-match`)
busbar-admin config show             # the effective running config (redacted, no secrets)
busbar-admin config apply cfg.json   # POST /api/v1/admin/config/apply
```

The apply file is JSON of the shape `{"config": {...}}`, with an optional `"providers": {...}` member. These follow the `config.yaml` and `providers.yaml` shapes. An applied config is **live but not written to disk**: the next reload or restart goes back to the config on disk.

To guard against concurrent updates, pass `--if-match <ETAG>`:

- on `config apply`, with the ETag from `busbar-admin config etag`
- on `keys delete`, with the `etag` shown by `busbar-admin keys get`

If the target has changed since you read the ETag, the gateway returns `409 version_conflict` and changes nothing.

If the gateway returns HTTP 200 with `"applied": false`, the command exits with status `1`. With `--json`, it prints the JSON response view first. In human mode, it writes a diagnostic to stderr, including any note from the server.

### Safe mutation replay (`--idempotency-key`)

These commands accept `--idempotency-key <KEY>` (`1..=128` characters from `[A-Za-z0-9._:-]`): `keys create`, `keys rotate`, `keys revoke`, `keys delete`, `config apply`, `plugins install`, `plugins inspect` and `plugins reload`.

A transport interruption, a truncated body or a `5xx` response can leave a mutation's outcome uncertain. This matters most for `keys create` and `keys rotate`, whose credentials are shown only once. To recover, re-run the command with the same `--idempotency-key` and **identical request bytes**. The gateway then replays the original settled response, as long as it is still in the replay window (about 10 minutes; secret replay is process-local). If the original attempt never settled, there is no response to replay. If the gateway restarted after it applied a `keys create` or `keys rotate`, a replay gets `409` because the secret can't be shown again. The CLI then reports the change as committed.

- **`keys revoke` and `keys delete`:** the gateway accepts the key but never replays these commands. A revoke is idempotent, so you can repeat it. Before you repeat a delete, check the key with `keys get` and pass its `etag` as `--if-match`.
- **`config apply`:** keep the input file unchanged across retries.
- **`keys create` with `--output-secret-to`:** if the file already holds a rotated or different credential for the same key, a replayed `keys create` keeps that file, saves the replayed response to a private `.busbar-recovery-stale-create-*` file next to it, and exits `1`.
- **`keys create`:** with `--idempotency-key`, use deterministic grant flags only. That means no grant flags (zero plane access) or explicit `--grant FIELD=ITEM` flags. The CLI refuses the discovery-based shorthands (`--allow-all`, `--no-pools`, `--allowed-pool`) before sending anything. This way, replay never depends on `GET /kinds` being available or the plane catalog staying the same.

### JSON output

Add `--json` to any command to get its modeled JSON view for scripting. The exception is `config show`, which always prints JSON.

- List commands (`keys list`, `hooks list`, `plugins list`) show the first page (200 items by default) and report when `next_cursor` shows that more pages exist.
- Typed commands ignore unknown additive response fields.
- `config show` passes through the gateway's JSON view.

```sh
busbar-admin --json info | jq .version
busbar-admin --json keys list | jq '.items[].id'
```

## Errors

`busbar-admin` turns common failures into actionable messages:

- connection refused → `no gateway reachable at <endpoint>`
- `401` → `admin token rejected`
- `403` → `admin token lacks the required scope`
- other gateway errors report their HTTP status. Response bodies are withheld because they can contain credentials.

## Credential handling and limits

### Writing credentials with `--output-secret-to`

The CLI prepares the `--output-secret-to` target before it mints or rotates a key.

**Atomic replacement.** Regular files are replaced atomically, so a reader that already has the previous file open keeps seeing its old contents. On Unix, the CLI requests mode `0600` for the replacement file and its lock. Other platforms use the host's access controls, so write to a directory that only the intended credential readers can access.

**Allowed targets.** The CLI refuses symlinks and non-regular final paths. Inherited `/dev/fd/N` sinks are still supported and keep their existing access settings.

**Shared sinks.** If an inherited sink is the same as stdout, the CLI skips the separate summary. If it is the same as stderr, optional warnings are suppressed so a successful run prints exactly one credential JSON document; if summary output fails after the credential has already been written to stderr, the CLI still emits a single fixed error line (`error: credential delivered to stderr; summary output failed`) and exits 1 so callers do not mistake the failure for a refused mint. Any other error, such as a mint that is missing a requested issued credential, is printed in full after the credential JSON. Sinks are compared by device/inode pair, so the CLI can't always tell when two different device nodes feed the same terminal. On Windows, a timed-out stdout write on a stalled non-disk pipe cannot synchronously interrupt an in-flight `WriteFile`, so treat a timeout diagnostic as possibly delivered and inspect gateway state before retrying.

**Directory handling.** On Unix, file operations are relative to the directory the CLI opened before sending the gateway request. Retargeting a parent symlink or renaming the directory therefore doesn't redirect publication or cleanup. The CLI uses search-only directory handles where available. Other platforms and older kernels may also need read permission on the directory. On non-Unix platforms, the parent is resolved once, and that directory and its ancestors must stay in place for the whole command.

**Locks and reserved names.** A sibling `.NAME.busbar-lock` file prevents two writers from running at once. These filenames are reserved, including their ASCII case variants:

- names beginning with `.busbar-secret-`
- names beginning with `.` and ending in `.busbar-lock`

On Windows, final names also can't end in dots or spaces, or contain colons or path separators. Reserved DOS device names are also refused.

To remove a leftover lock:

1. Stop every writer that could use it.
2. Keep those writers from restarting until removal is complete.
3. Remove the lock. A recorded PID is only a hint about who held it.

**Recovery files.** A crash can leave a `.busbar-secret-PID-N` staging file behind. If writing the output fails, the CLI keeps the recovery file and reports where it is. If the directory moved, it reports the directory's original identity instead. A failed write can leave the file incomplete, so check it before you use the credential. Responses the CLI could not confirm, and stale replays, go to `.busbar-recovery-*` files; if that write fails too, the error reports both failures.

### Limits

- **Input and response sizes:** responses and config inputs up to 32 MiB, plugin tarballs up to 128 MiB, each PEM input up to 1 MiB, token files up to 64 KiB.
- **Timeouts:** standard requests use a 30 s connect/request timeout. Large JSON transfers (`plugins install`, `plugins inspect`, `config apply` and `config show`) allow up to 600 s for the transfer.
- **Endpoints:** must be HTTPS, or plaintext HTTP on loopback addresses only (`localhost`, `127.0.0.0/8`, `::1`). They can't include userinfo, query strings or fragments.
- **Tokens:** can't contain control characters.

### Output escaping and memory

Human-readable output escapes terminal and bidi control characters. JSON output (`--json` and `config show`) keeps values intact but escapes C0, DEL, C1 and bidi control characters as `\uXXXX`.

The CLI wipes its own credential and private-key buffers when it releases them. The HTTP and TLS libraries manage their own copies.

## Upgrading from 1.5.5

Core 1.5.5 already had the key mint/rotate and admin response surfaces. Against Busbar 1.6.0, the CLI now does the following:

- It limits the size of hostile or mistaken inputs.
- It treats key IDs as literal URL segments.
- It withholds error bodies that might echo credentials.
- It escapes terminal control characters.
- It prepares credential files before a mutation and replaces them atomically with Unix mode `0600`. This fixes the old failure when opening the output file after a rotation. Other platforms need restrictive host permissions.

Valid credential values and the behavior of successful commands are unchanged.

`config apply` also reports the newer `reload_to_apply` plane list when the gateway supplies it. The 1.5.5 full-config apply response didn't include this field.

To keep 1.5.x gateways from silently granting all pools, `keys create` always sends the 1.6.0 `"issue"` field. Pre-1.6.0 gateways therefore reject the request with HTTP 400 (see [Plane grants](#plane-grants)). `config version` reports `config_generation` and `config_digest` on 1.6.0, and the legacy `config_version` and persistence fields on 1.5.x.

## Building & Testing

```sh
cargo build --release
cargo test

# FIPS build (requires a C/CMake/Go toolchain for aws-lc-fips-sys):
cargo build --release --no-default-features --features fips
cargo test --no-default-features --features fips
```

`non-fips` (the default) and `fips` are mutually exclusive. `cargo test` includes contract tests that check the client's modeled request and response fields against [`openapi.json`](openapi.json).

See [SECURITY.md](SECURITY.md) to report vulnerabilities.

## License

Apache-2.0. See [LICENSE](LICENSE).
