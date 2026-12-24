# Meter

<!-- readmeter:views -->
![README](https://github.com/LIghtJUNction/gh-readmeter/releases/download/portfolio-readmeters/repo-1487238066.gif)![README views (estimated)](https://img.shields.io/github/downloads/LIghtJUNction/gh-readmeter/portfolio-readmeters/repo-1487238066.gif.svg?label=README+%E6%9F%A5%E7%9C%8B%E6%AC%A1%E6%95%B0%EF%BC%88%E4%BC%B0%E7%AE%97%EF%BC%89&style=flat-square&labelColor=24292f&color=087f70&displayAssetName=false)
<!-- /readmeter:views -->

Meter handles GitHub sign-in, OAuth authorization for publishers and remote MCP clients, monthly traffic allowances, and Waffo checkout. It runs as a loopback HTTP service behind a TLS-terminating reverse proxy. The SSMCP receiver handles MCP mounts and transport.

## Run locally

Build with `cargo build --locked`. Copy `meter.example.toml`, configure the HTTPS origin and GitHub OAuth application, and set the three signing and service credentials plus the GitHub client secret in the environment. Use separate random values for the browser session and metering keys. Use the same receiver signing key as the receiving `ssmcpd`.

Run `target/debug/meter /path/to/meter.toml`. The reverse proxy should forward the public Host and route `/account`, `/account/*`, `/docs`, `/docs/*`, `/oauth/*`, and `/.well-known/*` to Meter. Send the configured Waffo webhook URL to `/payments/waffo/webhook`. Keep `/internal/reserve` accessible only from the receiver.

## Browse mounted resources

Sign in with GitHub and open **挂载资源** at `/account/mounts`. The page lists every online device for the current account, then the selected device's mounts one directory at a time. Existing root links with `?path=%2F` open this device catalog. Each listing shows its item count, and narrow screens and touch devices use rows that keep names, metadata and full MCP addresses readable. Native file mounts expose modification time, permissions and UTF-8 previews.

A hosted relay using its own OpenID Connect account system serves the browser at `/ssmcp/mounts`. Forward that exact path, `/ssmcp/mounts.css` and `/ssmcp/mounts/login` to its own Meter instance, beside the existing `/ssmcp/oauth/` routes. Browser sign-in uses the configured provider and returns to `/ssmcp/mounts`; it does not use the standalone service's GitHub session or origin. Each instance reaches `/mcp` on its own configured HTTPS origin, which must be accessible from the Meter host.

## Editable documentation and deployment

Visitors can read Markdown at `/docs` or `/ssmcp/docs`; any signed-in user can edit or create a document and explicitly commit it to the configured GitHub branch. Forward the selected entry point and its child paths to the corresponding Meter instance. Existing documents retain their original blob SHA when submitted, so conflicts preserve the draft instead of overwriting another edit.

The `[docs]` configuration selects the repository, branch and content directory. The default `github_rest` backend retains the existing `token_env` configuration. Explicit `git_ssh` uses a writable repository deploy key, pinned GitHub host keys and a separate bare Git cache for each instance; it needs no personal PAT. The two credential configurations are mutually exclusive.

The `main` workflow tests and builds the complete site, then deploys through the `ssmcp` and `lmm_api` Environments. CI deployment keys are separate from the website's documentation keys. Configure the environments and verify the server paths before enabling deployment. See [DEPLOYMENT.md](DEPLOYMENT.md) and [deploy/docs.example.toml](deploy/docs.example.toml) for both backends, the shared `LIghtJUNction/meter` / `main` / `docs` layout, and acceptance steps.

## Device-code login

Updated SSMCP publishers use the advertised RFC 8628 device authorization endpoint. A new device displays a short code; a browser already signed in to this instance confirms it and the device receives separate, rotating credentials. No local callback listener is needed. Use `ssmcp --device-code user@host` to require this flow, or `ssmcp --browser user@host` for the existing browser callback.

Standalone routes are `POST /oauth/device/code`, `GET/POST /oauth/device` and the existing `POST /oauth/token`. Hosted account routes use `/ssmcp/oauth/`. Forward the corresponding prefix to the same Meter process. Device-only registrations request `urn:ietf:params:oauth:grant-type:device_code`, `refresh_token`, an empty callback list and explicit public client authentication.

Approval requires the existing account session, a host-only browser nonce and a same-origin POST. The requested client, resource, scope and deployment remain fixed. The hosted entry also verifies the account handle. Anonymous code lookup limits are separate from each signed-in account's limit. Pending requests expire after ten minutes and are cleared by a process restart; saved refresh grants retain their existing persistence and rotation.

Run `python3 tests/device_login.py --meter /path/to/meter --ssmcp /path/to/ssmcp` after building both projects. It uses isolated state, synthetic accounts and a local TLS provider to test standalone approval, hosted OIDC continuation, reuse of an existing browser session, rejected cross-account approval, single-use exchange, refresh rotation and real publisher reconnection. Protocol: [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628).

### Optional device-code login for relay access (standalone)

Browser authorization remains the default. Once the standalone issuer advertises
`ssmcp_device_access_supported: true` in OAuth discovery, a headless client
can explicitly request `ssmcp route login USER@RELAY --device-code`. On the
account confirmation page check the code and select **允许访问资源**. This
authorizes access to the account's permitted resources on the primary
`/mcp` audience; it does not grant publishing, account management, or
owner-terminal approval. Publishing has a separate consent and credential.
The embedded issuer and Worker do not acquire this capability from this change.

## OAuth connections

Set `[meter].public_url` on the receiving daemon to match Meter’s `public_url`. On the device publishing local services, run `ssmcp <alias-or-user@host>`. A remote MCP client discovers OAuth when it connects to `/mcp` or a specific mount. Both flows use the same GitHub account and issue separate credentials for their requested endpoints. Keep the Meter state directory writable so it can persist rotating refresh grants.

Dynamic client registration accepts up to eight exact callback URLs (or none for device-only clients) and supports
`none`, `client_secret_basic`, and `client_secret_post`. New requests that omit
`token_endpoint_auth_method` use Basic authentication, as specified by
[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591#section-2).
Public clients should explicitly request `none`; existing public client IDs
remain valid. Confidential clients must use their registered method for both
authorization-code and refresh-token exchanges. Registration returns the secret
once, while the signed client ID contains only its hash. Registrations that would
exceed the 4096-byte client-ID limit are rejected before an ID is returned.
The [Gemini OAuth guide](https://developers.google.com/connected-apps/mcp/oauth)
lists its six callback families; register the exact application URLs and keep
PKCE S256 enabled.

Authorization accepts an opaque `state` of up to 4096 bytes and returns it
unchanged in the callback. This accommodates Gemini's longer account-linking
state while retaining the 8192-byte authorization-query limit and rejecting
control characters.

### SSMCP shares

With a matching ssmcpd and publisher, owners can approve live links or named grants at the resource page and revoke them under **My shares**. Cross-relay access is opt-in through `METER_SHARE_PEERS`. A named grant can allow one existing file to be replaced, or a single explicitly mounted binary to run with an approved SHA-256 digest and no arguments. Public links stay read-only.

Offline snapshots use a private R2 or S3 bucket. Set `METER_SNAPSHOT_ENDPOINT`, `METER_SNAPSHOT_REGION`, `METER_SNAPSHOT_BUCKET`, `METER_SNAPSHOT_ACCESS_KEY_ID`, and `METER_SNAPSHOT_SECRET_ACCESS_KEY` in the service environment. Include `METER_SNAPSHOT_SESSION_TOKEN` for temporary credentials. The relay must be reachable at its own HTTPS origin. Each snapshot contains one file up to 32 MiB. Revocation blocks reads before asynchronous object deletion. See the [operator guide and examples](https://github.com/LIghtJUNction/ssmcp/blob/main/docs/access.md) for pairing, certificates, storage permissions, billing, and the loopback tests.

### Workload Authorization Grant

Meter can exchange a WAG -02 signed workload assertion through the existing token endpoint without registering every agent as an OAuth client. Configure the optional top-level `wag_file` using [wag.example.toml](wag.example.toml). The trust file binds a preconfigured issuer and JWKS source, required tenant claims, an existing resource owner, exact resource URLs, and device/path/operation permissions. These grants intersect the resource ACL and never confer publisher or human administration rights.

Use an updated SSMCP receiver with Meter enabled. Workload grants have separate identity and session binding, persistent assertion replay protection, and live policy checks for subsequent requests. No refresh token is issued. See the [WAG deployment and validation guide](https://github.com/LIghtJUNction/ssmcp/blob/main/docs/workload-authorization.md) for the accepted draft profile, trusted keys, token renewal, revocation and file-transfer behavior.

### Share an existing GitHub callback

Set `oauth.github.redirect_uri` to the HTTPS callback registered in GitHub on the configured `public_url`. Meter mounts the callback at the path in that URL. The sign-in path defaults to `/oauth/github`. Set `oauth.github.login_path` to a distinct path when the callback already uses that address.

```toml
[oauth.github]
client_id = "YOUR_GITHUB_CLIENT_ID"
client_secret_env = "METER_GITHUB_SECRET"
redirect_uri = "https://api.example.com/oauth/github"
login_path = "/ssmcp/oauth/github"
```

Forward the configured login and callback paths to Meter. If the primary application shares the exact callback, route that path to Meter when the OAuth `state` matches `^meter-[A-Za-z0-9_-]{43}$`. Forward other states to the primary application. Keep the original query, public Host and flow cookies on both routes. This prefix selects the upstream only. Meter validates the signed flow cookie, exact state and PKCE before exchanging a code.

## Relay configuration

[Cloud instructions, skills and billing modes](DEPLOYMENT.md#云端-agentsmd-与技能) have separate settings per relay. Operators can [check or update the three relays](SSMCP-UPDATE.md) from a single command.

## Account administration

Users can set a connection name and a private welcome message at `/account/settings`. Meter preserves migrated names, previous aliases, and monthly rename history in the account directory. The receiver accepts the new name with the same account token. Accounting uses the durable GitHub ID.

Set `admin_github_ids` to the operators’ numeric GitHub IDs. The `/account/admin` page manages user bans, remaining monthly quota, and the public server announcement. The quota form now offers add, subtract and set of remaining monthly bytes with a server-generated request ID and the selected period. The account-management API accepts action=quota_adjust with subject, period, request_id, mode (add/subtract/set) and bytes; duplicate identical IDs return the original durable receipt, conflicting reuse, underflow, overflow and stale periods are rejected. Legacy overwrite forms remain supported. Quota mode uses the existing local traffic journal, never the LMM wallet. Admin changes audit actor/action/time in the same atomic account save or quota record; quotas retain original committed receipts through compaction. The bounded stores fail closed at capacity rather than evicting audit records. Back up the state before rollout; after an audited quota adjustment an older binary cannot interpret the new journal record, so rollback needs a compatible reader or a reviewed migration.

A compatible SSMCP client exposes the reserved virtual `/_users/public/announcement` (read only), `/_users/public/health` (fixed no-argument health/version tool), and `/_admin/manage` (administrator-only preview and link to the existing management session). The public identity is not a login or publisher account; old public name/alias collisions disable the virtual namespace without modifying the existing account. These nodes expose the same bounded byte-range and executable-descriptor file protocol as the authenticated remote SSMCP FUSE mount. An MCP access bearer does not grant management authority. Only the existing administrator browser or independently consented account-management session can apply mutations.

## Payments and quota

Meter binds checkout prices and inventory to its server configuration. The browser return page displays order state. Only a verified Waffo event can move an order to paid. The existing quota journal records credits by order ID and handles replay after a crash between crediting and updating the order status.

A receiver can reserve traffic through `POST /internal/reserve`. Send its GitHub account Bearer token, the shared credential in `X-Meter-Key`, and a JSON object with `uploaded` and `bytes`. A successful reservation returns 204. A quota rejection returns 402. In a metered mode the call may debit usage. Account for ambiguous failures before retrying. In free mode it still checks authorization and frame size.

## Production migration

The legacy traffic journal and Waffo order ledger retain their formats and file locks. Do not run the old portal and Meter as concurrent writers. Exercise the account and order migration on sanitized inputs, reconcile the existing paid and granted orders, and verify the Waffo sandbox flow and receiver metering before enabling production checkout.

Use an SSMCP receiver built with Meter support for quotas and Meter-managed publisher names. SSMCP v0.12.1 can still publish from client devices over the existing transport protocol.

### Reuse an existing account system for publishers

Set `publisher_frontend.origin` to the public host entered by the publisher.
Configure its OpenID Connect provider under `publisher_frontend.oidc` and
register `<frontend origin>/ssmcp/oauth/identity/callback` as a Web callback in
that provider. Meter uses authorization code with PKCE, validates RS256 ID
tokens, and checks that UserInfo belongs to the same authenticated subject.
For example, LMM uses its registered Web client with `scope=openid` and its
OAuth resource URL as the `resource` value in the provider configuration.

Forward publisher resource discovery, `/.well-known/oauth-authorization-server/ssmcp`,
and `/ssmcp/oauth/` from the frontend to Meter with the configured frontend
`Host` intact. OAuth endpoints and browser callbacks use the frontend origin.
The advertised resource still identifies the receiving relay. Reserve separate
routes for any OAuth issuer that the frontend already operates at its root.

External identities are keyed by issuer and subject. A verified user can
register an available SSMCP connection name or choose another name. Existing
GitHub accounts keep their existing names, credentials, and traffic records.

## License

[MIT + NO CLAUDE (MITNC-1.0)](LICENSE)

### Safe standalone rollout of system resources v1

The new public namespace and v1 quota adjustment receipts are **off by default**.
The reader-first Meter can be installed with its previous configuration and
continues the legacy account/name and overwrite quota behavior without writing
v1 administrative journal records. A compatible SSMCP receiver must also opt
in with `[meter].system_resources_v1 = true`; the Meter setting is top-level
`system_resources_v1 = true`. The receiver negotiates this version through its
authenticated Meter channel. Both peers must opt in to expose the new virtual
namespace; the old user catalogue remains available to a legacy receiver.

For an existing standalone instance, schedule a maintenance window and quiesce
its writer. Run the new reader-first binary against the existing private
configuration with `meter --system-resources-preflight CONFIG.toml`. This
read-only probe holds a shared **existing** file lease and only emits version
and boolean compatibility indicators. It checks for historical public account
name/alias collisions and whether the journal contains the new record format.
It is not an activation command or a complete ledger replay; normal startup
still validates the entire ledger. A collision blocks activation and leaves
the existing account unchanged. Resolve it with the account owner before
trying again. The probe refuses a running writer and never prints names,
balances, credentials or raw records.

Before activation, verify the matching receiver's build and retain the new
reader-first Meter binary as the rollback artifact. Enable the feature only
when the owner explicitly approves the operator change. After the first v1
adjustment, the old pre-reader binary cannot read the journal or its compacted
snapshot. To roll back feature behavior, disable the flag with the reader-first
or newer compatible binary and keep the complete current journal. Never
restore an earlier traffic snapshot or truncate committed usage. The preflight
reports `journal_requires_v1_reader` and deliberately cannot certify the
receiver or rollback deployment.
