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

Set `admin_github_ids` to the operators’ numeric GitHub IDs. The `/account/admin` page manages user bans, remaining monthly quota, and the public server announcement.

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

### Current notifications and granted access (standalone)

Use `/account/notifications` to see your own pending and recently handled human
approval requests. The list is derived from current authorization records, not
a durable mail archive: expired records and restarts may remove entries. The
counter means pending decisions, not unseen messages. Reviewing a row does not
approve it. Device requests remain in the existing authorized phone approval
flow; the notification list does not include device codes or decision handles.

An already consented management bearer can GET
`/oauth/mobile?view=notifications`. This returns `account`, `notifications`,
`pending_count`, and `has_more`; each row has `kind`, `status`, `title`,
`expires_at`, and the same-relay `review_url` (null for device sign-in).
Maximum 100 recent rows, pending first; no state-changing method or new scope.
Existing clients can use their existing approvals list, including device
review, if a relay does not yet implement this view.

Use `/account/grants` to list your explicit, unexpired local grants. Select the
resource to review its existing revoke form. Revocation still requires the
current owner and confirmation; it stops subsequent use of that grant but does
not remove other independent permissions or previously downloaded data. A
request already admitted before revocation may complete. No token or global
account revocation is implied.

### Optional standalone tool-call statistics

Statistics are off by default and are separate from the traffic journal and
billing. Enable `tool_call_statistics = true` in standalone Meter and in the
receiver's `[meter]` only after both compatible binaries have been installed.
Enable Meter first, then receiver; the receiver explicitly verifies the internal
v1 capability with its Meter before recording. Turn receiver counting off before rolling
back Meter. Old configurations and old binaries ignore the separate
`tool-calls.jsonl` ledger; remove the new config key before rolling back to a
binary that does not recognize it. Do not enable on hosted LMM or Worker.

The counter is **accepted external MCP tool requests**, not successful
executions: one recognized, authenticated, session-valid `tools/call` with a
valid request ID after input admission counts one. Later resource denials,
tool errors and uncertain responses still count. Discovery, listing tools,
notifications, invalid sessions, unknown tools, and internal publisher stages
do not count. One shell batch is one request; a client that sends another
request is counted as another admission. Receiver transport retries reuse the
same short-lived random admission event, scoped to the subject; replay outside
its bounded window is rejected, and completed writes survive restart. No tool
arguments, paths, IP addresses, raw tokens, or displayed usernames are stored.

The public homepage and `GET /tool-calls` expose only cumulative accepted
requests during enabled periods and the first activation timestamp. Totals and
that timestamp persist across disable/re-enable; calls made while disabled or
before the first enablement are not estimated or backfilled. Signed-in users can query their
own counter at `GET /account/tool-calls`. Existing web administrators may
query the aggregate or a specific existing account's counter at
`GET /account/admin/tool-calls?subject=ACCOUNT_ID`. Ordinary users cannot
query other accounts or enumerate private users. The independent statistics
journal retains per-account totals by opaque internal account identity, including
deleted account totals in the public aggregate (deleted accounts are not queryable
by administrators). It stores no displayed usernames or additional identity fields.
Reads return a consistent value or promptly report temporary unavailability rather
than waiting on an active durable write. Replay IDs are pruned after a short window and checkpoints
bound journal storage. If enabled admission storage is unavailable, the
receiver returns 503 before dispatch; existing traffic accounting is unchanged.


### Notification channel settings (delivery preparation)

Standalone administrators can configure in-app presentation and email eligibility
independently at `/account/admin/notifications`, with a primary browser session
and explicit CSRF-protected confirmation. Defaults: in-app enabled, email off.
Disabling in-app presentation never changes the original approval, grant, or
revocation flows. The mobile view includes `in_app_enabled` so a disabled view
is not mistaken for an empty mailbox.

Users can explicitly consent at `/account/notification-settings` only after
binding a verified email. Consent follows the verified binding generation;
relinking or removing the address revokes it. Email remains unavailable unless a standalone operator also explicitly enables
`notification_mail_dispatch = true` with the existing verified-email service.
All flags default off for email; no historical request backfill. The dispatcher
checks actual current authorization state, administrator preference, and the
user's current mailbox binding/consent epoch before claiming and again before
network transmission. A durable private bounded outbox deduplicates one event
per recipient, with limited attempts and no blind retry after ambiguous delivery.
A generic email links to the signed-in collaboration page; no resource path,
request parameter or device/login code is included. Opt-out cannot recall mail
already in flight or sent. Unknown provider acceptance is not a delivery
guarantee; the existing in-app approval flow is authoritative. Unavailable or
corrupt outbox storage disables the optional dispatcher (not the core relay),
and the settings page reports the inactive delivery service.
