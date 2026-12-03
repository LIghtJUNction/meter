# Meter

Meter handles GitHub sign-in, account tokens, monthly traffic allowances, and Waffo checkout. It runs as a loopback HTTP service behind a TLS-terminating reverse proxy. The SSMCP receiver handles MCP mounts and transport.

## Run locally

Build with `cargo build --locked`. Copy `meter.example.toml`, configure the HTTPS origin and GitHub OAuth application, and set the three signing and service credentials plus the GitHub client secret in the environment. Use separate random values for the browser session and metering keys. Use the same receiver signing key as the receiving `ssmcpd`.

Run `target/debug/meter /path/to/meter.toml`. The reverse proxy should forward the public Host and route `/account`, `/account/*`, `/oauth/github`, and `/oauth/callback/github` to Meter. Send the configured Waffo webhook URL to `/payments/waffo/webhook`. Keep `/internal/reserve` accessible only from the receiver.

## Payments and quota

Meter binds checkout prices and inventory to its server configuration. The browser return page displays order state. Only a verified Waffo event can move an order to paid. The existing quota journal records credits by order ID and handles replay after a crash between crediting and updating the order status.

A receiver can reserve traffic through `POST /internal/reserve`. Send its GitHub account Bearer token, the shared credential in `X-Meter-Key`, and a JSON object with `uploaded` and `bytes`. A successful reservation returns 204. A quota rejection returns 402. The call is a durable debit, so transport code must account for ambiguous failures before it enables automatic retries.

## Production migration

The legacy traffic journal and Waffo order ledger retain their formats and file locks. Do not run the old portal and Meter as concurrent writers. Exercise the account and order migration on sanitized inputs, reconcile the existing paid and granted orders, and verify the Waffo sandbox flow and receiver metering before enabling production checkout.

The released SSMCP v0.12.1 receiver does not call the Meter quota endpoint yet. Production traffic cutover requires that integration and a verified reader for the legacy account policy.
