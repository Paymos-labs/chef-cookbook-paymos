# `paymos` Chef Infra Cookbook

Official Chef Infra cookbook for deploying and hardening [Paymos](https://paymos.io) infrastructure on Linux: pinned `@paymos/mcp` stdio CLI installations with `0600` user-owned configuration files, `0640`/`0600` sensitive Paymos webhook configuration files with multi-secret rotation, validated NGINX reverse-proxy snippets, and pure Ruby helpers for canonical HMAC-SHA256 request signing and offline `X-Webhook-Signature` verification.

- **Paymos Platform:** [https://paymos.io](https://paymos.io)
- **Developer Overview:** [https://paymos.io/docs/overview](https://paymos.io/docs/overview)
- **MCP & AI Agents Guide:** [https://paymos.io/docs/mcp](https://paymos.io/docs/mcp)
- **Webhooks & Signature Verification:** [https://paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- **Supported Assets & Networks:** [https://paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- **Source Repository:** [https://github.com/Paymos-labs/chef-cookbook-paymos](https://github.com/Paymos-labs/chef-cookbook-paymos)

## About Paymos

[Paymos](https://paymos.io) is a custodial payment processor for accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with pricing across **45 ISO-4217 fiat currencies**. Standard incoming processing is **1.0%** with **0% Paymos withdrawal commission** (network fees only). Sandbox and Production share a single API origin (`https://api.paymos.io`), isolated by credential prefix (`pk_test_*`/`sk_test_*` vs `pk_live_*`/`sk_live_*`, plus dedicated `rk_*` payout keys and `whsec_*` webhook secrets). See [Paymos Supported Currencies](https://paymos.io/docs/supported-currencies) and the [Paymos Overview](https://paymos.io/docs/overview) for full API and asset details.

## Requirements

- **Chef Infra Client:** `>= 16.0` (`unified_mode true` custom resources)
- **External Cookbook Dependencies:** **None** (uses only built-in Chef Infra resources so `knife supermarket share`, Policyfile, and Berkshelf resolve with zero dependency conflicts)
- **Node.js (for `paymos_mcp_server`):** Node.js `>= 22.12` and `npm` available on the host
- **Supported Platforms:**
  - Ubuntu `>= 20.04`
  - Debian `>= 11.0`
  - Red Hat Enterprise Linux `>= 8.0`
  - CentOS `>= 8.0`
  - Rocky Linux `>= 8.0`
  - AlmaLinux `>= 8.0`

## Installation

### Policyfile (`Policyfile.rb`)

```ruby
default_source :supermarket
cookbook "paymos", "~> 1.0"
```

### Berkshelf (`Berksfile`)

```ruby
source "https://supermarket.chef.io"
cookbook "paymos", "~> 1.0"
```

### Knife

```bash
knife supermarket install paymos
```

## Security Warning: Never Store Secrets in Chef Node Attributes

> **IMPORTANT:** Chef Server persists and indexes node attributes in cleartext. **Never** put `api_key_id`, `api_secret`, `webhook_secret`, `webhook_secrets`, or sensitive `extra_env` values into roles, environments, or persisted node attributes. Always load credentials via **Chef Vault** (`use_chef_vault: true`) or **encrypted data bags** (`data_bag` + `data_bag_item`), or pass them directly inside a wrapper cookbook from your secrets manager.

## Custom Resources

### `paymos_mcp_server`

`@paymos/mcp` runs over a **stdio MCP transport** (`StdioServerTransport`) launched on demand by an MCP client or CLI wrapper (`paymos-mcp connect` for OAuth 2.1 PKCE, or `paymos-mcp` with Sandbox test keys). `paymos_mcp_server` installs a strictly pinned SemVer release of `@paymos/mcp` (default `1.12.1`) into an isolated prefix (`/opt/paymos/mcp`) using `--ignore-scripts` and array-form `execute` (no shell interpolation), symlinks `/usr/local/bin/paymos` and `/usr/local/bin/paymos-mcp`, creates a dedicated non-login `paymos` system user (`/usr/sbin/nologin`) and `0750` `/etc/paymos` directory, and renders `0600` user-owned (`paymos:paymos`, `sensitive true`) environment and optional Sandbox `credentials.json` files matching `@paymos/mcp`'s strict file-permission checks. See the [Paymos MCP documentation](https://paymos.io/docs/mcp) for client setup.

#### Connect Mode (OAuth 2.1 PKCE — Default)

```ruby
paymos_mcp_server "default" do
  mcp_version "1.12.1"
  mode "connect"
  mcp_origin "https://app.paymos.io"
  webhook_secret vault_item["webhook_secret"] # optional whsec_* for offline verification
  action :install
end
```

#### Local Sandbox Mode (`pk_test_*` / `sk_test_*` Only)

```ruby
paymos_mcp_server "sandbox" do
  mcp_version "1.12.1"
  mode "sandbox"
  write_credentials_file true # writes 0600 paymos:paymos /etc/paymos/credentials.json & sets PAYMOS_CREDENTIALS_FILE
  api_key_id vault_item["api_key_id"]         # pk_test_* only (live & rk_* keys rejected)
  api_secret vault_item["api_secret"]         # sk_test_* only
  webhook_secret vault_item["webhook_secret"] # optional whsec_*
  action :install
end
```

#### Actions

- `:install` *(default)* — Creates the dedicated non-root system user/group, `0750` `/etc/paymos`, installs `@paymos/mcp@<mcp_version>`, links CLI binaries, and renders `0600` `<user>:<group>` `sensitive true` `mcp.env` (and optional `credentials.json` in `sandbox` mode).
- `:remove` — Removes `env_file`, `credentials_file`, CLI symlinks, and `install_dir` (refusing any protected system directory).

#### Properties

| Property | Type | Default | Description |
| --- | --- | --- | --- |
| `instance_name` | `String` | *(name property)* | Logical name for this Paymos MCP installation. |
| `mcp_version` | `String` | `"1.12.1"` | Pinned SemVer version of `@paymos/mcp` (ranges, tags, and shell chars rejected). |
| `mode` | `String` | `"connect"` | `"connect"` (OAuth 2.1 PKCE; rejects API keys) or `"sandbox"` (`pk_test_*` + `sk_test_*` only). |
| `mcp_origin` | `String` | `"https://app.paymos.io"` | HTTPS-only Paymos Merchant MCP origin rendered as `PAYMOS_MCP_ORIGIN` in `connect` mode. |
| `user` / `group` | `String` | `"paymos"` / `"paymos"` | Dedicated non-root system user/group owning `0600` MCP files (`root` rejected). |
| `shell` | `String` | `"/usr/sbin/nologin"` | Non-login shell assigned to `user`. |
| `config_dir` | `String` | `"/etc/paymos"` | Dedicated non-system config directory (`0750` `root:<group>`). |
| `env_file` | `String` | `"/etc/paymos/mcp.env"` | `0600` `<user>:<group>` `sensitive true` environment file. |
| `write_credentials_file` | `Boolean` | `false` | In `sandbox` mode, write `0600` `<user>:<group>` `credentials.json` and export `PAYMOS_CREDENTIALS_FILE`. |
| `credentials_file` | `String` | `"/etc/paymos/credentials.json"` | Path to the optional `0600` Sandbox JSON credentials file. |
| `install_dir` | `String` | `"/opt/paymos/mcp"` | Isolated non-system npm installation prefix. |
| `npm_bin` | `String` | `"/usr/bin/npm"` | Absolute path to `npm`. |
| `link_cli_bins` | `Boolean` | `true` | Manage `/usr/local/bin/paymos` and `/usr/local/bin/paymos-mcp` symlinks. |
| `require_credentials` | `Boolean`/`nil` | `nil` | In `sandbox` mode, defaults to `true` (fail closed without `pk_test_*`/`sk_test_*`). |
| `api_key_id` | `String` *(sensitive)* | `nil` | Sandbox Payment key (`pk_test_*` only; rejected in `connect` mode). |
| `api_secret` | `String` *(sensitive)* | `nil` | Sandbox Payment secret (`sk_test_*` only; rejected in `connect` mode). |
| `webhook_secret` | `String` *(sensitive)* | `nil` | Optional `whsec_*` signing secret for offline `verify_webhook_signature`. |
| `extra_env` | `Hash` *(sensitive)* | `{}` | Optional validated extra environment variables (blocks `LD_*`, `NODE_OPTIONS`, `OPENSSL_*`, proxy vars, and managed `PAYMOS_*` overrides). |

### `paymos_webhook_config`

Renders `0640` / `0600` `sensitive true` Paymos webhook configuration files (`.env`, `.json`, or `both`) supporting up to **8** rotating signing secrets, replay-window tolerance (`0..86400`, default `300`), and request-body limits (`256..10485760`, default `1048576`), plus an optional hardened NGINX reverse-proxy configuration preserving exact raw request bytes for `X-Webhook-Signature` HMAC-SHA256 verification. See [Paymos Webhooks](https://paymos.io/docs/webhooks) for all **18 canonical webhook events** (`9` invoice, `6` withdrawal, and `3` payment channel deposit events).

```ruby
paymos_webhook_config "payments" do
  owner "root"
  group "paymos"
  mode "0640" # default for root:paymos (0600 when owner is non-root or group is root)
  config_format "both" # "env", "json", or "both"
  webhook_secret vault_item["webhook_secret"]
  webhook_secrets [vault_item["webhook_secret_previous"]]
  tolerance_seconds 300
  max_body_bytes 1_048_576
  bind_address "127.0.0.1"
  listen_port 8080
  nginx_enabled true
  nginx_server_block false # defaults to /etc/nginx/snippets/paymos-webhook.conf
  nginx_location "/webhooks/paymos"
  nginx_reload_service true # runs `nginx -t` before reloading nginx
  action :create
end
```

#### Actions

- `:create` *(default)* — Validates all secrets and parameters, creates the `0750` config directory, renders `0640`/`0600` `sensitive true` `.env`/`.json` files, optionally writes the hardened NGINX config, and validates via `nginx -t` before reloading NGINX.
- `:delete` — Removes only the secret files scoped to `config_format` (`env`, `json`, or `both`) and, when `nginx_enabled` is `true`, removes `nginx_conf_path` (validating with `nginx -t` before reload).

#### Properties

| Property | Type | Default | Description |
| --- | --- | --- | --- |
| `config_name` | `String` | *(name property)* | Logical name for this webhook configuration. |
| `config_dir` | `String` | `"/etc/paymos"` | Dedicated non-system config directory (`0750` `root:<group>`). |
| `owner` / `group` | `String` | `"root"` / `"paymos"` | Owner and group for rendered webhook files. |
| `mode` | `String`/`nil` | `nil` | `"0600"` or `"0640"` (defaults to `"0640"` for `root:<non-root group>`, `"0600"` otherwise). |
| `manage_group` | `Boolean` | `true` | Create `group` as a system group when not `root`. |
| `config_format` | `String` | `"env"` | `"env"`, `"json"`, or `"both"`. |
| `env_file` | `String` | `"/etc/paymos/webhook.env"` | Path to the sensitive `.env` file. |
| `json_file` | `String` | `"/etc/paymos/webhook.json"` | Path to the sensitive `.json` file. |
| `webhook_secret` | `String` *(sensitive)* | `nil` | Primary `whsec_*` signing secret. |
| `webhook_secrets` | `Array` *(sensitive)* | `[]` | Additional rotating signing secrets (max 8 total, deduplicated). |
| `tolerance_seconds` | `Integer` | `300` | Replay tolerance window (`0..86400`). |
| `max_body_bytes` | `Integer` | `1048576` | Max accepted body size (`256..10485760`; formatted as `1m` for `1048576`). |
| `bind_address` | `String` | `"127.0.0.1"` | Bare IPv4/IPv6 bind literal (`0.0.0.0`, `::`, and `::ffff:0.0.0.0` rejected for NGINX upstreams). |
| `listen_port` | `Integer` | `8080` | Local webhook TCP port (`1..65535`). |
| `upstream_scheme` | `String` | `"http"` | `"http"` or `"https"` (`https` enables `proxy_ssl_verify on;` and TLS 1.2+). |
| `nginx_enabled` | `Boolean` | `false` | Render a hardened NGINX reverse-proxy config. |
| `nginx_bin` | `String` | `"/usr/sbin/nginx"` | Absolute path to `nginx` used for `nginx -t` pre-reload validation. |
| `nginx_conf_path` | `String`/`nil` | `nil` | Defaults to `/etc/nginx/snippets/paymos-webhook.conf` (snippet) or `/etc/nginx/conf.d/paymos-webhook.conf` (server block). Bare snippets inside `/etc/nginx/conf.d/` or `/etc/nginx/sites-enabled/` are rejected fail-closed. |
| `nginx_location` | `String` | `"/webhooks/paymos"` | Exact-match NGINX location path (`location = ...`). |
| `nginx_server_block` | `Boolean` | `false` | Render a complete TLS 1.2+ `server {}` block instead of an includable snippet. |
| `nginx_server_name` | `String`/`nil` | `nil` | Required ASCII DNS `server_name` when `nginx_server_block` is `true`. |
| `nginx_ssl_certificate` | `String`/`nil` | `nil` | Required TLS certificate PEM path when `nginx_server_block` is `true`. |
| `nginx_ssl_certificate_key` | `String`/`nil` | `nil` | Required TLS private key PEM path when `nginx_server_block` is `true`. |
| `nginx_proxy_ssl_trusted_certificate` | `String`/`nil` | `nil` | **Required** when `nginx_enabled` is `true` and `upstream_scheme` is `"https"` — absolute path to the CA PEM bundle for `proxy_ssl_verify on;` (for example, `/etc/ssl/certs/ca-certificates.crt` on Debian/Ubuntu or `/etc/pki/tls/cert.pem` on RHEL/Rocky/AlmaLinux). |
| `nginx_proxy_ssl_name` | `String`/`nil` | `nil` | Optional ASCII DNS SNI/cert hostname for HTTPS upstreams. |
| `nginx_connect_timeout` / `nginx_send_timeout` / `nginx_read_timeout` | `Integer` | `10` / `15` / `15` | Bounded NGINX proxy timeouts (`1..120` seconds). |
| `nginx_reload_service` | `Boolean` | `false` | Run `nginx -t` and reload `service[nginx]` after changes. |

#### NGINX Reverse-Proxy Hardening

- Exact-match `location = /webhooks/paymos` with `limit_except POST { deny all; }`
- `proxy_request_buffering on;` and `proxy_pass_request_headers on;` preserving exact raw bytes and `X-Webhook-Signature`
- `client_max_body_size 1m;` (derived from validated `max_body_bytes`)
- `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and HSTS headers
- Automatic `proxy_ssl_verify on;`, `proxy_ssl_verify_depth 2;`, `proxy_ssl_protocols TLSv1.2 TLSv1.3;`, `proxy_ssl_server_name on;`, and mandatory `proxy_ssl_trusted_certificate` when `upstream_scheme == "https"` (fails closed if `nginx_proxy_ssl_trusted_certificate` is omitted, preventing `nginx -t` failure)
- Mandatory `nginx -t` validation before `service[nginx] :reload`

## Recipes

All recipes are strictly opt-in and perform a safe no-op whenever their `enabled` attribute is `false`. Partial `data_bag` / `data_bag_item` settings fail closed with `PaymosCookbook::ConfigError`.

- `paymos::default` — Includes `paymos::mcp_server` when `node["paymos"]["mcp"]["enabled"]` is `true` and `paymos::webhook_proxy` when `node["paymos"]["webhook"]["enabled"]` is `true`.
- `paymos::mcp_server` — Configures `paymos_mcp_server` from Chef Vault (`use_chef_vault: true`) or an encrypted data bag (`data_bag` + `data_bag_item`).
- `paymos::webhook_proxy` — Configures `paymos_webhook_config` from Chef Vault or an encrypted data bag.

## Attributes

All defaults live in `attributes/default.rb` with zero hardcoded secrets:

| Attribute | Default | Description |
| --- | --- | --- |
| `node["paymos"]["user"]` | `"paymos"` | Dedicated non-root service user. |
| `node["paymos"]["group"]` | `"paymos"` | Dedicated system group. |
| `node["paymos"]["config_dir"]` | `"/etc/paymos"` | `0750` configuration directory. |
| `node["paymos"]["install_dir"]` | `"/opt/paymos/mcp"` | Isolated `@paymos/mcp` npm prefix. |
| `node["paymos"]["mcp_version"]` | `"1.12.1"` | Pinned `@paymos/mcp` SemVer version. |
| `node["paymos"]["mcp"]["enabled"]` | `false` | Opt-in toggle for `paymos::mcp_server`. |
| `node["paymos"]["mcp"]["mode"]` | `"connect"` | `"connect"` (OAuth 2.1 PKCE) or `"sandbox"` (`pk_test_*`/`sk_test_*`). |
| `node["paymos"]["mcp"]["mcp_origin"]` | `"https://app.paymos.io"` | HTTPS-only origin for `connect` mode. |
| `node["paymos"]["webhook"]["enabled"]` | `false` | Opt-in toggle for `paymos::webhook_proxy`. |
| `node["paymos"]["webhook"]["tolerance_seconds"]` | `300` | Replay tolerance window (`0..86400`). |
| `node["paymos"]["webhook"]["max_body_bytes"]` | `1048576` | Maximum webhook body size in bytes (`1m`). |
| `node["paymos"]["webhook"]["bind_address"]` | `"127.0.0.1"` | Loopback bind IP for the local webhook service. |
| `node["paymos"]["webhook"]["listen_port"]` | `8080` | Local webhook service TCP port. |

## Ruby Helper Library (`PaymosCookbook`)

`libraries/paymos_helpers.rb` exposes pure Ruby stdlib helpers available to wrapper cookbooks, Chef handlers, and Ruby verification scripts:

- **`PaymosCookbook::Helpers.sign_request_headers(api_key, api_secret, timestamp, method, path, query, body)`** — Canonical Paymos Merchant API `HMAC-SHA256` request signing (`Authorization: HMAC-SHA256 <key>:<base64>` + `X-Request-Timestamp`). Empty request bodies hash to `""` (never `sha256("")`).
- **`PaymosCookbook::Helpers.verify_webhook_signature(header, raw_body, secrets:, tolerance_seconds: 300)`** — Fail-closed offline `X-Webhook-Signature` verifier supporting dual-`v1=` rotation, up to 8 secrets, constant-time `OpenSSL.fixed_length_secure_compare` without early exit, dummy HMAC execution when unconfigured (zero secret-presence oracle), and full UTF-8/lone-surrogate payload validation.
- **`PaymosCookbook::Helpers.redact_secrets(input)`** — Scrubs Paymos keys (`pk_*`, `rk_*`, `sk_*`, `whsec_*`), OAuth tokens, `HMAC-SHA256` / `Bearer` / `Basic` headers, webhook signatures (`t=...,v1=...` and standalone `v1=`), obfuscated JSON/percent escapes without delimiter breakout, and log-injection control characters.
- **Strict validators:** `validate_semver!`, `validate_api_key!`, `validate_payout_api_key!`, `validate_api_secret!`, `validate_credential_pair!`, `validate_mcp_credentials!`, `validate_webhook_secrets!`, `validate_https_base_url!`, `validate_systemd_env_value!`, `validate_unix_name!`, `validate_path!`, `validate_managed_dir!`, `validate_secret_file_path!`, `validate_nginx_conf_path!`, `resolve_webhook_file_mode`, `validate_data_bag_pair!`.

## Security Practices

- **Never persist credentials in Chef node attributes:** Use Chef Vault or encrypted data bags.
- **Strict permissions & `sensitive true`:** MCP credentials use `0600 <user>:<group>`; webhook files default to `0640 root:<group>` (or `0600` for non-root owners) inside `0750` `/etc/paymos`, all marked `sensitive true`.
- **Canonical key & resource prefixes:** Keys use `pk_*`, `rk_*`, `sk_*` (never `rs_*`), and `whsec_*`; Paymos objects use `inv_`, `wdr_`, `pc_`, `pcd_`, `evt_`, `prj_`, and `price_`.

See [SECURITY.md](SECURITY.md) for the complete threat model and private vulnerability reporting (`security@paymos.io`).

## Testing

Unit tests run directly on Ruby `>= 3.2` using Ruby stdlib + `test-unit` (no Chef Workstation required):

```bash
bundle install
bundle exec rake
```

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
