# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Model

The `paymos` Chef Infra cookbook is engineered to fail closed across credential handling, `@paymos/mcp` stdio installation, and webhook reverse-proxy configuration:

- **Zero secret disclosure in Chef logs or diffs:** All secret properties (`api_key_id`, `api_secret`, `webhook_secret`, `webhook_secrets`, `extra_env`) and every rendered credential file (`0600` / `0640`) are marked `sensitive true`. Validation error messages never echo secret material. Never store secrets in persisted Chef node attributes; use Chef Vault or encrypted data bags.
- **Strict `@paymos/mcp` mode & credential isolation:** `@paymos/mcp` runs as a stdio transport (`StdioServerTransport`) launched by an MCP client or CLI wrapper, not as a background daemon. In `connect` mode (OAuth 2.1 PKCE), `paymos_mcp_server` refuses `api_key_id`/`api_secret` so unused API keys are never staged on disk. In `sandbox` mode, only `pk_test_*` + `sk_test_*` keys are accepted (`pk_live_*`, `sk_live_*`, `rk_*`, and invalid `rs_*` prefixes are rejected), and `mcp.env` / optional `credentials.json` are owned by `0600 <user>:<group>` matching `@paymos/mcp`'s strict `stat.uid` and `0600` file-permission checks.
- **Supply-chain-safe package installation:** `@paymos/mcp` is installed using strict pinned SemVer validation (`validate_semver!`), array-form `execute` invocations (direct `execve`, no `/bin/sh -c`), and `--ignore-scripts`.
- **Protected system-directory denylist:** `config_dir`, `install_dir`, and secret file paths refuse protected system directories (`/`, `/etc`, `/usr`, `/opt`, `/var`, `/etc/nginx`, `/etc/nginx/conf.d`, etc.) so `:install`, `:create`, and `:remove` can never mutate permissions on or recursively delete system paths.
- **NGINX safety & pre-reload validation:** Bare `location` snippets default to `/etc/nginx/snippets/paymos-webhook.conf` and fail closed if aimed at `/etc/nginx/conf.d/` or `/etc/nginx/sites-enabled/`. Full TLS 1.2+ server blocks default to `/etc/nginx/conf.d/paymos-webhook.conf`. HTTPS upstreams enforce `proxy_ssl_verify on;` and `proxy_ssl_protocols TLSv1.2 TLSv1.3;`. Before notifying `service[nginx] :reload`, Chef runs `nginx -t` via array-form `execute`.
- **EnvironmentFile & NGINX injection defense:** All rendered environment values reject control characters (`C0`, `DEL`, `C1`, `U+2028`, `U+2029`), ASCII and Unicode whitespace (`\u00A0`, `\u200B`, `\uFEFF`), quotes, backslashes, `#`, `%`, `$`, `;`, `|`, `&`, `<`, `>`, `(`, `)`, and dangerous loader/TLS/proxy override variables (`LD_*`, `NODE_OPTIONS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `OPENSSL_*`, `SSL_CERT_*`, `HTTP_PROXY`, `HTTPS_PROXY`, `HOSTALIASES`, etc.).
- **Anti-SSRF HTTPS-only origin validation:** `validate_https_base_url!` requires `https://`, rejects userinfo, paths, queries, fragments, empty/leading-zero ports, non-ASCII Unicode lookalike hostnames, single-label internal hostnames, and all non-public IPv4/IPv6 ranges (including `192.88.99.0/24`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b:1::/48`, `2001::/23`, `3fff::/20`, `fec0::/10`, and octal/hex/decimal shorthand).
- **Fail-closed offline webhook verification:** `PaymosCookbook::WebhookVerifier` enforces exact `t=<unix>,v1=<64-lowercase-hex>` parsing, replay window validation before secret lookup, constant-time `OpenSSL.fixed_length_secure_compare` across all `(secret, v1)` pairs without early exit, dummy HMAC execution when unconfigured (zero secret-presence oracle), linear `O(n)` JSON nesting-depth checks (`max_depth = 64`), full UTF-8 validation across decoded JSON keys and values (blocking lone UTF-16 surrogates `\uD800`–`\uDFFF`), dangerous key rejection, and canonical 18-event schema validation.
- **Hardened log redaction:** `PaymosCookbook::Redactor` scrubs literal and obfuscated Paymos tokens, OAuth tokens (`access_token`, `refresh_token`, `id_token`), `HMAC-SHA256` / `Bearer` / `Basic` headers, `t=...,v1=...` and standalone `v1=` signatures without decoding quote/backslash delimiters, and neutralizes log-injection control characters.

## Reporting a Vulnerability

Please report security issues privately to `security@paymos.io` rather than opening a public GitHub issue. Include the affected cookbook version, Chef Infra Client version, OS platform, and reproduction steps.

For Paymos webhook security guidelines, see https://paymos.io/docs/webhooks.
