# Changelog

All notable changes to the `paymos` Chef Infra cookbook will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added

- Initial release of the `paymos` Chef Infra cookbook (`chef_version ">= 16.0"`) with zero external cookbook dependencies.
- `paymos_mcp_server` custom resource (`unified_mode true`) with `:install` and `:remove` actions: installs pinned SemVer `@paymos/mcp` (default `1.12.1`) with `--ignore-scripts` and array-form `execute`, symlinks `/usr/local/bin/paymos` and `/usr/local/bin/paymos-mcp`, creates dedicated non-login `paymos` user/group, and manages `0600` user-owned sensitive `mcp.env` (and optional Sandbox `credentials.json`) matching `@paymos/mcp`'s real stdio transport architecture (`connect` OAuth 2.1 PKCE mode rejecting API keys; `sandbox` mode accepting `pk_test_*`/`sk_test_*` only).
- `paymos_webhook_config` custom resource (`unified_mode true`) with `:create` and `:delete` actions managing `0640`/`0600` `sensitive true` webhook `.env` / `.json` configuration (up to 8 rotating signing secrets) and optional hardened NGINX reverse-proxy snippets (`/etc/nginx/snippets/paymos-webhook.conf` for location snippets, `/etc/nginx/conf.d/paymos-webhook.conf` for full TLS 1.2+ server blocks, `proxy_ssl_verify on;` on HTTPS upstreams, and `nginx -t` validation before reload).
- Pure Ruby helper library (`libraries/paymos_helpers.rb`) providing strict input validators, protected system-directory guards, anti-SSRF HTTPS origin validation, canonical Paymos HMAC-SHA256 request signing, fail-closed constant-time `X-Webhook-Signature` verification (with lone-surrogate UTF-8 protection), and multi-pass secret redaction verified against all 20 Paymos SDK conformance vectors.
- Safe opt-in recipes (`default`, `mcp_server`, `webhook_proxy`) supporting Chef Vault and encrypted data bags with strict `enabled` enforcement and zero hardcoded secrets.
