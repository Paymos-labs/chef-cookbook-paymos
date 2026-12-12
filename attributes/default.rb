# frozen_string_literal: true

# General Paymos defaults (never store secrets in persisted Chef node attributes;
# supply credentials via Chef Vault or encrypted data bags).
default["paymos"]["user"] = "paymos"
default["paymos"]["group"] = "paymos"
default["paymos"]["shell"] = "/usr/sbin/nologin"
default["paymos"]["config_dir"] = "/etc/paymos"
default["paymos"]["install_dir"] = "/opt/paymos/mcp"
default["paymos"]["mcp_version"] = "1.12.1"
default["paymos"]["npm_bin"] = "/usr/bin/npm"

# Paymos MCP CLI & stdio configuration defaults (explicit opt-in)
default["paymos"]["mcp"]["enabled"] = false
default["paymos"]["mcp"]["mode"] = "connect"
default["paymos"]["mcp"]["mcp_origin"] = "https://app.paymos.io"
default["paymos"]["mcp"]["require_credentials"] = nil
default["paymos"]["mcp"]["link_cli_bins"] = true
default["paymos"]["mcp"]["env_file"] = "/etc/paymos/mcp.env"
default["paymos"]["mcp"]["write_credentials_file"] = false
default["paymos"]["mcp"]["credentials_file"] = "/etc/paymos/credentials.json"
default["paymos"]["mcp"]["api_key_id"] = nil
default["paymos"]["mcp"]["api_secret"] = nil
default["paymos"]["mcp"]["webhook_secret"] = nil
default["paymos"]["mcp"]["extra_env"] = {}
default["paymos"]["mcp"]["data_bag"] = nil
default["paymos"]["mcp"]["data_bag_item"] = nil
default["paymos"]["mcp"]["use_chef_vault"] = false

# Paymos webhook configuration & NGINX reverse-proxy defaults (explicit opt-in)
default["paymos"]["webhook"]["enabled"] = false
default["paymos"]["webhook"]["owner"] = "root"
default["paymos"]["webhook"]["group"] = "paymos"
default["paymos"]["webhook"]["mode"] = nil
default["paymos"]["webhook"]["manage_group"] = true
default["paymos"]["webhook"]["config_format"] = "env"
default["paymos"]["webhook"]["env_file"] = "/etc/paymos/webhook.env"
default["paymos"]["webhook"]["json_file"] = "/etc/paymos/webhook.json"
default["paymos"]["webhook"]["webhook_secret"] = nil
default["paymos"]["webhook"]["webhook_secrets"] = []
default["paymos"]["webhook"]["tolerance_seconds"] = 300
default["paymos"]["webhook"]["max_body_bytes"] = 1_048_576
default["paymos"]["webhook"]["bind_address"] = "127.0.0.1"
default["paymos"]["webhook"]["listen_port"] = 8080
default["paymos"]["webhook"]["upstream_scheme"] = "http"
default["paymos"]["webhook"]["nginx_enabled"] = false
default["paymos"]["webhook"]["nginx_bin"] = "/usr/sbin/nginx"
default["paymos"]["webhook"]["nginx_conf_path"] = nil
default["paymos"]["webhook"]["nginx_location"] = "/webhooks/paymos"
default["paymos"]["webhook"]["nginx_server_block"] = false
default["paymos"]["webhook"]["nginx_server_name"] = nil
default["paymos"]["webhook"]["nginx_ssl_certificate"] = nil
default["paymos"]["webhook"]["nginx_ssl_certificate_key"] = nil
default["paymos"]["webhook"]["nginx_proxy_ssl_trusted_certificate"] = nil
default["paymos"]["webhook"]["nginx_proxy_ssl_name"] = nil
default["paymos"]["webhook"]["nginx_connect_timeout"] = 10
default["paymos"]["webhook"]["nginx_send_timeout"] = 15
default["paymos"]["webhook"]["nginx_read_timeout"] = 15
default["paymos"]["webhook"]["nginx_reload_service"] = false
default["paymos"]["webhook"]["data_bag"] = nil
default["paymos"]["webhook"]["data_bag_item"] = nil
default["paymos"]["webhook"]["use_chef_vault"] = false
