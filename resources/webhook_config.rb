# frozen_string_literal: true

unified_mode true
provides :paymos_webhook_config

description "Manages sensitive Paymos webhook configuration files (0600/0640) and optional validated NGINX reverse-proxy snippets."

property :config_name, String,
         name_property: true,
         description: "Logical name for this Paymos webhook configuration."

property :config_dir, String,
         default: PaymosCookbook::Constants::DEFAULT_CONFIG_DIR,
         description: "Dedicated non-system directory holding Paymos webhook configuration files (created with mode 0750)."

property :owner, String,
         default: "root",
         description: "File owner for rendered webhook credential files."

property :group, String,
         default: PaymosCookbook::Constants::DEFAULT_GROUP,
         description: "Group assigned to the config directory and webhook credential files."

property :mode, [String, nil],
         default: nil,
         description: "File mode for webhook secret files (0600 or 0640; defaults to 0640 for root:<non-root group> and 0600 otherwise)."

property :manage_group, [true, false],
         default: true,
         description: "Create the configured group as a system group when not root."

property :config_format, String,
         default: PaymosCookbook::Constants::DEFAULT_CONFIG_FORMAT,
         description: "Credential output format: env, json, or both."

property :env_file, String,
         default: File.join(PaymosCookbook::Constants::DEFAULT_CONFIG_DIR, "webhook.env"),
         description: "Path to the sensitive webhook environment file."

property :json_file, String,
         default: File.join(PaymosCookbook::Constants::DEFAULT_CONFIG_DIR, "webhook.json"),
         description: "Path to the sensitive webhook JSON configuration file."

property :webhook_secret, [String, nil],
         default: nil,
         sensitive: true,
         description: "Primary Paymos webhook signing secret (whsec_*)."

property :webhook_secrets, Array,
         default: [],
         sensitive: true,
         description: "Optional rotation array of Paymos webhook signing secrets (up to 8 total)."

property :tolerance_seconds, Integer,
         default: PaymosCookbook::Constants::DEFAULT_TOLERANCE_SECONDS,
         description: "Replay tolerance window in seconds (0..86400, default 300)."

property :max_body_bytes, Integer,
         default: PaymosCookbook::Constants::DEFAULT_MAX_BODY_BYTES,
         description: "Maximum accepted webhook request body size in bytes (256..10485760, default 1048576)."

property :bind_address, String,
         default: PaymosCookbook::Constants::DEFAULT_BIND_ADDRESS,
         description: "Loopback or interface IP literal where the webhook listener binds."

property :listen_port, Integer,
         default: PaymosCookbook::Constants::DEFAULT_LISTEN_PORT,
         description: "TCP port where the local webhook listener accepts proxied requests."

property :upstream_scheme, String,
         default: PaymosCookbook::Constants::DEFAULT_UPSTREAM_SCHEME,
         description: "Upstream scheme used by NGINX when proxying to the webhook listener (http or https)."

property :nginx_enabled, [true, false],
         default: false,
         description: "Render a hardened NGINX reverse-proxy configuration for Paymos webhook ingestion."

property :nginx_bin, String,
         default: PaymosCookbook::Constants::DEFAULT_NGINX_BIN,
         description: "Absolute path to the nginx executable used for pre-reload validation (nginx -t)."

property :nginx_conf_path, [String, nil],
         default: nil,
         description: "Destination path for the NGINX config (defaults to /etc/nginx/snippets/paymos-webhook.conf for location snippets and /etc/nginx/conf.d/paymos-webhook.conf for full server blocks)."

property :nginx_location, String,
         default: PaymosCookbook::Constants::DEFAULT_WEBHOOK_LOCATION,
         description: "Exact NGINX location path serving Paymos webhooks."

property :nginx_server_block, [true, false],
         default: false,
         description: "Wrap the location block in a complete HTTPS server block enforcing TLS 1.2+."

property :nginx_server_name, [String, nil],
         default: nil,
         description: "ASCII DNS server_name required when nginx_server_block is true."

property :nginx_ssl_certificate, [String, nil],
         default: nil,
         description: "Absolute path to TLS certificate PEM required when nginx_server_block is true."

property :nginx_ssl_certificate_key, [String, nil],
         default: nil,
         description: "Absolute path to TLS private key PEM required when nginx_server_block is true."

property :nginx_proxy_ssl_trusted_certificate, [String, nil],
         default: nil,
         description: "Absolute path to trusted CA PEM bundle (required when nginx_enabled is true and upstream_scheme is https, e.g. /etc/ssl/certs/ca-certificates.crt or /etc/pki/tls/cert.pem)."

property :nginx_proxy_ssl_name, [String, nil],
         default: nil,
         description: "Optional ASCII DNS hostname for SNI and certificate validation on HTTPS upstreams."

property :nginx_connect_timeout, Integer,
         default: 10,
         description: "NGINX proxy_connect_timeout in seconds (1..120)."

property :nginx_send_timeout, Integer,
         default: PaymosCookbook::Constants::DEFAULT_NGINX_TIMEOUT_SECONDS,
         description: "NGINX proxy_send_timeout in seconds (1..120)."

property :nginx_read_timeout, Integer,
         default: PaymosCookbook::Constants::DEFAULT_NGINX_TIMEOUT_SECONDS,
         description: "NGINX proxy_read_timeout in seconds (1..120)."

property :nginx_reload_service, [true, false],
         default: false,
         description: "Validate with nginx -t and notify service[nginx] to reload after updating the NGINX config."

default_action :create

action :create do
  helpers = PaymosCookbook::Helpers

  valid_owner = helpers.validate_unix_name!(new_resource.owner, name: "owner")
  valid_group = helpers.validate_unix_name!(new_resource.group, name: "group")
  valid_mode = helpers.resolve_webhook_file_mode(new_resource.mode, owner: valid_owner, group: valid_group)
  valid_config_dir = helpers.validate_managed_dir!(new_resource.config_dir, name: "config_dir")
  valid_format = helpers.validate_config_format!(new_resource.config_format)
  valid_env_file = helpers.validate_secret_file_path!(new_resource.env_file, name: "env_file")
  valid_json_file = helpers.validate_secret_file_path!(new_resource.json_file, name: "json_file")
  valid_tolerance = helpers.validate_tolerance_seconds!(new_resource.tolerance_seconds)
  valid_max_body = helpers.validate_max_body_bytes!(new_resource.max_body_bytes)
  valid_bind = helpers.validate_bind_address!(new_resource.bind_address)
  valid_port = helpers.validate_port!(new_resource.listen_port)
  valid_scheme = helpers.validate_upstream_scheme!(new_resource.upstream_scheme)

  secrets = helpers.validate_webhook_secrets!(
    new_resource.webhook_secret,
    new_resource.webhook_secrets,
    require_at_least_one: true
  )

  write_env = %w[env both].include?(valid_format)
  write_json = %w[json both].include?(valid_format)

  if write_env
    helpers.format_webhook_secrets_env_value(secrets)
  end

  valid_server_name = nil
  valid_ssl_cert = nil
  valid_ssl_key = nil
  valid_proxy_ssl_ca = nil
  valid_proxy_ssl_name = nil

  if new_resource.nginx_enabled
    valid_nginx_bin = helpers.validate_path!(new_resource.nginx_bin, name: "nginx_bin")
    valid_nginx_path = helpers.resolve_nginx_conf_path(
      new_resource.nginx_conf_path,
      server_block: new_resource.nginx_server_block
    )
    valid_nginx_location = helpers.validate_nginx_location!(new_resource.nginx_location)
    valid_connect_timeout = helpers.validate_nginx_timeout!(new_resource.nginx_connect_timeout, name: "nginx_connect_timeout")
    valid_send_timeout = helpers.validate_nginx_timeout!(new_resource.nginx_send_timeout, name: "nginx_send_timeout")
    valid_read_timeout = helpers.validate_nginx_timeout!(new_resource.nginx_read_timeout, name: "nginx_read_timeout")
    helpers.format_nginx_upstream(valid_scheme, valid_bind, valid_port)

    if new_resource.nginx_server_block
      valid_server_name = helpers.validate_nginx_server_name!(new_resource.nginx_server_name)
      valid_ssl_cert = helpers.validate_path!(new_resource.nginx_ssl_certificate, name: "nginx_ssl_certificate")
      valid_ssl_key = helpers.validate_path!(new_resource.nginx_ssl_certificate_key, name: "nginx_ssl_certificate_key")
    end

    if valid_scheme == "https"
      if new_resource.nginx_proxy_ssl_trusted_certificate.nil? || new_resource.nginx_proxy_ssl_trusted_certificate.to_s.empty?
        raise PaymosCookbook::ConfigError,
              "nginx_proxy_ssl_trusted_certificate is required when upstream_scheme is https (NGINX proxy_ssl_verify on requires an explicit CA PEM bundle such as /etc/ssl/certs/ca-certificates.crt or /etc/pki/tls/cert.pem)"
      end
      valid_proxy_ssl_ca = helpers.validate_path!(
        new_resource.nginx_proxy_ssl_trusted_certificate,
        name: "nginx_proxy_ssl_trusted_certificate"
      )
    elsif new_resource.nginx_proxy_ssl_trusted_certificate && !new_resource.nginx_proxy_ssl_trusted_certificate.empty?
      valid_proxy_ssl_ca = helpers.validate_path!(
        new_resource.nginx_proxy_ssl_trusted_certificate,
        name: "nginx_proxy_ssl_trusted_certificate"
      )
    end

    if new_resource.nginx_proxy_ssl_name
      valid_proxy_ssl_name = helpers.validate_nginx_server_name!(
        new_resource.nginx_proxy_ssl_name,
        name: "nginx_proxy_ssl_name"
      )
    end
  end

  if new_resource.manage_group && valid_group != "root"
    group valid_group do
      system true
      action :create
    end
  end

  directory valid_config_dir do
    owner "root"
    group valid_group
    mode "0750"
    recursive true
    action :create
  end

  if write_env
    env_parent = ::File.dirname(valid_env_file)
    if env_parent != valid_config_dir && !helpers.protected_system_dir?(env_parent)
      directory env_parent do
        owner "root"
        group valid_group
        mode "0750"
        recursive true
        action :create
      end
    end

    template valid_env_file do
      cookbook "paymos"
      source "paymos-webhook.env.erb"
      owner valid_owner
      group valid_group
      mode valid_mode
      sensitive true
      variables(
        webhook_secrets: secrets,
        tolerance_seconds: valid_tolerance,
        max_body_bytes: valid_max_body,
        bind_address: valid_bind,
        listen_port: valid_port
      )
    end
  end

  if write_json
    json_parent = ::File.dirname(valid_json_file)
    if json_parent != valid_config_dir && !helpers.protected_system_dir?(json_parent)
      directory json_parent do
        owner "root"
        group valid_group
        mode "0750"
        recursive true
        action :create
      end
    end

    template valid_json_file do
      cookbook "paymos"
      source "paymos-webhook.json.erb"
      owner valid_owner
      group valid_group
      mode valid_mode
      sensitive true
      variables(
        webhook_secrets: secrets,
        tolerance_seconds: valid_tolerance,
        max_body_bytes: valid_max_body,
        bind_address: valid_bind,
        listen_port: valid_port
      )
    end
  end

  if new_resource.nginx_enabled
    nginx_dir = ::File.dirname(valid_nginx_path)
    if !helpers.protected_system_dir?(nginx_dir)
      directory nginx_dir do
        owner "root"
        group "root"
        mode "0755"
        recursive true
        action :create
      end
    elsif nginx_dir == "/etc/nginx/snippets"
      directory nginx_dir do
        owner "root"
        group "root"
        mode "0755"
        not_if { ::Dir.exist?(nginx_dir) }
        action :create
      end
    end

    if new_resource.nginx_reload_service
      service "nginx" do
        supports status: true, restart: true, reload: true
        action :nothing
      end

      execute "validate_paymos_nginx_config" do
        command [valid_nginx_bin, "-t"]
        action :nothing
        notifies :reload, "service[nginx]", :delayed
      end
    end

    template valid_nginx_path do
      cookbook "paymos"
      source "paymos-webhook.nginx.conf.erb"
      owner "root"
      group "root"
      mode "0644"
      variables(
        nginx_location: valid_nginx_location,
        upstream_scheme: valid_scheme,
        bind_address: valid_bind,
        listen_port: valid_port,
        max_body_bytes: valid_max_body,
        connect_timeout: valid_connect_timeout,
        send_timeout: valid_send_timeout,
        read_timeout: valid_read_timeout,
        server_block: new_resource.nginx_server_block,
        server_name: valid_server_name,
        ssl_certificate: valid_ssl_cert,
        ssl_certificate_key: valid_ssl_key,
        proxy_ssl_trusted_certificate: valid_proxy_ssl_ca,
        proxy_ssl_name: valid_proxy_ssl_name
      )
      notifies :run, "execute[validate_paymos_nginx_config]", :immediately if new_resource.nginx_reload_service
    end
  end
end

action :delete do
  helpers = PaymosCookbook::Helpers

  valid_format = helpers.validate_config_format!(new_resource.config_format)
  remove_env = %w[env both].include?(valid_format)
  remove_json = %w[json both].include?(valid_format)

  if remove_env
    valid_env_file = helpers.validate_secret_file_path!(new_resource.env_file, name: "env_file")
    file valid_env_file do
      sensitive true
      action :delete
    end
  end

  if remove_json
    valid_json_file = helpers.validate_secret_file_path!(new_resource.json_file, name: "json_file")
    file valid_json_file do
      sensitive true
      action :delete
    end
  end

  if new_resource.nginx_enabled
    valid_nginx_bin = helpers.validate_path!(new_resource.nginx_bin, name: "nginx_bin")
    valid_nginx_path = helpers.resolve_nginx_conf_path(
      new_resource.nginx_conf_path,
      server_block: new_resource.nginx_server_block
    )

    if new_resource.nginx_reload_service
      service "nginx" do
        supports status: true, restart: true, reload: true
        action :nothing
      end

      execute "validate_paymos_nginx_config" do
        command [valid_nginx_bin, "-t"]
        action :nothing
        notifies :reload, "service[nginx]", :delayed
      end
    end

    file valid_nginx_path do
      action :delete
      notifies :run, "execute[validate_paymos_nginx_config]", :immediately if new_resource.nginx_reload_service
    end
  end
end
