# frozen_string_literal: true

require_relative "helper"

class TemplatesAndPackagingTest < Test::Unit::TestCase
  include PaymosCookbookTestHelpers

  Helpers = PaymosCookbook::Helpers
  ConfigError = PaymosCookbook::ConfigError

  def test_mcp_env_template_connect_mode_renders_real_vars_and_rejects_api_keys
    rendered = render_template(
      "paymos-mcp.env.erb",
      mode: "connect",
      mcp_origin: "https://app.paymos.io",
      webhook_secret: "whsec_abc123",
      extra_env: { "PAYMOS_LOG_FORMAT" => "json" }
    )

    assert_include rendered, "PAYMOS_MCP_ORIGIN=https://app.paymos.io\n"
    assert_include rendered, "PAYMOS_WEBHOOK_SECRET=whsec_abc123\n"
    assert_include rendered, "PAYMOS_LOG_FORMAT=json\n"
    assert_not_include rendered, "PAYMOS_API_BASE_URL"
    assert_not_include rendered, "PAYMOS_PAYOUT_API_KEY_ID"
    assert_not_include rendered, "PAYMOS_PAYOUT_API_SECRET"

    # Connect mode MUST reject API keys and write_credentials_file
    assert_raise(ConfigError) do
      render_template(
        "paymos-mcp.env.erb",
        mode: "connect",
        mcp_origin: "https://app.paymos.io",
        api_key_id: "pk_live_123",
        api_secret: "sk_live_456"
      )
    end

    assert_raise(ConfigError) do
      render_template(
        "paymos-mcp.env.erb",
        mode: "connect",
        mcp_origin: "https://app.paymos.io",
        write_credentials_file: true
      )
    end
  end

  def test_mcp_env_and_credentials_json_templates_sandbox_mode_and_injection_blocks
    # Sandbox mode with direct env vars
    rendered_env = render_template(
      "paymos-mcp.env.erb",
      mode: "sandbox",
      api_key_id: "pk_test_123",
      api_secret: "sk_test_456",
      webhook_secret: "whsec_abc123",
      write_credentials_file: false
    )
    assert_include rendered_env, "PAYMOS_API_KEY_ID=pk_test_123\n"
    assert_include rendered_env, "PAYMOS_API_SECRET=sk_test_456\n"
    assert_include rendered_env, "PAYMOS_WEBHOOK_SECRET=whsec_abc123\n"
    assert_not_include rendered_env, "PAYMOS_MCP_ORIGIN"

    # Sandbox mode with PAYMOS_CREDENTIALS_FILE + credentials.json
    rendered_ref = render_template(
      "paymos-mcp.env.erb",
      mode: "sandbox",
      api_key_id: "pk_test_123",
      api_secret: "sk_test_456",
      write_credentials_file: true,
      credentials_file: "/etc/paymos/credentials.json"
    )
    assert_include rendered_ref, "PAYMOS_CREDENTIALS_FILE=/etc/paymos/credentials.json\n"
    assert_not_include rendered_ref, "sk_test_456"

    cred_json = render_template(
      "paymos-mcp-credentials.json.erb",
      api_key_id: "pk_test_123",
      api_secret: "sk_test_456",
      webhook_secret: "whsec_abc123"
    )
    parsed = JSON.parse(cred_json)
    assert_equal({ "apiKeyId" => "pk_test_123", "apiSecret" => "sk_test_456", "webhookSecret" => "whsec_abc123" }, parsed)

    # Sandbox rejects live keys and payout keys
    assert_raise(ConfigError) do
      render_template("paymos-mcp-credentials.json.erb", api_key_id: "pk_live_123", api_secret: "sk_live_456")
    end
    assert_raise(ConfigError) do
      render_template("paymos-mcp.env.erb", mode: "sandbox", api_key_id: "rk_test_123", api_secret: "sk_test_456")
    end

    # EnvironmentFile newline injection & dangerous env overrides rejected
    assert_raise(ConfigError) do
      render_template(
        "paymos-mcp.env.erb",
        mode: "connect",
        extra_env: { "SAFE_KEY" => "ok\nLD_PRELOAD=/tmp/pwn.so" }
      )
    end
    assert_raise(ConfigError) do
      render_template(
        "paymos-mcp.env.erb",
        mode: "connect",
        extra_env: { "NODE_TLS_REJECT_UNAUTHORIZED" => "0" }
      )
    end
    assert_raise(ConfigError) do
      render_template(
        "paymos-mcp.env.erb",
        mode: "connect",
        extra_env: { "PAYMOS_MCP_ORIGIN" => "https://evil.example.com" }
      )
    end
  end

  def test_webhook_env_and_json_templates_render_rotation_secrets
    env_rendered = render_template(
      "paymos-webhook.env.erb",
      webhook_secrets: %w[whsec_primary_1 whsec_previous_2],
      tolerance_seconds: 300,
      max_body_bytes: 1_048_576,
      bind_address: "127.0.0.1",
      listen_port: 8080
    )

    assert_include env_rendered, "Mode 0600/0640, sensitive."
    assert_not_include env_rendered, "Mode 0600, sensitive."
    assert_include env_rendered, "PAYMOS_WEBHOOK_SECRET=whsec_primary_1\n"
    assert_include env_rendered, "PAYMOS_WEBHOOK_SECRETS=whsec_primary_1,whsec_previous_2\n"
    assert_include env_rendered, "PAYMOS_WEBHOOK_TOLERANCE_SECONDS=300\n"
    assert_include env_rendered, "PAYMOS_WEBHOOK_MAX_BODY_BYTES=1048576\n"
    assert_include env_rendered, "PAYMOS_WEBHOOK_BIND_ADDRESS=127.0.0.1\n"
    assert_include env_rendered, "PAYMOS_WEBHOOK_LISTEN_PORT=8080\n"

    assert_raise(ConfigError) do
      render_template(
        "paymos-webhook.env.erb",
        webhook_secrets: ["whsec_bad,comma"],
        tolerance_seconds: 300,
        max_body_bytes: 1_048_576,
        bind_address: "127.0.0.1",
        listen_port: 8080
      )
    end

    json_rendered = render_template(
      "paymos-webhook.json.erb",
      webhook_secrets: %w[whsec_primary_1 whsec_previous_2],
      tolerance_seconds: 300,
      max_body_bytes: 1_048_576,
      bind_address: "127.0.0.1",
      listen_port: 8080
    )

    parsed = JSON.parse(json_rendered)
    assert_equal "whsec_primary_1", parsed["webhook_secret"]
    assert_equal %w[whsec_primary_1 whsec_previous_2], parsed["webhook_secrets"]
    assert_equal 300, parsed["tolerance_seconds"]
    assert_equal 1_048_576, parsed["max_body_bytes"]
    assert_equal "127.0.0.1", parsed["bind_address"]
    assert_equal 8080, parsed["listen_port"]
  end

  def test_nginx_template_renders_hardened_location_server_block_and_https_upstream_ssl_verify
    snippet = render_template(
      "paymos-webhook.nginx.conf.erb",
      nginx_location: "/webhooks/paymos",
      upstream_scheme: "http",
      bind_address: "127.0.0.1",
      listen_port: 8080,
      max_body_bytes: 1_048_576,
      connect_timeout: 10,
      send_timeout: 15,
      read_timeout: 15,
      server_block: false
    )

    assert_include snippet, "location = /webhooks/paymos {"
    assert_include snippet, "limit_except POST {"
    assert_include snippet, "client_max_body_size 1m;"
    assert_include snippet, "proxy_request_buffering on;"
    assert_include snippet, "proxy_pass_request_headers on;"
    assert_include snippet, 'add_header X-Content-Type-Options "nosniff" always;'
    assert_include snippet, 'add_header Cache-Control "no-store" always;'
    assert_include snippet, "proxy_pass http://127.0.0.1:8080;"
    assert_not_include snippet, "proxy_ssl_verify"

    # [MEDIUM-5] HTTPS upstream emits proxy_ssl_verify on; + TLS 1.2+ + optional CA/SNI
    https_server = render_template(
      "paymos-webhook.nginx.conf.erb",
      nginx_location: "/webhooks/paymos",
      upstream_scheme: "https",
      bind_address: "::1",
      listen_port: 9880,
      max_body_bytes: 1_048_576,
      connect_timeout: 10,
      send_timeout: 15,
      read_timeout: 15,
      server_block: true,
      server_name: "webhooks.example.com",
      ssl_certificate: "/etc/ssl/certs/paymos.pem",
      ssl_certificate_key: "/etc/ssl/private/paymos.key",
      proxy_ssl_trusted_certificate: "/etc/ssl/certs/ca-certificates.crt",
      proxy_ssl_name: "internal.example.com"
    )

    assert_include https_server, "server_name webhooks.example.com;"
    assert_include https_server, "ssl_protocols TLSv1.2 TLSv1.3;"
    assert_include https_server, "ssl_session_tickets off;"
    assert_include https_server, "proxy_ssl_verify on;"
    assert_include https_server, "proxy_ssl_protocols TLSv1.2 TLSv1.3;"
    assert_include https_server, "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;"
    assert_include https_server, "proxy_ssl_name internal.example.com;"
    assert_include https_server, "proxy_pass https://[::1]:9880;"

    # [HIGH-2] upstream_scheme == "https" MUST fail closed when proxy_ssl_trusted_certificate is omitted
    [false, true].each do |sb|
      assert_raise(ConfigError, "Expected ConfigError for https upstream without CA bundle (server_block: #{sb})") do
        render_template(
          "paymos-webhook.nginx.conf.erb",
          nginx_location: "/webhooks/paymos",
          upstream_scheme: "https",
          bind_address: "127.0.0.1",
          listen_port: 8443,
          max_body_bytes: 1_048_576,
          connect_timeout: 10,
          send_timeout: 15,
          read_timeout: 15,
          server_block: sb,
          server_name: sb ? "webhooks.example.com" : nil,
          ssl_certificate: sb ? "/etc/ssl/certs/paymos.pem" : nil,
          ssl_certificate_key: sb ? "/etc/ssl/private/paymos.key" : nil,
          proxy_ssl_trusted_certificate: nil
        )
      end
    end

    # Directive injection attempts rejected fail-closed
    [
      { nginx_location: "/webhooks; return 200;" },
      { nginx_location: "/webhooks {\n}" },
      { nginx_location: "/webhooks/../admin" },
      { bind_address: "127.0.0.1:8080; proxy_pass http://evil" },
      { bind_address: "::ffff:0.0.0.0" },
      { upstream_scheme: "http; evil" },
      { server_block: true, server_name: "a.example.com; return 200;", ssl_certificate: "/etc/a.pem", ssl_certificate_key: "/etc/a.key" },
      { server_block: true, server_name: "a.example.com", ssl_certificate: "/etc/a.pem; evil", ssl_certificate_key: "/etc/a.key" },
      { proxy_ssl_name: "evil.com; return 200;" },
      { proxy_ssl_trusted_certificate: "/etc/ca.pem; evil" }
    ].each do |bad_override|
      vars = {
        nginx_location: "/webhooks/paymos",
        upstream_scheme: "http",
        bind_address: "127.0.0.1",
        listen_port: 8080,
        max_body_bytes: 1_048_576,
        connect_timeout: 10,
        send_timeout: 15,
        read_timeout: 15,
        server_block: false
      }.merge(bad_override)

      assert_raise(ConfigError, "Expected NGINX template rejection for #{bad_override.inspect}") do
        render_template("paymos-webhook.nginx.conf.erb", vars)
      end
    end
  end

  def test_metadata_rb_supermarket_contract_and_zero_external_dependencies
    recorded = { supports: {}, depends: [] }
    dsl = Object.new
    dsl.define_singleton_method(:name) { |v| recorded[:name] = v }
    dsl.define_singleton_method(:maintainer) { |v| recorded[:maintainer] = v }
    dsl.define_singleton_method(:maintainer_email) { |v| recorded[:maintainer_email] = v }
    dsl.define_singleton_method(:license) { |v| recorded[:license] = v }
    dsl.define_singleton_method(:description) { |v| recorded[:description] = v }
    dsl.define_singleton_method(:version) { |v| recorded[:version] = v }
    dsl.define_singleton_method(:chef_version) { |v| recorded[:chef_version] = v }
    dsl.define_singleton_method(:source_url) { |v| recorded[:source_url] = v }
    dsl.define_singleton_method(:issues_url) { |v| recorded[:issues_url] = v }
    dsl.define_singleton_method(:supports) { |os, ver = nil| recorded[:supports][os] = ver }
    dsl.define_singleton_method(:depends) { |*args| recorded[:depends] << args }

    metadata_path = File.join(COOKBOOK_ROOT, "metadata.rb")
    dsl.instance_eval(File.read(metadata_path, encoding: "UTF-8"), metadata_path)

    assert_equal "paymos", recorded[:name]
    assert_equal "Paymos Labs", recorded[:maintainer]
    assert_equal "alex@paymos.io", recorded[:maintainer_email]
    assert_equal "MIT", recorded[:license]
    assert_equal "1.0.0", recorded[:version]
    assert_equal ">= 16.0", recorded[:chef_version]
    assert_equal "https://github.com/Paymos-labs/chef-cookbook-paymos", recorded[:source_url]
    assert_equal "https://github.com/Paymos-labs/chef-cookbook-paymos/issues", recorded[:issues_url]
    assert_empty recorded[:depends], "Cookbook must have zero external cookbook dependencies"
    assert_equal(
      {
        "ubuntu" => ">= 20.04",
        "debian" => ">= 11.0",
        "redhat" => ">= 8.0",
        "centos" => ">= 8.0",
        "rocky" => ">= 8.0",
        "almalinux" => ">= 8.0"
      },
      recorded[:supports]
    )
    assert_not_include File.read(metadata_path), "long_description"
  end

  def test_default_attributes_contain_safe_defaults_and_zero_hardcoded_secrets
    deep_hash = lambda do
      Hash.new { |h, k| h[k] = deep_hash.call }
    end
    default_attrs = deep_hash.call

    ctx = Object.new
    ctx.define_singleton_method(:default) { default_attrs }
    attr_path = File.join(COOKBOOK_ROOT, "attributes", "default.rb")
    ctx.instance_eval(File.read(attr_path, encoding: "UTF-8"), attr_path)

    assert_equal "paymos", default_attrs["paymos"]["user"]
    assert_equal "1.12.1", default_attrs["paymos"]["mcp_version"]
    assert_equal "https://app.paymos.io", default_attrs["paymos"]["mcp"]["mcp_origin"]
    assert_equal false, default_attrs["paymos"]["mcp"]["enabled"]
    assert_equal false, default_attrs["paymos"]["webhook"]["enabled"]
    assert_nil default_attrs["paymos"]["mcp"]["api_key_id"]
    assert_nil default_attrs["paymos"]["mcp"]["api_secret"]
    assert_nil default_attrs["paymos"]["mcp"]["webhook_secret"]
    assert_nil default_attrs["paymos"]["webhook"]["webhook_secret"]
    assert_equal [], default_attrs["paymos"]["webhook"]["webhook_secrets"]
    assert_nil default_attrs["paymos"]["webhook"]["nginx_conf_path"]
  end

  def test_chefignore_and_resource_security_invariants
    chefignore_entries = File.readlines(File.join(COOKBOOK_ROOT, "chefignore"), chomp: true)
                             .reject { |l| l.empty? || l.start_with?("#") }
    %w[.git .github Gemfile Gemfile.lock Rakefile test].each do |entry|
      assert_include chefignore_entries, entry
    end

    mcp_res = File.read(File.join(COOKBOOK_ROOT, "resources", "mcp_server.rb"), encoding: "UTF-8")
    assert_include mcp_res, "unified_mode true"
    assert_include mcp_res, "provides :paymos_mcp_server"
    assert_include mcp_res, 'mode "0750"'
    assert_include mcp_res, 'mode "0600"'
    assert_include mcp_res, "owner valid_user"
    assert_include mcp_res, "sensitive true"
    assert_include mcp_res, '"--ignore-scripts"'
    assert_include mcp_res, "validate_managed_dir!"
    assert_match(/property :extra_env.*?sensitive:\s*true/m, mcp_res, "extra_env must be marked sensitive: true")
    assert_match(/command \[/, mcp_res, "npm install must use array-form command without shell interpolation")
    assert_not_include mcp_res, "systemd_unit", "stdio-only @paymos/mcp must not register a broken Type=simple systemd daemon"

    wh_res = File.read(File.join(COOKBOOK_ROOT, "resources", "webhook_config.rb"), encoding: "UTF-8")
    assert_include wh_res, "unified_mode true"
    assert_include wh_res, "provides :paymos_webhook_config"
    assert_include wh_res, "resolve_webhook_file_mode"
    assert_include wh_res, "resolve_nginx_conf_path"
    assert_include wh_res, "validate_paymos_nginx_config"
    assert_include wh_res, 'command [valid_nginx_bin, "-t"]'
    assert_include wh_res, "sensitive true"

    # [LOW-7] CI workflow hardening
    ci_yml = File.read(File.join(COOKBOOK_ROOT, ".github", "workflows", "ci.yml"), encoding: "UTF-8")
    assert_include ci_yml, "persist-credentials: false"
    assert_not_include ci_yml, 'require "fileutils"'
    assert_not_include ci_yml, 'require "tmpdir"'
  end

  def test_all_ruby_files_pass_ruby_wc_with_zero_warnings
    rb_files = Dir.glob(File.join(COOKBOOK_ROOT, "**", "*.rb"))
      .reject { |p| p.start_with?(File.join(COOKBOOK_ROOT, "vendor") + File::SEPARATOR) }
      .sort
    assert_operator rb_files.length, :>=, 10

    rb_files.each do |file|
      stdout, stderr, status = Open3.capture3(RbConfig.ruby, "-wc", file)
      assert_true status.success?, "Syntax check failed for #{file}: #{stderr} #{stdout}"
      assert_equal "", stderr, "Unexpected Ruby warnings in #{file}: #{stderr}"
    end
  end
end
