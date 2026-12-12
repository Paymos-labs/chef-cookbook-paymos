# frozen_string_literal: true

require_relative "helper"

class HelpersAndValidatorsTest < Test::Unit::TestCase
  Helpers = PaymosCookbook::Helpers
  ConfigError = PaymosCookbook::ConfigError

  def test_validate_semver_accepts_pinned_versions_and_rejects_injection
    %w[1.12.1 0.0.1 2.0.0-rc.1 1.2.3-beta.1+build.42].each do |valid|
      assert_equal valid, Helpers.validate_semver!(valid)
    end

    [
      nil,
      "",
      "latest",
      "v1.12.1",
      "^1.12.1",
      "~1.12.1",
      "01.12.1",
      "1.12",
      "1.12.1; rm -rf /",
      "1.12.1\nEVIL=1",
      "git+https://example.com/evil.git",
      "1.0.0-" + ("a" * 70)
    ].each do |bad|
      assert_raise(ConfigError, "Expected SemVer rejection for #{bad.inspect}") do
        Helpers.validate_semver!(bad)
      end
    end
  end

  def test_validate_api_key_and_secret_prefixes_and_zero_echo
    assert_equal "pk_live_abc123", Helpers.validate_api_key!("pk_live_abc123")
    assert_equal "pk_test_abc-123_xyz", Helpers.validate_api_key!("pk_test_abc-123_xyz")
    assert_equal "rk_live_payout_1", Helpers.validate_api_key!("rk_live_payout_1", allow_payout: true)
    assert_equal "rk_test_payout_2", Helpers.validate_payout_api_key!("rk_test_payout_2")
    assert_equal "sk_live_AbC+/=_-123", Helpers.validate_api_secret!("sk_live_AbC+/=_-123")
    assert_equal "sk_test_secret_value", Helpers.validate_api_secret!("sk_test_secret_value")
    assert_nil Helpers.validate_api_key!(nil, allow_nil: true)
    assert_nil Helpers.validate_api_secret!(nil, allow_nil: true)

    bad_keys = [
      nil, "", "pk_live_", "pk_test_", "rk_live_abc", "sk_live_abc", "rs_live_abc", "rs_test_abc",
      "whsec_abc", " pk_live_abc", "pk_live_abc ", "pk_live_a b", "pk_live_a\u00A0b", "pk_live_a\nb",
      "pk_live_a;id", "pk_live_$(whoami)", "pk_live_`id`", "pk_live_a\"b", "pk_live_a#c", "pk_live_a%20"
    ]
    bad_keys.each do |bad|
      err = assert_raise(ConfigError, "Expected api_key rejection for #{bad.inspect}") do
        Helpers.validate_api_key!(bad)
      end
      assert_not_include err.message, "abc"
    end

    bad_secrets = [
      nil, "", "sk_live_", "sk_test_", "rs_live_secret999", "rs_test_secret999",
      "pk_live_secret999", "rk_live_secret999", "whsec_secret999",
      " sk_live_secret999", "sk_live_secret999\nX=1", "sk_live_sec;ret", "sk_live_$(id)", "sk_live_a#secret999"
    ]
    bad_secrets.each do |bad|
      err = assert_raise(ConfigError, "Expected api_secret rejection for #{bad.inspect}") do
        Helpers.validate_api_secret!(bad)
      end
      assert_not_include err.message, "secret999", "Validation error must never echo secret material"
    end
  end

  def test_validate_credential_pair_and_mcp_mode_isolation
    assert_equal :live, Helpers.validate_credential_pair!("pk_live_1", "sk_live_1")
    assert_equal :test, Helpers.validate_credential_pair!("pk_test_1", "sk_test_1")
    assert_equal :live, Helpers.validate_credential_pair!("rk_live_1", "sk_live_1", allow_payout: true)
    assert_nil Helpers.validate_credential_pair!(nil, nil, allow_both_nil: true)

    assert_raise(ConfigError) { Helpers.validate_credential_pair!("pk_live_1", nil) }
    assert_raise(ConfigError) { Helpers.validate_credential_pair!(nil, "sk_live_1") }
    assert_raise(ConfigError) { Helpers.validate_credential_pair!("pk_live_1", "sk_test_1") }
    assert_raise(ConfigError) { Helpers.validate_credential_pair!("pk_test_1", "sk_live_1") }
    assert_raise(ConfigError) { Helpers.validate_credential_pair!("rk_live_1", "sk_test_1", allow_payout: true) }

    # Connect mode uses OAuth 2.1 PKCE: accepts no API keys + optional webhook_secret, REJECTS any API keys
    assert_nil Helpers.validate_mcp_credentials!(mode: "connect", webhook_secret: "whsec_hook1")
    assert_raise(ConfigError) do
      Helpers.validate_mcp_credentials!(mode: "connect", api_key_id: "pk_live_pay1", api_secret: "sk_live_pay1")
    end
    assert_raise(ConfigError) do
      Helpers.validate_mcp_credentials!(mode: "connect", api_key_id: "pk_test_pay1", api_secret: "sk_test_pay1")
    end
    assert_raise(ConfigError) do
      Helpers.validate_mcp_credentials!(mode: "connect", api_key_id: "rk_live_out1", api_secret: "sk_live_out1")
    end

    # Sandbox mode accepts ONLY pk_test_* + sk_test_* (refuses live, rk_*, missing credentials)
    assert_equal :test, Helpers.validate_mcp_credentials!(
      api_key_id: "pk_test_pay1",
      api_secret: "sk_test_pay1",
      webhook_secret: "whsec_hook1",
      mode: "sandbox"
    )
    assert_raise(ConfigError) { Helpers.validate_mcp_credentials!(mode: "sandbox") }
    assert_raise(ConfigError) do
      Helpers.validate_mcp_credentials!(api_key_id: "pk_live_pay1", api_secret: "sk_live_pay1", mode: "sandbox")
    end
    assert_raise(ConfigError) do
      Helpers.validate_mcp_credentials!(api_key_id: "rk_test_out1", api_secret: "sk_test_out1", mode: "sandbox")
    end
  end

  def test_validate_https_base_url_anti_ssrf_cidr_unicode_and_ports
    assert_equal "https://api.paymos.io", Helpers.validate_https_base_url!("https://api.paymos.io")
    assert_equal "https://app.paymos.io", Helpers.validate_https_base_url!("https://app.paymos.io/")
    assert_equal "https://api.paymos.io", Helpers.validate_https_base_url!("https://API.PAYMOS.IO:443/")
    assert_equal "https://api.paymos.io:8443", Helpers.validate_https_base_url!("https://api.paymos.io:8443")

    bad_urls = [
      nil,
      "",
      "http://api.paymos.io",
      "ftp://api.paymos.io",
      "file:///etc/passwd",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io#frag",
      "https://api.paymos.io\nEVIL=1",
      # Empty and leading-zero ports [LOW-1]
      "https://api.paymos.io:",
      "https://api.paymos.io:0",
      "https://api.paymos.io:00443",
      "https://api.paymos.io:08443",
      "https://[2606:4700:4700::1111]:",
      "https://[2606:4700:4700::1111]:00443",
      # DNS hostname > 253 bytes [LOW-1]
      "https://#{'a' * 60}.#{'b' * 60}.#{'c' * 60}.#{'d' * 60}.example.com",
      # Unicode case-folding lookalikes & numeric TLD [MEDIUM-1]
      "https://\u212A.example.com",
      "https://\u017F.example.com",
      "https://foo.123",
      # Local/metadata hostnames
      "https://localhost",
      "https://sub.localhost",
      "https://service.local",
      "https://metadata.google.internal",
      "https://metadata",
      # Non-public IPv4 ranges including 192.88.99.0/24 [HIGH-5]
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://172.16.5.4",
      "https://192.168.1.10",
      "https://192.88.99.1",
      "https://100.64.0.1",
      "https://0.0.0.0",
      # Non-public IPv6 ranges including 2001::/23, ::ffff:0:0/96, ::ffff:0:0:0/96, 64:ff9b:1::/48, 3fff::/20, fec0::/10 [HIGH-5]
      "https://[::1]",
      "https://[fe80::1]",
      "https://[fec0::1]",
      "https://[fc00::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[::ffff:169.254.169.254]",
      "https://[::ffff:1.1.1.1]",
      "https://[::ffff:0:1.1.1.1]",
      "https://[::127.0.0.1]",
      "https://[2001:100::1]",
      "https://[64:ff9b:1::1]",
      "https://[3fff::1]",
      # Shorthand/octal/hex/decimal IP tricks
      "https://2130706433",
      "https://0x7f000001",
      "https://0177.0.0.1",
      "https://127.1"
    ]

    bad_urls.each do |bad|
      assert_raise(ConfigError, "Expected HTTPS base URL rejection for #{bad.inspect}") do
        Helpers.validate_https_base_url!(bad)
      end
    end
  end

  def test_validate_systemd_env_and_extra_env_blocks_injection_whitespace_and_dangerous_keys
    assert_equal "LOG_LEVEL=info", Helpers.format_systemd_env_line("LOG_LEVEL", "info")
    assert_equal({ "LOG_LEVEL" => "info" }, Helpers.validate_extra_env!("LOG_LEVEL" => "info"))

    # Control chars, ASCII/Unicode whitespace, comments, shell/env metacharacters rejected [MEDIUM-4]
    [
      "val\nINJECTED=1",
      "val\rINJECTED=1",
      "val\x00null",
      "val\u0085c1",
      "val\u2028linesep",
      "val\u2029parasep",
      "val\x7fdel",
      'val"quote',
      "val'single",
      "val\\escape",
      "val`cmd`",
      "val$var",
      "val;cmd",
      "val#comment",
      "val%pct",
      "val|pipe",
      "val&bg",
      "val<in",
      "val>out",
      "val(sub)",
      "val with space",
      "val\twith\ttab",
      "val\u00A0nbsp",
      "val\u200Bzwsp",
      "val\uFEFFbom",
      " leading",
      "trailing ",
      ""
    ].each do |bad_val|
      assert_raise(ConfigError, "Expected env value rejection for #{bad_val.inspect}") do
        Helpers.validate_systemd_env_value!(bad_val)
      end
    end

    # All dangerous loader/TLS/proxy keys, any LD_* prefix, GLIBC_TUNABLES, NODE_USE_ENV_PROXY & reserved PAYMOS_* keys rejected [HIGH-4, LOW-2]
    %w[
      GLIBC_TUNABLES LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DYNAMIC_WEAK LD_ORIGIN_PATH LD_PROFILE LD_USE_LOAD_BIAS
      LD_FOO LD_CUSTOM_VAR
      MALLOC_TRACE NODE_OPTIONS NODE_EXTRA_CA_CERTS NODE_PATH NODE_REDIRECT_WARNINGS NODE_TLS_REJECT_UNAUTHORIZED NODE_USE_ENV_PROXY
      OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES SSL_CERT_FILE SSL_CERT_DIR
      HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY HOSTALIASES RES_OPTIONS LOCALDOMAIN
      PATH IFS ENV BASH_ENV PROMPT_COMMAND PERL5OPT RUBYOPT PYTHONPATH GCONV_PATH TMPDIR
      HOME XDG_CONFIG_HOME NODE_ENV
      PAYMOS_MCP_ORIGIN PAYMOS_CREDENTIALS_FILE PAYMOS_API_BASE_URL PAYMOS_API_SECRET PAYMOS_API_KEY_ID
      PAYMOS_WEBHOOK_SECRET PAYMOS_WEBHOOK_SECRETS
      lowercase 123BAD BAD-KEY
    ].each do |bad_key|
      assert_raise(ConfigError, "Expected extra_env key rejection for #{bad_key.inspect}") do
        Helpers.validate_extra_env!(bad_key => "safe")
      end
    end
  end

  def test_protected_system_dirs_and_secret_file_modes_and_nginx_paths
    # Protected system directories rejected [HIGH-2, HIGH-1]
    %w[
      / /bin /boot /dev /etc /home /lib /lib64 /opt /proc /root /run /sbin /srv /sys /tmp
      /usr /usr/bin /usr/local /usr/local/bin /var /var/lib /var/run /var/tmp
      /etc/nginx /etc/nginx/conf.d /etc/nginx/default.d /etc/nginx/modules-enabled
      /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/snippets
    ].each do |sys_dir|
      assert_true Helpers.protected_system_dir?(sys_dir), "Expected #{sys_dir} to be protected"
      assert_raise(ConfigError, "Expected validate_managed_dir! rejection for #{sys_dir}") do
        Helpers.validate_managed_dir!(sys_dir)
      end
    end

    # [CRITICAL-1] Dot-segment (.) and double-slash normalization bypasses fail closed
    %w[
      /etc/. /. /etc/./paymos.env /etc/./paymos /opt//paymos
      /etc/nginx/./conf.d/paymos-webhook.conf
      /etc/nginx/./sites-enabled/paymos-webhook.conf
    ].each do |dot_path|
      assert_true Helpers.protected_system_dir?(dot_path), "Expected protected_system_dir? fail-closed for #{dot_path}"
      assert_raise(ConfigError, "Expected validate_path! rejection for #{dot_path}") do
        Helpers.validate_path!(dot_path)
      end
    end

    %w[/webhooks/./paymos /webhooks/. /. /webhooks/../admin].each do |bad_loc|
      assert_raise(ConfigError, "Expected validate_nginx_location! rejection for #{bad_loc}") do
        Helpers.validate_nginx_location!(bad_loc)
      end
    end

    assert_equal "/etc/paymos", Helpers.validate_managed_dir!("/etc/paymos")
    assert_equal "/opt/paymos/mcp", Helpers.validate_managed_dir!("/opt/paymos/mcp")
    assert_equal "/etc/paymos/mcp.env", Helpers.validate_secret_file_path!("/etc/paymos/mcp.env")

    # Secret files cannot be placed directly in protected system dirs
    %w[/etc/paymos.env /etc/./paymos.env /tmp/paymos.env /usr/local/bin/paymos.env /etc/nginx/paymos.env].each do |bad_secret_path|
      assert_raise(ConfigError) { Helpers.validate_secret_file_path!(bad_secret_path) }
    end

    # Webhook file mode defaults [HIGH-1]
    assert_equal "0640", Helpers.resolve_webhook_file_mode(nil, owner: "root", group: "paymos")
    assert_equal "0600", Helpers.resolve_webhook_file_mode(nil, owner: "paymos", group: "paymos")
    assert_equal "0600", Helpers.resolve_webhook_file_mode(nil, owner: "root", group: "root")
    assert_equal "0600", Helpers.resolve_webhook_file_mode("0600", owner: "root", group: "paymos")
    assert_equal "0640", Helpers.resolve_webhook_file_mode("0640", owner: "root", group: "paymos")
    %w[0644 0666 0755 0777 640].each do |bad_mode|
      assert_raise(ConfigError) { Helpers.resolve_webhook_file_mode(bad_mode, owner: "root", group: "paymos") }
    end

    # NGINX config path safety [CRITICAL-3, CRITICAL-1, HIGH-1]
    assert_equal "/etc/nginx/snippets/paymos-webhook.conf", Helpers.resolve_nginx_conf_path(nil, server_block: false)
    assert_equal "/etc/nginx/conf.d/paymos-webhook.conf", Helpers.resolve_nginx_conf_path(nil, server_block: true)
    assert_equal "/etc/nginx/default.d/paymos-webhook.conf",
                 Helpers.validate_nginx_conf_path!("/etc/nginx/default.d/paymos-webhook.conf", server_block: false)
    assert_equal "/etc/nginx/sites-available/paymos-webhook.conf",
                 Helpers.validate_nginx_conf_path!("/etc/nginx/sites-available/paymos-webhook.conf", server_block: true)
    assert_equal "/etc/nginx/conf.d/paymos-webhook.conf",
                 Helpers.validate_nginx_conf_path!("/etc/nginx/conf.d/paymos-webhook.conf", server_block: true)
    assert_equal "/etc/paymos/nginx/paymos-webhook.conf",
                 Helpers.validate_nginx_conf_path!("/etc/paymos/nginx/paymos-webhook.conf", server_block: false)

    [
      ["/etc/nginx/conf.d/paymos-webhook.conf", false],
      ["/etc/nginx/sites-enabled/paymos-webhook.conf", false],
      ["/etc/nginx/./conf.d/paymos-webhook.conf", false],
      ["/etc/nginx/./sites-enabled/paymos-webhook.conf", false],
      ["/etc/nginx/nginx.conf", false],
      ["/etc/nginx/nginx.conf", true],
      ["/etc/passwd", false],
      ["/etc/passwd", true],
      ["/etc/shadow", true],
      ["/usr/bin/foo", true],
      ["/etc/nginx/modules-enabled/paymos.conf", false],
      ["/etc/nginx/modules-enabled/paymos.conf", true]
    ].each do |bad_nginx_path, sb|
      assert_raise(ConfigError, "Expected validate_nginx_conf_path! rejection for #{bad_nginx_path} (server_block: #{sb})") do
        Helpers.validate_nginx_conf_path!(bad_nginx_path, server_block: sb)
      end
    end
  end

  def test_validate_unix_names_paths_and_network_inputs
    assert_equal "paymos", Helpers.validate_unix_name!("paymos", disallow_root: true)
    assert_equal "root", Helpers.validate_unix_name!("root", disallow_root: false)
    assert_raise(ConfigError) { Helpers.validate_unix_name!("root", disallow_root: true) }
    assert_raise(ConfigError) { Helpers.validate_unix_name!("bad;user") }
    assert_raise(ConfigError) { Helpers.validate_unix_name!("BadUpper") }

    assert_equal "/etc/paymos/mcp.env", Helpers.validate_path!("/etc/paymos/mcp.env")
    ["relative/path", "/", "/etc/paymos/", "/etc//paymos", "/etc/../root", "/etc/paymos;id", "/etc/a b"].each do |bad|
      assert_raise(ConfigError, "Expected path rejection for #{bad.inspect}") { Helpers.validate_path!(bad) }
    end

    assert_equal "webhooks.example.com", Helpers.validate_nginx_server_name!("webhooks.example.com")
    ["\u212A.example.com", "\u017F.example.com", "foo.123", "localhost", "a.example.com; return 200;"].each do |bad|
      assert_raise(ConfigError, "Expected server_name rejection for #{bad.inspect}") do
        Helpers.validate_nginx_server_name!(bad)
      end
    end

    assert_equal "127.0.0.1", Helpers.validate_bind_address!("127.0.0.1")
    assert_equal "::1", Helpers.validate_bind_address!("::1")
    ["127.0.0.1; evil", "0177.0.0.1", "localhost", "[::1]", "127.0.0.1/24", "::1%eth0"].each do |bad|
      assert_raise(ConfigError, "Expected bind_address rejection for #{bad.inspect}") { Helpers.validate_bind_address!(bad) }
    end

    assert_equal 8080, Helpers.validate_port!(8080)
    [0, -1, 65_536, "8080"].each { |bad| assert_raise(ConfigError) { Helpers.validate_port!(bad) } }

    assert_equal "1m", Helpers.format_nginx_size(1_048_576)
    assert_equal "2m", Helpers.format_nginx_size(2_097_152)
    assert_equal "524288", Helpers.format_nginx_size(524_288)
    assert_raise(ConfigError) { Helpers.format_nginx_size(128) }
    assert_raise(ConfigError) { Helpers.format_nginx_size(20_000_000) }

    assert_equal "http://127.0.0.1:8080", Helpers.format_nginx_upstream("http", "127.0.0.1", 8080)
    assert_equal "https://[::1]:8443", Helpers.format_nginx_upstream("https", "::1", 8443)
    assert_raise(ConfigError) { Helpers.format_nginx_upstream("ftp", "127.0.0.1", 8080) }
    assert_raise(ConfigError) { Helpers.format_nginx_upstream("http", "0.0.0.0", 8080) }
    assert_raise(ConfigError) { Helpers.format_nginx_upstream("http", "::", 8080) }
    # [LOW-1] Reject ::ffff:0.0.0.0 unspecified IPv4-mapped IPv6 upstream
    assert_raise(ConfigError) { Helpers.format_nginx_upstream("http", "::ffff:0.0.0.0", 8080) }

    # Partial data_bag pair & unconfigured use_chef_vault rejected fail-closed [MEDIUM-5, MEDIUM-3]
    assert_nil Helpers.validate_data_bag_pair!(nil, nil)
    assert_equal %w[bag item], Helpers.validate_data_bag_pair!("bag", "item")
    assert_equal %w[bag item], Helpers.validate_data_bag_pair!("bag", "item", use_chef_vault: true)
    assert_raise(ConfigError) { Helpers.validate_data_bag_pair!("bag", nil) }
    assert_raise(ConfigError) { Helpers.validate_data_bag_pair!(nil, "item") }
    assert_raise(ConfigError) { Helpers.validate_data_bag_pair!(nil, nil, use_chef_vault: true) }
    assert_raise(ConfigError) { Helpers.validate_data_bag_pair!("", "", use_chef_vault: true) }
    assert_raise(ConfigError) { Helpers.validate_data_bag_pair!("bag", "item", use_chef_vault: "true") }
  end

  def test_mcp_version_installed_checks_both_cli_bins
    Dir.mktmpdir do |dir|
      assert_false Helpers.mcp_version_installed?(dir, "1.12.1")

      bin_dir = File.join(dir, "bin")
      pkg_dir = File.join(dir, "lib", "node_modules", "@paymos", "mcp")
      FileUtils.mkdir_p(bin_dir)
      FileUtils.mkdir_p(pkg_dir)
      File.write(File.join(bin_dir, "paymos-mcp"), "#!/usr/bin/env node\n")
      File.write(File.join(pkg_dir, "package.json"), JSON.generate("name" => "@paymos/mcp", "version" => "1.12.1"))

      # [LOW-3] Missing bin/paymos returns false when require_cli_bins: true, true when require_cli_bins: false
      assert_false Helpers.mcp_version_installed?(dir, "1.12.1", require_cli_bins: true)
      assert_true Helpers.mcp_version_installed?(dir, "1.12.1", require_cli_bins: false)

      File.write(File.join(bin_dir, "paymos"), "#!/usr/bin/env node\n")
      assert_true Helpers.mcp_version_installed?(dir, "1.12.1", require_cli_bins: true)
      assert_false Helpers.mcp_version_installed?(dir, "1.12.2", require_cli_bins: true)

      File.write(File.join(pkg_dir, "package.json"), "{broken")
      assert_false Helpers.mcp_version_installed?(dir, "1.12.1", require_cli_bins: true)
    end

    assert_raise(ConfigError) { Helpers.mcp_version_installed?("/opt/../etc", "1.12.1") }
    assert_raise(ConfigError) { Helpers.mcp_version_installed?("/opt/./paymos", "1.12.1") }
  end

  def test_signing_method_uses_ascii_upcase
    sts = PaymosCookbook::Signing.string_to_sign("1700000000", "post", "/v1/invoices", "", "")
    assert_equal "1700000000\nPOST\n/v1/invoices\n\n", sts
    # [LOW-2] Non-ASCII letters (e.g. German sharp s) must not expand via Unicode case folding
    sts_non_ascii = PaymosCookbook::Signing.string_to_sign("1700000000", "\u00DF", "/v1/time", "", "")
    assert_equal "1700000000\n\u00DF\n/v1/time\n\n", sts_non_ascii
  end
end
