# frozen_string_literal: true

unified_mode true
provides :paymos_mcp_server

description "Installs pinned @paymos/mcp CLI tooling and manages hardened 0600 stdio environment and Sandbox credential files."

property :instance_name, String,
         name_property: true,
         description: "Logical name for this Paymos MCP installation."

property :mcp_version, String,
         default: PaymosCookbook::Constants::DEFAULT_MCP_VERSION,
         description: "Pinned SemVer version of @paymos/mcp to install."

property :mode, String,
         default: PaymosCookbook::Constants::DEFAULT_MCP_MODE,
         description: "Paymos MCP stdio mode: connect (OAuth 2.1 PKCE bridge, rejects API keys) or sandbox (pk_test_*/sk_test_* only)."

property :mcp_origin, String,
         default: PaymosCookbook::Constants::DEFAULT_MCP_ORIGIN,
         description: "HTTPS-only Paymos Merchant MCP origin used in connect mode (default: https://app.paymos.io)."

property :user, String,
         default: PaymosCookbook::Constants::DEFAULT_USER,
         description: "Dedicated non-root system user owning the 0600 Paymos MCP credential and environment files."

property :group, String,
         default: PaymosCookbook::Constants::DEFAULT_GROUP,
         description: "Dedicated non-root system group for Paymos configuration."

property :shell, String,
         default: PaymosCookbook::Constants::DEFAULT_SHELL,
         description: "Non-login shell assigned to the dedicated Paymos system user."

property :config_dir, String,
         default: PaymosCookbook::Constants::DEFAULT_CONFIG_DIR,
         description: "Dedicated non-system directory holding Paymos configuration files (created with mode 0750)."

property :env_file, String,
         default: PaymosCookbook::Constants::DEFAULT_MCP_ENV_FILE,
         description: "Path to the 0600 user-owned Paymos MCP environment file (marked sensitive)."

property :write_credentials_file, [true, false],
         default: false,
         description: "In sandbox mode, write a 0600 user-owned credentials.json file and reference it via PAYMOS_CREDENTIALS_FILE."

property :credentials_file, String,
         default: PaymosCookbook::Constants::DEFAULT_MCP_CREDENTIALS_FILE,
         description: "Path to the optional 0600 user-owned Sandbox credentials.json file (marked sensitive)."

property :install_dir, String,
         default: PaymosCookbook::Constants::DEFAULT_INSTALL_DIR,
         description: "Isolated non-system npm installation prefix for @paymos/mcp."

property :npm_bin, String,
         default: "/usr/bin/npm",
         description: "Absolute path to the npm executable."

property :link_cli_bins, [true, false],
         default: true,
         description: "Create /usr/local/bin/paymos and /usr/local/bin/paymos-mcp symlinks."

property :require_credentials, [true, false, nil],
         default: nil,
         description: "In sandbox mode, defaults to true (fail closed without pk_test_*/sk_test_*). Ignored in connect mode."

property :api_key_id, [String, nil],
         default: nil,
         sensitive: true,
         description: "Paymos Sandbox Payment API key ID (pk_test_* only; rejected in connect mode)."

property :api_secret, [String, nil],
         default: nil,
         sensitive: true,
         description: "Paymos Sandbox Payment API secret (sk_test_* only; rejected in connect mode)."

property :webhook_secret, [String, nil],
         default: nil,
         sensitive: true,
         description: "Optional Paymos webhook signing secret (whsec_*) for offline verify_webhook_signature."

property :extra_env, Hash,
         default: {},
         sensitive: true,
         description: "Optional validated extra environment variables written to the environment file."

default_action :install

action :install do
  helpers = PaymosCookbook::Helpers

  valid_version = helpers.validate_semver!(new_resource.mcp_version, name: "mcp_version")
  valid_mode = helpers.validate_mcp_mode!(new_resource.mode)
  valid_origin = helpers.validate_https_base_url!(new_resource.mcp_origin, name: "mcp_origin")
  valid_user = helpers.validate_unix_name!(new_resource.user, name: "user", disallow_root: true)
  valid_group = helpers.validate_unix_name!(new_resource.group, name: "group", disallow_root: true)
  valid_shell = helpers.validate_path!(new_resource.shell, name: "shell")
  valid_config_dir = helpers.validate_managed_dir!(new_resource.config_dir, name: "config_dir")
  valid_env_file = helpers.validate_secret_file_path!(new_resource.env_file, name: "env_file")
  valid_credentials_file = helpers.validate_secret_file_path!(new_resource.credentials_file, name: "credentials_file")
  valid_install_dir = helpers.validate_managed_dir!(new_resource.install_dir, name: "install_dir")
  valid_npm_bin = helpers.validate_path!(new_resource.npm_bin, name: "npm_bin")
  valid_extra_env = helpers.validate_extra_env!(new_resource.extra_env)

  if valid_credentials_file == valid_env_file
    raise PaymosCookbook::ConfigError, "credentials_file and env_file must not point to the same path"
  end

  if valid_mode == "connect" && new_resource.write_credentials_file
    raise PaymosCookbook::ConfigError, "write_credentials_file is only supported in sandbox mode; connect mode uses OAuth 2.1 PKCE"
  end

  use_cred_file = valid_mode == "sandbox" && new_resource.write_credentials_file

  helpers.validate_mcp_credentials!(
    api_key_id: new_resource.api_key_id,
    api_secret: new_resource.api_secret,
    webhook_secret: new_resource.webhook_secret,
    mode: valid_mode,
    require_credentials: use_cred_file ? true : new_resource.require_credentials
  )

  group valid_group do
    system true
    action :create
  end

  user valid_user do
    group valid_group
    system true
    shell valid_shell
    home "/var/lib/#{valid_user}"
    manage_home false
    comment "Paymos MCP service account"
    action :create
  end

  directory valid_config_dir do
    owner "root"
    group valid_group
    mode "0750"
    recursive true
    action :create
  end

  env_parent_dir = ::File.dirname(valid_env_file)
  if env_parent_dir != valid_config_dir && !helpers.protected_system_dir?(env_parent_dir)
    directory env_parent_dir do
      owner "root"
      group valid_group
      mode "0750"
      recursive true
      action :create
    end
  end

  directory valid_install_dir do
    owner "root"
    group "root"
    mode "0755"
    recursive true
    action :create
  end

  execute "install_paymos_mcp_#{valid_version}" do
    command [
      valid_npm_bin,
      "install",
      "--global",
      "--prefix",
      valid_install_dir,
      "--no-audit",
      "--no-fund",
      "--omit=dev",
      "--ignore-scripts",
      "@paymos/mcp@#{valid_version}"
    ]
    environment(
      "npm_config_update_notifier" => "false",
      "npm_config_fund" => "false",
      "npm_config_audit" => "false"
    )
    not_if { helpers.mcp_version_installed?(valid_install_dir, valid_version, require_cli_bins: new_resource.link_cli_bins) }
  end

  if new_resource.link_cli_bins
    link "/usr/local/bin/paymos" do
      to "#{valid_install_dir}/bin/paymos"
    end

    link "/usr/local/bin/paymos-mcp" do
      to "#{valid_install_dir}/bin/paymos-mcp"
    end
  end

  if use_cred_file
    cred_parent_dir = ::File.dirname(valid_credentials_file)
    if cred_parent_dir != valid_config_dir && !helpers.protected_system_dir?(cred_parent_dir)
      directory cred_parent_dir do
        owner "root"
        group valid_group
        mode "0750"
        recursive true
        action :create
      end
    end

    template valid_credentials_file do
      cookbook "paymos"
      source "paymos-mcp-credentials.json.erb"
      owner valid_user
      group valid_group
      mode "0600"
      sensitive true
      variables(
        api_key_id: new_resource.api_key_id,
        api_secret: new_resource.api_secret,
        webhook_secret: new_resource.webhook_secret
      )
    end
  else
    file valid_credentials_file do
      sensitive true
      action :delete
    end
  end

  template valid_env_file do
    cookbook "paymos"
    source "paymos-mcp.env.erb"
    owner valid_user
    group valid_group
    mode "0600"
    sensitive true
    variables(
      mode: valid_mode,
      mcp_origin: valid_origin,
      write_credentials_file: use_cred_file,
      credentials_file: valid_credentials_file,
      api_key_id: new_resource.api_key_id,
      api_secret: new_resource.api_secret,
      webhook_secret: new_resource.webhook_secret,
      extra_env: valid_extra_env
    )
  end
end

action :remove do
  helpers = PaymosCookbook::Helpers

  valid_env_file = helpers.validate_secret_file_path!(new_resource.env_file, name: "env_file")
  valid_credentials_file = helpers.validate_secret_file_path!(new_resource.credentials_file, name: "credentials_file")
  valid_install_dir = helpers.validate_managed_dir!(new_resource.install_dir, name: "install_dir")

  file valid_env_file do
    sensitive true
    action :delete
  end

  file valid_credentials_file do
    sensitive true
    action :delete
  end

  if new_resource.link_cli_bins
    %w[/usr/local/bin/paymos /usr/local/bin/paymos-mcp].each do |bin_link|
      expected_target = "#{valid_install_dir}/bin/#{::File.basename(bin_link)}"
      link bin_link do
        action :delete
        only_if { ::File.symlink?(bin_link) && ::File.readlink(bin_link) == expected_target }
      end
    end
  end

  directory valid_install_dir do
    recursive true
    action :delete
  end
end
