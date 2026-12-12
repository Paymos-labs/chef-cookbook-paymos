# frozen_string_literal: true

require_relative "helper"

# Executes real Chef custom-resource action blocks from resources/*.rb inside a lightweight DSL harness.
class ResourcesDslTest < Test::Unit::TestCase
  ConfigError = PaymosCookbook::ConfigError

  class DeclaredResource
    attr_reader :type, :name, :attrs, :guards, :notifications, :new_resource

    def initialize(type, name, new_resource)
      @type = type
      @name = name
      @new_resource = new_resource
      @attrs = {}
      @guards = []
      @notifications = []
    end

    def only_if(&block)
      @guards << [:only_if, block]
    end

    def not_if(&block)
      @guards << [:not_if, block]
    end

    def notifies(*args)
      @notifications << args
    end

    def system(val)
      @attrs[:system] = val
    end

    def method_missing(meth, *args)
      @attrs[meth] = args.length == 1 ? args.first : args
    end

    def respond_to_missing?(_meth, _include_private = false)
      true
    end
  end

  class CustomResourceHarness
    attr_reader :actions, :property_defaults, :declared_resources

    def initialize(resource_file)
      @actions = {}
      @property_defaults = {}
      @declared_resources = []
      src = File.read(File.join(COOKBOOK_ROOT, "resources", resource_file), encoding: "UTF-8")
      instance_eval(src, resource_file)
    end

    def unified_mode(_val); end
    def provides(_name); end
    def description(_text); end
    def default_action(_act); end

    def property(name, _type, **opts)
      @property_defaults[name] = opts[:default]
    end

    def action(name, &block)
      @actions[name] = block
    end

    def run_action(action_name, props = {})
      @declared_resources = []
      merged = @property_defaults.merge(props)
      runner = ActionRunner.new(merged)
      runner.instance_eval(&@actions.fetch(action_name))
      runner.declared
    end
  end

  class ActionRunner
    attr_reader :new_resource, :declared

    def initialize(props)
      @declared = []
      @new_resource = Object.new
      props.each do |k, v|
        @new_resource.define_singleton_method(k) { v }
      end
    end

    %i[group user directory execute link template file service].each do |res_type|
      define_method(res_type) do |name, &block|
        rec = DeclaredResource.new(res_type, name, @new_resource)
        rec.instance_eval(&block) if block
        @declared << rec
        rec
      end
    end
  end

  def test_mcp_server_install_deletes_stale_credentials_json_when_unused
    harness = CustomResourceHarness.new("mcp_server.rb")

    # Connect mode scrubs any stale credentials.json
    connect_declared = harness.run_action(:install, instance_name: "default", mode: "connect")
    cred_delete = connect_declared.find { |r| r.type == :file && r.name == "/etc/paymos/credentials.json" }
    assert_not_nil cred_delete, "connect mode must declare deletion of stale credentials.json"
    assert_equal true, cred_delete.attrs[:sensitive]
    assert_equal :delete, cred_delete.attrs[:action]

    # Sandbox mode with write_credentials_file: false also scrubs any stale credentials.json
    sandbox_env_declared = harness.run_action(
      :install,
      instance_name: "sandbox",
      mode: "sandbox",
      write_credentials_file: false,
      api_key_id: "pk_test_1",
      api_secret: "sk_test_1"
    )
    cred_delete_sb = sandbox_env_declared.find { |r| r.type == :file && r.name == "/etc/paymos/credentials.json" }
    assert_not_nil cred_delete_sb, "sandbox mode with write_credentials_file: false must delete stale credentials.json"
    assert_equal :delete, cred_delete_sb.attrs[:action]
  end

  def test_mcp_server_install_fails_upfront_on_cred_file_without_creds_and_path_collision
    harness = CustomResourceHarness.new("mcp_server.rb")

    # [MEDIUM-1] write_credentials_file: true + require_credentials: false with nil creds fails upfront
    assert_raise(ConfigError) do
      harness.run_action(
        :install,
        instance_name: "sandbox",
        mode: "sandbox",
        write_credentials_file: true,
        require_credentials: false,
        api_key_id: nil,
        api_secret: nil
      )
    end

    # [MEDIUM-1] env_file == credentials_file collision fails upfront
    assert_raise(ConfigError) do
      harness.run_action(
        :install,
        instance_name: "sandbox",
        mode: "sandbox",
        env_file: "/etc/paymos/same.conf",
        credentials_file: "/etc/paymos/same.conf",
        api_key_id: "pk_test_1",
        api_secret: "sk_test_1"
      )
    end
  end

  def test_mcp_server_remove_guards_symlink_deletion_by_readlink_target
    harness = CustomResourceHarness.new("mcp_server.rb")
    declared = harness.run_action(:remove, instance_name: "default", install_dir: "/opt/paymos/mcp")

    links = declared.select { |r| r.type == :link }
    assert_equal %w[/usr/local/bin/paymos /usr/local/bin/paymos-mcp], links.map(&:name)
    links.each do |lnk|
      assert_equal :delete, lnk.attrs[:action]
      assert_equal 1, lnk.guards.length, "symlink delete must have an only_if guard"
      assert_equal :only_if, lnk.guards.first[0]
      # Non-existent or unrelated symlink returns false
      assert_false lnk.guards.first[1].call
    end
  end

  def test_webhook_config_create_requires_ca_bundle_for_https_upstream_and_runs_nginx_t
    harness = CustomResourceHarness.new("webhook_config.rb")

    # [HIGH-2] Missing CA bundle fails closed upfront when nginx_enabled: true & upstream_scheme: "https"
    assert_raise(ConfigError) do
      harness.run_action(
        :create,
        config_name: "default",
        webhook_secret: "whsec_valid_1",
        upstream_scheme: "https",
        nginx_enabled: true,
        nginx_proxy_ssl_trusted_certificate: nil
      )
    end

    # Succeeds when CA bundle is provided, and wires nginx -t before reload
    declared = harness.run_action(
      :create,
      config_name: "default",
      webhook_secret: "whsec_valid_1",
      upstream_scheme: "https",
      nginx_enabled: true,
      nginx_reload_service: true,
      nginx_proxy_ssl_trusted_certificate: "/etc/ssl/certs/ca-certificates.crt"
    )

    validate_exec = declared.find { |r| r.type == :execute && r.name == "validate_paymos_nginx_config" }
    assert_not_nil validate_exec
    assert_equal ["/usr/sbin/nginx", "-t"], validate_exec.attrs[:command]
    assert_equal [[:reload, "service[nginx]", :delayed]], validate_exec.notifications

    nginx_tpl = declared.find { |r| r.type == :template && r.name == "/etc/nginx/snippets/paymos-webhook.conf" }
    assert_not_nil nginx_tpl
    assert_equal [[:run, "execute[validate_paymos_nginx_config]", :immediately]], nginx_tpl.notifications
  end
end
