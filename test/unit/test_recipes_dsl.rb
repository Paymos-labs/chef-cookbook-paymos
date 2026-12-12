# frozen_string_literal: true

require_relative "helper"

class RecipesDslTest < Test::Unit::TestCase
  class FakeChefLog
    attr_reader :messages

    def initialize
      @messages = []
    end

    def info(msg)
      @messages << msg
    end
  end

  class ResourceRecorder
    attr_reader :name, :properties, :node

    def initialize(name, node)
      @name = name
      @node = node
      @properties = {}
    end

    def method_missing(meth, *args)
      @properties[meth] = args.length == 1 ? args.first : args
    end

    def respond_to_missing?(_meth, _include_private = false)
      true
    end
  end

  class RecipeContext
    attr_reader :node, :included_recipes, :mcp_resources, :webhook_resources, :log

    def initialize(node_attrs, data_bags: {})
      @node = node_attrs
      @data_bags = data_bags
      @included_recipes = []
      @mcp_resources = []
      @webhook_resources = []
      @log = FakeChefLog.new
    end

    def include_recipe(name)
      @included_recipes << name
    end

    def data_bag_item(bag, item)
      @data_bags.fetch(bag).fetch(item)
    end

    def paymos_mcp_server(name, &block)
      rec = ResourceRecorder.new(name, @node)
      rec.instance_eval(&block)
      @mcp_resources << rec
    end

    def paymos_webhook_config(name, &block)
      rec = ResourceRecorder.new(name, @node)
      rec.instance_eval(&block)
      @webhook_resources << rec
    end

    def eval_recipe(filename)
      path = File.join(COOKBOOK_ROOT, "recipes", filename)
      src = File.read(path, encoding: "UTF-8")
      chef_const = Module.new
      chef_const.const_set(:Log, @log)
      Object.const_set(:Chef, chef_const) unless defined?(::Chef)
      original_log = ::Chef.const_get(:Log)
      ::Chef.send(:remove_const, :Log)
      ::Chef.const_set(:Log, @log)
      instance_eval(src, path)
    ensure
      if defined?(::Chef) && defined?(original_log) && original_log
        ::Chef.send(:remove_const, :Log) if ::Chef.const_defined?(:Log)
        ::Chef.const_set(:Log, original_log)
      end
    end
  end

  def load_default_node
    deep_hash = lambda do
      Hash.new { |h, k| h[k] = deep_hash.call }
    end
    attrs = deep_hash.call
    ctx = Object.new
    ctx.define_singleton_method(:default) { attrs }
    attr_path = File.join(COOKBOOK_ROOT, "attributes", "default.rb")
    ctx.instance_eval(File.read(attr_path, encoding: "UTF-8"), attr_path)
    attrs
  end

  def test_default_recipe_is_safe_noop_when_disabled_or_string_false
    ctx = RecipeContext.new(load_default_node)
    ctx.eval_recipe("default.rb")
    assert_empty ctx.included_recipes

    # [LOW-5] String "false" (or non-boolean) must NOT be treated as enabled
    node_str = load_default_node
    node_str["paymos"]["mcp"]["enabled"] = "false"
    node_str["paymos"]["webhook"]["enabled"] = "false"
    ctx_str = RecipeContext.new(node_str)
    ctx_str.eval_recipe("default.rb")
    assert_empty ctx_str.included_recipes
  end

  def test_default_recipe_includes_opted_in_recipes
    node = load_default_node
    node["paymos"]["mcp"]["enabled"] = true
    node["paymos"]["webhook"]["enabled"] = true
    ctx = RecipeContext.new(node)
    ctx.eval_recipe("default.rb")
    assert_equal %w[paymos::mcp_server paymos::webhook_proxy], ctx.included_recipes
  end

  # [MEDIUM-5, LOW-5] enabled != true (including string "false") must strictly remain a no-op
  def test_mcp_recipe_strictly_honors_enabled_false
    [false, "false", nil].each do |flag|
      node = load_default_node
      node["paymos"]["mcp"]["enabled"] = flag
      node["paymos"]["mcp"]["api_key_id"] = "pk_test_ignored"
      node["paymos"]["mcp"]["api_secret"] = "sk_test_ignored"
      ctx = RecipeContext.new(node)
      ctx.eval_recipe("mcp_server.rb")
      assert_empty ctx.mcp_resources, "Expected safe no-op for enabled=#{flag.inspect}"
      assert_equal 1, ctx.log.messages.length
      assert_include ctx.log.messages.first, "safe no-op"
    end
  end

  # [MEDIUM-5, MEDIUM-3] Partial data_bag and unconfigured use_chef_vault fail closed
  def test_mcp_recipe_fails_closed_on_partial_data_bag_or_unconfigured_vault
    node = load_default_node
    node["paymos"]["mcp"]["enabled"] = true
    node["paymos"]["mcp"]["data_bag"] = "paymos_secrets"
    node["paymos"]["mcp"]["data_bag_item"] = nil
    ctx = RecipeContext.new(node)
    assert_raise(PaymosCookbook::ConfigError) { ctx.eval_recipe("mcp_server.rb") }

    node_vault = load_default_node
    node_vault["paymos"]["mcp"]["enabled"] = true
    node_vault["paymos"]["mcp"]["use_chef_vault"] = true
    node_vault["paymos"]["mcp"]["data_bag"] = nil
    node_vault["paymos"]["mcp"]["data_bag_item"] = nil
    ctx_vault = RecipeContext.new(node_vault)
    assert_raise(PaymosCookbook::ConfigError) { ctx_vault.eval_recipe("mcp_server.rb") }
  end

  def test_mcp_recipe_loads_credentials_from_data_bag_and_declares_resource
    node = load_default_node
    node["paymos"]["mcp"]["enabled"] = true
    node["paymos"]["mcp"]["mode"] = "sandbox"
    node["paymos"]["mcp"]["write_credentials_file"] = true
    node["paymos"]["mcp"]["data_bag"] = "paymos_secrets"
    node["paymos"]["mcp"]["data_bag_item"] = "sandbox"

    bags = {
      "paymos_secrets" => {
        "sandbox" => {
          "api_key_id" => "pk_test_bag_1",
          "api_secret" => "sk_test_bag_1",
          "webhook_secret" => "whsec_bag_1"
        }
      }
    }

    ctx = RecipeContext.new(node, data_bags: bags)
    ctx.eval_recipe("mcp_server.rb")

    assert_equal 1, ctx.mcp_resources.length
    res = ctx.mcp_resources.first
    assert_equal "default", res.name
    assert_equal "1.12.1", res.properties[:mcp_version]
    assert_equal "sandbox", res.properties[:mode]
    assert_equal "https://app.paymos.io", res.properties[:mcp_origin]
    assert_equal true, res.properties[:write_credentials_file]
    assert_equal "pk_test_bag_1", res.properties[:api_key_id]
    assert_equal "sk_test_bag_1", res.properties[:api_secret]
    assert_equal "whsec_bag_1", res.properties[:webhook_secret]
    assert_equal :install, res.properties[:action]
  end

  def test_webhook_proxy_recipe_strictly_honors_enabled_false_and_partial_data_bag_and_vault
    [false, "false", nil].each do |flag|
      node = load_default_node
      node["paymos"]["webhook"]["enabled"] = flag
      node["paymos"]["webhook"]["webhook_secret"] = "whsec_ignored"
      ctx = RecipeContext.new(node)
      ctx.eval_recipe("webhook_proxy.rb")
      assert_empty ctx.webhook_resources, "Expected safe no-op for enabled=#{flag.inspect}"
      assert_equal 1, ctx.log.messages.length
      assert_include ctx.log.messages.first, "safe no-op"
    end

    node_partial = load_default_node
    node_partial["paymos"]["webhook"]["enabled"] = true
    node_partial["paymos"]["webhook"]["data_bag"] = nil
    node_partial["paymos"]["webhook"]["data_bag_item"] = "prod"
    ctx_partial = RecipeContext.new(node_partial)
    assert_raise(PaymosCookbook::ConfigError) { ctx_partial.eval_recipe("webhook_proxy.rb") }

    node_vault = load_default_node
    node_vault["paymos"]["webhook"]["enabled"] = true
    node_vault["paymos"]["webhook"]["use_chef_vault"] = true
    node_vault["paymos"]["webhook"]["data_bag"] = nil
    node_vault["paymos"]["webhook"]["data_bag_item"] = nil
    ctx_vault = RecipeContext.new(node_vault)
    assert_raise(PaymosCookbook::ConfigError) { ctx_vault.eval_recipe("webhook_proxy.rb") }
  end

  def test_webhook_proxy_recipe_loads_secrets_from_data_bag_and_declares_resource
    node = load_default_node
    node["paymos"]["webhook"]["enabled"] = true
    node["paymos"]["webhook"]["nginx_enabled"] = true
    node["paymos"]["webhook"]["data_bag"] = "paymos_webhooks"
    node["paymos"]["webhook"]["data_bag_item"] = "prod"

    bags = {
      "paymos_webhooks" => {
        "prod" => {
          "webhook_secret" => "whsec_prod_current",
          "webhook_secrets" => ["whsec_prod_previous"]
        }
      }
    }

    ctx = RecipeContext.new(node, data_bags: bags)
    ctx.eval_recipe("webhook_proxy.rb")

    assert_equal 1, ctx.webhook_resources.length
    res = ctx.webhook_resources.first
    assert_equal "default", res.name
    assert_equal "whsec_prod_current", res.properties[:webhook_secret]
    assert_equal ["whsec_prod_previous"], res.properties[:webhook_secrets]
    assert_equal 300, res.properties[:tolerance_seconds]
    assert_equal 1_048_576, res.properties[:max_body_bytes]
    assert_equal "127.0.0.1", res.properties[:bind_address]
    assert_equal true, res.properties[:nginx_enabled]
    assert_equal "/usr/sbin/nginx", res.properties[:nginx_bin]
    assert_nil res.properties[:nginx_conf_path]
    assert_equal :create, res.properties[:action]
  end
end
