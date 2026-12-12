# frozen_string_literal: true

mcp_cfg = node["paymos"]["mcp"]

if mcp_cfg["enabled"] != true
  Chef::Log.info("paymos::mcp_server skipped (safe no-op: node['paymos']['mcp']['enabled'] is not true).")
else
  bag_pair = PaymosCookbook::Helpers.validate_data_bag_pair!(
    mcp_cfg["data_bag"],
    mcp_cfg["data_bag_item"],
    use_chef_vault: mcp_cfg["use_chef_vault"]
  )
  bag_item = {}

  if bag_pair
    bag_name, item_name = bag_pair
    bag_item = if mcp_cfg["use_chef_vault"] == true
                 require "chef-vault"
                 ChefVault::Item.load(bag_name, item_name)
               else
                 data_bag_item(bag_name, item_name)
               end
  end

  api_key_id = bag_item["api_key_id"] || mcp_cfg["api_key_id"]
  api_secret = bag_item["api_secret"] || mcp_cfg["api_secret"]
  webhook_secret = bag_item["webhook_secret"] || mcp_cfg["webhook_secret"]

  paymos_mcp_server "default" do
    mcp_version node["paymos"]["mcp_version"]
    mode mcp_cfg["mode"]
    mcp_origin mcp_cfg["mcp_origin"]
    user node["paymos"]["user"]
    group node["paymos"]["group"]
    shell node["paymos"]["shell"]
    config_dir node["paymos"]["config_dir"]
    env_file mcp_cfg["env_file"]
    write_credentials_file mcp_cfg["write_credentials_file"]
    credentials_file mcp_cfg["credentials_file"]
    install_dir node["paymos"]["install_dir"]
    npm_bin node["paymos"]["npm_bin"]
    link_cli_bins mcp_cfg["link_cli_bins"]
    require_credentials mcp_cfg["require_credentials"]
    api_key_id api_key_id
    api_secret api_secret
    webhook_secret webhook_secret
    extra_env mcp_cfg["extra_env"]
    action :install
  end
end
