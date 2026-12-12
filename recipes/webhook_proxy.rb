# frozen_string_literal: true

webhook_cfg = node["paymos"]["webhook"]

if webhook_cfg["enabled"] != true
  Chef::Log.info("paymos::webhook_proxy skipped (safe no-op: node['paymos']['webhook']['enabled'] is not true).")
else
  bag_pair = PaymosCookbook::Helpers.validate_data_bag_pair!(
    webhook_cfg["data_bag"],
    webhook_cfg["data_bag_item"],
    use_chef_vault: webhook_cfg["use_chef_vault"]
  )
  bag_item = {}

  if bag_pair
    bag_name, item_name = bag_pair
    bag_item = if webhook_cfg["use_chef_vault"] == true
                 require "chef-vault"
                 ChefVault::Item.load(bag_name, item_name)
               else
                 data_bag_item(bag_name, item_name)
               end
  end

  webhook_secret = bag_item["webhook_secret"] || webhook_cfg["webhook_secret"]
  webhook_secrets = bag_item["webhook_secrets"] || webhook_cfg["webhook_secrets"] || []

  paymos_webhook_config "default" do
    config_dir node["paymos"]["config_dir"]
    owner webhook_cfg["owner"]
    group webhook_cfg["group"]
    mode webhook_cfg["mode"]
    manage_group webhook_cfg["manage_group"]
    config_format webhook_cfg["config_format"]
    env_file webhook_cfg["env_file"]
    json_file webhook_cfg["json_file"]
    webhook_secret webhook_secret
    webhook_secrets webhook_secrets
    tolerance_seconds webhook_cfg["tolerance_seconds"]
    max_body_bytes webhook_cfg["max_body_bytes"]
    bind_address webhook_cfg["bind_address"]
    listen_port webhook_cfg["listen_port"]
    upstream_scheme webhook_cfg["upstream_scheme"]
    nginx_enabled webhook_cfg["nginx_enabled"]
    nginx_bin webhook_cfg["nginx_bin"]
    nginx_conf_path webhook_cfg["nginx_conf_path"]
    nginx_location webhook_cfg["nginx_location"]
    nginx_server_block webhook_cfg["nginx_server_block"]
    nginx_server_name webhook_cfg["nginx_server_name"]
    nginx_ssl_certificate webhook_cfg["nginx_ssl_certificate"]
    nginx_ssl_certificate_key webhook_cfg["nginx_ssl_certificate_key"]
    nginx_proxy_ssl_trusted_certificate webhook_cfg["nginx_proxy_ssl_trusted_certificate"]
    nginx_proxy_ssl_name webhook_cfg["nginx_proxy_ssl_name"]
    nginx_connect_timeout webhook_cfg["nginx_connect_timeout"]
    nginx_send_timeout webhook_cfg["nginx_send_timeout"]
    nginx_read_timeout webhook_cfg["nginx_read_timeout"]
    nginx_reload_service webhook_cfg["nginx_reload_service"]
    action :create
  end
end
