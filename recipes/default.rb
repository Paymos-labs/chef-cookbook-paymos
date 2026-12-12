# frozen_string_literal: true

# Explicit opt-in orchestrator recipe.
# Performs a safe no-op unless node["paymos"]["mcp"]["enabled"] == true or node["paymos"]["webhook"]["enabled"] == true.
include_recipe "paymos::mcp_server" if node["paymos"]["mcp"]["enabled"] == true
include_recipe "paymos::webhook_proxy" if node["paymos"]["webhook"]["enabled"] == true
