# frozen_string_literal: true

name "paymos"
maintainer "Paymos Labs"
maintainer_email "alex@paymos.io"
license "MIT"
description "Installs and configures Paymos MCP Server, verified webhook proxy configs, and Paymos CLI tooling"
version "1.0.0"
chef_version ">= 16.0"

source_url "https://github.com/Paymos-labs/chef-cookbook-paymos"
issues_url "https://github.com/Paymos-labs/chef-cookbook-paymos/issues"

supports "ubuntu", ">= 20.04"
supports "debian", ">= 11.0"
supports "redhat", ">= 8.0"
supports "centos", ">= 8.0"
supports "rocky", ">= 8.0"
supports "almalinux", ">= 8.0"
