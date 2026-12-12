# frozen_string_literal: true

require "erb"
require "fileutils"
require "json"
require "open3"
require "openssl"
require "test/unit"
require "tmpdir"

COOKBOOK_ROOT = File.expand_path("../..", __dir__)
require File.join(COOKBOOK_ROOT, "libraries", "paymos_helpers")

module PaymosCookbookTestHelpers
  class ErbContext
    def initialize(vars = {})
      vars.each do |k, v|
        instance_variable_set("@#{k}", v)
      end
    end

    def render(template_path)
      src = File.read(template_path, encoding: "UTF-8")
      ERB.new(src, trim_mode: "-").result(binding)
    end
  end

  def render_template(filename, vars = {})
    path = File.join(COOKBOOK_ROOT, "templates", "default", filename)
    ErbContext.new(vars).render(path)
  end

  def sign_webhook_header(secret:, timestamp:, raw_body:, extra_secrets: [])
    signed_payload = "#{timestamp}.#{raw_body}"
    sigs = [secret, *extra_secrets].map do |s|
      "v1=#{OpenSSL::HMAC.hexdigest('SHA256', s, signed_payload)}"
    end
    "t=#{timestamp},#{sigs.join(',')}"
  end

  def sample_event_json(
    event_id: "evt_sample_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1_700_000_000,
    data: { "invoice_id" => "inv_sample_1", "status" => "paid" }
  )
    JSON.generate(
      {
        "event_id" => event_id,
        "event_type" => event_type,
        "version" => version,
        "occurred_at" => occurred_at,
        "data" => data
      }
    )
  end
end
