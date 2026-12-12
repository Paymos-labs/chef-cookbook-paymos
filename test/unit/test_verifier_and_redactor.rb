# frozen_string_literal: true

require_relative "helper"

class VerifierAndRedactorTest < Test::Unit::TestCase
  include PaymosCookbookTestHelpers

  Verifier = PaymosCookbook::WebhookVerifier
  Constants = PaymosCookbook::Constants
  Redactor = PaymosCookbook::Redactor
  Helpers = PaymosCookbook::Helpers
  ConfigError = PaymosCookbook::ConfigError

  def test_strict_header_parser_accepts_valid_and_rejects_malformed_variants
    hex1 = "a" * 64
    hex2 = "0123456789abcdef" * 4

    parsed = Verifier.parse_signature_header("t=1700000000,v1=#{hex1}")
    assert_not_nil parsed
    assert_equal 1_700_000_000, parsed.timestamp
    assert_equal [hex1], parsed.signatures

    sixteen = (1..16).map { "v1=#{hex2}" }.join(",")
    parsed16 = Verifier.parse_signature_header("t=1700000000,#{sixteen}")
    assert_not_nil parsed16
    assert_equal 16, parsed16.signatures.length

    upper_hex = "A" * 64
    seventeen = (1..17).map { "v1=#{hex1}" }.join(",")

    [
      nil,
      "",
      ["t=1700000000,v1=#{hex1}"],
      "t=1700000000,v1=#{upper_hex}",
      "t=1700000000, v1=#{hex1}",
      "t=1700000000 ,v1=#{hex1}",
      "t =1700000000,v1=#{hex1}",
      " t=1700000000,v1=#{hex1}",
      "t=1700000000,v1=#{hex1} ",
      "t=1700000000,v1=#{hex1}=extra",
      "t=1700000000,v1=#{hex1},v2=#{hex1}",
      "T=1700000000,v1=#{hex1}",
      "t=1700000000,V1=#{hex1}",
      "t=1700000000,t=1700000000,v1=#{hex1}",
      "t=01700000000,v1=#{hex1}",
      "t=-1700000000,v1=#{hex1}",
      "t=+1700000000,v1=#{hex1}",
      "t=1700000000,v1=#{hex1},",
      ",t=1700000000,v1=#{hex1}",
      "t=1700000000,v1=#{'a' * 63}",
      "t=1700000000,v1=#{'a' * 65}",
      "t=1700000000",
      "v1=#{hex1}",
      "t=1700000000,#{seventeen}",
      "t=1700000000,v1=#{hex1}\r\n",
      "t=1700000000,v1=#{hex1}" + ("a" * 5000)
    ].each do |bad_header|
      assert_nil Verifier.parse_signature_header(bad_header), "Expected parser rejection for #{bad_header.inspect}"
    end
  end

  def test_webhook_secret_validation_fail_closed
    secrets = (1..8).map { |i| "whsec_secret_#{i}" }
    assert_equal 8, Helpers.validate_webhook_secrets!(nil, secrets).length
    assert_equal %w[whsec_a whsec_b], Helpers.validate_webhook_secrets!("whsec_a", %w[whsec_a whsec_b])

    assert_raise(ConfigError) { Helpers.validate_webhook_secrets!("whsec_0", secrets) }
    assert_raise(ConfigError) { Helpers.validate_webhook_secrets!(nil, [], require_at_least_one: true) }

    %w[
      whsec_ whsec_live_ whsec_test_
      pk_live_abc pk_test_abc rk_live_abc rk_test_abc
      sk_live_abc sk_test_abc rs_live_abc rs_test_abc rs_abc
    ].each do |bad|
      assert_raise(ConfigError, "Expected webhook secret rejection for #{bad}") do
        Helpers.validate_webhook_secrets!(bad, [])
      end
    end

    # ASCII/Unicode whitespace, control chars, and shell/env metachars rejected [MEDIUM-4]
    [
      " whsec_abc",
      "whsec_abc ",
      "whsec_a b",
      "whsec_a\u00A0b",
      "whsec_a\u200Bb",
      "whsec_a\uFEFFb",
      "whsec_abc\n123",
      "whsec_abc\x00def",
      "whsec_\u2028abc",
      "whsec_a#comment",
      "whsec_a%20",
      "whsec_a|cmd",
      "whsec_a&bg",
      "whsec_a<in",
      "whsec_a>out",
      "whsec_a(sub)",
      # [LOW-3] Secret exceeding 4096 bytes rejected
      "whsec_" + ("a" * 4_091)
    ].each do |bad|
      assert_raise(ConfigError, "Expected secret rejection for #{bad[0, 32].inspect}") do
        Helpers.validate_webhook_secrets!(bad, [])
      end
    end

    # Exact 4096-byte boundary accepted
    max_secret = "whsec_" + ("a" * 4_090)
    assert_equal 4_096, max_secret.bytesize
    assert_equal [max_secret], Helpers.validate_webhook_secrets!(max_secret, [])
  end

  def test_replay_tolerance_boundaries
    secret = "whsec_replay_test"
    body = sample_event_json
    ts = 1_700_000_000
    header = sign_webhook_header(secret: secret, timestamp: ts, raw_body: body)
    verifier = Verifier.new(secrets: [secret], tolerance_seconds: 300)

    assert_true verifier.verify_signature(header, body, now: ts).valid?
    assert_true verifier.verify_signature(header, body, now: ts + 300).valid?
    assert_true verifier.verify_signature(header, body, now: ts - 300).valid?

    late = verifier.verify_signature(header, body, now: ts + 301)
    assert_false late.valid?
    assert_equal :timestamp_skew, late.error_code

    future = verifier.verify_signature(header, body, now: ts - 301)
    assert_false future.valid?
    assert_equal :timestamp_skew, future.error_code
  end

  def with_secure_compare_counter
    compare_calls = 0
    original = OpenSSL.method(:fixed_length_secure_compare)
    sc = OpenSSL.singleton_class
    sc.send(:remove_method, :fixed_length_secure_compare)
    sc.define_method(:fixed_length_secure_compare) do |a, b|
      compare_calls += 1
      original.call(a, b)
    end

    yield(-> { compare_calls })
  ensure
    sc = OpenSSL.singleton_class
    sc.send(:remove_method, :fixed_length_secure_compare) if sc.method_defined?(:fixed_length_secure_compare)
    sc.define_method(:fixed_length_secure_compare, original)
  end

  def test_constant_time_evaluates_all_pairs_and_dummy_hmac_zero_oracle
    s1 = "whsec_rot_1"
    s2 = "whsec_rot_2"
    s3 = "whsec_rot_3"
    body = sample_event_json
    ts = 1_700_000_000
    header = sign_webhook_header(secret: s1, timestamp: ts, raw_body: body, extra_secrets: [s3])
    verifier = Verifier.new(secrets: [s1, s2, s3], tolerance_seconds: 300)

    with_secure_compare_counter do |count|
      res = verifier.verify_signature(header, body, now: ts)
      assert_true res.valid?
      assert_equal 6, count.call
    end

    unconfigured = Verifier.new(secrets: [], tolerance_seconds: 300)
    assert_equal :timestamp_skew, unconfigured.verify_signature(header, body, now: ts + 500).error_code

    with_secure_compare_counter do |count|
      res = unconfigured.verify_signature(header, body, now: ts)
      assert_false res.valid?
      assert_equal :invalid_signature, res.error_code
      assert_equal 2, count.call
    end
  end

  # [MEDIUM-2] Constant-time 64-byte fallback for Chef 16 / Ruby 2.7
  def test_fallback_secure_compare_64_for_ruby_27_compatibility
    verifier = Verifier.new(secrets: ["whsec_fallback"], tolerance_seconds: 300)
    a = "0123456789abcdef" * 4
    b = a.dup
    diff_first = "f" + a[1..]
    diff_last = a[0..-2] + "0"

    assert_true verifier.send(:fallback_secure_compare_64, a, b)
    assert_false verifier.send(:fallback_secure_compare_64, a, diff_first)
    assert_false verifier.send(:fallback_secure_compare_64, a, diff_last)
    assert_false verifier.send(:fallback_secure_compare_64, a, a[0, 63])
    assert_false verifier.send(:fallback_secure_compare_64, a, "#{a}0")
    assert_false verifier.send(:fallback_secure_compare_64, nil, a)
  end

  def test_envelope_depth_dangerous_keys_unicode_whitespace_and_all_18_canonical_events
    verifier = Verifier.new(secrets: ["whsec_test"], tolerance_seconds: 300)

    assert_equal :invalid_utf8, verifier.parse_and_validate_event("\xFF\xFE".b).error_code
    assert_equal :invalid_json, verifier.parse_and_validate_event("").error_code
    assert_equal :invalid_json, verifier.parse_and_validate_event("{bad").error_code
    assert_equal :invalid_payload, verifier.parse_and_validate_event("[]").error_code

    nested_63 = (1..63).reduce("ok") { |acc, _| { "a" => acc } }
    assert_true verifier.parse_and_validate_event(sample_event_json(data: nested_63)).valid?

    nested_64 = (1..64).reduce("too_deep") { |acc, _| { "a" => acc } }
    assert_equal :invalid_payload, verifier.parse_and_validate_event(sample_event_json(data: nested_64)).error_code

    [
      sample_event_json(data: { "__proto__" => { "polluted" => true } }),
      sample_event_json(data: { "nested" => [{ "constructor" => "bad" }] }),
      sample_event_json(data: { "nested" => { "prototype" => {} } }),
      sample_event_json(data: { "bad\x00key" => "val" }),
      # [LOW-2] Unicode whitespace in event_id rejected
      sample_event_json(event_id: "evt_\u00A0nbsp"),
      sample_event_json(event_id: "evt_\u200Bzwsp"),
      sample_event_json(event_id: "\uFEFFevt_bom"),
      sample_event_json(event_id: "evt_\u3000ideographic")
    ].each do |payload|
      assert_equal :invalid_payload, verifier.parse_and_validate_event(payload).error_code
    end

    assert_equal 18, Constants::CANONICAL_EVENT_TYPES.size
    Constants::CANONICAL_EVENT_TYPES.each do |et|
      assert_true verifier.parse_and_validate_event(sample_event_json(event_type: et)).valid?, "Expected canonical event #{et}"
    end

    assert_equal :unsupported_event_type,
                 verifier.parse_and_validate_event(sample_event_json(event_type: "merchant.custom_event")).error_code
  end

  # [HIGH-3] Regression tests for lone JSON UTF-16 surrogates (\uDC00-\uDFFF / \uD800-\uDBFF)
  def test_json_lone_surrogates_fail_closed_without_crashing
    verifier = Verifier.new(secrets: ["whsec_test"], tolerance_seconds: 300)

    low_surrogate_payloads = [
      '{"event_id":"evt_\uDFFF","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
      '{"event_id":"evt_1","event_type":"invoice.\uDFFF","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"\uDFFF"}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"items":["ok","\uDC00"]}}',
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"bad\uDFFFkey":"val"}}'
    ]

    low_surrogate_payloads.each do |raw|
      res = verifier.parse_and_validate_event(raw)
      assert_false res.valid?, "Expected lone low surrogate payload to fail closed: #{raw}"
      assert_equal :invalid_utf8, res.error_code
    end

    high_surrogate = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"bad\uD800key":"val"}}'
    res_high = verifier.parse_and_validate_event(high_surrogate)
    assert_false res_high.valid?
    assert_include %i[invalid_utf8 invalid_json], res_high.error_code
  end

  def test_redactor_scrubs_paymos_oauth_basic_v1_and_blocks_u0022_breakout
    raw = "pk_live_abc123 rk_test_def456 sk_live_ghi789 whsec_secret999 HMAC-SHA256 pk_live_k:sig== " \
          "Basic dXNlcjpwYXNz Bearer tok_live_xyz " \
          "PAYMOS_API_SECRET=raw_secret_val PAYMOS_WEBHOOK_SECRETS=s1,s2"
    out = Helpers.redact_secrets(raw)
    %w[pk_live_abc123 rk_test_def456 sk_live_ghi789 whsec_secret999 sig== dXNlcjpwYXNz tok_live_xyz raw_secret_val s1,s2].each do |needle|
      assert_not_include out, needle
    end
    assert_include out, "Basic [REDACTED]"
    assert_include out, "Bearer [REDACTED]"

    # [MEDIUM-2] OAuth token fields in JSON and KV
    oauth_json = '{"access_token":"at_secret_1","refresh_token":"rt_secret_2","id_token":"id_secret_3","ok":true}'
    out_oauth = Redactor.redact(oauth_json)
    %w[at_secret_1 rt_secret_2 id_secret_3].each { |needle| assert_not_include out_oauth, needle }
    assert_include out_oauth, '"ok":true'

    oauth_kv = "access_token=at_kv_1 refresh_token=\"rt_kv_2\" id_token='id_kv_3'"
    out_oauth_kv = Redactor.redact(oauth_kv)
    %w[at_kv_1 rt_kv_2 id_kv_3].each { |needle| assert_not_include out_oauth_kv, needle }

    # [MEDIUM-2] Standalone and reordered v1= signatures scrubbed regardless of t= ordering
    reordered_sig = "v1=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789,t=1700000000"
    out_reordered = Redactor.redact(reordered_sig)
    assert_not_include out_reordered, "abcdef0123456789"
    assert_include out_reordered, "v1=[REDACTED]"

    # [MEDIUM-2] \u0022 / %22 / \u005c delimiter breakout must NOT leak tail after quote/backslash escape
    u0022_breakout = '{"\\u0073ecret":"head\\u0022tail_super_leak","ok":true}'
    out_breakout = Redactor.redact(u0022_breakout)
    assert_not_include out_breakout, "head"
    assert_not_include out_breakout, "tail_super_leak"
    assert_include out_breakout, '"secret":"[REDACTED]"'
    assert_include out_breakout, '"ok":true'

    u005c_breakout = '{"\\u0073ecret":"head\\u005c\\u0022tail_bs_leak","ok":true}'
    out_bs = Redactor.redact(u005c_breakout)
    assert_not_include out_bs, "head"
    assert_not_include out_bs, "tail_bs_leak"
    assert_include out_bs, '"secret":"[REDACTED]"'

    pct22_breakout = 'secret="head%22tail_pct_leak" ok=1'
    out_pct22 = Redactor.redact(pct22_breakout)
    assert_not_include out_pct22, "head"
    assert_not_include out_pct22, "tail_pct_leak"

    # Obfuscated JSON \uXXXX, \/, and percent-encoded %XX escapes
    obf = 'whsec\u005fhidden123 sk\u005flive\u005fa\/b whsec%5Fpct99 whsec%5Cu005fdbl1 whsec\u00255Fdbl2'
    out_obf = Redactor.redact(obf)
    %w[hidden123 pct99 dbl1 dbl2 whsec_ sk_live_].each { |needle| assert_not_include out_obf, needle }

    # Word-attached secrets without corrupting normal words
    attached = "my_whsec_attach123 prefix_sk_live_789 task_manager mask_value"
    out_att = Redactor.redact(attached)
    %w[attach123 sk_live_789 whsec_].each { |needle| assert_not_include out_att, needle }
    assert_include out_att, "task_manager"
    assert_include out_att, "mask_value"

    # Control characters C0, DEL, C1, U+2028, U+2029 neutralized
    ctrl = "line1\r\n\x00\x1b[31m\x7f\u0085\u009f\u2028\u2029\\u000a%0d%0aline2"
    out_ctrl = Redactor.redact(ctrl)
    assert_no_match(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]/, out_ctrl)
    assert_include out_ctrl, "line1"
    assert_include out_ctrl, "line2"

    # Escaped JSON quotes and webhook_secrets arrays scrubbed without tail leaks
    json_escaped = '{"secret":"head\\"tail_leak_xyz","webhook_secrets":["first_1","second\\"val_2"],"ok":true}'
    out_json = Redactor.redact(json_escaped)
    %w[head tail_leak_xyz first_1 second val_2].each { |needle| assert_not_include out_json, needle }
    assert_include out_json, '"ok":true'
  end
end
