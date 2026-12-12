# frozen_string_literal: true

require "digest"
require "ipaddr"
require "json"
require "openssl"
require "set"
require "uri"

module PaymosCookbook
  class ConfigError < StandardError; end

  module Constants
    COOKBOOK_VERSION = "1.0.0"

    API_BASE_URL = "https://api.paymos.io"
    DEFAULT_MCP_ORIGIN = "https://app.paymos.io"
    DEFAULT_MCP_VERSION = "1.12.1"
    DEFAULT_MCP_MODE = "connect"

    DEFAULT_USER = "paymos"
    DEFAULT_GROUP = "paymos"
    DEFAULT_SHELL = "/usr/sbin/nologin"
    DEFAULT_CONFIG_DIR = "/etc/paymos"
    DEFAULT_INSTALL_DIR = "/opt/paymos/mcp"
    DEFAULT_MCP_ENV_FILE = "/etc/paymos/mcp.env"
    DEFAULT_MCP_CREDENTIALS_FILE = "/etc/paymos/credentials.json"

    WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"
    REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"

    DEFAULT_BIND_ADDRESS = "127.0.0.1"
    DEFAULT_LISTEN_PORT = 8080
    DEFAULT_WEBHOOK_LOCATION = "/webhooks/paymos"
    DEFAULT_UPSTREAM_SCHEME = "http"
    DEFAULT_CONFIG_FORMAT = "env"
    DEFAULT_NGINX_SNIPPET_PATH = "/etc/nginx/snippets/paymos-webhook.conf"
    DEFAULT_NGINX_SERVER_PATH = "/etc/nginx/conf.d/paymos-webhook.conf"
    DEFAULT_NGINX_BIN = "/usr/sbin/nginx"
    DEFAULT_NGINX_TIMEOUT_SECONDS = 15

    DEFAULT_TOLERANCE_SECONDS = 300
    MIN_TOLERANCE_SECONDS = 0
    MAX_TOLERANCE_SECONDS = 86_400

    DEFAULT_MAX_BODY_BYTES = 1_048_576
    MIN_MAX_BODY_BYTES = 256
    MAX_MAX_BODY_BYTES = 10_485_760

    MAX_SECRETS = 8
    MAX_SIGNATURE_HEADER_BYTES = 4_096
    MAX_V1_SIGNATURES = 16
    MAX_JSON_DEPTH = 64
    MAX_EVENT_ID_BYTES = 256
    MAX_EVENT_TYPE_BYTES = 128
    MAX_OCCURRED_AT = 4_294_967_295

    CANONICAL_EVENT_TYPES = Set.new(
      [
        # Invoice events (9)
        "invoice.awaiting_payment",
        "invoice.confirming",
        "invoice.underpaid_waiting",
        "invoice.paid",
        "invoice.paid_over",
        "invoice.underpaid",
        "invoice.expired",
        "invoice.cancelled",
        "invoice.paid_late",
        # Withdrawal events (6)
        "withdrawal.created",
        "withdrawal.processing",
        "withdrawal.completed",
        "withdrawal.failed",
        "withdrawal.cancelled",
        "withdrawal.completion_rewound",
        # Payment channel events (3)
        "payment_channel.deposit.confirming",
        "payment_channel.deposit.confirmed",
        "payment_channel.deposit.reorged"
      ].map(&:freeze)
    ).freeze

    DANGEROUS_JSON_KEYS = Set.new(%w[__proto__ constructor prototype].map(&:freeze)).freeze

    DISALLOWED_WEBHOOK_SECRET_PREFIXES = %w[
      pk_live_
      pk_test_
      rk_live_
      rk_test_
      sk_live_
      sk_test_
      rs_live_
      rs_test_
      rs_
    ].map(&:freeze).freeze

    BARE_SECRET_PREFIXES = %w[
      whsec_
      whsec_live_
      whsec_test_
    ].map(&:freeze).freeze

    DANGEROUS_ENV_KEYS = Set.new(
      %w[
        GLIBC_TUNABLES
        LD_PRELOAD
        LD_LIBRARY_PATH
        LD_AUDIT
        LD_DEBUG
        LD_DYNAMIC_WEAK
        LD_ORIGIN_PATH
        LD_PROFILE
        LD_USE_LOAD_BIAS
        MALLOC_TRACE
        NODE_OPTIONS
        NODE_EXTRA_CA_CERTS
        NODE_PATH
        NODE_REDIRECT_WARNINGS
        NODE_TLS_REJECT_UNAUTHORIZED
        NODE_USE_ENV_PROXY
        OPENSSL_CONF
        OPENSSL_MODULES
        OPENSSL_ENGINES
        SSL_CERT_FILE
        SSL_CERT_DIR
        HTTP_PROXY
        HTTPS_PROXY
        ALL_PROXY
        NO_PROXY
        HOSTALIASES
        RES_OPTIONS
        LOCALDOMAIN
        PATH
        IFS
        ENV
        BASH_ENV
        PROMPT_COMMAND
        PERL5OPT
        RUBYOPT
        PYTHONPATH
        GCONV_PATH
        TMPDIR
      ].map(&:freeze)
    ).freeze

    RESERVED_MCP_ENV_KEYS = Set.new(
      %w[
        NODE_ENV
        HOME
        XDG_CONFIG_HOME
        PAYMOS_MCP_ORIGIN
        PAYMOS_CREDENTIALS_FILE
        PAYMOS_API_BASE_URL
        PAYMOS_API_KEY_ID
        PAYMOS_API_SECRET
        PAYMOS_PAYOUT_API_KEY_ID
        PAYMOS_PAYOUT_API_SECRET
        PAYMOS_WEBHOOK_SECRET
        PAYMOS_WEBHOOK_SECRETS
      ].map(&:freeze)
    ).freeze

    PROTECTED_SYSTEM_DIRS = Set.new(
      %w[
        /
        /bin
        /boot
        /dev
        /etc
        /home
        /lib
        /lib64
        /opt
        /proc
        /root
        /run
        /sbin
        /srv
        /sys
        /tmp
        /usr
        /usr/bin
        /usr/local
        /usr/local/bin
        /var
        /var/lib
        /var/run
        /var/tmp
        /etc/nginx
        /etc/nginx/conf.d
        /etc/nginx/default.d
        /etc/nginx/modules-enabled
        /etc/nginx/sites-available
        /etc/nginx/sites-enabled
        /etc/nginx/snippets
      ].map(&:freeze)
    ).freeze

    ALLOWED_NGINX_SYSTEM_PARENT_DIRS = Set.new(
      %w[
        /etc/nginx/snippets
        /etc/nginx/conf.d
        /etc/nginx/sites-enabled
        /etc/nginx/sites-available
        /etc/nginx/default.d
      ].map(&:freeze)
    ).freeze

    NGINX_HTTP_AUTO_INCLUDE_PREFIXES = %w[
      /etc/nginx/conf.d/
      /etc/nginx/sites-enabled/
    ].map(&:freeze).freeze

    ALLOWED_MCP_MODES = %w[connect sandbox].map(&:freeze).freeze
    ALLOWED_UPSTREAM_SCHEMES = %w[http https].map(&:freeze).freeze
    ALLOWED_CONFIG_FORMATS = %w[env json both].map(&:freeze).freeze
    ALLOWED_SECRET_FILE_MODES = %w[0600 0640].map(&:freeze).freeze

    CONTROL_OR_LINE_SEP_RE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/
    ANY_WHITESPACE_RE = /[[:space:]\u200B\uFEFF]/
    SAFE_EVENT_TYPE_RE = /\A[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\z/
    SEMVER_RE = /\A(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z/
    PAYMENT_KEY_RE = /\Apk_(?:live|test)_[A-Za-z0-9_-]{1,256}\z/
    PAYOUT_KEY_RE = /\Ark_(?:live|test)_[A-Za-z0-9_-]{1,256}\z/
    API_SECRET_RE = /\Ask_(?:live|test)_[A-Za-z0-9_+\/=-]{1,512}\z/
    UNIX_NAME_RE = /\A[a-z_][a-z0-9_-]{0,31}\z/
    SAFE_POSIX_PATH_RE = /\A\/[A-Za-z0-9._\/-]{1,1023}\z/
    SAFE_NGINX_LOCATION_RE = /\A\/[A-Za-z0-9._\/-]{0,127}\z/
    ENV_KEY_RE = /\A[A-Z][A-Z0-9_]{0,63}\z/
    SYSTEMD_ENV_FORBIDDEN_RE = Regexp.union(CONTROL_OR_LINE_SEP_RE, ANY_WHITESPACE_RE, /[\\"'`$;#%|&<>()]/).freeze
    CANONICAL_IPV4_RE = /\A(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}\z/
    RFC1123_DNS_RE = /\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63}\z/
    CANONICAL_PORT_RE = /\A[1-9]\d{0,4}\z/

    BLOCKED_IPV4_RANGES = [
      IPAddr.new("0.0.0.0/8"),
      IPAddr.new("10.0.0.0/8"),
      IPAddr.new("100.64.0.0/10"),
      IPAddr.new("127.0.0.0/8"),
      IPAddr.new("169.254.0.0/16"),
      IPAddr.new("172.16.0.0/12"),
      IPAddr.new("192.0.0.0/24"),
      IPAddr.new("192.0.2.0/24"),
      IPAddr.new("192.88.99.0/24"),
      IPAddr.new("192.168.0.0/16"),
      IPAddr.new("198.18.0.0/15"),
      IPAddr.new("198.51.100.0/24"),
      IPAddr.new("203.0.113.0/24"),
      IPAddr.new("224.0.0.0/4"),
      IPAddr.new("240.0.0.0/4")
    ].freeze

    BLOCKED_IPV6_RANGES = [
      IPAddr.new("::/96"),
      IPAddr.new("::ffff:0:0/96"),
      IPAddr.new("::ffff:0:0:0/96"),
      IPAddr.new("64:ff9b::/96"),
      IPAddr.new("64:ff9b:1::/48"),
      IPAddr.new("100::/64"),
      IPAddr.new("2001::/23"),
      IPAddr.new("2001:db8::/32"),
      IPAddr.new("2002::/16"),
      IPAddr.new("3fff::/20"),
      IPAddr.new("fc00::/7"),
      IPAddr.new("fe80::/10"),
      IPAddr.new("fec0::/10"),
      IPAddr.new("ff00::/8")
    ].freeze

    BLOCKED_HOSTNAMES = Set.new(
      %w[
        localhost
        localhost.localdomain
        metadata
        metadata.google.internal
        instance-data
      ].map(&:freeze)
    ).freeze

    BLOCKED_HOST_SUFFIXES = %w[
      .localhost
      .local
      .internal
      .home.arpa
      .localdomain
    ].map(&:freeze).freeze
  end

  # Canonical Paymos Merchant API HMAC-SHA256 request signer (pure Ruby stdlib).
  module Signing
    module_function

    def string_to_sign(timestamp, method, path, query = "", body = "")
      body_bytes = body.nil? ? "".b : body.b
      body_hash = body_bytes.empty? ? "" : Digest::SHA256.hexdigest(body_bytes)
      [timestamp.to_s, method.to_s.upcase(:ascii), path.to_s, query.to_s, body_hash].join("\n")
    end

    def sign(secret, value)
      raise ArgumentError, "API secret must be a non-empty string" unless secret.is_a?(String) && !secret.empty?

      [OpenSSL::HMAC.digest("SHA256", secret, value)].pack("m0")
    end

    def authorization(api_key, api_secret, timestamp, method, path, query = "", body = "")
      raise ArgumentError, "API key must be a non-empty string" unless api_key.is_a?(String) && !api_key.empty?

      sig = sign(api_secret, string_to_sign(timestamp, method, path, query, body))
      "HMAC-SHA256 #{api_key}:#{sig}"
    end

    def headers(api_key, api_secret, timestamp, method, path, query = "", body = "")
      ts = timestamp.to_s
      {
        "Authorization" => authorization(api_key, api_secret, ts, method, path, query, body),
        Constants::REQUEST_TIMESTAMP_HEADER => ts
      }
    end

    def path_segment(value)
      percent_encode(value)
    end

    def query(filters)
      parts = filters.keys.sort_by(&:to_s).flat_map do |key|
        raw = filters[key]
        next [] if raw.nil?

        values = raw.is_a?(Array) ? raw.sort_by(&:to_s) : [raw]
        raise ArgumentError, "Paymos list filter cannot be empty: #{key}" if values.empty?

        values.map do |value|
          unless value.is_a?(String) || value.is_a?(Integer)
            raise ArgumentError, "Invalid Paymos list filter: #{key}"
          end
          raise ArgumentError, "Invalid Paymos list filter: #{key}" if value.to_s.empty?

          "#{percent_encode(key)}=#{percent_encode(value)}"
        end
      end
      parts.empty? ? "" : "?#{parts.join('&')}"
    end

    def percent_encode(value)
      value.to_s.encode(Encoding::UTF_8).bytes.map do |byte|
        character = byte.chr
        character.match?(/[A-Za-z0-9._~-]/) ? character : format("%%%02X", byte)
      end.join
    end
  end

  # Fail-closed offline X-Webhook-Signature verifier and canonical Paymos event envelope validator.
  class WebhookVerifier
    ParsedSignature = Struct.new(:timestamp, :timestamp_raw, :signatures, keyword_init: true)
    SignatureResult = Struct.new(:valid, :error_code, :timestamp, keyword_init: true) do
      def valid?
        valid == true
      end
    end
    ParsedEvent = Struct.new(:event_id, :event_type, :version, :occurred_at, :data, :raw_payload, keyword_init: true)
    EventResult = Struct.new(:valid, :error_code, :event, keyword_init: true) do
      def valid?
        valid == true
      end
    end

    DUMMY_HMAC_KEY = OpenSSL::Random.random_bytes(32).freeze
    CANONICAL_TIMESTAMP_RE = /\A(?:0|[1-9]\d{0,18})\z/
    LOWERCASE_HEX_64_RE = /\A[0-9a-f]{64}\z/

    attr_reader :tolerance_seconds, :allow_unknown_event_types

    def initialize(
      secrets: [],
      tolerance_seconds: Constants::DEFAULT_TOLERANCE_SECONDS,
      allow_unknown_event_types: false,
      max_json_depth: Constants::MAX_JSON_DEPTH
    )
      unless tolerance_seconds.is_a?(Integer) &&
             tolerance_seconds >= Constants::MIN_TOLERANCE_SECONDS &&
             tolerance_seconds <= Constants::MAX_TOLERANCE_SECONDS
        raise ConfigError,
              "tolerance_seconds must be an integer between #{Constants::MIN_TOLERANCE_SECONDS} and #{Constants::MAX_TOLERANCE_SECONDS}"
      end

      unless max_json_depth.is_a?(Integer) && max_json_depth.positive? && max_json_depth <= 256
        raise ConfigError, "max_json_depth must be an integer between 1 and 256"
      end

      @secrets = self.class.validate_secrets!(nil, Array(secrets))
      @tolerance_seconds = tolerance_seconds
      @allow_unknown_event_types = !!allow_unknown_event_types
      @max_json_depth = max_json_depth
    end

    def secrets_configured?
      !@secrets.empty?
    end

    def secret_count
      @secrets.length
    end

    def self.validate_secrets!(single_secret, multi_secrets)
      candidates = []
      unless single_secret.nil? || single_secret == ""
        raise ConfigError, "webhook_secret must be a String" unless single_secret.is_a?(String)

        candidates << single_secret
      end

      unless multi_secrets.nil?
        raise ConfigError, "webhook_secrets must be an Array" unless multi_secrets.is_a?(Array)

        multi_secrets.each do |entry|
          unless entry.is_a?(String) && !entry.empty?
            raise ConfigError, "each entry in webhook_secrets must be a non-empty String"
          end

          candidates << entry
        end
      end

      if candidates.length > Constants::MAX_SECRETS
        raise ConfigError, "at most #{Constants::MAX_SECRETS} webhook signing secrets may be configured"
      end

      seen = {}
      validated = []
      candidates.each do |secret|
        validate_single_secret!(secret)
        next if seen.key?(secret)

        seen[secret] = true
        validated << secret.dup.freeze
      end
      validated.freeze
    end

    def self.validate_single_secret!(secret)
      unless secret.is_a?(String) && !secret.empty?
        raise ConfigError, "webhook signing secret must be a non-empty String"
      end

      utf8_secret = secret.encoding == Encoding::UTF_8 ? secret : secret.dup.force_encoding(Encoding::UTF_8)
      raise ConfigError, "webhook signing secret must be valid UTF-8" unless utf8_secret.valid_encoding?

      if utf8_secret.bytesize > 4_096
        raise ConfigError, "webhook signing secret exceeds maximum length of 4096 bytes"
      end

      if utf8_secret.match?(Constants::ANY_WHITESPACE_RE)
        raise ConfigError, "webhook signing secret must not contain whitespace"
      end

      if utf8_secret.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ConfigError, "webhook signing secret must not contain control characters"
      end

      if utf8_secret.match?(Constants::SYSTEMD_ENV_FORBIDDEN_RE)
        raise ConfigError, "webhook signing secret contains disallowed characters"
      end

      lower = utf8_secret.downcase(:ascii)
      if Constants::BARE_SECRET_PREFIXES.include?(lower)
        raise ConfigError, "webhook signing secret must include secret material after its prefix"
      end

      Constants::DISALLOWED_WEBHOOK_SECRET_PREFIXES.each do |prefix|
        if lower.start_with?(prefix)
          raise ConfigError, "webhook signing secret must not be a Paymos API key or API secret"
        end
      end
    end

    def self.parse_signature_header(header)
      return nil unless header.is_a?(String)

      raw = header.b
      return nil if raw.empty? || raw.bytesize > Constants::MAX_SIGNATURE_HEADER_BYTES

      raw.each_byte do |byte|
        return nil if byte < 0x21 || byte >= 0x7F
      end

      ascii = raw.dup.force_encoding(Encoding::US_ASCII)
      parts = ascii.split(",", -1)
      return nil if parts.empty? || parts.length > Constants::MAX_V1_SIGNATURES + 1

      timestamp = nil
      timestamp_raw = nil
      signatures = []

      parts.each do |part|
        return nil if part.empty?
        return nil unless part.count("=") == 1

        key, val = part.split("=", 2)
        case key
        when "t"
          return nil unless timestamp.nil?
          return nil unless CANONICAL_TIMESTAMP_RE.match?(val)

          timestamp = val.to_i
          timestamp_raw = val
        when "v1"
          return nil if signatures.length >= Constants::MAX_V1_SIGNATURES
          return nil unless LOWERCASE_HEX_64_RE.match?(val)

          signatures << val
        else
          return nil
        end
      end

      return nil if timestamp.nil? || signatures.empty?

      ParsedSignature.new(timestamp: timestamp, timestamp_raw: timestamp_raw, signatures: signatures.freeze)
    end

    def verify_signature(signature_header, raw_body, now: nil)
      return SignatureResult.new(valid: false, error_code: :invalid_signature) unless raw_body.is_a?(String)

      parsed = self.class.parse_signature_header(signature_header)
      return SignatureResult.new(valid: false, error_code: :invalid_signature) if parsed.nil?

      current_time = now.nil? ? Time.now.to_i : now
      unless current_time.is_a?(Integer) && current_time >= 0
        return SignatureResult.new(valid: false, error_code: :invalid_signature)
      end

      if (current_time - parsed.timestamp).abs > @tolerance_seconds
        return SignatureResult.new(valid: false, error_code: :timestamp_skew, timestamp: parsed.timestamp)
      end

      signed_payload = +"#{parsed.timestamp_raw}.".b
      signed_payload << raw_body.b

      if @secrets.empty?
        dummy_expected = OpenSSL::HMAC.hexdigest("SHA256", DUMMY_HMAC_KEY, signed_payload)
        parsed.signatures.each do |candidate|
          secure_compare_64(dummy_expected, candidate)
        end
        return SignatureResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
      end

      matched_bits = 0
      @secrets.each do |secret|
        expected = OpenSSL::HMAC.hexdigest("SHA256", secret, signed_payload)
        parsed.signatures.each do |candidate|
          matched_bits |= secure_compare_64(expected, candidate) ? 1 : 0
        end
      end

      if matched_bits == 1
        SignatureResult.new(valid: true, error_code: nil, timestamp: parsed.timestamp)
      else
        SignatureResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
      end
    end

    def parse_and_validate_event(raw_body)
      return EventResult.new(valid: false, error_code: :invalid_json) unless raw_body.is_a?(String)

      utf8_body = raw_body.b.force_encoding(Encoding::UTF_8)
      return EventResult.new(valid: false, error_code: :invalid_utf8) unless utf8_body.valid_encoding?
      return EventResult.new(valid: false, error_code: :invalid_json) if utf8_body.empty?

      depth_status = self.class.check_json_nesting_depth(utf8_body, @max_json_depth)
      return EventResult.new(valid: false, error_code: :invalid_payload) if depth_status == :too_deep
      return EventResult.new(valid: false, error_code: :invalid_json) if depth_status == :unbalanced

      parsed = begin
        JSON.parse(utf8_body, max_nesting: @max_json_depth, allow_nan: false)
      rescue JSON::NestingError
        return EventResult.new(valid: false, error_code: :invalid_payload)
      rescue JSON::ParserError
        return EventResult.new(valid: false, error_code: :invalid_json)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless parsed.is_a?(Hash)

      tree_error = self.class.validate_parsed_tree(parsed)
      return EventResult.new(valid: false, error_code: tree_error) if tree_error

      validate_envelope(parsed, utf8_body)
    end

    def self.check_json_nesting_depth(utf8_body, max_depth)
      in_string = false
      escaped = false
      depth = 0

      utf8_body.each_byte do |byte|
        if in_string
          if escaped
            escaped = false
          elsif byte == 0x5C
            escaped = true
          elsif byte == 0x22
            in_string = false
          end
        else
          case byte
          when 0x22
            in_string = true
          when 0x7B, 0x5B
            depth += 1
            return :too_deep if depth > max_depth
          when 0x7D, 0x5D
            depth -= 1
            return :unbalanced if depth.negative?
          end
        end
      end

      :ok
    end

    # Single iterative tree walk validating UTF-8 encoding (including decoded lone JSON surrogates)
    # and rejecting prototype-pollution or NUL-byte keys at any nesting level.
    def self.validate_parsed_tree(root)
      stack = [root]
      until stack.empty?
        current = stack.pop
        case current
        when Hash
          current.each do |k, v|
            return :invalid_payload unless k.is_a?(String)
            return :invalid_utf8 unless k.valid_encoding?
            return :invalid_payload if Constants::DANGEROUS_JSON_KEYS.include?(k)
            return :invalid_payload if k.include?("\x00")

            if v.is_a?(String)
              return :invalid_utf8 unless v.valid_encoding?
            elsif v.is_a?(Hash) || v.is_a?(Array)
              stack << v
            end
          end
        when Array
          current.each do |item|
            if item.is_a?(String)
              return :invalid_utf8 unless item.valid_encoding?
            elsif item.is_a?(Hash) || item.is_a?(Array)
              stack << item
            end
          end
        end
      end
      nil
    end

    def self.contains_dangerous_keys?(root)
      validate_parsed_tree(root) == :invalid_payload
    end

    private

    def secure_compare_64(a, b)
      if OpenSSL.respond_to?(:fixed_length_secure_compare)
        OpenSSL.fixed_length_secure_compare(a, b)
      else
        fallback_secure_compare_64(a, b)
      end
    end

    # Constant-time 64-byte comparison fallback for Ruby < 3.0 (Chef Infra Client 16 / Ruby 2.7).
    def fallback_secure_compare_64(a, b)
      return false unless a.is_a?(String) && b.is_a?(String)

      a_bytes = a.b
      b_bytes = b.b
      return false unless a_bytes.bytesize == 64 && b_bytes.bytesize == 64

      diff = 0
      64.times do |i|
        diff |= a_bytes.getbyte(i) ^ b_bytes.getbyte(i)
      end
      diff.zero?
    end

    def validate_envelope(parsed, utf8_body)
      event_id = parsed["event_id"]
      event_type = parsed["event_type"]
      version = parsed["version"]
      occurred_at = parsed["occurred_at"]
      data = parsed["data"]

      return EventResult.new(valid: false, error_code: :invalid_payload) unless valid_event_id?(event_id)
      return EventResult.new(valid: false, error_code: :invalid_payload) unless valid_event_type_syntax?(event_type)

      if !@allow_unknown_event_types && !Constants::CANONICAL_EVENT_TYPES.include?(event_type)
        return EventResult.new(valid: false, error_code: :unsupported_event_type)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless version.is_a?(Integer) && version.positive?

      unless occurred_at.is_a?(Integer) && occurred_at >= 0 && occurred_at <= Constants::MAX_OCCURRED_AT
        return EventResult.new(valid: false, error_code: :invalid_payload)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless data.is_a?(Hash)

      EventResult.new(
        valid: true,
        error_code: nil,
        event: ParsedEvent.new(
          event_id: event_id,
          event_type: event_type,
          version: version,
          occurred_at: occurred_at,
          data: data,
          raw_payload: utf8_body
        )
      )
    end

    def valid_event_id?(value)
      value.is_a?(String) &&
        value.valid_encoding? &&
        !value.empty? &&
        value.bytesize <= Constants::MAX_EVENT_ID_BYTES &&
        !value.match?(Constants::ANY_WHITESPACE_RE) &&
        !value.match?(Constants::CONTROL_OR_LINE_SEP_RE)
    end

    def valid_event_type_syntax?(value)
      value.is_a?(String) &&
        value.valid_encoding? &&
        !value.empty? &&
        value.bytesize <= Constants::MAX_EVENT_TYPE_BYTES &&
        Constants::SAFE_EVENT_TYPE_RE.match?(value)
    end
  end

  # Hardened secret redactor scrubbing Paymos tokens, OAuth tokens, auth headers,
  # webhook signatures, obfuscated escapes, and log-injection control characters.
  module Redactor
    REDACTED = "[REDACTED]"
    DEFAULT_MAX_BYTES = 2_048

    HMAC_SCHEME_RE = /\bHMAC-SHA256\s+[^\s,;'"}\]]+/i
    AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+[^\s,;'"}\]]+/i
    PAYMOS_TOKEN_RE = /(?:\b(?:pk|rk|sk)_|(?:pk|rk|sk)_(?:live|test)_|whsec_)[A-Za-z0-9_+\/=-]+/i
    WEBHOOK_SIG_VALUE_RE = /\bt=\d+(?:,v\d+=[0-9a-fA-F]+)+/i
    STANDALONE_V1_SIG_RE = /\bv\d+=[0-9a-fA-F]{16,}\b/i
    JSON_SECRET_FIELD_RE =
      /("(?:paymos_?(?:webhook_?secrets?|api_?secret|payout_?api_?secret)|webhook_?secrets?|api_?secret|payout_?api_?secret|access_?token|refresh_?token|id_?token|secret|authorization|x-webhook-signature)"\s*:\s*)"(?>[^"\\]+|\\.)*"/i
    JSON_SECRET_ARRAY_FIELD_RE =
      /("(?:paymos_?webhook_?secrets?|webhook_?secrets?|api_?secrets?|access_?tokens?|refresh_?tokens?|id_?tokens?|secrets?)"\s*:\s*)\[\s*"(?>[^"\\]+|\\.)*"(?:\s*,\s*"(?>[^"\\]+|\\.)*")*\s*\]/i
    KV_SECRET_FIELD_RE =
      /(\b(?:paymos_?(?:webhook_?secrets?|api_?secret|payout_?api_?secret)|webhook_?secrets?|api_?secret|payout_?api_?secret|access_?token|refresh_?token|id_?token|secret|authorization|x-webhook-signature)\s*=\s*)(?:"(?>[^"\\]+|\\.)*"|'(?>[^'\\]+|\\.)*'|[^\s&,;'"}\]]+)/i

    JSON_UNICODE_ESCAPE_RE = /\\u([0-9a-fA-F]{4})/
    PCT_JSON_UNICODE_ESCAPE_RE = /%5[cC]u([0-9a-fA-F]{4})/
    PERCENT_ESCAPE_RE = /%([0-9a-fA-F]{2})/
    DELIMITER_CODEPOINTS = Set.new([0x22, 0x27, 0x5C]).freeze # ", ', \

    module_function

    def redact(input, max_bytes: DEFAULT_MAX_BYTES)
      return "" if input.nil?

      max_len = max_bytes.is_a?(Integer) && max_bytes.positive? ? max_bytes : DEFAULT_MAX_BYTES
      raw = sanitize_utf8(input.to_s)
      raw = truncate_utf8_bytes(raw, [max_len * 4, 16_384].max)

      current = scrub_secret_patterns(raw)

      2.times do
        decoded = decode_obfuscated_escapes(current)
        break if decoded == current

        current = scrub_secret_patterns(decoded)
      end

      cleaned = current.gsub(Constants::CONTROL_OR_LINE_SEP_RE, " ")
      truncate_utf8_bytes(cleaned, max_len)
    end

    def sanitize_utf8(str)
      copy = str.dup.force_encoding(Encoding::UTF_8)
      copy.valid_encoding? ? copy : copy.scrub("?")
    end

    def decode_obfuscated_escapes(str)
      out = str.gsub("\\/", "/").gsub(/%5[cC]\//, "/")

      # Decode mixed %5CuXXXX escapes directly without ever emitting a raw unescaped backslash delimiter.
      out = out.gsub(PCT_JSON_UNICODE_ESCAPE_RE) do |match|
        decode_safe_codepoint(Regexp.last_match(1).to_i(16), match)
      end

      # Never decode \u0022 ("), \u0027 ('), or \u005c (\) into raw delimiter chars,
      # preventing breakout from JSON/KV quoted strings on subsequent scrub passes.
      out = out.gsub(JSON_UNICODE_ESCAPE_RE) do |match|
        decode_safe_codepoint(Regexp.last_match(1).to_i(16), match)
      end

      out.gsub(PERCENT_ESCAPE_RE) do |match|
        byte = Regexp.last_match(1).to_i(16)
        if byte <= 0x7F
          decode_safe_codepoint(byte, match)
        else
          " "
        end
      end
    end

    def decode_safe_codepoint(codepoint, original)
      if codepoint >= 0xD800 && codepoint <= 0xDFFF
        "?"
      elsif control_or_separator?(codepoint)
        " "
      elsif DELIMITER_CODEPOINTS.include?(codepoint)
        original
      else
        codepoint.chr(Encoding::UTF_8)
      end
    end

    def scrub_secret_patterns(str)
      str
        .gsub(JSON_SECRET_ARRAY_FIELD_RE, "\\1[\"#{REDACTED}\"]")
        .gsub(JSON_SECRET_FIELD_RE, "\\1\"#{REDACTED}\"")
        .gsub(WEBHOOK_SIG_VALUE_RE, "t=#{REDACTED},v1=#{REDACTED}")
        .gsub(STANDALONE_V1_SIG_RE, "v1=#{REDACTED}")
        .gsub(KV_SECRET_FIELD_RE, "\\1#{REDACTED}")
        .gsub(HMAC_SCHEME_RE, "HMAC-SHA256 #{REDACTED}")
        .gsub(AUTH_SCHEME_RE, "\\1 #{REDACTED}")
        .gsub(PAYMOS_TOKEN_RE, REDACTED)
    end

    def control_or_separator?(codepoint)
      codepoint <= 0x1F ||
        (codepoint >= 0x7F && codepoint <= 0x9F) ||
        codepoint == 0x2028 ||
        codepoint == 0x2029
    end

    def truncate_utf8_bytes(str, max_bytes)
      return str if str.bytesize <= max_bytes

      slice = str.byteslice(0, max_bytes)
      return "" if slice.nil?

      while !slice.empty? && !slice.valid_encoding?
        slice = slice.byteslice(0, slice.bytesize - 1)
      end
      slice
    end
  end

  # Pure Ruby validators, NGINX formatters, and conformance wrappers used by Chef resources and recipes.
  module Helpers
    module_function

    def validate_semver!(version, name: "mcp_version")
      str = ensure_utf8_string!(version, name)
      if str.bytesize > 64 || !Constants::SEMVER_RE.match?(str)
        raise ConfigError, "#{name} must be a strict pinned SemVer version (for example, 1.12.1)"
      end

      str
    end

    def validate_api_key!(key, allow_payout: false, allow_nil: false, name: "api_key_id")
      return nil if key.nil? && allow_nil

      str = ensure_utf8_string!(key, name)
      reject_unsafe_secret_chars!(str, name)

      lower = str.downcase(:ascii)
      if lower.start_with?("rs_")
        raise ConfigError, "#{name} uses unsupported prefix rs_*; use pk_live_/pk_test_ (or rk_live_/rk_test_ for payout keys)"
      end

      if allow_payout
        unless Constants::PAYMENT_KEY_RE.match?(str) || Constants::PAYOUT_KEY_RE.match?(str)
          raise ConfigError, "#{name} must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by key material"
        end
      else
        unless Constants::PAYMENT_KEY_RE.match?(str)
          raise ConfigError, "#{name} must start with pk_live_ or pk_test_ followed by key material"
        end
      end

      str
    end

    def validate_payout_api_key!(key, allow_nil: false, name: "payout_api_key_id")
      return nil if key.nil? && allow_nil

      str = ensure_utf8_string!(key, name)
      reject_unsafe_secret_chars!(str, name)

      if str.downcase(:ascii).start_with?("rs_")
        raise ConfigError, "#{name} uses unsupported prefix rs_*; payout API keys must start with rk_live_ or rk_test_"
      end

      unless Constants::PAYOUT_KEY_RE.match?(str)
        raise ConfigError, "#{name} must start with rk_live_ or rk_test_ followed by key material"
      end

      str
    end

    def validate_api_secret!(secret, allow_nil: false, name: "api_secret")
      return nil if secret.nil? && allow_nil

      str = ensure_utf8_string!(secret, name)
      reject_unsafe_secret_chars!(str, name)

      if str.downcase(:ascii).start_with?("rs_")
        raise ConfigError, "#{name} uses unsupported prefix rs_*; API secrets must start with sk_live_ or sk_test_"
      end

      unless Constants::API_SECRET_RE.match?(str)
        raise ConfigError, "#{name} must start with sk_live_ or sk_test_ followed by valid secret material"
      end

      str
    end

    def credential_environment(token)
      return nil unless token.is_a?(String)
      return :live if token.start_with?("pk_live_", "rk_live_", "sk_live_")
      return :test if token.start_with?("pk_test_", "rk_test_", "sk_test_")

      nil
    end

    def validate_credential_pair!(
      api_key_id,
      api_secret,
      allow_payout: false,
      allow_both_nil: false,
      key_name: "api_key_id",
      secret_name: "api_secret"
    )
      key_absent = api_key_id.nil? || (api_key_id.is_a?(String) && api_key_id.empty?)
      secret_absent = api_secret.nil? || (api_secret.is_a?(String) && api_secret.empty?)

      if key_absent && secret_absent
        return nil if allow_both_nil

        raise ConfigError, "#{key_name} and #{secret_name} must both be provided"
      end

      if key_absent != secret_absent
        raise ConfigError, "#{key_name} and #{secret_name} must be configured together"
      end

      if allow_payout
        validate_payout_api_key!(api_key_id, name: key_name)
      else
        validate_api_key!(api_key_id, allow_payout: false, name: key_name)
      end
      validate_api_secret!(api_secret, name: secret_name)

      key_env = credential_environment(api_key_id)
      secret_env = credential_environment(api_secret)
      if key_env != secret_env
        raise ConfigError, "#{key_name} (#{key_env}) and #{secret_name} (#{secret_env}) environment mismatch"
      end

      key_env
    end

    # Validates credentials strictly against real @paymos/mcp mode semantics:
    # - connect: OAuth 2.1 PKCE stdio bridge. Rejects API keys/secrets (never stage unused live/payout keys on disk).
    # - sandbox: Key-based local Sandbox stdio server. Accepts ONLY pk_test_* + sk_test_* (refuses live & rk_* keys).
    def validate_mcp_credentials!(
      api_key_id: nil,
      api_secret: nil,
      webhook_secret: nil,
      mode: Constants::DEFAULT_MCP_MODE,
      require_credentials: nil
    )
      validated_mode = validate_mcp_mode!(mode)
      key_present = !(api_key_id.nil? || (api_key_id.is_a?(String) && api_key_id.empty?))
      secret_present = !(api_secret.nil? || (api_secret.is_a?(String) && api_secret.empty?))

      if validated_mode == "connect"
        if key_present || secret_present
          raise ConfigError, "connect mode uses OAuth 2.1 PKCE and rejects api_key_id/api_secret; do not stage unused API keys on disk"
        end
        env = nil
      else
        must_require = require_credentials.nil? ? true : !!require_credentials
        env = validate_credential_pair!(
          api_key_id,
          api_secret,
          allow_payout: false,
          allow_both_nil: !must_require,
          key_name: "api_key_id",
          secret_name: "api_secret"
        )
        if env == :live
          raise ConfigError, "sandbox mode rejects live credentials (pk_live_/sk_live_); use pk_test_/sk_test_"
        end
        validate_systemd_env_value!(api_key_id, name: "api_key_id") if env
        validate_systemd_env_value!(api_secret, name: "api_secret") if env
      end

      unless webhook_secret.nil? || webhook_secret == ""
        WebhookVerifier.validate_single_secret!(webhook_secret)
        validate_systemd_env_value!(webhook_secret, name: "webhook_secret")
      end

      env
    end

    def validate_mcp_mode!(mode)
      str = ensure_utf8_string!(mode, "mode")
      unless Constants::ALLOWED_MCP_MODES.include?(str)
        raise ConfigError, "mode must be one of: #{Constants::ALLOWED_MCP_MODES.join(', ')}"
      end

      str
    end

    def validate_webhook_secrets!(single_secret, multi_secrets = nil, require_at_least_one: true)
      secrets = WebhookVerifier.validate_secrets!(single_secret, multi_secrets)
      if require_at_least_one && secrets.empty?
        raise ConfigError, "at least one webhook signing secret must be configured"
      end

      secrets
    end

    def validate_https_base_url!(url, name: "api_base_url")
      str = ensure_utf8_string!(url, name)
      raise ConfigError, "#{name} exceeds maximum length of 2048 bytes" if str.bytesize > 2_048

      if str.match?(Constants::ANY_WHITESPACE_RE) || str.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ConfigError, "#{name} must not contain whitespace or control characters"
      end

      if str.match?(/[\\"'`$;#%|&<>()]/)
        raise ConfigError, "#{name} contains disallowed characters"
      end

      unless str.downcase(:ascii).start_with?("https://")
        raise ConfigError, "#{name} must use https://"
      end

      if str.include?("@")
        raise ConfigError, "#{name} must not contain userinfo"
      end

      validate_raw_authority_port!(str, name)

      uri = begin
        URI.parse(str)
      rescue URI::InvalidURIError
        raise ConfigError, "#{name} must be a valid HTTPS origin URL"
      end

      unless uri.is_a?(URI::HTTPS) && uri.scheme == "https"
        raise ConfigError, "#{name} must use https://"
      end

      if !uri.user.nil? || !uri.password.nil? || str.include?("@")
        raise ConfigError, "#{name} must not contain userinfo"
      end

      unless uri.query.nil? && uri.fragment.nil?
        raise ConfigError, "#{name} must not contain query parameters or fragments"
      end

      unless uri.path.nil? || uri.path.empty? || uri.path == "/"
        raise ConfigError, "#{name} must be an origin without a path component"
      end

      raw_host = uri.host
      raise ConfigError, "#{name} must include a valid host" if raw_host.nil? || raw_host.empty?

      validate_public_host!(raw_host, name)

      if uri.port && (!uri.port.is_a?(Integer) || uri.port < 1 || uri.port > 65_535)
        raise ConfigError, "#{name} port must be between 1 and 65535"
      end

      normalized_host = raw_host.downcase(:ascii).sub(/\.\z/, "")
      if uri.port && uri.port != 443
        "https://#{normalized_host}:#{uri.port}"
      else
        "https://#{normalized_host}"
      end
    end

    def validate_systemd_env_value!(value, name: "value")
      str = ensure_utf8_string!(value, name)
      raise ConfigError, "#{name} must not be empty" if str.empty?
      raise ConfigError, "#{name} exceeds maximum length of 4096 bytes" if str.bytesize > 4_096

      if str.match?(Constants::SYSTEMD_ENV_FORBIDDEN_RE)
        raise ConfigError, "#{name} contains characters forbidden in environment files"
      end

      str
    end

    def validate_env_key!(key)
      str = ensure_utf8_string!(key, "env_key")
      unless Constants::ENV_KEY_RE.match?(str)
        raise ConfigError, "environment variable key #{str.inspect} must match ^[A-Z][A-Z0-9_]{0,63}$"
      end

      if str.start_with?("LD_") || Constants::DANGEROUS_ENV_KEYS.include?(str)
        raise ConfigError, "environment variable #{str} is disallowed for security reasons"
      end

      str
    end

    def format_systemd_env_line(key, value)
      valid_key = validate_env_key!(key)
      valid_val = validate_systemd_env_value!(value, name: valid_key)
      "#{valid_key}=#{valid_val}"
    end

    def validate_extra_env!(extra_env)
      return {} if extra_env.nil?
      raise ConfigError, "extra_env must be a Hash" unless extra_env.is_a?(Hash)

      validated = {}
      extra_env.each do |k, v|
        key = validate_env_key!(k.to_s)
        if Constants::RESERVED_MCP_ENV_KEYS.include?(key)
          raise ConfigError, "extra_env cannot override managed Paymos variable #{key}; use the dedicated resource property"
        end

        val = validate_systemd_env_value!(v.to_s, name: key)
        validated[key] = val
      end
      validated
    end

    def validate_unix_name!(value, name: "user", disallow_root: false)
      str = ensure_utf8_string!(value, name)
      unless Constants::UNIX_NAME_RE.match?(str)
        raise ConfigError, "#{name} must match ^[a-z_][a-z0-9_-]{0,31}$"
      end

      if disallow_root && str == "root"
        raise ConfigError, "#{name} must be a dedicated non-root system user"
      end

      str
    end

    def validate_path!(value, name: "path")
      str = ensure_utf8_string!(value, name)
      segments = str.split("/")
      if str == "/" || str.end_with?("/") || str.include?("//") || segments.include?(".") || segments.include?("..")
        raise ConfigError, "#{name} must be a clean absolute POSIX path without dot-segment traversal"
      end

      unless Constants::SAFE_POSIX_PATH_RE.match?(str)
        raise ConfigError, "#{name} contains disallowed path characters"
      end

      str
    end

    def protected_system_dir?(path)
      return true unless path.is_a?(String)
      return true if path.empty? || path.include?("//")

      segments = path.split("/")
      return true if segments.any? { |seg| seg == "." || seg == ".." }

      normalized = path == "/" ? "/" : path.sub(/\/+\z/, "")
      Constants::PROTECTED_SYSTEM_DIRS.include?(normalized)
    end

    def validate_managed_dir!(value, name: "dir")
      str = validate_path!(value, name: name)
      if protected_system_dir?(str)
        raise ConfigError, "#{name} cannot be protected system directory #{str}"
      end

      str
    end

    def validate_secret_file_path!(value, name: "file_path")
      str = validate_path!(value, name: name)
      if protected_system_dir?(str)
        raise ConfigError, "#{name} cannot overwrite protected system directory #{str}"
      end

      parent = File.dirname(str)
      if protected_system_dir?(parent)
        raise ConfigError, "#{name} parent directory #{parent} is a protected system directory; place Paymos files under a dedicated directory such as /etc/paymos"
      end

      str
    end

    def resolve_webhook_file_mode(mode, owner:, group:)
      valid_owner = validate_unix_name!(owner, name: "owner")
      valid_group = validate_unix_name!(group, name: "group")

      if mode.nil?
        return (valid_owner == "root" && valid_group != "root") ? "0640" : "0600"
      end

      str = ensure_utf8_string!(mode, "mode")
      unless Constants::ALLOWED_SECRET_FILE_MODES.include?(str)
        raise ConfigError, "mode must be 0600 or 0640 for secret webhook files"
      end

      str
    end

    def resolve_nginx_conf_path(path, server_block:)
      effective = if path.nil? || (path.is_a?(String) && path.empty?)
                    server_block ? Constants::DEFAULT_NGINX_SERVER_PATH : Constants::DEFAULT_NGINX_SNIPPET_PATH
                  else
                    path
                  end
      validate_nginx_conf_path!(effective, server_block: server_block)
    end

    def validate_nginx_conf_path!(value, server_block:)
      str = validate_path!(value, name: "nginx_conf_path")
      if protected_system_dir?(str)
        raise ConfigError, "nginx_conf_path cannot be protected system directory #{str}"
      end

      if str.start_with?("/etc/nginx/modules-enabled/")
        raise ConfigError, "nginx_conf_path cannot target /etc/nginx/modules-enabled/"
      end

      parent = File.dirname(str)
      if protected_system_dir?(parent) && !Constants::ALLOWED_NGINX_SYSTEM_PARENT_DIRS.include?(parent)
        raise ConfigError,
              "nginx_conf_path parent directory #{parent} is a protected system directory; place NGINX configs under /etc/nginx/snippets/, /etc/nginx/conf.d/, or a dedicated directory"
      end

      if !server_block && Constants::NGINX_HTTP_AUTO_INCLUDE_PREFIXES.any? { |prefix| str.start_with?(prefix) }
        raise ConfigError,
              "nginx_conf_path #{str} is auto-included inside NGINX http {} context; bare location snippets must live under /etc/nginx/snippets/ or enable nginx_server_block"
      end

      str
    end

    def validate_data_bag_pair!(data_bag, data_bag_item, use_chef_vault: false)
      unless [true, false, nil].include?(use_chef_vault)
        raise ConfigError, "use_chef_vault must be a boolean"
      end

      bag_present = !(data_bag.nil? || (data_bag.is_a?(String) && data_bag.empty?))
      item_present = !(data_bag_item.nil? || (data_bag_item.is_a?(String) && data_bag_item.empty?))

      if bag_present != item_present
        raise ConfigError, "data_bag and data_bag_item must both be set together"
      end

      if use_chef_vault == true && !bag_present
        raise ConfigError, "use_chef_vault is enabled but data_bag and data_bag_item are not configured"
      end

      return nil unless bag_present

      [ensure_utf8_string!(data_bag, "data_bag"), ensure_utf8_string!(data_bag_item, "data_bag_item")]
    end

    def validate_bind_address!(value, name: "bind_address")
      str = ensure_utf8_string!(value, name)
      if str.match?(Constants::ANY_WHITESPACE_RE) || str.match?(/[\/\[\]%;"'`\\]/) || str.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ConfigError, "#{name} must be a bare IPv4 or IPv6 literal"
      end

      begin
        ip = IPAddr.new(str)
      rescue IPAddr::InvalidAddressError
        raise ConfigError, "#{name} must be a valid IPv4 or IPv6 address"
      end

      if ip.ipv4? && !Constants::CANONICAL_IPV4_RE.match?(str)
        raise ConfigError, "#{name} must be a canonical dotted-quad IPv4 address"
      end

      str
    end

    def validate_port!(value, name: "listen_port")
      unless value.is_a?(Integer) && value >= 1 && value <= 65_535
        raise ConfigError, "#{name} must be an integer between 1 and 65535"
      end

      value
    end

    def validate_tolerance_seconds!(value, name: "tolerance_seconds")
      unless value.is_a?(Integer) &&
             value >= Constants::MIN_TOLERANCE_SECONDS &&
             value <= Constants::MAX_TOLERANCE_SECONDS
        raise ConfigError,
              "#{name} must be an integer between #{Constants::MIN_TOLERANCE_SECONDS} and #{Constants::MAX_TOLERANCE_SECONDS}"
      end

      value
    end

    def validate_max_body_bytes!(value, name: "max_body_bytes")
      unless value.is_a?(Integer) &&
             value >= Constants::MIN_MAX_BODY_BYTES &&
             value <= Constants::MAX_MAX_BODY_BYTES
        raise ConfigError,
              "#{name} must be an integer between #{Constants::MIN_MAX_BODY_BYTES} and #{Constants::MAX_MAX_BODY_BYTES}"
      end

      value
    end

    def validate_nginx_location!(value, name: "nginx_location")
      str = ensure_utf8_string!(value, name)
      segments = str.split("/")
      if str.include?("//") || segments.include?(".") || segments.include?("..") || !Constants::SAFE_NGINX_LOCATION_RE.match?(str)
        raise ConfigError, "#{name} must be a safe URL path starting with /"
      end

      str
    end

    def validate_nginx_timeout!(value, name: "nginx_timeout")
      unless value.is_a?(Integer) && value >= 1 && value <= 120
        raise ConfigError, "#{name} must be an integer between 1 and 120 seconds"
      end

      value
    end

    def validate_nginx_server_name!(value, name: "nginx_server_name")
      str = ensure_utf8_string!(value, name)
      if str.bytesize > 253 || !Constants::RFC1123_DNS_RE.match?(str)
        raise ConfigError, "#{name} must be a valid ASCII DNS hostname"
      end

      str
    end

    def validate_upstream_scheme!(value, name: "upstream_scheme")
      str = ensure_utf8_string!(value, name)
      unless Constants::ALLOWED_UPSTREAM_SCHEMES.include?(str)
        raise ConfigError, "#{name} must be http or https"
      end

      str
    end

    def validate_config_format!(value, name: "config_format")
      str = ensure_utf8_string!(value, name)
      unless Constants::ALLOWED_CONFIG_FORMATS.include?(str)
        raise ConfigError, "#{name} must be one of: #{Constants::ALLOWED_CONFIG_FORMATS.join(', ')}"
      end

      str
    end

    def format_nginx_size(bytes)
      valid_bytes = validate_max_body_bytes!(bytes)
      if (valid_bytes % 1_048_576).zero?
        "#{valid_bytes / 1_048_576}m"
      else
        valid_bytes.to_s
      end
    end

    def format_nginx_upstream(scheme, bind_address, port)
      valid_scheme = validate_upstream_scheme!(scheme)
      valid_bind = validate_bind_address!(bind_address)
      valid_port = validate_port!(port)
      ip = IPAddr.new(valid_bind)
      unspecified_v4 = IPAddr.new("0.0.0.0")
      unspecified_v6 = IPAddr.new("::")
      if ip == unspecified_v4 || ip == unspecified_v6 || (ip.ipv6? && ip.ipv4_mapped? && ip.native == unspecified_v4)
        raise ConfigError, "bind_address cannot be the unspecified wildcard address #{valid_bind} when used as an NGINX proxy_pass upstream"
      end

      host = ip.ipv6? ? "[#{valid_bind}]" : valid_bind
      "#{valid_scheme}://#{host}:#{valid_port}"
    end

    def format_webhook_secrets_env_value(secrets)
      validated = validate_webhook_secrets!(nil, secrets, require_at_least_one: true)
      validated.each_with_index do |secret, idx|
        validate_systemd_env_value!(secret, name: "webhook_secrets[#{idx}]")
        if secret.include?(",")
          raise ConfigError, "webhook_secrets[#{idx}] must not contain commas when rendering EnvironmentFile"
        end
      end
      validated.join(",")
    end

    def mcp_version_installed?(install_dir, expected_version, require_cli_bins: true)
      dir_str = ensure_utf8_string!(install_dir, "install_dir")
      segments = dir_str.split(/[\/\\]/)
      if dir_str.empty? || dir_str.match?(Constants::CONTROL_OR_LINE_SEP_RE) || segments.include?(".") || segments.include?("..")
        raise ConfigError, "install_dir must be a safe directory path without traversal"
      end

      valid_version = validate_semver!(expected_version, name: "mcp_version")

      mcp_bin = File.join(dir_str, "bin", "paymos-mcp")
      cli_bin = File.join(dir_str, "bin", "paymos")
      pkg_path = File.join(dir_str, "lib", "node_modules", "@paymos", "mcp", "package.json")
      return false unless File.file?(mcp_bin) && File.file?(pkg_path)
      return false if require_cli_bins && !File.file?(cli_bin)

      pkg = JSON.parse(File.read(pkg_path, encoding: "UTF-8"))
      pkg.is_a?(Hash) && pkg["name"] == "@paymos/mcp" && pkg["version"] == valid_version
    rescue JSON::ParserError, SystemCallError
      false
    end

    # Convenience wrappers matching Paymos canonical SDK/plugin conformance API.
    def sign_request_headers(api_key, api_secret, timestamp, method, path, query = "", body = "")
      Signing.headers(api_key, api_secret, timestamp, method, path, query, body)
    end

    def verify_webhook_signature(
      signature_header,
      raw_body,
      secrets:,
      tolerance_seconds: Constants::DEFAULT_TOLERANCE_SECONDS,
      now: nil
    )
      verifier = WebhookVerifier.new(secrets: Array(secrets), tolerance_seconds: tolerance_seconds)
      verifier.verify_signature(signature_header, raw_body, now: now)
    end

    def redact_secrets(input, max_bytes: Redactor::DEFAULT_MAX_BYTES)
      Redactor.redact(input, max_bytes: max_bytes)
    end

    # Internal helpers
    def ensure_utf8_string!(value, name)
      raise ConfigError, "#{name} must be a String" unless value.is_a?(String)

      str = value.encoding == Encoding::UTF_8 ? value : value.dup.force_encoding(Encoding::UTF_8)
      raise ConfigError, "#{name} must be valid UTF-8" unless str.valid_encoding?

      str
    end

    def reject_unsafe_secret_chars!(str, name)
      raise ConfigError, "#{name} must not be empty" if str.empty?

      if str.match?(Constants::ANY_WHITESPACE_RE)
        raise ConfigError, "#{name} must not contain whitespace"
      end

      if str.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ConfigError, "#{name} must not contain control characters"
      end

      if str.match?(/[;&|`$()<>\\'"{}\[\]*?!#~%]/)
        raise ConfigError, "#{name} contains disallowed shell metacharacters"
      end
    end

    def validate_raw_authority_port!(url_str, name)
      rest = url_str.sub(/\Ahttps:\/\//i, "")
      authority = rest.split(/[\/?#]/, 2).first.to_s
      raise ConfigError, "#{name} must include a valid host" if authority.empty?

      port_part = if authority.start_with?("[")
                    closing = authority.index("]")
                    raise ConfigError, "#{name} contains an unclosed IPv6 literal" if closing.nil?

                    after = authority[(closing + 1)..]
                    return if after.nil? || after.empty?
                    raise ConfigError, "#{name} contains malformed port syntax" unless after.start_with?(":")

                    after[1..]
                  elsif authority.include?(":")
                    parts = authority.split(":", -1)
                    raise ConfigError, "#{name} contains malformed port syntax" unless parts.length == 2

                    parts[1]
                  end

      return if port_part.nil?

      unless Constants::CANONICAL_PORT_RE.match?(port_part)
        raise ConfigError, "#{name} port must be a canonical integer without leading zeros"
      end
    end

    def validate_public_host!(raw_host, name)
      host = raw_host.downcase(:ascii)
      bare_host = host.sub(/\.\z/, "")

      if bare_host.start_with?("[") && bare_host.end_with?("]")
        validate_public_ip!(bare_host[1..-2], name)
        return
      end

      if bare_host.include?(":")
        validate_public_ip!(bare_host, name)
        return
      end

      if Constants::BLOCKED_HOSTNAMES.include?(bare_host) ||
         Constants::BLOCKED_HOST_SUFFIXES.any? { |suffix| bare_host.end_with?(suffix) }
        raise ConfigError, "#{name} must not target loopback, local, or metadata hostnames"
      end

      labels = bare_host.split(".")
      if labels.all? { |lbl| lbl.match?(/\A(?:0x[0-9a-f]+|\d+)\z/i) }
        unless Constants::CANONICAL_IPV4_RE.match?(bare_host)
          raise ConfigError, "#{name} must not use non-canonical numeric IP notation"
        end

        validate_public_ip!(bare_host, name)
        return
      end

      if bare_host.bytesize > 253
        raise ConfigError, "#{name} host exceeds maximum DNS length of 253 bytes"
      end

      unless Constants::RFC1123_DNS_RE.match?(bare_host)
        raise ConfigError, "#{name} must target a fully qualified public ASCII DNS hostname"
      end
    end

    def validate_public_ip!(ip_text, name)
      raise ConfigError, "#{name} must not contain IPv6 zone identifiers" if ip_text.include?("%")

      ip = begin
        IPAddr.new(ip_text)
      rescue IPAddr::InvalidAddressError
        raise ConfigError, "#{name} contains an invalid IP address"
      end

      if ip.ipv4?
        if Constants::BLOCKED_IPV4_RANGES.any? { |range| range.include?(ip) }
          raise ConfigError, "#{name} must not target loopback, private, link-local, or reserved IPv4 addresses"
        end
      elsif ip.ipv6?
        if ip.ipv4_mapped?
          native = ip.native
          if Constants::BLOCKED_IPV4_RANGES.any? { |range| range.include?(native) }
            raise ConfigError, "#{name} must not target private or loopback IPv4-mapped IPv6 addresses"
          end
        end

        if Constants::BLOCKED_IPV6_RANGES.any? { |range| range.include?(ip) }
          raise ConfigError, "#{name} must not target loopback, private, link-local, or reserved IPv6 addresses"
        end
      else
        raise ConfigError, "#{name} contains an unsupported IP address family"
      end
    end
  end
end
