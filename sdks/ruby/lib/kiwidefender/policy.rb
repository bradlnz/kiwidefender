# frozen_string_literal: true

module KiwiDefender
  class ConfigurationError < StandardError; end

  # Version-1 policy syntax and limits shared with Go/Node. No YAML, ERB,
  # arbitrary Ruby evaluation, JSON additions or remote policy loading.
  module Policy
    MAX_BYTES = 256 * 1024
    MAX_INTEGER = 9_007_199_254_740_991
    LABEL = /\A[A-Za-z0-9_.:\/@-]{1,128}\z/

    class UniqueObject < Hash
      def []=(key, value)
        raise ConfigurationError, 'duplicate policy field' if key?(key)
        super
      end
    end

    module_function

    def label?(value)
      value.is_a?(String) && value.ascii_only? && LABEL.match?(value)
    end

    def integer?(value, min, max)
      value.is_a?(Integer) && value.between?(min, max)
    end

    def fields?(object, names)
      object.is_a?(Hash) && (object.keys - names).empty?
    end

    def operation?(value)
      %w[http.request tool.call].include?(value)
    end

    def parse(raw, application)
      raise ConfigurationError, 'invalid policy size' unless raw.is_a?(String) && raw.bytesize <= MAX_BYTES
      json = raw.dup.force_encoding(Encoding::UTF_8)
      raise ConfigurationError, 'invalid policy encoding' unless json.valid_encoding?
      # Modern json may construct object_class only after duplicate keys were
      # collapsed. Always request native rejection; keep UniqueObject as defence
      # in depth for the development-only legacy parser. Gem installs require a
      # patched parser, and direct-source loads must not enable the option on the
      # affected 2.13..2.19.1 interval.
      version = JSON::VERSION.split('.').map(&:to_i)
      if (version <=> [2, 13, 0]) >= 0 && (version <=> [2, 19, 2]) < 0
        raise ConfigurationError, 'upgrade json to a patched supported version'
      end
      begin
        parsed = JSON.parse(json, create_additions: false, allow_nan: false, allow_duplicate_key: false,
                            max_nesting: 17, object_class: UniqueObject)
        tokens = [0]
        p = plain(parsed, 0, tokens)
      rescue JSON::ParserError, ArgumentError
        raise ConfigurationError, 'invalid policy JSON', cause: nil
      end
      validate(p, application)
    end

    def plain(value, depth, tokens)
      tokens[0] += 1
      if depth > 16 || tokens[0] > 65_536 || value.is_a?(Float)
        raise ConfigurationError, 'ambiguous or excessive policy JSON'
      end
      case value
      when Hash
        value.each_with_object({}) do |(k, v), out|
          tokens[0] += 1
          raise ConfigurationError, 'excessive policy JSON' if tokens[0] > 65_536
          out[k] = plain(v, depth + 1, tokens)
        end
      when Array then value.map { |v| plain(v, depth + 1, tokens) }
      else value
      end
    end

    def validate(p, application)
      unless fields?(p, %w[version application generation not_before expires_at mode blocked rules rate]) &&
             p['version'].is_a?(Integer) && p['version'] == 1 && p['application'] == application &&
             integer?(p['generation'], 1, MAX_INTEGER) && integer?(p['not_before'], 1, MAX_INTEGER) &&
             integer?(p['expires_at'], p['not_before'] + 1, MAX_INTEGER) && %w[enforce observe].include?(p['mode'])
        raise ConfigurationError, 'invalid policy envelope'
      end
      p['rules'] = [] if p['rules'].nil?
      p['blocked'] = [] if p['blocked'].nil?
      rate = p['rate']
      unless p['rules'].is_a?(Array) && p['rules'].length <= 1024 &&
             p['blocked'].is_a?(Array) && p['blocked'].length <= 4096 &&
             fields?(rate, %w[limit window_seconds max_subjects]) &&
             integer?(rate['limit'], 1, 1_000_000) && integer?(rate['window_seconds'], 1, 3600) &&
             integer?(rate['max_subjects'], 1, 10_000)
        raise ConfigurationError, 'invalid policy limits'
      end
      blocked, rules, ids = {}, {}, {}
      p['blocked'].each do |b|
        unless fields?(b, %w[tenant kind id]) && label?(b['tenant']) && label?(b['id']) &&
               %w[subject agent credential].include?(b['kind'])
          raise ConfigurationError, 'invalid blocked identity'
        end
        key = [b['tenant'], b['kind'], b['id']]
        raise ConfigurationError, 'duplicate blocked identity' if blocked.key?(key)
        blocked[key] = true
      end
      p['rules'].each do |r|
        unless fields?(r, %w[id effect operation action resource scope]) && label?(r['id']) &&
               !ids.key?(r['id']) && operation?(r['operation']) && label?(r['action']) && label?(r['resource']) &&
               %w[allow deny].include?(r['effect']) &&
               (r['effect'] == 'allow' ? label?(r['scope']) : [nil, ''].include?(r['scope']))
          raise ConfigurationError, 'invalid policy rule'
        end
        ids[r['id']] = true
        (rules[[r['operation'], r['action'], r['resource']]] ||= []) << r
      end
      p['blocked_index'], p['rule_index'] = blocked, rules
      freeze_tree(p)
    end

    def freeze_tree(value)
      case value
      when Hash then value.each { |k, v| freeze_tree(k); freeze_tree(v) }
      when Array then value.each { |v| freeze_tree(v) }
      end
      value.freeze
    end
  end
end
