# frozen_string_literal: true

module KiwiDefender
  class DeniedError < StandardError
    attr_reader :decision

    def initialize(decision)
      @decision = decision
      super('KiwiDefender denied protected operation')
    end
  end

  # Per-worker engine. All policy/limiter/queue mutation is synchronized. A
  # forked copy fails closed: construct and activate a NEW engine in the child.
  # The generation floor and limiter are not persisted or shared across workers.
  class Engine
    def initialize(application, clock: -> { Time.now.to_i })
      unless Policy.label?(application) && clock.respond_to?(:call)
        raise ConfigurationError, 'invalid application or clock'
      end
      @application, @clock = application.dup.freeze, clock
      @pid = Process.pid
      @mutex = Mutex.new
      @policy, @buckets, @events, @dropped = nil, {}, [], 0
    end

    def activate(raw)
      require_owner!
      candidate = Policy.parse(raw, @application)
      @mutex.synchronize do
        now = @clock.call
        unless Policy.integer?(now, 1, Policy::MAX_INTEGER) && now >= candidate['not_before'] && now < candidate['expires_at']
          raise ConfigurationError, 'policy outside validity window'
        end
        if @policy && candidate['generation'] <= @policy['generation']
          raise ConfigurationError, 'policy generation must increase'
        end
        @buckets = {} if @policy && @policy['rate'] != candidate['rate']
        @policy = candidate
      end
      nil
    end

    def decide(input)
      # Never acquire a mutex inherited while another parent thread owned it.
      return decision(false, 503, 'unavailable', 'worker_reinitialization_required') unless Process.pid == @pid
      @mutex.synchronize do
        d = evaluate(input)
        @events.length < 1024 ? @events << d : @dropped += 1
        d
      end
    end

    def drain_events
      require_owner!
      @mutex.synchronize { out = @events; @events = []; out }
    end

    def dropped_events
      require_owner!
      @mutex.synchronize { @dropped }
    end

    # Explicit tool call site. The caller binds the resource to the block and
    # validates tool arguments. No monkey-patching, network call or shell here.
    def guard(input = Context.current, resource: nil)
      raise ArgumentError, 'protected block required' unless block_given?
      in_value = input.is_a?(Hash) ? input.merge('operation' => 'tool.call', 'action' => 'invoke') : {}
      in_value['resource'] = resource if resource
      d = decide(in_value)
      raise DeniedError, d unless d['allowed']
      yield
    end

    private

    def require_owner!
      raise ConfigurationError, 'construct a new engine after fork' unless Process.pid == @pid
    end

    def decision(allowed, status, outcome, reason, generation = 0, rule_id = nil, retry_after = 0)
      d = {'allowed' => allowed, 'status' => status, 'outcome' => outcome,
           'reason' => reason, 'generation' => generation}
      d['rule_id'] = rule_id if rule_id && !rule_id.empty?
      d['retry_after'] = retry_after if retry_after.positive?
      Policy.freeze_tree(d)
    end

    def unavailable(reason, generation = 0)
      decision(false, 503, 'unavailable', reason, generation)
    end

    def denied(reason, s, rule_id = nil, status = 403, retry_after = 0)
      if s['mode'] == 'observe'
        decision(true, 200, 'would_block', reason, s['generation'], rule_id)
      else
        decision(false, status, 'blocked', reason, s['generation'], rule_id, retry_after)
      end
    end

    def evaluate(input)
      s = @policy
      return unavailable('policy_unavailable') unless s
      generation = s['generation']
      now = @clock.call
      unless Policy.integer?(now, 1, Policy::MAX_INTEGER) && now >= s['not_before'] && now < s['expires_at']
        return unavailable('policy_unavailable', generation)
      end
      p = input.is_a?(Hash) ? input['principal'] : nil
      scopes = p.is_a?(Hash) ? (p['scopes'].nil? ? [] : p['scopes']) : []
      unless p.is_a?(Hash) && Policy.label?(p['tenant']) && Policy.label?(p['subject']) &&
             ([nil, ''].include?(p['agent']) || Policy.label?(p['agent'])) &&
             ([nil, ''].include?(p['credential']) || Policy.label?(p['credential'])) &&
             scopes.is_a?(Array) && scopes.length <= 64 && scopes.all? { |v| Policy.label?(v) }
        return decision(false, 401, 'blocked', 'identity_required', generation)
      end
      unless Policy.integer?(p['expires_at'], 1, Policy::MAX_INTEGER) && now < p['expires_at']
        return decision(false, 401, 'blocked', 'identity_expired', generation)
      end
      unless Policy.operation?(input['operation']) && %w[action resource target_tenant].all? { |f| Policy.label?(input[f]) }
        return decision(false, 403, 'blocked', 'invalid_operation', generation)
      end
      return denied('tenant_mismatch', s) unless input['target_tenant'] == p['tenant']
      %w[subject agent credential].each do |kind|
        return denied('identity_blocked', s) if s['blocked_index'].key?([p['tenant'], kind, p[kind] || ''])
      end
      allow = nil
      (s['rule_index'][[input['operation'], input['action'], input['resource']]] || []).each do |r|
        return denied('rule_denied', s, r['id']) if r['effect'] == 'deny'
        allow ||= r['id'] if scopes.include?(r['scope'])
      end
      return denied('no_matching_allow', s) unless allow
      rate = s['rate']
      # Copy caller-owned strings before retaining them as limiter keys.
      key = [p['tenant'].dup.freeze, p['subject'].dup.freeze].freeze
      b = @buckets[key]
      if b.nil? && @buckets.length >= rate['max_subjects']
        @buckets.delete_if { |_k, old| now >= old[0] + rate['window_seconds'] }
        return unavailable('limiter_capacity', generation) if @buckets.length >= rate['max_subjects']
      end
      b = [now, 0] if b.nil? || now >= b[0] + rate['window_seconds']
      return unavailable('clock_regressed', generation) if now < b[0]
      if b[1] >= rate['limit']
        return denied('rate_limited', s, nil, 429, b[0] + rate['window_seconds'] - now)
      end
      b[1] += 1
      @buckets[key] = b
      decision(true, 200, 'allowed', 'rule_allowed', generation, allow)
    end
  end
end
