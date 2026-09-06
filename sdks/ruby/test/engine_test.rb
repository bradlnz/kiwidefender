# frozen_string_literal: true

require_relative 'test_helper'

class EngineTest < Minitest::Test
  include Helpers

  Helpers::FIXTURE['cases'].each_with_index do |tc, idx|
    define_method("test_conformance_#{idx}") do
      d = engine.decide(tc['input'])
      assert_equal tc['status'], d['status'], tc['name']
      assert_equal tc['reason'], d['reason'], tc['name']
      assert_equal tc['status'] == 200, d['allowed']
    end
  end

  Helpers::RAW['cases'].each_with_index do |tc, idx|
    define_method("test_policy_json_#{idx}") do
      e = engine
      if tc['valid']
        e.activate(tc['json'])
      else
        assert_raises(KiwiDefender::ConfigurationError, tc['name']) { e.activate(tc['json']) }
      end
      assert_equal(tc['valid'] ? 2 : 1, e.decide(input)['generation'], tc['name'])
    end
  end

  def test_invalid_shapes_and_numbers
    ['rules', 'blocked'].each do |field|
      [false, 4, 'x', {}].each do |value|
        p = policy; p[field] = value
        assert_raises(KiwiDefender::ConfigurationError) { engine(p) }
      end
    end
    %w[version generation not_before expires_at].each do |field|
      [false, 1.0, '2', nil].each do |value|
        p = policy; p[field] = value
        assert_raises(KiwiDefender::ConfigurationError) { engine(p) }
      end
    end
    assert_raises(KiwiDefender::ConfigurationError) { engine.activate("{\"x\":\"\xff\"}".b) }
    assert_raises(KiwiDefender::ConfigurationError) { engine.activate(' ' * (256 * 1024 + 1)) }
    assert_raises(KiwiDefender::ConfigurationError) { engine.activate('[' + ('0,' * 65_536) + '0]') }
    assert_raises(KiwiDefender::ConfigurationError) { engine.activate('[' * 18 + '0' + ']' * 18) }
  end

  def test_invalid_update_preserves_budget_and_revocations
    p = policy; p['rate']['limit'] = 1; e = engine(p)
    assert e.decide(input)['allowed']
    p['generation'] += 1
    raw = JSON.generate(p).sub('"mode":"enforce"', '"mode":"enforce","mode":"observe"')
    assert_raises(KiwiDefender::ConfigurationError) { e.activate(raw) }
    assert_equal 429, e.decide(input)['status']
    in_value = input; in_value['principal']['agent'] = 'revoked-agent'
    assert_equal 'identity_blocked', e.decide(in_value)['reason']
    e.activate(JSON.generate(p))
    assert_equal 429, e.decide(input)['status'], 'a valid rule-only update must not replenish quota'
    assert_raises(KiwiDefender::ConfigurationError) { e.activate(JSON.generate(p)) }
  end

  def test_modes_and_unavailable
    p = policy; p['mode'] = 'observe'; e = engine(p)
    in_value = input; in_value['principal']['subject'] = 'blocked-user'
    d = e.decide(in_value)
    assert d['allowed']; assert_equal 'would_block', d['outcome']
    in_value['principal']['expires_at'] = NOW
    refute e.decide(in_value)['allowed'], 'observe must not bypass expired identity'
    e2 = KiwiDefender::Engine.new('test-app')
    assert_equal 503, e2.decide(input)['status']
    t = NOW; e3 = engine(clock: -> { t }); t += 3600
    assert_equal 503, e3.decide(input)['status']
  end

  def test_revocation_and_denied_callback
    e = engine; calls = 0
    assert_equal 1, e.guard(input, resource: 'workspace.search') { calls += 1 }
    p = policy; p['generation'] += 1
    p['blocked'] << {'tenant' => 'tenant-a', 'kind' => 'subject', 'id' => 'alice'}
    e.activate(JSON.generate(p))
    err = assert_raises(KiwiDefender::DeniedError) { e.guard(input, resource: 'workspace.search') { calls += 1 } }
    assert_equal 'identity_blocked', err.decision['reason']; assert_equal 1, calls
    refute_includes err.message, 'alice'
    assert_raises(FrozenError) { err.decision['allowed'] = true }
  end

  def test_bounded_capacity_expiry_and_clock_regression
    p = policy; p['rate']['limit'] = 1; p['rate']['max_subjects'] = 1
    time = NOW; e = engine(p, clock: -> { time }); assert e.decide(input)['allowed']
    other = input; other['principal']['subject'] = 'bob'
    assert_equal 'limiter_capacity', e.decide(other)['reason']
    assert_equal 60, e.decide(input)['retry_after']
    time -= 1
    assert_equal 'clock_regressed', e.decide(input)['reason']
    time = NOW + 60
    assert e.decide(other)['allowed']
  end

  def test_queue_overflow_does_not_allow_and_does_not_capture_identity
    e = engine; in_value = input; in_value['principal']['subject'] = 'blocked-user'
    1030.times { refute e.decide(in_value)['allowed'] }
    assert_equal 6, e.dropped_events
    events = e.drain_events
    assert_equal 1024, events.length
    refute_includes JSON.generate(events), 'blocked-user'
    assert_empty e.drain_events
  end

  def test_concurrent_admission_and_activation
    p = policy; p['rate']['limit'] = 50; e = engine(p)
    responses = Queue.new
    threads = 8.times.map { Thread.new { 20.times { responses << e.decide(input) } } }
    threads.each(&:join)
    list = 160.times.map { responses.pop }
    assert_equal 50, list.count { |d| d['allowed'] }
    assert_equal 110, list.count { |d| d['status'] == 429 }
    updates = 8.times.map do |idx|
      Thread.new do
        next_p = policy; next_p['rate']['limit'] = 50; next_p['generation'] = idx + 2
        begin
          e.activate(JSON.generate(next_p))
        rescue KiwiDefender::ConfigurationError
          nil
        end
      end
    end
    updates.each(&:join)
    assert_equal 9, e.decide(input)['generation']
    assert_equal 429, e.decide(input)['status']
  end

  def test_mutable_inputs_cannot_corrupt_limiter_keys
    p = policy; p['rate']['limit'] = 1; e = engine(p); original = input
    assert e.decide(original)['allowed']
    original['principal']['subject'].replace('changed')
    assert_equal 429, e.decide(input)['status']
  end

  def test_fork_requires_new_engine_and_does_not_deadlock
    e = engine
    reader, writer = IO.pipe
    pid = fork do
      reader.close
      begin
        code = e.decide(input)['reason']
        begin
          e.activate(JSON.generate(policy))
          code = 'unsafe activation'
        rescue KiwiDefender::ConfigurationError
          nil
        end
        fresh = engine.decide(input)['allowed']
        writer.write(JSON.generate([code, fresh]))
      ensure
        writer.close
      end
      exit! 0
    end
    writer.close
    result = Timeout.timeout(5) { reader.read }
    Process.waitpid(pid)
    assert_equal ['worker_reinitialization_required', true], JSON.parse(result)
    assert e.decide(input)['allowed']
  ensure
    reader&.close
    writer&.close unless writer&.closed?
  end
end
