# frozen_string_literal: true

require_relative 'test_helper'

class ContextTest < Minitest::Test
  include Helpers

  def test_snapshot_minimizes_and_freezes_without_freezing_source
    x = input; x['raw_body'] = 'private'; x['principal']['token'] = 'secret'
    KiwiDefender::Context.with(x) do
      c = KiwiDefender::Context.current
      refute_includes JSON.generate(c), 'private'; refute_includes JSON.generate(c), 'secret'
      x['principal']['subject'].replace('bob')
      assert_equal 'alice', c['principal']['subject']
      assert_raises(FrozenError) { c['principal']['scopes'] << 'admin:all' }
    end
    assert_nil KiwiDefender::Context.current
  end

  def test_nested_exception_and_fiber_thread_isolation
    KiwiDefender::Context.with(input) do
      other = input; other['principal']['subject'] = 'bob'
      assert_raises(RuntimeError) do
        KiwiDefender::Context.with(other) do
          assert_equal 'bob', KiwiDefender::Context.current['principal']['subject']; raise 'fixture'
        end
      end
      assert_equal 'alice', KiwiDefender::Context.current['principal']['subject']
      assert_nil Thread.new { KiwiDefender::Context.current }.value
      assert_nil Fiber.new { KiwiDefender::Context.current }.resume
      f = Fiber.new { KiwiDefender::Context.with(other) { Fiber.yield KiwiDefender::Context.current; KiwiDefender::Context.current } }
      assert_equal 'bob', f.resume['principal']['subject']
      assert_equal 'alice', KiwiDefender::Context.current['principal']['subject']
      assert_equal 'bob', f.resume['principal']['subject']
    end
    assert_nil KiwiDefender::Context.current
  end

  def test_rack_denial_leaves_body_unread_and_never_invokes_app
    e = engine; calls = 0; body = StringIO.new('private payload')
    x = input; x['principal']['subject'] = 'blocked-user'
    mw = KiwiDefender::Middleware.new(->(_env) { calls += 1 }, engine: e, resolve: ->(_env) { x })
    response = mw.call('REQUEST_METHOD' => 'GET', 'rack.input' => body)
    assert_equal 403, response[0]; assert_equal 0, calls; assert_equal 0, body.pos
    assert_equal "{\"error\":\"request_not_permitted\"}\n", consume(response)
    assert_nil KiwiDefender::Context.current
  end

  def test_request_method_not_taken_from_resolver
    x = input; x['action'] = 'GET'
    mw = KiwiDefender::Middleware.new(->(_env) { flunk }, engine: engine, resolve: ->(_env) { x })
    assert_equal 403, mw.call('REQUEST_METHOD' => 'DELETE')[0]
  end

  def test_lazy_body_enumeration_close_and_context_cleanup
    seen = []
    body = Object.new
    body.define_singleton_method(:each) { |&block| seen << KiwiDefender::Context.current['principal']['subject']; block.call('ok') }
    body.define_singleton_method(:close) { seen << KiwiDefender::Context.current['principal']['subject'] }
    mw = KiwiDefender::Middleware.new(->(_env) { [200, {}, body] }, engine: engine, resolve: ->(_env) { input })
    response = mw.call('REQUEST_METHOD' => 'GET')
    assert_nil KiwiDefender::Context.current
    assert_equal 'ok', consume(response)
    assert_equal %w[alice alice], seen
    assert_nil KiwiDefender::Context.current
  end

  def test_resolver_does_not_see_outer_identity_and_exceptions_are_redacted
    outer = input; outer['principal']['subject'] = 'outer'
    mw = KiwiDefender::Middleware.new(->(_env) { flunk }, engine: engine, resolve: ->(_env) { assert_nil KiwiDefender::Context.current; raise 'secret' })
    KiwiDefender::Context.with(outer) do
      response = mw.call('REQUEST_METHOD' => 'GET')
      assert_equal 401, response[0]; refute_includes consume(response), 'secret'
      assert_equal 'outer', KiwiDefender::Context.current['principal']['subject']
    end
  end

  def test_business_exception_is_not_mislabelled_auth_failure
    mw = KiwiDefender::Middleware.new(->(_env) { raise 'business failure' }, engine: engine, resolve: ->(_env) { input })
    assert_raises(RuntimeError) { mw.call('REQUEST_METHOD' => 'GET') }
    assert_nil KiwiDefender::Context.current
  end

  def test_protocol_upgrade_rejected
    mw = KiwiDefender::Middleware.new(->(_env) { flunk }, engine: engine, resolve: ->(_env) { input })
    assert_equal 400, mw.call('REQUEST_METHOD' => 'GET', 'HTTP_UPGRADE' => 'websocket')[0]
  end
end
