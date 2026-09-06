# frozen_string_literal: true

ENV['RAILS_ENV'] = 'test'
require_relative '../test/test_helper'
require 'rails'
require 'action_controller/railtie'
require 'active_job/railtie'
require 'kiwidefender/rails'
require 'rack/lint'
require 'rack/mock'
require 'logger'

# Test-only identity fixture. No SDK authentication implementation is implied.
class SdkReportsController < ActionController::API
  include KiwiDefender::ControllerProtection
  class_attribute :defender, :actions, default: nil
  before_action :authenticate_fixture
  around_action :protect_fixture

  def index
    self.class.actions << KiwiDefender::Context.current['principal']['subject']
    render json: {ok: true}
  end

  private

  def authenticate_fixture
    @identity = request.env['kiwidefender.test_identity']
    head :unauthorized unless @identity
  end

  def protect_fixture(&action)
    with_kiwidefender(engine: self.class.defender, resolve: ->(_controller) { @identity }, &action)
  end
end

class SdkGuardedJob < ActiveJob::Base
  include KiwiDefender::JobProtection
  class_attribute :defender, :seen, :identities, default: nil
  # First callback: later effectful callbacks must not run before protection.
  around_perform :protect_fixture
  before_perform { self.class.seen << 'before' }

  def perform(_identity_key)
    self.class.seen << KiwiDefender::Context.current['principal']['subject']
    self.class.defender.guard(resource: 'workspace.search') { self.class.seen << 'tool' }
  end

  private

  def protect_fixture(&action)
    with_kiwidefender(engine: self.class.defender, resource: 'jobs.reports',
                     resolve: ->(job) { self.class.identities.fetch(job.arguments.first) }, &action)
  end
end

class SdkFixtureApp < Rails::Application
  config.eager_load = false
  config.secret_key_base = 'kiwidefender-inert-test-key-' * 8
  config.hosts = ['example.org']
  config.logger = Logger.new(File::NULL)
  config.active_job.queue_adapter = :test
end
SdkFixtureApp.initialize!
SdkFixtureApp.routes.draw do
  get '/reports', to: 'sdk_reports#index'
  delete '/reports', to: 'sdk_reports#index'
end

class RailsIntegrationTest < Minitest::Test
  include Helpers

  def setup
    SdkReportsController.defender = engine
    SdkReportsController.actions = []
    p = policy
    p['rules'] << {'id' => 'job', 'effect' => 'allow', 'operation' => 'tool.call', 'action' => 'invoke',
                  'resource' => 'jobs.reports', 'scope' => 'reports:read'}
    SdkGuardedJob.defender = engine(p)
    SdkGuardedJob.seen = []
    SdkGuardedJob.identities = {'fixture-record' => input}
  end

  def request(method, identity, host: 'example.org')
    Rack::MockRequest.new(SdkFixtureApp).request(method, '/reports', 'HTTP_HOST' => host, 'kiwidefender.test_identity' => identity)
  end

  def test_rails_host_authorization_is_not_disabled
    assert_equal 403, request('GET', input, host: 'unapproved.invalid').status
    assert_empty SdkReportsController.actions
  end

  def test_real_rails_controller_authorization_and_no_action_on_deny
    assert_equal 200, request('GET', input).status
    assert_equal ['alice'], SdkReportsController.actions
    blocked = input; blocked['principal']['agent'] = 'revoked-agent'
    response = request('GET', blocked)
    assert_equal 403, response.status
    assert_equal ['alice'], SdkReportsController.actions
    assert_equal 'no-store', response['cache-control']
    refute_includes response.body, 'revoked-agent'
    assert_nil KiwiDefender::Context.current
  end

  def test_controller_requires_auth_and_binds_actual_http_method
    assert_equal 401, request('GET', nil).status
    assert_equal 403, request('DELETE', input).status
    assert_empty SdkReportsController.actions
  end

  def test_controller_policy_unavailable
    SdkReportsController.defender = KiwiDefender::Engine.new('test-app')
    assert_equal 503, request('GET', input).status
    assert_empty SdkReportsController.actions
  end

  def test_real_rack_lint_and_body_iteration
    rack = KiwiDefender::Middleware.new(->(_env) { [200, {'content-type' => 'text/plain'}, ['ok']] },
                                        engine: engine, resolve: ->(_env) { input })
    response = Rack::MockRequest.new(Rack::Lint.new(rack)).get('/reports')
    assert_equal 200, response.status; assert_equal 'ok', response.body
    assert_nil KiwiDefender::Context.current
  end

  def test_job_guard_survives_serialization_and_rechecks_at_perform
    serialized = SdkGuardedJob.new('fixture-record').serialize
    refute_includes JSON.generate(serialized), 'reports:read'
    SdkGuardedJob.deserialize(serialized).perform_now
    assert_equal %w[before alice tool], SdkGuardedJob.seen
    SdkGuardedJob.seen = []
    p = policy; p['generation'] += 1
    p['blocked'] << {'tenant' => 'tenant-a', 'kind' => 'subject', 'id' => 'alice'}
    SdkGuardedJob.defender.activate(JSON.generate(p))
    assert_raises(KiwiDefender::DeniedError) { SdkGuardedJob.deserialize(serialized).perform_now }
    assert_empty SdkGuardedJob.seen, 'neither before_perform nor perform may run after denial'
    assert_nil KiwiDefender::Context.current
  end

  def test_job_does_not_inherit_request_identity
    KiwiDefender::Context.with(input) do
      assert_raises(KiwiDefender::DeniedError) { SdkGuardedJob.perform_now('missing-record') }
      assert_equal 'alice', KiwiDefender::Context.current['principal']['subject']
    end
    assert_empty SdkGuardedJob.seen
    assert_nil KiwiDefender::Context.current
  end
end

puts "Framework integration: Ruby #{RUBY_VERSION}, Rails #{Rails.version}, Rack #{Rack.release}"
