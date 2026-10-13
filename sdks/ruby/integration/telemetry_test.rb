# frozen_string_literal: true
ENV['RAILS_ENV'] = 'test'
ENV['OTEL_EXPORTER_OTLP_ENDPOINT'] = 'http://127.0.0.1:4318'
ENV['OTEL_TRACES_EXPORTER'] = 'none'
require 'minitest/autorun'
require 'kiwidefender/telemetry_rails'
require 'rack/mock'
require 'logger'

class TelemetryFixtureApp < Rails::Application
  config.eager_load = false
  config.secret_key_base = 'synthetic-test-key-' * 8
  config.hosts = ['example.org']
  config.logger = Logger.new(File::NULL)
  config.action_dispatch.show_exceptions = :none
end
TelemetryFixtureApp.initialize!
TelemetryFixtureApp.routes.draw do
  post '/telemetry/browser_spans', to: 'kiwi_defender/browser_telemetry#create'
end

class BrowserReceiverTest < Minitest::Test
  def request(body, **headers)
    Rack::MockRequest.new(TelemetryFixtureApp).post('/telemetry/browser_spans', 'HTTP_HOST' => 'example.org', 'CONTENT_TYPE' => 'application/json', input: body, **headers)
  end

  def setup
    @previous = ActionController::Base.allow_forgery_protection
    ActionController::Base.allow_forgery_protection = false
  end

  def teardown
    ActionController::Base.allow_forgery_protection = @previous
  end

  def with_export(result)
    original = KiwiDefender::Telemetry.method(:export_browser)
    received = []
    KiwiDefender::Telemetry.define_singleton_method(:export_browser) { |reports| received << reports; result }
    yield received
  ensure
    KiwiDefender::Telemetry.define_singleton_method(:export_browser, original)
  end

  def test_bounded_json_and_export_failure
    reports = [{ 'trace_id' => 'a' * 32 }]
    with_export(true) do |received|
      assert_equal 202, request({spans: reports}.to_json).status
      assert_equal [reports], received
    end
    with_export(false) do
      assert_equal 503, request({spans: reports}.to_json).status
    end
    assert_equal 413, request(' ' * 65_537).status
    assert_equal 415, request('{}', 'CONTENT_TYPE' => 'text/plain').status
    ['null', '[]', '{', '{}', '{"spans":[]}'].each { |body| assert_equal 400, request(body).status }
  end

  def test_csrf_is_required
    ActionController::Base.allow_forgery_protection = true
    assert_raises(ActionController::InvalidAuthenticityToken) { request('{"spans":[]}') }
  end
end
