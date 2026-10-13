# frozen_string_literal: true
require 'minitest/autorun'
require 'kiwidefender/browser_telemetry'
require 'opentelemetry/exporter/otlp'

ENV['OTEL_TRACES_EXPORTER'] = 'none'
OpenTelemetry::SDK.configure { |config| config.service_name = 'test' }
OpenTelemetry.tracer_provider.add_span_processor(KiwiDefender::Telemetry::TenantSpanProcessor.new)

class TelemetryTest < Minitest::Test
  def test_tenant_context_is_scoped_and_browser_metadata_is_server_controlled
    KiwiDefender::Telemetry.trace('global job') do
      %w[customer-a customer-b].each do |id|
        KiwiDefender::Telemetry.with_tenant(id: id, name: id) do
          KiwiDefender::Telemetry.trace('SQL') {}
          browser = KiwiDefender::Telemetry.browser_span(@report.merge('tenant.id' => 'forged'))
          assert_equal id, browser.attributes['tenant.id']
        end
      end
    end
    spans = @exporter.finished_spans
    assert_equal %w[customer-a customer-b multiple], spans.map { |s| s.attributes['tenant.id'] }
    assert_raises(RuntimeError) do
      KiwiDefender::Telemetry.with_tenant(id: 'customer-c', name: 'Customer C') { raise 'test' }
    end
    assert_equal 'platform', KiwiDefender::Telemetry.tenant_attributes['tenant.id']
    assert_raises(ArgumentError) { KiwiDefender::Telemetry.with_tenant(id: 'invalid"id', name: 'bad') {} }
  end

  def setup
    @exporter = OpenTelemetry::SDK::Trace::Export::InMemorySpanExporter.new
    @processor = OpenTelemetry::SDK::Trace::Export::SimpleSpanProcessor.new(@exporter)
    OpenTelemetry.tracer_provider.add_span_processor(@processor)
    @now = Time.now
    @report = { 'trace_id' => 'a' * 32, 'span_id' => 'b' * 16, 'method' => 'GET', 'started_at' => @now.to_f * 1000 - 100, 'ended_at' => @now.to_f * 1000, 'status' => 500 }
  end

  def teardown
    @processor.shutdown
  end

  def test_frontend_backend_function_query_and_exception_share_trace
    browser = KiwiDefender::Telemetry.browser_span(@report, now: @now)
    context = OpenTelemetry.propagation.extract({ 'traceparent' => "00-#{browser.hex_trace_id}-#{browser.hex_span_id}-01" })
    OpenTelemetry::Context.with_current(context) do
      assert_raises(RuntimeError) do
        KiwiDefender::Telemetry.trace('GET /test') do
          KiwiDefender::Telemetry.trace('Invoice#save') do
            KiwiDefender::Telemetry.trace('SELECT') { raise 'query failed' }
          end
        end
      end
    end
    spans = @exporter.finished_spans
    assert_equal 3, spans.length
    assert spans.all? { |span| span.hex_trace_id == browser.hex_trace_id && span.status.code == OpenTelemetry::Trace::Status::ERROR }
    assert_equal browser.span_id, spans.last.parent_span_id
    assert_equal spans.last.span_id, spans[1].parent_span_id
    assert_equal spans[1].span_id, spans.first.parent_span_id
    assert_equal 'exception', spans.first.events.first.name
    assert_match 'query failed', spans.first.events.first.attributes['exception.message']
  end

  def test_method_instrumentation_preserves_arguments_results_and_visibility
    klass = Class.new do
      def work(value, scale:, &block) = block.call(value * scale)
      private
      def secret = :hidden
    end
    2.times { KiwiDefender::Telemetry.instrument(klass, :work, :secret) }
    assert_equal 7, klass.new.work(2, scale: 3) { |v| v + 1 }
    assert_equal 1, @exporter.finished_spans.length
    refute klass.new.respond_to?(:secret)
    assert_equal :hidden, klass.new.send(:secret)
    assert_raises(ArgumentError) { KiwiDefender::Telemetry.instrument(klass, :missing) }
  end

  def test_browser_validation_redaction_and_real_otlp_encoding
    @report['error'] = { 'type' => 'TypeError', 'message' => 'email person@example.test token=secret', 'stack' => 'at https://example.test/a.js?token=secret' }
    data = KiwiDefender::Telemetry.browser_span(@report, now: @now)
    assert_equal 'test.browser', data.resource.attribute_enumerator.to_h['service.name']
    assert_equal 'frontend', data.attributes['kiwidefender.layer']
    refute_match(/person@example|secret/, data.events.first.attributes.values.join)
    exporter = OpenTelemetry::Exporter::OTLP::Exporter.new
    refute_empty exporter.send(:encode, [data])
    %w[trace_id span_id].each do |key|
      assert_raises(ArgumentError) { KiwiDefender::Telemetry.browser_span(@report.merge(key => '0' * @report[key].size), now: @now) }
    end
    [{ 'started_at' => Float::NAN }, { 'ended_at' => 0 }, { 'method' => 'SECRET' }, { 'status' => '200' }, { 'error' => [] }, { 'parent_span_id' => 'b' * 16 }].each do |bad|
      assert_raises(ArgumentError) { KiwiDefender::Telemetry.browser_span(@report.merge(bad), now: @now) }
    end
    assert_raises(ArgumentError) { KiwiDefender::Telemetry.export_browser(Array.new(21, @report)) }
  end
end
