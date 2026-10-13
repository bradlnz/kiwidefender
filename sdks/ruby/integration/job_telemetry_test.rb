# frozen_string_literal: true
ENV['OTEL_TRACES_EXPORTER'] = 'none'
require 'minitest/autorun'
require 'json'
require 'active_job'
require 'kiwidefender/telemetry'

KiwiDefender::Telemetry.configure(service_name: 'job-test')
EXPORTER = OpenTelemetry::SDK::Trace::Export::InMemorySpanExporter.new
OpenTelemetry.tracer_provider.add_span_processor(OpenTelemetry::SDK::Trace::Export::SimpleSpanProcessor.new(EXPORTER))
ActiveJob::Base.queue_adapter = :test
ActiveJob::Base.logger = Logger.new(File::NULL)

class TracedJob < ActiveJob::Base
  def perform(fail_job = false)
    KiwiDefender::Telemetry.trace('job function') { raise 'synthetic job failure' if fail_job }
  end
end

class RetriedJob < TracedJob
  retry_on RuntimeError, wait: 1, attempts: 2
end

class DiscardedJob < TracedJob
  discard_on RuntimeError
end

class JobTelemetryTest < Minitest::Test
  def setup
    EXPORTER.reset
    ActiveJob::Base.queue_adapter.enqueued_jobs.clear
  end

  def test_request_context_survives_serialization_and_delayed_execution
    job = nil
    KiwiDefender::Telemetry.trace('request') { job = TracedJob.set(wait: 60).perform_later }
    ActiveJob::Base.execute(JSON.parse(JSON.generate(job.serialize)))
    spans = EXPORTER.finished_spans
    request = spans.find { |span| span.name == 'request' }
    publish = spans.find { |span| span.name == 'TracedJob publish' }
    process = spans.find { |span| span.name == 'TracedJob process' }
    function = spans.find { |span| span.name == 'job function' }
    assert_equal request.trace_id, process.trace_id
    assert_equal publish.span_id, process.parent_span_id
    assert_equal process.span_id, function.parent_span_id
    assert_equal job.job_id, process.attributes['messaging.message.id']
    refute process.attributes.keys.any? { |key| key.include?('argument') }
  end

  def test_standalone_job_failure_is_recorded
    assert_raises(RuntimeError) { TracedJob.perform_now(true) }
    process = EXPORTER.finished_spans.find { |span| span.name == 'TracedJob process' }
    assert_equal OpenTelemetry::Trace::Status::ERROR, process.status.code
    assert process.events.any? { |event| event.name == 'exception' && event.attributes['exception.type'] == 'RuntimeError' }
  end

  def test_retry_and_discard_exceptions_are_visible
    [RetriedJob, DiscardedJob].each do |klass|
      EXPORTER.reset
      klass.perform_now(true)
      spans = EXPORTER.finished_spans
      process = spans.find { |span| span.name == "#{klass.name} process" }
      assert_equal OpenTelemetry::Trace::Status::ERROR, process.status.code
      assert spans.any? { |span| span.events&.any? { |event| event.name == 'exception' } }
    end
  end
end
