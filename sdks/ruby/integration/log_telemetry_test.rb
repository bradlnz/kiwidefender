# frozen_string_literal: true
ENV['OTEL_TRACES_EXPORTER'] = 'none'
ENV['OTEL_LOGS_EXPORTER'] = 'none'
require 'kiwidefender/telemetry'
KiwiDefender::Telemetry.configure(service_name: 'log-test', logs: true)
require 'minitest/autorun'
SemanticLogger.add_appender(io: File.open(File::NULL, 'w'))
LOG_EXPORTER = OpenTelemetry::SDK::Logs::Export::InMemoryLogRecordExporter.new
OpenTelemetry.logger_provider.add_log_record_processor(OpenTelemetry::SDK::Logs::Export::SimpleLogRecordProcessor.new(LOG_EXPORTER))

class LogTelemetryTest < Minitest::Test
  def test_logs_keep_trace_context_severity_and_redact_diagnostics
    LOG_EXPORTER.reset
    context = nil
    KiwiDefender::Telemetry.configure_logging
    KiwiDefender::Telemetry.trace('synthetic request') do |span|
      context = span.context
      KiwiDefender::Telemetry.with_tenant(id: 'customer-a', name: 'Customer A') do
        SemanticLogger['Example'].error(message: 'synthetic person@example.test token=private', payload: { password: 'hidden' }, exception: RuntimeError.new('secret=private'))
      end
    end
    record = LOG_EXPORTER.emitted_log_records.fetch(0)
    assert_equal 1, LOG_EXPORTER.emitted_log_records.length
    assert_equal context.trace_id, record.trace_id
    assert_equal context.span_id, record.span_id
    assert_equal 17, record.severity_number
    assert_equal 'ERROR', record.severity_text
    refute_match(/private|hidden|person@example/, record.body + record.attributes.to_s)
    assert_equal 'RuntimeError', record.attributes['exception.type']
    assert_equal 'customer-a', record.attributes['tenant.id']
  end

  def test_job_arguments_are_not_exported
    LOG_EXPORTER.reset
    SemanticLogger['Job'].info('Performing ExampleJob with arguments: customer-private-value')
    assert_equal 'Performing ExampleJob with arguments: [filtered]', LOG_EXPORTER.emitted_log_records.fetch(0).body
  end
end
