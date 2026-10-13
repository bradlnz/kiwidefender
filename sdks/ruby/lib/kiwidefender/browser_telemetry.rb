# frozen_string_literal: true

require 'kiwidefender/telemetry'

module KiwiDefender
  module Telemetry
    # Browser reports are untrusted: choose resource/name/attributes on the server.
    def self.browser_span(report, now: Time.now)
      raise ArgumentError, 'invalid browser span' unless report.is_a?(Hash)
      ids = %w[trace_id span_id].map.with_index do |key, index|
        value = report[key]
        length = index.zero? ? 32 : 16
        raise ArgumentError, 'invalid span identity' unless value.is_a?(String) && value.match?(/\A[0-9a-f]{#{length}}\z/) && value != '0' * length
        [value].pack('H*')
      end
      start, finish = report.values_at('started_at', 'ended_at')
      unless [start, finish].all? { |v| v.is_a?(Numeric) && v.finite? } && start.between?(now.to_f * 1000 - 3_600_000, now.to_f * 1000 + 300_000) && finish.between?(start, [start + 3_600_000, now.to_f * 1000 + 300_000].min)
        raise ArgumentError, 'invalid browser timing'
      end
      error = report['error']
      raise ArgumentError, 'invalid browser error' unless error.nil? || (error.is_a?(Hash) && error['message'].is_a?(String))
      method = report['method']
      raise ArgumentError, 'invalid method' unless method.nil? || %w[GET HEAD POST PUT PATCH DELETE OPTIONS].include?(method)
      raise ArgumentError, 'missing operation' unless method || error
      status = report['status']
      raise ArgumentError, 'invalid status' unless status.nil? || (status.is_a?(Integer) && status.between?(0, 599))
      attrs = tenant_attributes.merge('kiwidefender.layer' => 'frontend')
      attrs['http.request.method'] = method if method
      attrs['http.response.status_code'] = status if status && status.positive?
      events = []
      if error
        events << OpenTelemetry::SDK::Trace::Event.new(
          name: 'exception', timestamp: (finish * 1_000_000).to_i,
          attributes: { 'exception.type' => scrub(error['type'] || 'Error', 100), 'exception.message' => scrub(error['message'], 1000), 'exception.stacktrace' => scrub(error['stack'], 8000) }
        )
      end
      data = OpenTelemetry::SDK::Trace::SpanData.new
      data.name = method ? "browser #{method}" : 'browser.exception'
      data.kind = method ? :client : :internal
      data.status = error || (status && status >= 400) ? OpenTelemetry::Trace::Status.error('Browser failure') : OpenTelemetry::Trace::Status.ok
      parent = report['parent_span_id']
      raise ArgumentError, 'invalid parent' unless parent.nil? || (parent.is_a?(String) && parent.match?(/\A[0-9a-f]{16}\z/) && parent != '0' * 16 && parent != report['span_id'])
      data.parent_span_id = parent ? [parent].pack('H*') : OpenTelemetry::Trace::INVALID_SPAN_ID
      data.total_recorded_attributes, data.total_recorded_events, data.total_recorded_links = attrs.length, events.length, 0
      data.start_timestamp, data.end_timestamp = (start * 1_000_000).to_i, (finish * 1_000_000).to_i
      data.attributes, data.events, data.links = attrs.freeze, events.freeze, [].freeze
      resource = OpenTelemetry.tracer_provider.resource.attribute_enumerator.to_h.select { |key, _| %w[service.name service.namespace deployment.environment.name].include?(key) }
      resource['service.name'] = "#{resource.fetch('service.name', 'application')}.browser"
      data.resource = OpenTelemetry::SDK::Resources::Resource.create(resource)
      data.instrumentation_scope = OpenTelemetry::SDK::InstrumentationScope.new('kiwidefender.browser', '0.1.0.pre.5')
      data.trace_id, data.span_id = ids
      data.trace_flags = OpenTelemetry::Trace::TraceFlags::SAMPLED
      data.tracestate = OpenTelemetry::Trace::Tracestate::DEFAULT
      data.parent_span_is_remote = false
      data.freeze
    end

    def self.export_browser(reports)
      raise ArgumentError, 'expected 1–20 spans' unless reports.is_a?(Array) && reports.length.between?(1, 20)
      spans = reports.map { |report| browser_span(report) }
      require 'opentelemetry/exporter/otlp'
      # shortcut: best-effort bounded synchronous export, use a queue if browser volume warrants it.
      exporter = OpenTelemetry::Exporter::OTLP::Exporter.new(timeout: 1)
      exporter.export(spans, timeout: 1) == OpenTelemetry::SDK::Trace::Export::SUCCESS
    ensure
      exporter&.shutdown
    end
  end
end
