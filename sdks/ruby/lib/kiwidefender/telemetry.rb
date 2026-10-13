# frozen_string_literal: true

require 'opentelemetry/sdk'

module KiwiDefender
  # Opt-in telemetry; guards remain usable without OpenTelemetry installed.
  module Telemetry
    TENANT_KEY = OpenTelemetry::Context.create_key('kiwidefender.tenant')
    PLATFORM_TENANT = { 'tenant.id' => 'platform', 'tenant.name' => 'platform' }.freeze

    class TenantSpanProcessor < OpenTelemetry::SDK::Trace::SpanProcessor
      def on_start(span, parent_context)
        span.add_attributes(parent_context.value(TENANT_KEY) || PLATFORM_TENANT)
      end
    end

    def self.configure(service_name:, logs: false)
      if logs
        require 'opentelemetry-logs-sdk'
        require 'opentelemetry/exporter/otlp_logs'
        require 'semantic_logger'
      end
      require 'opentelemetry/exporter/otlp'
      require 'opentelemetry/instrumentation/rails'
      require 'opentelemetry/instrumentation/active_job'
      require 'opentelemetry/instrumentation/pg'
      require 'opentelemetry/instrumentation/net/http'
      require 'opentelemetry/instrumentation/redis'
      OpenTelemetry::SDK.configure do |config|
        config.service_name = service_name
        config.use_all(
          'OpenTelemetry::Instrumentation::PG' => { db_statement: :obfuscate, db_response_returned_rows: true, db_response_affected_rows: true },
          'OpenTelemetry::Instrumentation::Redis' => { db_statement: :omit },
          'OpenTelemetry::Instrumentation::ActiveJob' => { propagation_style: :child, span_naming: :job_class },
          'OpenTelemetry::Instrumentation::Rack' => { url_quantization: ->(url, _env) { url.split('?', 2).first } }
        )
      end
      OpenTelemetry.tracer_provider.add_span_processor(TenantSpanProcessor.new)
      configure_logging if logs
    end

    def self.tenant_attributes
      OpenTelemetry::Context.current.value(TENANT_KEY) || PLATFORM_TENANT
    end

    # Resolve identity from the application's account record, never client baggage.
    def self.with_tenant(id:, name:)
      raise ArgumentError, 'invalid tenant identity' unless id.to_s.match?(/\A[a-zA-Z0-9_-]{1,128}\z/)
      attributes = { 'tenant.id' => id.to_s, 'tenant.name' => scrub(name, 128) }.freeze
      span = OpenTelemetry::Trace.current_span
      if span.recording? && span.respond_to?(:attributes)
        previous = span.attributes&.fetch('tenant.id', nil)
        # A global job can visit several customers; do not label it as only the last one.
        parent_attributes = previous && previous != 'platform' && previous != id.to_s ? { 'tenant.id' => 'multiple', 'tenant.name' => 'multiple' } : attributes
        span.add_attributes(parent_attributes)
      end
      OpenTelemetry::Context.with_value(TENANT_KEY, attributes) { yield }
    end

    def self.configure_logging
      return if @log_callback
      logger = OpenTelemetry.logger_provider.logger(name: 'kiwidefender')
      @log_callback = lambda do |log|
        attributes = tenant_attributes.merge('logger.name' => log.name.to_s)
        if log.exception
          attributes['exception.type'] = log.exception.class.name
          attributes['exception.message'] = scrub(log.exception.message, 1000)
          attributes['exception.stacktrace'] = scrub(Array(log.exception.backtrace).join("\n"), 4000)
        end
        # Payloads and job arguments may contain customer data; export the diagnostic text only.
        message = log.message.to_s.sub(/ with arguments:.*\z/m, ' with arguments: [filtered]')
        logger.on_emit(body: scrub(message, 4096), attributes: attributes,
                       severity_text: log.level.to_s.upcase, severity_number: log.level_index * 4 + 1,
                       timestamp: log.time, context: OpenTelemetry::Context.current)
      end
      SemanticLogger.on_log(@log_callback)
      at_exit { OpenTelemetry.logger_provider.shutdown }
    end

    def self.trace(name, &block)
      OpenTelemetry.tracer_provider.tracer('kiwidefender').in_span(name, &block)
    end

    # Call from Rails to_prepare; a class reload gets a fresh wrapper.
    def self.instrument(klass, *methods)
      wrapper = klass.instance_variable_get(:@kiwidefender_trace_methods)
      unless wrapper
        wrapper = Module.new
        klass.prepend(wrapper)
        klass.instance_variable_set(:@kiwidefender_trace_methods, wrapper)
      end
      methods.each do |method|
        visibility = %i[public protected private].find { |v| klass.send("#{v}_method_defined?", method) }
        raise ArgumentError, "unknown method #{method}" unless visibility
        next if wrapper.instance_methods(false).include?(method) || wrapper.private_instance_methods(false).include?(method)
        wrapper.define_method(method) do |*args, **kwargs, &block|
          Telemetry.trace("#{klass.name}##{method}") { super(*args, **kwargs, &block) }
        end
        wrapper.send(visibility, method)
      end
    end

    def self.record_exception(error)
      span = OpenTelemetry::Trace.current_span
      span.record_exception(error)
      span.status = OpenTelemetry::Trace::Status.error(error.class.name)
    end

    def self.scrub(value, length)
      value.to_s[0, length]
        .gsub(%r{(https?://[^\s?#]+)[?#][^\s)]*}, '\\1')
        .gsub(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i, '[email]')
        .gsub(/\bBearer\s+\S+/i, 'Bearer [filtered]')
        .gsub(/\b(password|token|secret|api_key)\s*[:=]\s*[^\s,;]+/i, '\\1=[filtered]')
    end
  end
end
