# frozen_string_literal: true

require 'kiwidefender/browser_telemetry'
require 'rails'
require 'rails/engine'
require 'action_controller/railtie'

module KiwiDefender
  class TelemetryEngine < ::Rails::Engine
  end

  class BrowserTelemetryController < ActionController::Base
    protect_from_forgery with: :exception

    def create
      return head :service_unavailable unless ENV['OTEL_EXPORTER_OTLP_ENDPOINT'].to_s != ''
      return head :unsupported_media_type unless request.media_type == 'application/json'
      return head :payload_too_large if request.content_length.to_i > 65_536
      body = request.body.read(65_537)
      return head :payload_too_large if body.bytesize > 65_536
      payload = JSON.parse(body)
      return head :bad_request unless payload.is_a?(Hash)
      reports = payload.fetch('spans')
      head(Telemetry.export_browser(reports) ? :accepted : :service_unavailable)
    rescue JSON::ParserError, KeyError, ArgumentError, TypeError
      head :bad_request
    end
  end
end
