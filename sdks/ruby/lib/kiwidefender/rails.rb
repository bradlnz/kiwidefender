# frozen_string_literal: true

require 'kiwidefender'
require 'active_support/concern'

module KiwiDefender
  # For Rails apps whose authentication/route mapping lives in controllers.
  # Install AFTER authenticate_user! with around_action; this does not wrap
  # callbacks declared before it, parameter parsing, or ActionController::Live.
  module ControllerProtection
    extend ActiveSupport::Concern

    def with_kiwidefender(engine:, resolve:)
      Context.clear do
        begin
          input = resolve.call(self)
          input = input.is_a?(Hash) ? input.merge('operation' => 'http.request', 'action' => request.request_method) : {}
          input = Context.snapshot(input)
        rescue StandardError
          return kiwidefender_reject(401)
        end
        begin
          result = engine.decide(input)
        rescue StandardError
          return kiwidefender_reject(503)
        end
        return kiwidefender_reject(result['status'], result['retry_after']) unless result['allowed']
        Context.with(input) { yield }
      end
    end

    private

    def kiwidefender_reject(status, retry_after = nil)
      response.set_header('Cache-Control', 'no-store')
      response.set_header('Retry-After', retry_after.to_s) if retry_after && retry_after.positive?
      render json: {error: 'request_not_permitted'}, status: status
    end
  end

  # around_perform is deliberately not installed automatically. Call this from
  # a callback declared before other effectful perform callbacks. Resolve fresh
  # identity from trusted server state at execution, never from serialized scopes.
  module JobProtection
    def with_kiwidefender(engine:, resource:, resolve:)
      Context.clear do
        begin
          input = Context.snapshot(resolve.call(self))
        rescue StandardError
          input = {}.freeze
        end
        Context.with(input) { engine.guard(input, resource: resource) { yield } }
      end
    end
  end
end
