# frozen_string_literal: true

module KiwiDefender
  # Install AFTER verified authentication and trusted route/tenant mapping, but
  # BEFORE business effects. In Rails, controller-based authentication needs the
  # separate controller concern; a Rack middleware cannot see a future callback.
  class Middleware
    def initialize(app, engine:, resolve:)
      unless app.respond_to?(:call) && engine.is_a?(Engine) && resolve.respond_to?(:call)
        raise ConfigurationError, 'app, engine and resolver required'
      end
      @app, @engine, @resolve = app, engine, resolve
    end

    def call(env)
      Context.clear do
        # Protocol upgrades bypass ordinary response iteration; opt out explicitly.
        return rejected(400) unless env['HTTP_UPGRADE'].nil? || env['HTTP_UPGRADE'].empty?
        begin
          input = @resolve.call(env)
          input = input.is_a?(Hash) ? input.merge('operation' => 'http.request', 'action' => env['REQUEST_METHOD']) : {}
          input = Context.snapshot(input)
        rescue StandardError
          return rejected(401)
        end
        begin
          result = @engine.decide(input)
        rescue StandardError
          return rejected(503)
        end
        return rejected(result['status'], result['retry_after']) unless result['allowed']
        Context.with(input) do
          status, headers, body = @app.call(env)
          [status, headers, ContextBody.new(body, input)]
        end
      end
    end

    private

    def rejected(status, retry_after = nil)
      text = "{\"error\":\"request_not_permitted\"}\n"
      headers = {'content-type' => 'application/json', 'cache-control' => 'no-store', 'content-length' => text.bytesize.to_s}
      headers['retry-after'] = retry_after.to_s if retry_after && retry_after.positive?
      [status, headers, [text]]
    end
  end

  # Lazy enumerable bodies execute after Rack#call returns. Restore only the
  # immutable identity during enumeration/close and always clear it afterwards.
  # No to_path delegation or hijack/async response support is promised.
  class ContextBody
    def initialize(body, input)
      @body, @input, @pid = body, input, Process.pid
    end

    def each
      return enum_for(:each) unless block_given?
      ensure_owner!
      Context.with(@input) { @body.each { |chunk| yield chunk } }
    end

    def close
      ensure_owner!
      Context.with(@input) { @body.close if @body.respond_to?(:close) }
    end

    private

    def ensure_owner!
      raise ConfigurationError, 'response body cannot cross worker fork' unless Process.pid == @pid
    end
  end
end
