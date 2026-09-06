# frozen_string_literal: true

module KiwiDefender
  # Thread#[] storage is fiber-local in Ruby. Context is never implicitly copied
  # to child threads, fibers or jobs. Only explicitly selected identity metadata
  # is retained, not Rack env, request bodies, tokens or job arguments.
  module Context
    KEY = :kiwidefender_context
    module_function

    def snapshot(input)
      return {}.freeze unless input.is_a?(Hash)
      p = input['principal']
      return {}.freeze unless p.is_a?(Hash)
      principal = {}
      %w[tenant subject agent credential].each do |k|
        v = p[k]
        next if v.nil? && %w[agent credential].include?(k)
        return {}.freeze unless v.is_a?(String) && v.bytesize <= 128
        principal[k] = v.dup.freeze
      end
      scopes = p['scopes'].nil? ? [] : p['scopes']
      return {}.freeze unless scopes.is_a?(Array) && scopes.length <= 64 && scopes.all? { |s| Policy.label?(s) }
      principal['scopes'] = scopes.map { |s| s.dup.freeze }.freeze
      principal['expires_at'] = p['expires_at'].is_a?(Integer) ? p['expires_at'] : nil
      copy = {'principal' => principal.freeze}
      %w[target_tenant operation action resource].each do |k|
        v = input[k]
        copy[k] = v.dup.freeze if v.is_a?(String) && v.bytesize <= 128
      end
      copy.freeze
    end

    def current
      record = Thread.current[KEY]
      record && record[0] == Process.pid ? record[1] : nil
    end

    def with(input)
      previous = Thread.current[KEY]
      Thread.current[KEY] = [Process.pid, snapshot(input)].freeze
      yield
    ensure
      Thread.current[KEY] = previous && previous[0] == Process.pid ? previous : nil
    end

    def clear
      previous = Thread.current[KEY]
      Thread.current[KEY] = nil
      yield
    ensure
      Thread.current[KEY] = previous && previous[0] == Process.pid ? previous : nil
    end
  end
end
