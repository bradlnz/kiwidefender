# frozen_string_literal: true

require 'rbconfig'

module KiwiDefender
  class ProcessError < StandardError; end

  class Cancellation
    def initialize
      @mutex, @cancelled, @pid = Mutex.new, false, Process.pid
    end
    def cancel
      raise ConfigurationError, 'cancellation token cannot cross fork' unless Process.pid == @pid
      @mutex.synchronize { @cancelled = true }
    end
    def cancelled?
      return true unless Process.pid == @pid
      @mutex.synchronize { @cancelled }
    end
  end

  # Fixed command profiles, registered by trusted deployment code. Callers select
  # a tool ID, never an executable/argv/environment or spawn options. No shell strings,
  # captured output, root broker, global process interception or descendant sandbox.
  # Executable and parent directory integrity remain an OS/deployment obligation.
  class ProcessRunner
    def initialize(engine:, commands:, max_concurrent: 2)
      unless RbConfig::CONFIG['host_os'].include?('linux') && engine.is_a?(Engine) &&
             commands.is_a?(Hash) && commands.length.between?(1, 128) &&
             Policy.integer?(max_concurrent, 1, 8)
        raise ConfigurationError, 'unsupported runner platform or configuration'
      end
      @pid, @engine = Process.pid, engine
      @slots = SizedQueue.new(max_concurrent)
      @commands = commands.each_with_object({}) do |(resource, c), out|
        unless Policy.label?(resource) && c.is_a?(Hash) &&
               (c.keys - %i[executable argv directory environment timeout]).empty? &&
               absolute?(c[:executable]) && absolute?(c[:directory]) &&
               c[:argv].is_a?(Array) && c[:argv].length <= 64 && c[:argv].all? { |v| text?(v) } &&
               c[:argv].sum(&:bytesize) <= 16_384 &&
               c[:environment].is_a?(Hash) && c[:environment].length <= 32 &&
               c[:environment].all? { |k, v| k.is_a?(String) && /\A[A-Za-z_][A-Za-z_0-9]{0,127}\z/.match?(k) && text?(v) } &&
               c[:environment].sum { |k, v| k.bytesize + v.bytesize } <= 8192 &&
               c[:timeout].is_a?(Numeric) && c[:timeout].finite? && c[:timeout].between?(0.01, 30)
          raise ConfigurationError, 'invalid fixed command profile'
        end
        out[resource.dup.freeze] = {
          executable: c[:executable].dup.freeze, argv: c[:argv].map { |v| v.dup.freeze }.freeze,
          directory: c[:directory].dup.freeze,
          environment: c[:environment].transform_keys { |k| k.dup.freeze }.transform_values { |v| v.dup.freeze }.freeze,
          timeout: c[:timeout].to_f
        }.freeze
      end.freeze
    end

    def run(resource, input: Context.current, cancellation: nil)
      raise ConfigurationError, 'construct a new runner after fork' unless Process.pid == @pid
      unless cancellation.nil? || cancellation.instance_of?(Cancellation)
        raise ArgumentError, 'invalid cancellation token'
      end
      raise ConfigurationError, 'invalid command ID' unless Policy.label?(resource)
      command = @commands[resource]
      raise ConfigurationError, 'unknown command profile' unless command
      acquired, child, reaped = false, nil, false
      begin
        begin
          @slots.push(true, true)
          acquired = true
        rescue ThreadError
          raise ProcessError, 'process capacity unavailable', cause: nil
        end
        raise ProcessError, 'process cancelled' if cancellation&.cancelled?
        require_native_executable!(command[:executable])
        # Fixed profile validation precedes admission; there is no caller callback
        # between this decision and spawn, and no arbitrary options are accepted.
        @engine.guard(input, resource: resource) do
          raise ProcessError, 'process cancelled' if cancellation&.cancelled?
          child = Process.spawn(command[:environment], [command[:executable], command[:executable]], *command[:argv],
                                unsetenv_others: true, close_others: true, chdir: command[:directory],
                                in: File::NULL, out: File::NULL, err: File::NULL, pgroup: true, umask: 0o077)
        end
        deadline = monotonic + command[:timeout]
        loop do
          if cancellation&.cancelled? || monotonic >= deadline
            raise ProcessError, cancellation&.cancelled? ? 'process cancelled' : 'process timed out'
          end
          result = Process.waitpid2(child, Process::WNOHANG)
          if result
            reaped = true
            return {'exit_status' => result[1].exitstatus, 'signal' => result[1].termsig, 'success' => result[1].success?}.freeze
          end
          sleep([deadline - monotonic, 0.01].min.clamp(0, 0.01))
        end
      rescue Errno::ECHILD
        # An external reaper invalidates PID ownership: never signal that ID.
        reaped = true
        raise ProcessError, 'child ownership lost', cause: nil
      rescue SystemCallError, IOError
        raise ProcessError, 'process execution unavailable', cause: nil
      ensure
        if child && !reaped
          # Signal only this runner-owned, unreaped child process group. The
          # application must not concurrently reap this child in another handler.
          begin
            Process.kill('KILL', -child)
          rescue Errno::ESRCH
            nil
          ensure
            begin
              Process.waitpid(child)
            rescue Errno::ECHILD
              nil
            end
          end
        end
        @slots.pop if acquired
      end
    end

    private

    # Ruby may fall back to /bin/sh for a non-binary executable without a
    # shebang. Do not allow script launch profiles to enter that path. This
    # bounded ELF identification check is NOT executable integrity verification;
    # keep the executable and parent directories protected against replacement.
    def require_native_executable!(path)
      File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
        unless file.stat.file? && file.read(4) == "\x7fELF".b
          raise ProcessError, 'native executable required'
        end
      end
    end

    def text?(value)
      value.is_a?(String) && value.bytesize <= 4096 && !value.include?("\0")
    end

    def absolute?(value)
      text?(value) && value.start_with?('/') && value.split('/').none? { |v| %w[. ..].include?(v) }
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
