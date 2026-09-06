# frozen_string_literal: true

require_relative 'test_helper'

class ProcessRunnerTest < Minitest::Test
  include Helpers

  def profile(directory, script, argv = [], timeout: 1)
    {executable: RbConfig.ruby, argv: [script, *argv], directory: directory, environment: {}, timeout: timeout}
  end

  def with_runner(source, args: [], timeout: 1, max_concurrent: 2, input_engine: engine)
    Dir.mktmpdir('kiwidefender-runner-') do |dir|
      script = File.join(dir, 'fixture.rb')
      File.write(script, source)
      c = profile(dir, script, args, timeout: timeout)
      runner = KiwiDefender::ProcessRunner.new(engine: input_engine, commands: {'workspace.search' => c}, max_concurrent: max_concurrent)
      yield runner, dir, c
    end
  end

  def test_denied_launch_never_reaches_spawn
    x = input; x['principal']['subject'] = 'blocked-user'
    with_runner('File.write("sentinel", "ran")') do |runner, dir, _|
      assert_raises(KiwiDefender::DeniedError) { runner.run('workspace.search', input: x) }
      refute File.exist?(File.join(dir, 'sentinel'))
      assert runner.run('workspace.search', input: input)['success']
      assert_equal 'ran', File.read(File.join(dir, 'sentinel'))
    end
  end

  def test_arguments_are_literal_and_environment_is_not_inherited
    literal = '; printf do-not-execute'
    old = ENV['KIWIDEFENDER_TEST_SECRET']; ENV['KIWIDEFENDER_TEST_SECRET'] = 'private'
    source = 'require "json"; File.write("result.json", JSON.generate({argv: ARGV, secret: ENV["KIWIDEFENDER_TEST_SECRET"]}))'
    with_runner(source, args: [literal, '$(not-a-command)']) do |runner, dir, definition|
      # Mutation of the caller's configuration must not change the fixed profile.
      definition[:argv] << 'extra'
      assert runner.run('workspace.search', input: input)['success']
      assert_equal({'argv' => [literal, '$(not-a-command)'], 'secret' => nil}, JSON.parse(File.read(File.join(dir, 'result.json'))))
    end
  ensure
    ENV['KIWIDEFENDER_TEST_SECRET'] = old
  end

  def test_timeout_reaps_only_its_child
    with_runner('File.write("pid", Process.pid); sleep 5', timeout: 0.15) do |runner, dir, _|
      err = assert_raises(KiwiDefender::ProcessError) { runner.run('workspace.search', input: input) }
      assert_equal 'process timed out', err.message
      child = Integer(File.read(File.join(dir, 'pid')))
      assert_raises(Errno::ESRCH) { Process.kill(0, child) }
      assert_raises(Errno::ECHILD) { Process.waitpid(child, Process::WNOHANG) }
    end
  end

  def test_cancel_before_launch_and_during_owned_child
    token = KiwiDefender::Cancellation.new; token.cancel
    with_runner('File.write("sentinel", "ran")') do |runner, dir, _|
      assert_raises(KiwiDefender::ProcessError) { runner.run('workspace.search', input: input, cancellation: token) }
      refute File.exist?(File.join(dir, 'sentinel'))
    end
    token = KiwiDefender::Cancellation.new
    with_runner('File.write("pid", Process.pid); sleep 5') do |runner, dir, _|
      waiter = Thread.new do
        begin
          runner.run('workspace.search', input: input, cancellation: token)
        rescue KiwiDefender::ProcessError => e
          e.message
        end
      end
      Timeout.timeout(3) { sleep 0.005 until File.exist?(File.join(dir, 'pid')) }
      token.cancel
      assert_equal 'process cancelled', waiter.value
      assert_raises(Errno::ESRCH) { Process.kill(0, Integer(File.read(File.join(dir, 'pid')))) }
    ensure
      token.cancel
      waiter&.join
    end
  end

  def test_concurrency_is_bounded
    token = KiwiDefender::Cancellation.new
    with_runner('File.write("pid", Process.pid); sleep 5', max_concurrent: 1) do |runner, dir, _|
      waiter = Thread.new do
        begin
          runner.run('workspace.search', input: input, cancellation: token)
        rescue KiwiDefender::ProcessError
          nil
        end
      end
      Timeout.timeout(3) { sleep 0.005 until File.exist?(File.join(dir, 'pid')) }
      err = assert_raises(KiwiDefender::ProcessError) { runner.run('workspace.search', input: input) }
      assert_equal 'process capacity unavailable', err.message
    ensure
      token.cancel
      waiter&.join
    end
  end

  def test_unknown_profile_and_missing_identity_do_not_run
    with_runner('File.write("sentinel", "ran")') do |runner, dir, _|
      assert_raises(KiwiDefender::ConfigurationError) { runner.run('other', input: input) }
      assert_raises(KiwiDefender::DeniedError) { runner.run('workspace.search') }
      refute File.exist?(File.join(dir, 'sentinel'))
    end
  end

  def test_bad_process_profiles_fail_at_startup
    Dir.mktmpdir do |dir|
      good = profile(dir, '/ignored')
      [{executable: 'ruby'}, {directory: '/tmp/../etc'}, {argv: ['bad' + "\0"]},
       {environment: {'BAD=NAME' => 'x'}}, {timeout: Float::INFINITY}, {timeout: 0}, {shell: true}].each do |change|
        assert_raises(KiwiDefender::ConfigurationError) do
          KiwiDefender::ProcessRunner.new(engine: engine, commands: {'workspace.search' => good.merge(change)})
        end
      end
    end
  end

  def test_spawn_error_is_redacted_and_slot_released
    c = {executable: '/not-present-private-path/command', argv: [], directory: '/', environment: {}, timeout: 1}
    r = KiwiDefender::ProcessRunner.new(engine: engine, commands: {'workspace.search' => c}, max_concurrent: 1)
    2.times do
      err = assert_raises(KiwiDefender::ProcessError) { r.run('workspace.search', input: input) }
      assert_equal 'process execution unavailable', err.message
      assert_nil err.cause
    end
  end

  def test_observe_mode_is_not_reported_as_blocking
    p = policy; p['mode'] = 'observe'; e = engine(p)
    x = input; x['principal']['subject'] = 'blocked-user'
    with_runner('File.write("sentinel", "ran")', input_engine: e) do |runner, dir, _|
      assert runner.run('workspace.search', input: x)['success']
      assert File.exist?(File.join(dir, 'sentinel'))
      assert_equal 'would_block', e.drain_events.last['outcome']
    end
  end
end
