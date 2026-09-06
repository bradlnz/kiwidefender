# frozen_string_literal: true

require_relative 'test_helper'

class ProcessFormatTest < Minitest::Test
  include Helpers

  def test_no_shebang_or_script_profile_reaches_spawn
    Dir.mktmpdir do |dir|
      executable = File.join(dir, 'not-native')
      engine_instance = engine
      config = {executable: executable, argv: [], directory: dir, environment: {}, timeout: 1}
      runner = KiwiDefender::ProcessRunner.new(engine: engine_instance, commands: {'workspace.search' => config})
      ["printf inert > sentinel\n", "#!/bin/sh\nprintf inert > sentinel\n"].each do |source|
        File.write(executable, source)
        File.chmod(0o700, executable)
        error = assert_raises(KiwiDefender::ProcessError) { runner.run('workspace.search', input: input) }
        assert_equal 'native executable required', error.message
        refute File.exist?(File.join(dir, 'sentinel'))
        assert_empty engine_instance.drain_events
      end
    end
  end
end
