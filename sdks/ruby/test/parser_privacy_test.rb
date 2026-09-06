# frozen_string_literal: true

require_relative 'test_helper'

class ParserPrivacyTest < Minitest::Test
  include Helpers

  def test_duplicate_key_error_does_not_expose_configuration
    _out, err = capture_io do
      failure = assert_raises(KiwiDefender::ConfigurationError) do
        engine.activate('{"private-key-name": 1, "private-key-name": 2}')
      end
      refute_includes failure.message, 'private-key-name'
      assert_nil failure.cause
    end
    refute_includes err, 'private-key-name'
  end
end
