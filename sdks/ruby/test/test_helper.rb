# frozen_string_literal: true

require 'minitest/autorun'
require 'kiwidefender'
require 'tmpdir'
require 'stringio'
require 'timeout'
require 'rbconfig'

module Helpers
  ROOT = File.expand_path('../../..', __dir__)
  FIXTURE = JSON.parse(File.read(File.join(ROOT, 'testdata/protection/conformance.json')))
  RAW = JSON.parse(File.read(File.join(ROOT, 'testdata/protection/policy-json.json')))
  NOW = 1_700_000_000

  def policy
    JSON.parse(JSON.generate(FIXTURE['policy']))
  end

  def input
    JSON.parse(JSON.generate(FIXTURE['cases'][0]['input']))
  end

  def engine(p = policy, clock: -> { NOW })
    KiwiDefender::Engine.new('test-app', clock: clock).tap { |e| e.activate(JSON.generate(p)) }
  end

  def consume(response)
    text = +''
    response[2].each { |part| text << part }
    response[2].close if response[2].respond_to?(:close)
    text
  end
end
