# frozen_string_literal: true

require 'json'
require 'thread'
require_relative 'kiwidefender/policy'
require_relative 'kiwidefender/engine'
require_relative 'kiwidefender/context'
require_relative 'kiwidefender/middleware'
require_relative 'kiwidefender/process_runner'

# Cooperative call-site protection. This is neither authentication nor an OS sandbox.
module KiwiDefender
  VERSION = '0.1.0.pre.1'
end
