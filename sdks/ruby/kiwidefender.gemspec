# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = 'kiwidefender'
  spec.version = '0.1.0.pre.5'
  spec.summary = 'Private preview of cooperative request, job and fixed-command guards'
  spec.authors = ['KiwiDefender contributors']
  spec.homepage = 'https://github.com/bradlnz/kiwidefender'
  spec.license = 'Apache-2.0'
  spec.required_ruby_version = '>= 3.3'
  spec.files = Dir.chdir(__dir__) { Dir['lib/**/*.rb', 'app/assets/javascripts/**/*.js', 'README.md', 'LICENSE', 'capabilities.json'] }
  spec.require_paths = ['lib']
  # This repository is private. No public registry publication is authorized.
  spec.metadata['allowed_push_host'] = 'https://gems.invalid'
  spec.add_dependency 'json', '>= 2.19.2', '< 3'
end
