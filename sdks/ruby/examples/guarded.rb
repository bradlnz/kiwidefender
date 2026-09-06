# frozen_string_literal: true

require 'kiwidefender'
now = Time.now.to_i
policy = {
  version: 1, application: 'ruby-demo', generation: 1, not_before: now - 1,
  expires_at: now + 300, mode: 'enforce', blocked: [],
  rules: [{id: 'search', effect: 'allow', operation: 'tool.call', action: 'invoke', resource: 'workspace.search', scope: 'tools:search'}],
  rate: {limit: 10, window_seconds: 60, max_subjects: 10}
}
e = KiwiDefender::Engine.new('ruby-demo')
e.activate(JSON.generate(policy))
# Synthetic identity for this local example only. Production adapters must use
# independently verified session/delegation state, never client-claimed scopes.
identity = {'principal' => {'tenant' => 'demo', 'subject' => 'demo-user', 'scopes' => ['tools:search'], 'expires_at' => now + 60}, 'target_tenant' => 'demo'}
KiwiDefender::Context.with(identity) do
  e.guard(resource: 'workspace.search') { puts 'Approved inert tool callback ran.' }
  begin
    e.guard(resource: 'unapproved.tool') { abort 'ERROR: denied callback ran' }
  rescue KiwiDefender::DeniedError
    puts 'Unapproved tool was blocked before execution.'
  end
end
