# KiwiDefender for Ruby and Rails — private preview

Licensed under [Apache-2.0](LICENSE). Registry publication remains disabled during private validation.

Cooperative, local request/job/tool admission and a fixed-command Linux runner.
This SDK uses the same version-1 policy and fixtures as Go/Node. It is **not** a
WAF, payload scanner, authentication provider, global process hook or OS sandbox.
It is not published to RubyGems. Nothing is enabled by merely requiring the gem.
See [capabilities.json](capabilities.json) for implemented/unsupported operations.

## Install from the checked-out private repository

In the application's Gemfile (adjust the path to your checkout):

```ruby
gem 'kiwidefender', path: '../kiwidefender/sdks/ruby'
```

Use Ruby 3.3 or 3.4 with the integration-test results for Rails 8.1.3.1. Other
runtimes/frameworks are unverified. The Linux-only runner does not claim native
Windows/macOS enforcement. The core requires the patched `json` gem (>= 2.19.2, < 3); Rails
integration loads existing Active Support, Action Controller and Active Job.
The test Gemfile pins Rails; its transitive dependency resolution is captured by
CI but is not a signed SDK supply-chain guarantee. Review your application lockfile.

## Policy and trusted identity

Construct the engine and load administrator-owned policy bytes at worker startup:

```ruby
require 'kiwidefender'
engine = KiwiDefender::Engine.new('orders-api')
engine.activate(File.binread('/etc/kiwidefender/orders-policy.json'))
```

Policy schema and semantics are in [inline-protection.md](../../docs/inline-protection.md).
There is no remote fetch or filesystem access per decision, and no AI provider key
in this SDK. Activation rejects duplicate decoded keys, unknown fields, non-integer
numeric spellings, invalid validity windows and replayed in-process generations.
An invalid update leaves the previous policy, revocations and rate budgets intact.
Allow rules require a scope; explicit deny wins; no applicable allow means deny.
Observe mode permits policy matches and records `would_block`; use enforce mode
when prevention is required. Missing/expired policy and invalid identity fail closed.

Inputs use string keys and validated metadata:

```ruby
input = {
  'principal' => {
    'tenant' => verified_tenant_id,
    'subject' => verified_subject_id,
    'scopes' => verified_delegated_scopes,
    'expires_at' => verified_session_expiry_unix_seconds
  },
  'target_tenant' => authorized_resource_tenant_id,
  'resource' => 'orders.read'
}
```

These values must come from your authentication/resource-authorization layer, not
request headers or parameters, job-supplied permissions, an agent name, or model
output. The SDK does not verify JWTs, sessions, tenant ownership or delegation.
Do not put actual bearer tokens into the optional `credential` identifier.

## Rack middleware

For apps with **upstream** verified authentication and trusted route mapping:

```ruby
protected_app = KiwiDefender::Middleware.new(app, engine: engine,
  resolve: ->(env) { env.fetch('my_app.verified_protection_context') })
```

Set that environment entry only from trusted server code. Place the guard after
that code and before business effects. Unmapped routes fail closed; mount explicit
public endpoints outside the protected stack. HTTP methods come from Rack's
`REQUEST_METHOD`, not the resolver. Denied requests never call the wrapped app.
The SDK does not read, buffer, scan or log the request body. Keep server resource
limits, input validation, CSRF protection and a separately reviewed inspection layer.

Decisions return generic 401/403/429/503 responses with no rule or identity details.
Rate limits are per worker, not distributed. Enumerable response bodies retain
bounded frozen identity context during `each` and `close`, with ensure-based
cleanup. `to_path` offload, hijack, WebSockets, asynchronous streaming and
`ActionController::Live` are outside this preview's protected contract.

## Rails controller authentication

A Rack guard cannot see a controller authentication callback that has not run yet.
For those applications, use the controller concern **after authentication** and
before other effectful callbacks:

```ruby
require 'kiwidefender/rails'

class ApplicationController < ActionController::Base
  include KiwiDefender::ControllerProtection
  before_action :authenticate_user!
  around_action :protect_action

  private

  def protect_action(&action)
    with_kiwidefender(
      engine: Rails.application.config.x.defender,
      resolve: ->(controller) { ApplicationSecurity.context_for(controller) },
      &action
    )
  end
end
```

`ApplicationSecurity.context_for` is your adapter, not a supplied authentication
function. It maps the authenticated session, matched route and authorized target
to the input above. Initialise `config.x.defender` with an engine in each worker.
This protects the action and later callbacks, **not** earlier middleware, Rails
parameter parsing or earlier callbacks. Do not install both adapters on the same
path without accounting for duplicate decisions/rate charging.

## Active Job and explicit tools

Resolve fresh permissions when a job executes. Do not serialize the requesting
user's scopes into the job and assume they are still authoritative:

```ruby
class ReportJob < ApplicationJob
  include KiwiDefender::JobProtection
  around_perform :protect_job # Register before other effectful perform callbacks.

  def perform(record_id)
    Rails.application.config.x.defender.guard(resource: 'workspace.search') do
      ApprovedSearch.call(record_id)
    end
  end

  private

  def protect_job(&work)
    with_kiwidefender(
      engine: Rails.application.config.x.defender,
      resource: 'jobs.reports',
      resolve: ->(job) { ApplicationSecurity.context_for_job(job) },
      &work
    )
  end
end
```

The job is checked as `tool.call` / `invoke` using its fixed resource ID, followed
by a fresh decision for each tool guard. Callback resources must be bound to their
actual work. Missing context or a denial raises `KiwiDefender::DeniedError` before
the protected block; it does not roll back earlier side effects. Queue retries,
serialization/deserialization and enqueue-time callbacks require separate controls.
No queue backend is automatically patched and no identity is auto-propagated to jobs.

`KiwiDefender::Context.with(input)` provides explicit nested context for non-Rails
code. Context is fiber-local, immutable and cleaned on exceptions. New threads,
fibers and worker processes do not inherit usable authority. Pass/revalidate context
explicitly where needed; a background thread must not reuse a request indefinitely.

## Fixed-command runner (Linux only)

```ruby
runner = KiwiDefender::ProcessRunner.new(engine: engine, commands: {
  'renderer.version' => {
    executable: '/opt/approved-tools/renderer',
    argv: ['--version'],
    directory: '/var/empty',
    environment: {},
    timeout: 2
  }
})
result = runner.run('renderer.version', input: verified_input)
```

The policy needs a `tool.call`/`invoke` allow for `renderer.version` and the user's
required scope. The command, argv, directory, environment and timeout are fixed by
trusted startup configuration; a request cannot replace them. No variable arguments
or arbitrary spawn options are accepted. Profiles must name a regular native ELF
executable, not a script or final-component symlink. A bounded preflight rejects
non-native files before spawn, avoiding Ruby's shell fallback for plain scripts.
This is only a format check, not integrity verification or race-free execution:
keep the executable and every parent directory protected against replacement.
An approved interpreter with fixed arguments still needs a separate security review.
The runner launches under the application's existing identity with literal argv,
an explicit environment, closed nonstandard file
descriptors, null stdin/stdout/stderr, private umask and a separate process group.
It returns exit/signal status, never captured output. Optional `Cancellation` stops
before launch or terminates/reaps this runner-owned child on cancellation/timeout.
Concurrency, argument/environment size and execution wait are bounded. OS spawn and
uninterruptible kernel waits are not hard-real-time deadlines. Never independently
reap these children in a SIGCHLD handler. Normal completion does not prove every
spawned descendant has terminated or remained confined.

Only calls routed through this runner are gated. Direct `Process.spawn`, backticks,
`system`, native extensions and compromised Ruby code can bypass it. A filename is
not executable attestation: provision read-only, protected executable/directory
objects, review interpreter startup behavior, and use independent OS enforcement
for replacement races, descendants and stronger isolation. Do not approve an
arbitrary interpreter/script/command or make writable files trusted merely because
they have an approved path. This runner is not a privileged command broker.

## Forks, policy lifecycle and evidence

An inherited Engine/ProcessRunner fails closed. Construct and activate a **new**
engine and runner after fork and wire them into that worker before admitting work.
For a prebuilt Rack stack, replacing a global variable does not replace its captured
engine: rebuild the protected middleware per worker, or avoid preloading that stack.
Controller/job adapters can resolve the worker's newly initialised configuration.
No framework-specific automatic post-fork hook is supplied. Rate budgets are per
process; restart-safe replay prevention and fleet-wide revocation are not implemented.

`engine.drain_events` returns up to 1,024 immutable decision records. Overflow
increments `dropped_events`, never changes a deny to an allow. No body, identity,
command arguments, environment or output is retained by this queue. These decisions
are not yet exported to the collector/portal, and an allow is an admission verdict,
not proof of completion. Retained exception causes for policy/spawn errors are
suppressed where they could contain input or executable paths.

## Run the tests and inert example

From the repository root:

```sh
make ruby-test
ruby -I sdks/ruby/lib sdks/ruby/examples/guarded.rb
BUNDLE_GEMFILE=sdks/ruby/Gemfile bundle install
BUNDLE_GEMFILE=sdks/ruby/Gemfile bundle exec make rails-test
```

Core tests run the 17 shared decision and 33 raw-policy fixtures, plus concurrency,
revocation, bounded queues, immutable contexts, fiber/thread separation, post-fork
reinitialisation, body iteration, fixed launch denial, environment isolation,
cancellation and timeouts. The separate integration suite loads actual Rails/Rack
and exercises controller callbacks and serialized Active Job execution; it fails
rather than skips when dependencies are missing. Harmless sentinel programs only.
No live malware, provider key, external application or production traffic is used.

Primary integration references: [Rails on Rack](https://guides.rubyonrails.org/rails_on_rack.html),
[Active Job callbacks](https://guides.rubyonrails.org/active_job_basics.html#callbacks),
[Ruby Process](https://docs.ruby-lang.org/en/3.3/Process.html), and
[Ruby fiber-local Thread storage](https://docs.ruby-lang.org/en/3.3/Thread.html).

Remaining Issue #6 work includes Ruby body/binary inspection, .NET SDKs, Node body
inspection, signed/distributed policies, mature CRS rules, durable quarantine,
portal decision views and independent OS/Kubernetes enforcement. This preview
must not close that roadmap or be advertised as complete OWASP protection.
