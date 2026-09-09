//! Cooperative local authorization for request, job and tool admission.
//! Supply verified identity and bind resource IDs to actual operations.
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_POLICY_BYTES: usize = 256 * 1024;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Deserialize)]
pub struct Principal {
    pub tenant: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub credential: String,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Input {
    pub principal: Principal,
    pub target_tenant: String,
    pub operation: String,
    pub action: String,
    pub resource: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub status: u16,
    pub outcome: &'static str,
    pub reason: &'static str,
    pub generation: i64,
    pub rule_id: String,
    pub retry_after: i64,
}
impl Default for Decision {
    fn default() -> Self {
        Self {
            allowed: false,
            status: 503,
            outcome: "unavailable",
            reason: "policy_unavailable",
            generation: 0,
            rule_id: String::new(),
            retry_after: 0,
        }
    }
}
#[derive(Debug)]
pub struct ConfigurationError;
impl std::fmt::Display for ConfigurationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid KiwiDefender policy or configuration")
    }
}
impl std::error::Error for ConfigurationError {}
#[derive(Debug)]
pub struct DeniedError(pub Decision);
impl std::fmt::Display for DeniedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KiwiDefender denied protected operation")
    }
}
impl std::error::Error for DeniedError {}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    effect: String,
    operation: String,
    action: String,
    resource: String,
    #[serde(default)]
    scope: Option<String>,
}
#[derive(Clone, Deserialize, Eq, Hash, PartialEq)]
#[serde(deny_unknown_fields)]
struct Block {
    tenant: String,
    kind: String,
    id: String,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rate {
    limit: i64,
    window_seconds: i64,
    max_subjects: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: i64,
    application: String,
    generation: i64,
    not_before: i64,
    expires_at: i64,
    mode: String,
    #[serde(default)]
    blocked: Option<Vec<Block>>,
    #[serde(default)]
    rules: Option<Vec<Rule>>,
    rate: Rate,
}
struct Active {
    policy: Policy,
    blocked: HashSet<Block>,
}
#[derive(Default)]
struct State {
    active: Option<Active>,
    buckets: HashMap<(String, String), (i64, i64)>,
    events: VecDeque<Decision>,
    dropped: u64,
}
pub struct Defender {
    application: String,
    process_id: u32,
    clock: Box<dyn Fn() -> i64 + Send + Sync>,
    state: Mutex<State>,
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:/@-".contains(&c))
}
fn operation(s: &str) -> bool {
    s == "http.request" || s == "tool.call"
}
fn integer(value: i64, max: i64) -> bool {
    (1..=max).contains(&value)
}

impl Defender {
    pub fn new(application: &str) -> Result<Self, ConfigurationError> {
        Self::with_clock(application, || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        })
    }
    pub fn with_clock(
        application: &str,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Result<Self, ConfigurationError> {
        if !label(application) {
            return Err(ConfigurationError);
        }
        Ok(Self {
            application: application.into(),
            process_id: std::process::id(),
            clock: Box::new(clock),
            state: Mutex::new(State::default()),
        })
    }
    pub fn activate(&self, raw: &[u8]) -> Result<(), ConfigurationError> {
        if std::process::id() != self.process_id || raw.len() > MAX_POLICY_BYTES {
            return Err(ConfigurationError);
        }
        // Typed Serde decoding rejects duplicate (including escaped) and unknown
        // fields at every object, floats in integer fields, and trailing data.
        let p: Policy = serde_json::from_slice(raw).map_err(|_| ConfigurationError)?;
        if p.version != 1
            || p.application != self.application
            || !integer(p.generation, MAX_INTEGER)
            || !integer(p.not_before, MAX_INTEGER)
            || !integer(p.expires_at, MAX_INTEGER)
            || p.expires_at <= p.not_before
            || (p.mode != "enforce" && p.mode != "observe")
            || !integer(p.rate.limit, 1_000_000)
            || !integer(p.rate.window_seconds, 3600)
            || !integer(p.rate.max_subjects, 10000)
        {
            return Err(ConfigurationError);
        }
        let rules = p.rules.as_deref().unwrap_or(&[]);
        let blocks = p.blocked.as_deref().unwrap_or(&[]);
        if rules.len() > 1024 || blocks.len() > 4096 {
            return Err(ConfigurationError);
        }
        let mut ids = HashSet::new();
        for r in rules {
            if !label(&r.id)
                || !ids.insert(&r.id)
                || !label(&r.action)
                || !label(&r.resource)
                || !operation(&r.operation)
                || (r.effect != "allow" && r.effect != "deny")
                || (r.effect == "allow" && !label(r.scope.as_deref().unwrap_or("")))
                || (r.effect == "deny" && !r.scope.as_deref().unwrap_or("").is_empty())
            {
                return Err(ConfigurationError);
            }
        }
        let mut blocked = HashSet::new();
        for b in blocks {
            if !label(&b.tenant)
                || !label(&b.id)
                || !["subject", "agent", "credential"].contains(&b.kind.as_str())
                || !blocked.insert(b.clone())
            {
                return Err(ConfigurationError);
            }
        }
        let mut state = self.state.lock().map_err(|_| ConfigurationError)?;
        let now = (self.clock)();
        if now < p.not_before || now >= p.expires_at {
            return Err(ConfigurationError);
        }
        if let Some(old) = &state.active {
            if p.generation <= old.policy.generation {
                return Err(ConfigurationError);
            }
            if p.rate != old.policy.rate {
                state.buckets.clear();
            }
        }
        state.active = Some(Active { policy: p, blocked });
        Ok(())
    }
    pub fn decide(&self, input: &Input) -> Decision {
        if std::process::id() != self.process_id {
            return Decision {
                reason: "worker_reinitialization_required",
                ..Decision::default()
            };
        }
        let Ok(mut state) = self.state.lock() else {
            return Decision::default();
        };
        let decision = Self::evaluate(&mut state, input, (self.clock)());
        if state.events.len() < 1024 {
            state.events.push_back(decision.clone());
        } else {
            state.dropped = state.dropped.saturating_add(1);
        }
        decision
    }
    fn evaluate(state: &mut State, input: &Input, now: i64) -> Decision {
        let Some(active) = &state.active else {
            return Decision::default();
        };
        let p = &active.policy;
        let unavailable = Decision {
            generation: p.generation,
            ..Decision::default()
        };
        if now < p.not_before || now >= p.expires_at {
            return unavailable;
        }
        let id = &input.principal;
        if !label(&id.tenant)
            || !label(&id.subject)
            || (!id.agent.is_empty() && !label(&id.agent))
            || (!id.credential.is_empty() && !label(&id.credential))
            || id.scopes.len() > 64
            || !id.scopes.iter().all(|s| label(s))
        {
            return Decision {
                status: 401,
                outcome: "blocked",
                reason: "identity_required",
                ..unavailable
            };
        }
        if !integer(id.expires_at, MAX_INTEGER) || now >= id.expires_at {
            return Decision {
                status: 401,
                outcome: "blocked",
                reason: "identity_expired",
                ..unavailable
            };
        }
        if !operation(&input.operation)
            || !label(&input.action)
            || !label(&input.resource)
            || !label(&input.target_tenant)
        {
            return Decision {
                status: 403,
                outcome: "blocked",
                reason: "invalid_operation",
                ..unavailable
            };
        }
        let deny = |reason, rule: &str, status, retry| {
            let observe = p.mode == "observe";
            Decision {
                allowed: observe,
                status: if observe { 200 } else { status },
                outcome: if observe { "would_block" } else { "blocked" },
                reason,
                generation: p.generation,
                rule_id: rule.into(),
                retry_after: if observe { 0 } else { retry },
            }
        };
        if input.target_tenant != id.tenant {
            return deny("tenant_mismatch", "", 403, 0);
        }
        for (kind, value) in [
            ("subject", &id.subject),
            ("agent", &id.agent),
            ("credential", &id.credential),
        ] {
            if active.blocked.contains(&Block {
                tenant: id.tenant.clone(),
                kind: kind.into(),
                id: value.clone(),
            }) {
                return deny("identity_blocked", "", 403, 0);
            }
        }
        let mut allow = "";
        for r in p.rules.as_deref().unwrap_or(&[]) {
            if r.operation != input.operation
                || r.action != input.action
                || r.resource != input.resource
            {
                continue;
            }
            if r.effect == "deny" {
                return deny("rule_denied", &r.id, 403, 0);
            }
            if allow.is_empty() && id.scopes.iter().any(|s| Some(s) == r.scope.as_ref()) {
                allow = &r.id;
            }
        }
        if allow.is_empty() {
            return deny("no_matching_allow", "", 403, 0);
        }
        let key = (id.tenant.clone(), id.subject.clone());
        let bucket = state.buckets.get(&key).copied();
        if bucket.is_none() && state.buckets.len() >= p.rate.max_subjects as usize {
            state
                .buckets
                .retain(|_, (start, _)| now < *start + p.rate.window_seconds);
            if state.buckets.len() >= p.rate.max_subjects as usize {
                return Decision {
                    reason: "limiter_capacity",
                    ..unavailable
                };
            }
        }
        let (mut start, mut count) = bucket.unwrap_or((now, 0));
        if now >= start + p.rate.window_seconds {
            start = now;
            count = 0;
        }
        if now < start {
            return Decision {
                reason: "clock_regressed",
                ..unavailable
            };
        }
        if count >= p.rate.limit {
            return deny("rate_limited", "", 429, start + p.rate.window_seconds - now);
        }
        state.buckets.insert(key, (start, count + 1));
        Decision {
            allowed: true,
            status: 200,
            outcome: "allowed",
            reason: "rule_allowed",
            generation: p.generation,
            rule_id: allow.into(),
            retry_after: 0,
        }
    }
    pub fn guard<T>(&self, input: &Input, action: impl FnOnce() -> T) -> Result<T, DeniedError> {
        let mut input = input.clone();
        input.operation = "tool.call".into();
        input.action = "invoke".into();
        let decision = self.decide(&input);
        if !decision.allowed {
            return Err(DeniedError(decision));
        }
        Ok(action())
    }
    /// The factory is invoked only when this future is polled and admission succeeds.
    pub async fn guard_async<T, F: FnOnce() -> Fut, Fut: Future<Output = T>>(
        &self,
        input: &Input,
        action: F,
    ) -> Result<T, DeniedError> {
        let mut input = input.clone();
        input.operation = "tool.call".into();
        input.action = "invoke".into();
        let decision = self.decide(&input);
        if !decision.allowed {
            return Err(DeniedError(decision));
        }
        Ok(action().await)
    }
    pub fn drain_events(&self) -> Vec<Decision> {
        if std::process::id() != self.process_id {
            return vec![];
        }
        self.state
            .lock()
            .map(|mut s| s.events.drain(..).collect())
            .unwrap_or_default()
    }
    pub fn dropped_events(&self) -> u64 {
        if std::process::id() != self.process_id {
            return 0;
        }
        self.state.lock().map(|s| s.dropped).unwrap_or(0)
    }
}
