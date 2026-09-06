/** Cooperative inline admission, not authentication or an OS sandbox.
 * No cloud requests, provider keys, request-body inspection or global patches.
 * Import locally; this preview package is intentionally unpublished/private.
 */
'use strict';
const {parsePolicy} = require('./policy-json.cjs');

const MAX_BYTES = 256 * 1024;
const id = s => typeof s === 'string' && s.length > 0 && s.length <= 128 && /^[A-Za-z0-9_.:/@-]+$/.test(s);
const op = s => s === 'http.request' || s === 'tool.call';
const integer = (n, min, max) => Number.isSafeInteger(n) && n >= min && n <= max;
const fields = (obj, allowed) => obj !== null && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).every(k => allowed.includes(k));
const key = (...parts) => JSON.stringify(parts); // No ambiguous delimiter joins.
const list = value => value == null ? [] : value;
const decision = (allowed, status, outcome, reason, generation = 0, rule_id = '', retry_after = 0) => ({allowed, status, outcome, reason, generation, ...(rule_id ? {rule_id} : {}), ...(retry_after ? {retry_after} : {})});

class DeniedError extends Error {
  constructor(result) { super('KiwiDefender denied protected operation'); this.name = 'DeniedError'; this.decision = result; }
}

class Defender {
  #application; #policy = null; #buckets = new Map(); #clock;
  #events = []; #dropped = 0;
  constructor(application, {clock = () => Math.floor(Date.now() / 1000)} = {}) {
    if (!id(application) || typeof clock !== 'function') throw Error('invalid application/clock');
    this.#application = application; this.#clock = clock;
  }
  /** Trusted configuration only. Generation replay protection lasts this process.
   * No remote distribution or cryptographic signature verification is provided.
   */
  activate(json) {
    if (typeof json !== 'string' || Buffer.byteLength(json) > MAX_BYTES) throw Error('invalid policy size');
    let p;
    try { p = parsePolicy(json); } catch { throw Error('invalid policy JSON'); }
    if (!fields(p, ['version','application','generation','not_before','expires_at','mode','blocked','rules','rate']) ||
        p.version !== 1 || p.application !== this.#application || !integer(p.generation, 1, Number.MAX_SAFE_INTEGER) ||
        !integer(p.not_before, 1, Number.MAX_SAFE_INTEGER) || !integer(p.expires_at, p.not_before + 1, Number.MAX_SAFE_INTEGER) ||
        !['enforce','observe'].includes(p.mode)) throw Error('invalid policy envelope');
    p.blocked = list(p.blocked); p.rules = list(p.rules);
    if (!Array.isArray(p.blocked) || p.blocked.length > 4096 || !Array.isArray(p.rules) || p.rules.length > 1024 ||
        !fields(p.rate, ['limit','window_seconds','max_subjects']) || !integer(p.rate.limit, 1, 1000000) ||
        !integer(p.rate.window_seconds, 1, 3600) || !integer(p.rate.max_subjects, 1, 10000)) throw Error('invalid policy limits');
    const blocked = new Set(), rules = new Map(), ids = new Set();
    for (const b of p.blocked) {
      if (!fields(b, ['tenant','kind','id']) || !id(b.tenant) || !id(b.id) || !['subject','agent','credential'].includes(b.kind)) throw Error('invalid blocked identity');
      const k = key(b.tenant, b.kind, b.id);
      if (blocked.has(k)) throw Error('duplicate blocked identity');
      blocked.add(k);
    }
    for (const r of p.rules) {
      if (!fields(r, ['id','effect','operation','action','resource','scope']) || !id(r.id) || ids.has(r.id) || !op(r.operation) ||
          !id(r.action) || !id(r.resource) || !['allow','deny'].includes(r.effect) ||
          (r.effect === 'allow' && !id(r.scope)) || (r.effect === 'deny' && r.scope != null && r.scope !== '')) throw Error('invalid rule');
      ids.add(r.id);
      const k = key(r.operation, r.action, r.resource);
      if (!rules.has(k)) rules.set(k, []);
      rules.get(k).push(r);
    }
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || now < p.not_before || now >= p.expires_at) throw Error('policy outside validity window');
    if (this.#policy && p.generation <= this.#policy.generation) throw Error('policy generation must increase');
    if (this.#policy && ['limit','window_seconds','max_subjects'].some(f => this.#policy.rate[f] !== p.rate[f])) this.#buckets.clear();
    this.#policy = {...p, blocked, rules};
  }
  get droppedEvents() { return this.#dropped; }
  drainEvents() { const out = this.#events; this.#events = []; return out; }
  /** Next-decision revocation, not cancellation of already-admitted work. */
  decide(input) {
    const d = this.#evaluate(input);
    if (this.#events.length < 1024) this.#events.push({...d}); else this.#dropped++;
    return d;
  }
  #evaluate(input) {
    const s = this.#policy, unavailable = reason => decision(false, 503, 'unavailable', reason, s?.generation ?? 0);
    if (!s) return unavailable('policy_unavailable');
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || now < s.not_before || now >= s.expires_at) return unavailable('policy_unavailable');
    const p = input?.principal;
    if (!p || !id(p.tenant) || !id(p.subject) || (p.agent != null && p.agent !== '' && !id(p.agent)) ||
        (p.credential != null && p.credential !== '' && !id(p.credential)) ||
        !Array.isArray(list(p.scopes)) || list(p.scopes).length > 64 || !list(p.scopes).every(id)) return decision(false, 401, 'blocked', 'identity_required', s.generation);
    if (!integer(p.expires_at, 1, Number.MAX_SAFE_INTEGER) || now >= p.expires_at) return decision(false, 401, 'blocked', 'identity_expired', s.generation);
    if (!op(input.operation) || !id(input.action) || !id(input.resource) || !id(input.target_tenant)) return decision(false, 403, 'blocked', 'invalid_operation', s.generation);
    const deny = (reason, rule = '', status = 403, retry = 0) => s.mode === 'observe'
      ? decision(true, 200, 'would_block', reason, s.generation, rule)
      : decision(false, status, 'blocked', reason, s.generation, rule, retry);
    if (input.target_tenant !== p.tenant) return deny('tenant_mismatch');
    if ([['subject',p.subject],['agent',p.agent ?? ''],['credential',p.credential ?? '']].some(([kind,v]) => s.blocked.has(key(p.tenant,kind,v)))) return deny('identity_blocked');
    let allow = '';
    for (const r of s.rules.get(key(input.operation,input.action,input.resource)) ?? []) {
      if (r.effect === 'deny') return deny('rule_denied', r.id);
      if (!allow && list(p.scopes).includes(r.scope)) allow = r.id;
    }
    if (!allow) return deny('no_matching_allow');
    const k = key(p.tenant,p.subject), exists = this.#buckets.has(k);
    if (!exists && this.#buckets.size >= s.rate.max_subjects) {
      for (const [old,b] of this.#buckets) if (now >= b.start + s.rate.window_seconds) this.#buckets.delete(old);
      if (this.#buckets.size >= s.rate.max_subjects) return unavailable('limiter_capacity');
    }
    let b = this.#buckets.get(k);
    if (!b || now >= b.start + s.rate.window_seconds) b = {start:now,count:0};
    if (now < b.start) return unavailable('clock_regressed');
    if (b.count >= s.rate.limit) return deny('rate_limited', '', 429, b.start + s.rate.window_seconds - now);
    b.count++; this.#buckets.set(k,b);
    return decision(true, 200, 'allowed', 'rule_allowed', s.generation, allow);
  }
  /** Call immediately before each tool. The caller must bind resource to fn and
   * validate its arguments. This does NOT inspect fn, create a sandbox or stop
   * direct child_process calls made elsewhere in the application.
   */
  guard(input, fn) {
    const d = this.decide({...input, operation:'tool.call', action:'invoke'});
    if (!d.allowed) throw new DeniedError(d);
    if (typeof fn !== 'function') throw Error('missing protected operation');
    return fn(); // No await/telemetry callback between decision and invocation.
  }
  /** Express-compatible and Node core-compatible. Install AFTER validated auth,
   * BEFORE business handlers. resolve may resolve asynchronously but must not
   * perform business effects. The request method is taken from the server request.
   */
  middleware(resolve) {
    if (typeof resolve !== 'function') throw Error('resolver required');
    return async (req, res, next) => {
      if (req.aborted || res.destroyed || res.writableEnded) return;
      let input;
      try { input = await resolve(req); } catch { reject(res, 401); return; }
      if (req.aborted || res.destroyed || res.writableEnded) return;
      let d;
      try { d = this.decide({...input, operation:'http.request', action:req.method}); }
      catch { reject(res, 503); return; }
      if (!d.allowed) { reject(res, d.status, d.retry_after); return; }
      return next(); // Never invoked for a denial or unavailable policy.
    };
  }
}
function reject(res, status, retry = 0) {
  if (res.destroyed || res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (retry > 0) res.setHeader('Retry-After', String(retry));
  res.end('{"error":"request_not_permitted"}\n');
}

module.exports = {Defender, DeniedError};
