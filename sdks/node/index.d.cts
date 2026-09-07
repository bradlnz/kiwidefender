/** Public types for the local version-1 policy contract. No authentication,
 * payload scanner, global process interception or OS sandbox is provided. */
export type Operation = 'http.request' | 'tool.call';
export type Mode = 'enforce' | 'observe';
export type Outcome = 'allowed' | 'blocked' | 'would_block' | 'unavailable';
export type Reason = 'policy_unavailable' | 'identity_required' | 'identity_expired'
  | 'invalid_operation' | 'tenant_mismatch' | 'identity_blocked' | 'rule_denied'
  | 'no_matching_allow' | 'limiter_capacity' | 'clock_regressed' | 'rate_limited' | 'rule_allowed';

export interface Principal {
  readonly tenant: string;
  readonly subject: string;
  /** Trusted identifier, never an unverified agent header. */
  readonly agent?: string | null;
  readonly credential?: string | null;
  /** Unix seconds, not JavaScript milliseconds. */
  readonly expires_at: number;
  readonly scopes?: readonly string[] | null;
}
export interface ProtectedContext {
  readonly principal: Principal;
  /** Derived from an authorized resource, not blindly from the request. */
  readonly target_tenant: string;
  readonly resource: string;
}
export interface DecisionInput extends ProtectedContext {
  readonly operation: Operation;
  readonly action: string;
}
export interface Decision {
  readonly allowed: boolean;
  readonly status: 200 | 401 | 403 | 429 | 503;
  readonly outcome: Outcome;
  readonly reason: Reason;
  readonly generation: number;
  readonly rule_id?: string;
  readonly retry_after?: number;
}
export interface BlockedIdentity {
  readonly tenant: string;
  readonly kind: 'subject' | 'agent' | 'credential';
  readonly id: string;
}
export type Rule = {
  readonly id: string;
  readonly operation: Operation;
  readonly action: string;
  readonly resource: string;
} & ({readonly effect: 'allow'; readonly scope: string}
   | {readonly effect: 'deny'; readonly scope?: '' | null});
export interface Policy {
  readonly version: 1;
  readonly application: string;
  readonly generation: number;
  readonly not_before: number;
  readonly expires_at: number;
  readonly mode: Mode;
  readonly blocked?: readonly BlockedIdentity[] | null;
  readonly rules?: readonly Rule[] | null;
  readonly rate: {
    readonly limit: number;
    readonly window_seconds: number;
    readonly max_subjects: number;
  };
}
export interface DefenderOptions {
  /** Trusted clock returning safe integer Unix seconds. Primarily for tests. */
  readonly clock?: () => number;
}
/** Structural Node request contract; the package does not require @types/node.
 * Supply your actual Request type to middleware when accessing auth properties. */
export interface RequestLike {
  readonly method?: string;
  readonly aborted?: boolean;
}
export interface ResponseLike {
  readonly destroyed?: boolean;
  readonly writableEnded?: boolean;
  statusCode: number;
  setHeader(name: string, value: string): unknown;
  end(body: string): unknown;
}
export type Resolver<Request extends RequestLike = RequestLike> =
  (request: Request) => ProtectedContext | Promise<ProtectedContext>;
export type Middleware<Request extends RequestLike = RequestLike> =
  (request: Request, response: ResponseLike, next: () => unknown) => Promise<unknown>;

export class DeniedError extends Error {
  constructor(result: Decision);
  readonly decision: Decision;
}
export class Defender {
  constructor(application: string, options?: DefenderOptions);
  /** Trusted JSON only. Invalid activation throws without changing current policy. */
  activate(json: string): void;
  readonly droppedEvents: number;
  /** Destructively drains the bounded, in-memory decision queue. */
  drainEvents(): Decision[];
  decide(input: DecisionInput): Decision;
  /** Rechecks immediately before callback invocation. Does not inspect arguments
   * or cancel callbacks already running; caller binds and validates the tool. */
  guard<Result>(input: ProtectedContext, callback: () => Result): Result;
  /** Install after validated auth/object authorization and before business work. */
  middleware<Request extends RequestLike = RequestLike>(resolve: Resolver<Request>): Middleware<Request>;
}
