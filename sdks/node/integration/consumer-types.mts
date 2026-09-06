import {Defender, DeniedError, type Policy, type Decision, type ProtectedContext, type Middleware} from '@kiwidefender/node';
import cjs = require('@kiwidefender/node');
const now = 1700000000;
const e = new Defender('app', {clock: () => now});
const same: cjs.Defender = e;
const policy: Policy = {
  version: 1, application: 'app', generation: 1,
  not_before: now - 1, expires_at: now + 600, mode: 'enforce',
  rules: [{id:'read',effect:'allow',operation:'http.request',action:'GET',resource:'reports.read',scope:'read'}],
  rate: {limit:10, window_seconds:60, max_subjects:10}
};
e.activate(JSON.stringify(policy));
const context: ProtectedContext = {
  principal:{tenant:'t',subject:'s',expires_at:now+60,scopes:['read']},
  target_tenant:'t',resource:'reports.read'
};
const result: Decision = same.decide({...context,operation:'http.request',action:'GET'});
const error: cjs.DeniedError = new DeniedError(result);
const value: number = e.guard(context, () => 1);
const promise: Promise<string> = e.guard(context, async () => 'result');
interface Request {method?:string; aborted?:boolean; verified:ProtectedContext;}
const handler: Middleware<Request> = e.middleware<Request>(req => req.verified);
void [handler, error, value, promise];
// @ts-expect-error Arbitrary process execution is not a supported operation.
e.decide({...context, operation:'process.exec', action:'invoke'});
// @ts-expect-error Scope is required for an allow rule.
const badRule: Policy['rules'] = [{id:'bad',effect:'allow',operation:'tool.call',action:'invoke',resource:'tool'}];
// @ts-expect-error Callbacks preserve their return type rather than returning any.
const wrong: string = e.guard(context, () => 42);
// @ts-expect-error Identity is not optional in a typed middleware context.
e.middleware(() => ({target_tenant:'t',resource:'r'}));
// @ts-expect-error Activation requires raw JSON so ambiguous keys cannot disappear before validation.
e.activate(policy);
// @ts-expect-error No scanner is exported by this package.
e.scanBinary(new Uint8Array());
