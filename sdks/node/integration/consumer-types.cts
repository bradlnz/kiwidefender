import sdk = require('@kiwidefender/node');
const e = new sdk.Defender('app');
const context: sdk.ProtectedContext = {
  principal:{tenant:'t',subject:'s',expires_at:1700000060,scopes:[]},target_tenant:'t',resource:'tool'
};
const n: number = e.guard(context, () => 7);
const asyncResult: Promise<number> = e.guard(context, async () => 7);
void [n, asyncResult];
// @ts-expect-error Context needs a verified principal.
e.guard({target_tenant:'t',resource:'tool'}, () => 7);
// @ts-expect-error Wrong return type must not degrade to any.
const bad: boolean = e.guard(context, () => 'text');
